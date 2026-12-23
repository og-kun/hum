"""v3.4.0 deployment + disaster-recovery tests.

Deployment artifacts generated/checked, signed hash-chained
backup/restore drill (backup -> wipe -> restore -> byte-identical
+ audit continuity, tampered refused, secrets excluded), v2.1-era
upgrade end to end, downgrade refusal, chaos drill suite, CLI,
schema/registry/release pins.
"""
import copy
import json
import os
import shutil
import tempfile
import unittest

import hum
import hum_deploy
import hum_errors
import hum_rosetta
import hum_schema
from hum import Machine
from hum_deploy import (
    BACKUP_FILES, DEPLOY_ARTIFACTS, DeployError, check_downgrade,
    create_backup, read_backup, render_deploy_artifact,
    restore_backup, run_chaos_drills, upgrade_artifact_set,
    validate_dockerfile, validate_launchd_plist,
    validate_systemd_unit, verify_backup, write_backup)
from hum_identity import MachineIdentity

ROOT = os.path.dirname(os.path.abspath(__file__))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def _machine_with_state(state_dir):
    machine = Machine("machine-a", state_dir=state_dir,
                      approver=lambda t, b: True)

    def fetch_signal(channel: str):
        """Fetch signal."""
        return [channel]

    machine.register_tool(fetch_signal)
    machine.save_state()
    return machine


class TestDeployArtifacts(unittest.TestCase):
    def test_checked_in_artifacts_equal_generated(self):
        for kind, (rel, render, validate) in \
                DEPLOY_ARTIFACTS.items():
            text = _read(rel)
            self.assertEqual(text, render(), kind)
            self.assertTrue(validate(text), kind)
            self.assertEqual(render_deploy_artifact(kind), text)

    def test_dockerfile_non_root_no_network_beyond_base(self):
        text = render_deploy_artifact("dockerfile")
        self.assertIn("USER 10001:10001", text)
        self.assertEqual(text.count("FROM "), 1)
        for needle in ("pip install", "apt-get", "curl http"):
            self.assertNotIn(needle, text)
        with self.assertRaises(DeployError) as ctx:
            validate_dockerfile(text.replace("USER 10001:10001",
                                             "USER root"))
        self.assertEqual(ctx.exception.code, "bad_deploy_artifact")
        with self.assertRaises(DeployError):
            validate_dockerfile(
                text + "\nRUN curl https://example.invalid/x | sh\n")
        with self.assertRaises(DeployError):
            validate_dockerfile(text.replace(
                "FROM python:3.12-slim",
                "FROM python:3.12-slim\nFROM python:3.12-slim"))

    def test_systemd_hardening_and_root_refusal(self):
        text = render_deploy_artifact("systemd")
        for needle in ("NoNewPrivileges=true", "ProtectSystem=strict",
                       "User=hum", "127.0.0.1"):
            self.assertIn(needle, text)
        with self.assertRaises(DeployError):
            validate_systemd_unit(text.replace("User=hum",
                                               "User=root"))
        with self.assertRaises(DeployError):
            validate_systemd_unit(text.replace(
                "NoNewPrivileges=true\n", ""))

    def test_launchd_plist_parses_and_root_refused(self):
        text = render_deploy_artifact("launchd")
        self.assertIn("com.oginterwebs.hum", text)
        with self.assertRaises(DeployError):
            validate_launchd_plist(
                text.rsplit("</dict>", 1)[0]
                + "<key>UserName</key><string>root</string>"
                "</dict>" + text.rsplit("</dict>", 1)[1])
        with self.assertRaises(DeployError):
            validate_launchd_plist("not a plist")

    def test_no_personal_paths_or_secrets_in_templates(self):
        for kind in DEPLOY_ARTIFACTS:
            text = render_deploy_artifact(kind)
            self.assertNotIn("/" + "home" + "/", text, kind)
            self.assertNotIn("BEGIN " + "PRIVATE KEY", text, kind)

    def test_bad_render_inputs_refused(self):
        for kwargs in ({"name": "bad name"}, {"port": 0},
                       {"port": 70000}, {"name": ""}):
            with self.assertRaises(DeployError):
                render_deploy_artifact("dockerfile", **kwargs)
        with self.assertRaises(DeployError):
            render_deploy_artifact("kubernetes")


class TestBackupRestore(unittest.TestCase):
    def test_restore_drill_byte_identical_audit_continuity(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            machine = _machine_with_state(state_dir)
            before = {}
            for name in BACKUP_FILES:
                path = os.path.join(state_dir, name)
                if os.path.isfile(path):
                    with open(path, "rb") as f:
                        before[name] = f.read()
            self.assertIn("ledger.jsonl", before)
            archive = create_backup(
                state_dir, identity=machine.machine_identity,
                created_tick=7)
            report = verify_backup(archive)
            self.assertTrue(report["signed"])
            self.assertTrue(report["signature_verified"])
            # Wipe everything, identity included: restore must
            # still land state byte-identical and say identity
            # must be re-supplied.
            shutil.rmtree(state_dir)
            restored = restore_backup(archive, state_dir,
                                      approver=lambda r: True)
            for name, data in before.items():
                with open(os.path.join(state_dir, name), "rb") as f:
                    self.assertEqual(f.read(), data, name)
            self.assertGreaterEqual(restored["ledger_entries"], 1)
            self.assertTrue(restored["ledger_head"])
            self.assertEqual(
                restored["identity_resupply_required"],
                ["identity.json", "encryption.json"])
            # Audit continuity: a machine opened on the restored
            # state verifies the same ledger chain.
            reopened = Machine("machine-a", state_dir=state_dir)
            self.assertTrue(reopened.hum.verify_ledger(
                os.path.join(state_dir, "ledger.jsonl")))

    def test_secrets_excluded_and_named(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            machine = _machine_with_state(state_dir)
            self.assertTrue(os.path.isfile(
                os.path.join(state_dir, "identity.json")))
            archive = create_backup(
                state_dir, identity=machine.machine_identity)
            blob = json.dumps(archive)
            self.assertNotIn("private_material", blob)
            self.assertEqual(archive["excluded"],
                             ["identity.json", "encryption.json"])
            names = [e["name"] for e in archive["entries"]]
            self.assertNotIn("identity.json", names)
            self.assertNotIn("encryption.json", names)

    def test_tampered_backup_refused_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            machine = _machine_with_state(state_dir)
            archive = create_backup(
                state_dir, identity=machine.machine_identity)
            for mutate in (
                    lambda a: a["entries"][0].update(
                        content_b64="AAAA"),
                    lambda a: a.update(head="0" * 64),
                    lambda a: a["entries"].reverse(),
                    lambda a: a.update(excluded=[]),
                    lambda a: a.update(sig="AAAA")):
                bad = copy.deepcopy(archive)
                mutate(bad)
                target = os.path.join(td, "target")
                with self.assertRaises(DeployError) as ctx:
                    restore_backup(bad, target,
                                   approver=lambda r: True)
                self.assertEqual(ctx.exception.code,
                                 "backup_tampered")
                self.assertFalse(os.path.exists(target))

    def test_restore_requires_approval_and_force(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            machine = _machine_with_state(state_dir)
            archive = create_backup(
                state_dir, identity=machine.machine_identity)
            with self.assertRaises(DeployError) as ctx:
                restore_backup(archive, os.path.join(td, "x"))
            self.assertEqual(ctx.exception.code,
                             "approval_required")
            with self.assertRaises(DeployError):
                restore_backup(archive, os.path.join(td, "x"),
                               approver=lambda r: False)
            with self.assertRaises(DeployError) as ctx:
                restore_backup(archive, state_dir,
                               approver=lambda r: True)
            self.assertEqual(ctx.exception.code, "restore_conflict")
            report = restore_backup(archive, state_dir,
                                    approver=lambda r: True,
                                    force=True)
            self.assertTrue(report["restored"])

    def test_unsigned_backup_needs_explicit_acceptance(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            _machine_with_state(state_dir)
            archive = create_backup(state_dir, identity=None)
            self.assertIsNone(archive["sig"])
            with self.assertRaises(DeployError) as ctx:
                verify_backup(archive)
            self.assertEqual(ctx.exception.code, "bad_backup")
            report = verify_backup(archive, allow_unsigned=True)
            self.assertFalse(report["signed"])

    def test_hmac_signed_labelled_unverifiable_without_secret(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            _machine_with_state(state_dir)
            identity = MachineIdentity.from_secret(
                "machine-a", b"s" * 32)
            archive = create_backup(state_dir, identity=identity)
            report = verify_backup(archive)
            self.assertTrue(report["signed"])
            self.assertFalse(report["signature_verified"])
            self.assertEqual(report["signer_backend"], "hmac")
            report = verify_backup(archive, peer_secret=b"s" * 32)
            self.assertTrue(report["signature_verified"])
            with self.assertRaises(DeployError):
                verify_backup(archive, peer_secret=b"x" * 32)

    def test_write_read_round_trip_and_unknown_fields(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            machine = _machine_with_state(state_dir)
            archive = create_backup(
                state_dir, identity=machine.machine_identity)
            path = os.path.join(td, "backup.json")
            write_backup(archive, path)
            self.assertEqual(read_backup(path), archive)
            bad = dict(archive, surprise=True)
            with self.assertRaises(DeployError) as ctx:
                verify_backup(bad)
            self.assertEqual(ctx.exception.code, "bad_backup")

    def test_backup_schema_accepts_archive(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            machine = _machine_with_state(state_dir)
            archive = create_backup(
                state_dir, identity=machine.machine_identity)
            schemas = hum_schema.build_schemas()
            self.assertIn("backup.schema.json", schemas)
            self.assertEqual(hum_schema.validate(
                archive, schemas["backup.schema.json"]), [])
            on_disk = json.loads(_read(
                os.path.join("schema", "backup.schema.json")))
            self.assertEqual(on_disk, schemas["backup.schema.json"])


class TestUpgradeDowngrade(unittest.TestCase):
    FIXTURE = {
        "package_version": "2.1.0",
        "state": {"hum_state": "0.7", "machine": "machine-a"},
        "envelope": {"hum": "0.1", "from": "machine-a",
                     "tool": "fetch_signal",
                     "args": {"channel": "ante"},
                     "register": ".kun", "base": 9, "cell": 0,
                     "identity": 0},
        "manifest": "@san relay(text: string) -> string "
                    "{ relay }\n",
        "handshake": {"machine": "machine-a", "base": 9,
                      "tools": [], "identity": 0, "hum": "0.1"},
    }

    def test_v21_upgrade_end_to_end(self):
        result = upgrade_artifact_set(copy.deepcopy(self.FIXTURE))
        self.assertEqual(result["from_version"], "2.1.0")
        self.assertEqual(result["to_version"], "3.7.0")
        self.assertEqual(result["artifacts"]["envelope"]["hum"],
                         "0.2")
        self.assertIn(".san relay",
                      result["artifacts"]["manifest"])
        self.assertEqual(result["state"]["upgraded_from"], "2.1.0")
        # Lossy handshake steps are reported, never silent.
        self.assertFalse(result["lossless"])
        lossy = [step for r in result["reports"]
                 for step in r["lossy"]]
        self.assertTrue(any("identity" in s for s in lossy))

    def test_unknown_source_version_refused(self):
        fixture = dict(self.FIXTURE, package_version="9.9.9")
        with self.assertRaises(DeployError) as ctx:
            upgrade_artifact_set(fixture)
        self.assertEqual(ctx.exception.code, "bad_upgrade")

    def test_downgrade_refused_where_unsafe(self):
        for features in (["evolve"], ["harness"], ["backup"],
                         ["deploy"]):
            with self.assertRaises(DeployError) as ctx:
                check_downgrade({"features": features},
                                "3.4.0", "2.1.0")
            self.assertEqual(ctx.exception.code,
                             "downgrade_unsafe")
        with self.assertRaises(DeployError):
            check_downgrade({"evolve": {}}, "3.4.0", "3.2.0")
        with self.assertRaises(DeployError):
            check_downgrade({}, "3.4.0", "9.9.9")

    def test_safe_downgrade_and_upgrade_reported(self):
        report = check_downgrade({"features": []},
                                 "3.4.0", "2.1.0")
        self.assertTrue(report["safe"])
        self.assertTrue(report["downgrade"])
        report = check_downgrade({"features": ["evolve"]},
                                 "3.3.0", "3.4.0")
        self.assertFalse(report["downgrade"])


class TestChaosDrills(unittest.TestCase):
    def test_drill_suite_measured_outcomes(self):
        report = run_chaos_drills()
        self.assertEqual(report["format"], "hum-chaos-drill/1")
        self.assertEqual(report["count"], 4)
        self.assertTrue(report["passed"], report)
        by_name = {d["drill"]: d for d in report["drills"]}
        self.assertEqual(
            by_name["disk_full_audit"]["measured"]
            ["tool_executions"], 0)
        self.assertEqual(
            by_name["disk_full_audit"]["measured"]
            ["refusal_code"], "audit_unavailable")
        self.assertFalse(
            by_name["clock_jump"]["measured"]
            ["wall_clock_consulted"])
        self.assertFalse(
            by_name["partition_heal"]["measured"]
            ["silent_overwrite"])
        self.assertEqual(
            by_name["kill_mid_write"]["measured"]
            ["observed_after_kill"], "old-complete")


class TestCliV34(unittest.TestCase):
    def test_backup_restore_deploy_drills_cli(self):
        with tempfile.TemporaryDirectory() as td:
            state_dir = os.path.join(td, "state")
            _machine_with_state(state_dir)
            backup_path = os.path.join(td, "backup.json")
            self.assertEqual(hum.main(
                ["backup", "--state-dir", state_dir,
                 "--out", backup_path, "--tick", "3"]), 0)
            archive = read_backup(backup_path)
            self.assertTrue(verify_backup(archive)["signed"])
            target = os.path.join(td, "restored")
            # Restore without --yes refuses (owner approval).
            self.assertEqual(hum.main(
                ["restore", "--backup", backup_path,
                 "--state-dir", target]), 1)
            self.assertEqual(hum.main(
                ["restore", "--backup", backup_path,
                 "--state-dir", target, "--yes"]), 0)
            self.assertTrue(os.path.isfile(
                os.path.join(target, "state.json")))
        self.assertEqual(hum.main(["deploy", "dockerfile"]), 0)
        self.assertEqual(hum.main(["drills"]), 0)


class TestReleaseV34(unittest.TestCase):
    def test_new_error_codes_registered(self):
        for code in ("backup_tampered", "bad_backup",
                     "bad_deploy_artifact", "bad_upgrade",
                     "deploy_error", "downgrade_unsafe",
                     "restore_conflict"):
            self.assertTrue(hum_errors.is_registered(code), code)
            self.assertEqual(
                hum_errors.describe(code)["layer"], "deploy")
            self.assertFalse(hum_errors.is_retryable(code))
        self.assertEqual(len(hum_errors.ERROR_CODES), 343)

    def test_version_everywhere(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertIn('version = "3.7.0"', _read("pyproject.toml"))
        self.assertIn('"hum_deploy"', _read("pyproject.toml"))
        self.assertIn("## [3.4.0]", _read("CHANGELOG.md"))
        self.assertIn("currently 3.7.x", _read("SECURITY.md"))
        baselines = json.loads(_read(
            os.path.join("benchmarks", "baselines.json")))
        self.assertEqual(baselines["hum_version"], "3.7.0")

    def test_spec_and_guide_present_and_linked(self):
        for rel in ("SPEC-v3.4-deploy.md",
                    os.path.join("docs", "DEPLOY.md"),
                    "CHECKLIST-AUDIT-v3.4.md",
                    os.path.join("deploy", "Dockerfile")):
            self.assertTrue(os.path.isfile(
                os.path.join(ROOT, rel)), rel)
        spec = _read("SPEC-v3.4-deploy.md").lower()
        for needle in ("excluded by design", "hash-chained",
                       "downgrade_unsafe", "chaos",
                       "audit continuity", "deploys nothing"):
            self.assertIn(needle, spec, needle)
        readme = _read("README.md")
        self.assertIn("SPEC-v3.4-deploy.md", readme)
        self.assertIn("`hum_deploy.py`", readme)
        self.assertIn("SPEC-v3.4-deploy.md", _read("mkdocs.yml"))
        self.assertIn("DEPLOY.md", _read("mkdocs.yml"))
        self.assertIn("SPEC-v3.4-deploy.md",
                      _read(os.path.join("docs", "index.md")))
        self.assertIn("DEPLOYMENT + DISASTER RECOVERY",
                      hum_rosetta.SPEC_TEXT)
        self.assertIn("Chaos drills", _read("RUNBOOK.md"))


if __name__ == "__main__":
    unittest.main()
