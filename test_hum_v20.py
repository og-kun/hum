"""v2.0: implementer's guide, threat model, runbook, minimal-core
profile, observability completion, checklist re-audit.

These tests pin the deliverables a stranger relies on: the docs
exist and cross-reference real spec sections/vectors, the hum-core
subset runs and cannot silently shrink, the observability adapter
is fail-closed and log-injection-safe, and the version is 2.8.0
with the wire unchanged (spec stays frozen at 1.8).
"""
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import hum  # noqa: E402
import hum_conformance  # noqa: E402
import hum_observability as obs  # noqa: E402


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def _load_check_profile():
    path = os.path.join(ROOT, "tools", "check_profile.py")
    spec = importlib.util.spec_from_file_location("check_profile",
                                                  path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


check_profile = _load_check_profile()


class VersionTest(unittest.TestCase):
    def test_version_200_wire_unchanged(self):
        self.assertEqual(hum.__version__, "3.7.0")
        # 2.0 is completeness/profile/docs; the frozen spec and
        # every wire format stay exactly as shipped in 1.8/1.9.
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        import hum_rosetta
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertIn("## [2.0.0]", _read("CHANGELOG.md"))
        # Derive the supported release line from hum.__version__
        # so a version bump cannot leave this assert stale.
        major_minor = ".".join(hum.__version__.split(".")[:2])
        self.assertIn(f"currently {major_minor}.x",
                      _read("SECURITY.md"))


class DocsExistTest(unittest.TestCase):
    DOCS = ("IMPLEMENTERS.md", "THREAT-MODEL.md", "RUNBOOK.md",
            "PROFILE-CORE.md", "CHECKLIST-AUDIT-v2.0.md")

    def test_docs_exist_and_are_substantial(self):
        for rel in self.DOCS:
            text = _read(rel)
            self.assertGreater(len(text), 3000, rel)

    def test_docs_linked_from_readme_and_mkdocs(self):
        readme = _read("README.md")
        mkdocs = _read("mkdocs.yml")
        index = _read(os.path.join("docs", "index.md"))
        for rel in self.DOCS:
            self.assertIn(rel, readme, rel)
            self.assertIn(rel, mkdocs, rel)
            self.assertIn(rel, index, rel)
            # docs/ symlink so the MkDocs site renders the root
            # file; published subsets may omit symlinks (web
            # upload cannot carry them), but a present link must
            # point at the root file.
            link = os.path.join(ROOT, "docs", rel)
            if os.path.lexists(link):
                self.assertTrue(os.path.islink(link), rel)
                self.assertEqual(os.path.realpath(link),
                                 os.path.join(ROOT, rel), rel)

    def test_manifest_in_carries_docs(self):
        manifest = _read("MANIFEST.in")
        for rel in self.DOCS:
            self.assertIn(rel, manifest, rel)
        # conformance/*.json carries vectors.json + profile-core.json
        self.assertIn("recursive-include conformance *.json", manifest)


class ImplementersGuideTest(unittest.TestCase):
    def test_guide_points_at_real_spec_and_vectors(self):
        guide = _read("IMPLEMENTERS.md")
        spec = _read("SPEC-v3.0.md")
        # Every SPEC-v3.0 section the guide leans on exists.
        for heading in ("## 3. Data model, registers, effects, "
                        "lattice, base",
                        "## 4. Manifest grammar and GBNF",
                        "## 5. Envelopes",
                        "## 6. Canonical encodings",
                        "## 7. Signing, identity, revocation, "
                        "rotation, replay",
                        "## 8. Sealing and sessions",
                        "## 9. Capability tokens",
                        "## 17. Resource bounds and unknown-field "
                        "rules",
                        "## 18. Error-code registry",
                        "## 22. Version negotiation and migration",
                        "## 23. Conformance, hum-core"):
            self.assertIn(heading, spec, heading)
        for token in ("SPEC-v3.0", "conformance/vectors.json",
                      "hum conformance", "profile-core",
                      "ignoreBOM", "varint", "float"):
            self.assertIn(token, guide, token)

    def test_guide_names_real_vectors(self):
        guide = _read("IMPLEMENTERS.md")
        with open(os.path.join(ROOT, "conformance",
                               "vectors.json")) as f:
            vectors = json.load(f)
        real = {f"{section}/{v['id']}"
                for section, vs in vectors.items()
                if isinstance(vs, list)
                for v in vs if isinstance(v, dict) and v.get("id")}
        named = [name for name in real if name in guide]
        # The guide must anchor its steps in actual vectors, broadly.
        self.assertGreaterEqual(len(named), 20, named)


class ThreatModelTest(unittest.TestCase):
    def test_adversaries_and_residuals_present(self):
        text = _read("THREAT-MODEL.md")
        for token in ("rogue agent", "mitm", "hostile peer",
                      "compromised tool", "supply-chain", "quantum",
                      "bit-rot", "residual", "non-goals",
                      "security.md", "§18"):
            self.assertIn(token, text.lower(), token)


class RunbookTest(unittest.TestCase):
    def test_runbook_covers_operations(self):
        text = _read("RUNBOOK.md")
        for token in ("preflight", "SBOM", "rotate", "revoke",
                      "capabilit", "bundle", "Rosetta", "backup",
                      "incident", "decommission", "kill switch",
                      "HUM_KILL_SWITCH"):
            self.assertIn(token.lower(), text.lower(), token)


class CoreProfileTest(unittest.TestCase):
    def test_profile_subset_runs_and_passes(self):
        report = check_profile.run_profile()
        self.assertEqual(report["profile"], "hum-core/1")
        self.assertEqual(report["missing"], [])
        self.assertEqual(report["failed"], 0, report["results"])
        self.assertEqual(report["passed"], report["total"])
        self.assertGreater(report["total"], 50)
        full = hum_conformance.run_conformance()
        self.assertLess(report["total"], full["total"])

    def test_profile_manifest_is_additive_and_strict(self):
        profile = check_profile.load_profile()
        self.assertEqual(profile["spec_version"], "3.0")
        # Excluded extensions are named, not silently dropped.
        for section in ("sealed", "session", "bundle", "rosetta",
                        "capability"):
            self.assertIn(section, profile["excluded_sections"])
            self.assertFalse(
                any(n.startswith(section + "/")
                    for n in profile["vectors"]), section)

    def test_profile_checker_fails_closed_on_missing_vector(self):
        import tempfile
        doc = {"hum_profile": "hum-core/1", "spec_version": "3.0",
               "vectors": ["envelope/v02-valid",
                           "envelope/no-such-vector"]}
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "profile.json")
            with open(path, "w") as f:
                json.dump(doc, f)
            report = check_profile.run_profile(profile_path=path)
        self.assertEqual(report["missing"],
                         ["envelope/no-such-vector"])
        self.assertEqual(report["failed"], 1)
        self.assertEqual(report["passed"], 1)

    def test_profile_checker_rejects_duplicates_and_bad_schema(self):
        import tempfile
        for doc in (
                {"hum_profile": "hum-core/1",
                 "vectors": ["envelope/v02-valid"] * 2},
                {"hum_profile": "nope",
                 "vectors": ["envelope/v02-valid"]},
                {"hum_profile": "hum-core/1", "vectors": []}):
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "profile.json")
                with open(path, "w") as f:
                    json.dump(doc, f)
                with self.assertRaises(ValueError):
                    check_profile.load_profile(path)


class ObservabilityTest(unittest.TestCase):
    def test_audit_entry_round_trip_and_export(self):
        entry = obs.audit_entry("call", "fetch_signal",
                                {"args": {"channel": "ante"}})
        self.assertEqual(entry["hum_audit"], "hum-audit/1")
        self.assertEqual(obs.validate_audit_entry(entry), entry)
        stored = {"t": 1.0, "kind": "call", "name": "t",
                  "detail": {}, "prev": "genesis", "hash": "a" * 64}
        exported = obs.export_audit_entry(stored)
        self.assertEqual(exported["hum_audit"], "hum-audit/1")
        self.assertEqual(exported["hash"], "a" * 64)
        self.assertNotIn("hum_audit", stored)  # input untouched

    def test_audit_entry_refuses_malformed(self):
        for bad in (None, [], {"t": -1, "kind": "call", "name": "x",
                               "detail": {}},
                    {"t": 1.0, "kind": "", "name": "x",
                     "detail": {}},
                    {"t": 1.0, "kind": "call", "name": "x"},
                    {"hum_audit": "hum-audit/99", "t": 1.0,
                     "kind": "call", "name": "x", "detail": {}},
                    {"t": float("nan"), "kind": "call", "name": "x",
                     "detail": {}},
                    {"t": True, "kind": "call", "name": "x",
                     "detail": {}}):
            with self.assertRaises(obs.ObservabilityError):
                obs.validate_audit_entry(bad)

    def test_trace_propagation_envelope_and_bundle_sidecar(self):
        trace = obs.new_trace()
        envelope = {"hum": "0.2", "from": "a", "tool": "t",
                    "args": {}}
        attached = obs.attach_trace(envelope, trace)
        self.assertNotIn("trace", envelope)  # copy, not mutation
        self.assertEqual(obs.extract_trace(attached), trace)
        self.assertIsNone(obs.extract_trace(envelope))
        child = obs.child_trace(trace)
        self.assertEqual(child["trace_id"], trace["trace_id"])
        self.assertEqual(child["parent_span_id"], trace["span_id"])
        sidecar = obs.bundle_trace_sidecar(
            {"bundle_id": "b" * 64}, trace)
        self.assertEqual(sidecar["bundle_id"], "b" * 64)
        self.assertEqual(sidecar["trace"], trace)

    def test_trace_refuses_malformed(self):
        for bad in (None, {}, {"trace_id": "XYZ", "span_id": "0" * 16},
                    {"trace_id": "0" * 32, "span_id": "0" * 16,
                     "admin": True},
                    {"trace_id": "0" * 32, "span_id": "short"}):
            with self.assertRaises(obs.ObservabilityError):
                obs.validate_trace(bad)
        with self.assertRaises(obs.ObservabilityError):
            obs.extract_trace({"trace": {"trace_id": "nope"}})
        with self.assertRaises(obs.ObservabilityError):
            obs.bundle_trace_sidecar({"bundle_id": "nope"},
                                     obs.new_trace())

    def test_health_probe_shape_and_states(self):
        ready = obs.health_probe({"calls": 3, "tools": 2,
                                  "args": {"secret": 1}},
                                 version="2.0.0", kill_switch=False)
        self.assertEqual(ready["hum_health"], "hum-health/1")
        self.assertEqual(ready["status"], "ready")
        self.assertEqual(ready["metrics"], {"calls": 3, "tools": 2})
        degraded = obs.health_probe({}, audit_failed=True,
                                    kill_switch=False)
        self.assertEqual(degraded["status"], "degraded")
        down = obs.health_probe({}, kill_switch=True)
        self.assertEqual(down["status"], "not_ready")
        self.assertFalse(down["checks"]["kill_switch_off"])

    def test_log_line_is_injection_safe(self):
        hostile = obs.audit_entry(
            "call", "tool\n2026-01-01 INFO forged entry",
            {"note": "x\r\n\x1b[31mred\x1b[0m\u2028sep"},
            t=1.0)
        line = obs.encode_log_line(hostile)
        self.assertNotIn("\n", line)
        self.assertNotIn("\r", line)
        self.assertNotIn("\x1b", line)
        self.assertEqual(len(line.splitlines()), 1)
        self.assertEqual(json.loads(line), hostile)
        with self.assertRaises(obs.ObservabilityError):
            obs.encode_log_line({"x": float("inf")})
        with self.assertRaises(obs.ObservabilityError):
            obs.encode_log_line(["not", "an", "object"])

    def test_known_event_kinds_match_harness(self):
        # Every kind the harness records is in the documented set.
        with open(os.path.join(ROOT, "hum.py"),
                  encoding="utf-8") as f:
            source = f.read()
        import re
        recorded = set(re.findall(r'_record\("([a-z_]+)"', source))
        recorded |= set(re.findall(
            r'_record_best_effort\("([a-z_]+)"', source))
        self.assertTrue(recorded)
        self.assertLessEqual(recorded, obs.KNOWN_EVENT_KINDS)


class ChecklistAuditTest(unittest.TestCase):
    def test_audit_covers_all_fourteen_sections(self):
        text = _read("CHECKLIST-AUDIT-v2.0.md")
        for n in range(1, 15):
            self.assertIn(f"## §{n} ", text, n)
        for token in ("pass", "partial", "residual"):
            self.assertIn(token, text.lower(), token)


if __name__ == "__main__":
    unittest.main()
