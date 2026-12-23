"""v1.8 spec freeze: schema drift, error-registry completeness,
migration goldens, mixed-version negotiation, Rosetta alignment.

These tests are the freeze mechanism: if code, schemas, spec
tables, or the Rosetta essentials drift apart, they fail.
"""
import ast
import copy
import glob
import json
import os
import re
import unittest

import hum
import hum_algorithms
import hum_bundle
import hum_capability
import hum_errors
import hum_migrate
import hum_rosetta
import hum_schema
from hum import Machine, parse_manifest, validate_envelope

ROOT = os.path.dirname(os.path.abspath(__file__))


def _vectors():
    with open(os.path.join(ROOT, "conformance", "vectors.json")) as f:
        return json.load(f)


def _schema(name):
    with open(os.path.join(ROOT, "schema", name)) as f:
        return json.load(f)


def _emitted_codes():
    """AST scan of every hum*.py (except the registry itself, whose
    literals would self-satisfy) for error-code emission sites:
    code="..." kwargs, {"code": "..."} dicts, class/local
    code = "..." assignments, _fail(msg, "code") positionals,
    Decision(allow, "code") positionals, and (bool, "code")
    return tuples."""
    found = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "hum*.py"))):
        name = os.path.basename(path)
        if name == "hum_errors.py":
            continue
        with open(path) as f:
            tree = ast.parse(f.read())
        for node in ast.walk(tree):
            codes = []
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "code" and isinstance(
                            kw.value, ast.Constant):
                        codes.append(kw.value.value)
                fn = getattr(node.func, "id",
                             getattr(node.func, "attr", ""))
                if fn in ("_fail", "Decision") and len(node.args) >= 2 \
                        and isinstance(node.args[1], ast.Constant):
                    codes.append(node.args[1].value)
            elif isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if isinstance(k, ast.Constant) and k.value == "code" \
                            and isinstance(v, ast.Constant):
                        codes.append(v.value)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if (getattr(target, "id", "") == "code"
                            or getattr(target, "attr", "") == "code") \
                            and isinstance(node.value, ast.Constant):
                        codes.append(node.value.value)
            elif isinstance(node, ast.Return) \
                    and isinstance(node.value, ast.Tuple) \
                    and len(node.value.elts) == 2:
                first, second = node.value.elts
                if isinstance(first, ast.Constant) \
                        and isinstance(first.value, bool) \
                        and isinstance(second, ast.Constant):
                    codes.append(second.value)
            for code in codes:
                if isinstance(code, str) and code:
                    found.setdefault(code, set()).add(name)
    return found


class TestErrorRegistry(unittest.TestCase):
    def test_every_emitted_code_is_registered(self):
        emitted = _emitted_codes()
        unregistered = {c: sorted(f) for c, f in emitted.items()
                        if c not in hum_errors.ERROR_REGISTRY}
        self.assertEqual(unregistered, {},
                         "emitted codes missing from hum_errors "
                         "registry (add them there and to "
                         "SPEC-v1.8.md section 14)")

    def test_registry_entries_well_formed(self):
        for code, entry in hum_errors.ERROR_REGISTRY.items():
            self.assertRegex(code, r"^[a-z][a-z0-9_]*$")
            self.assertTrue(entry["meaning"].strip(), code)
            self.assertIsInstance(entry["retryable"], bool, code)
            self.assertTrue(entry["layer"].strip(), code)
        self.assertEqual(hum_errors.ERROR_CODES,
                         tuple(sorted(hum_errors.ERROR_REGISTRY)))

    def test_spec_table_equals_registry(self):
        with open(os.path.join(ROOT, "SPEC-v1.8.md")) as f:
            spec = f.read()
        # Scope to section 14: other tables share the row shape.
        spec = spec.split("## 14. Error-code registry", 1)[1]
        spec = spec.split("## 15.", 1)[0]
        rows = {}
        for match in re.finditer(
                r"^\| `([a-z][a-z0-9_]*)` \| ([^|]+) \| (yes|no) "
                r"\| ([^|]+) \|$", spec, re.MULTILINE):
            code, layer, retryable, meaning = match.groups()
            self.assertNotIn(code, rows, f"duplicate spec row {code}")
            rows[code] = {"layer": layer.strip(),
                          "retryable": retryable == "yes",
                          "meaning": meaning.strip()}
        self.assertEqual(rows, hum_errors.ERROR_REGISTRY)

    def test_unknown_code_fails_closed(self):
        self.assertFalse(hum_errors.is_registered("nope_nope"))
        self.assertIsNone(hum_errors.describe("nope_nope"))
        self.assertFalse(hum_errors.is_retryable("nope_nope"))
        self.assertTrue(hum_errors.is_retryable("rate_limited"))
        self.assertFalse(hum_errors.is_retryable("bad_version"))


class TestSchemaDrift(unittest.TestCase):
    def test_checked_in_schemas_equal_generated(self):
        generated = hum_schema.build_schemas()
        on_disk = sorted(os.listdir(os.path.join(ROOT, "schema")))
        self.assertEqual(on_disk, sorted(generated))
        for name, schema in generated.items():
            self.assertEqual(_schema(name), schema, name)
            self.assertEqual(schema["$schema"],
                             "https://json-schema.org/draft/"
                             "2020-12/schema")

    def test_schema_enums_equal_code_registries(self):
        envelope = _schema("envelope.schema.json")
        self.assertEqual(envelope["properties"]["hum"]["enum"],
                         list(hum.SUPPORTED_ENVELOPE_VERSIONS))
        self.assertEqual(envelope["properties"]["register"]["enum"],
                         list(hum.REGISTERS))
        self.assertEqual(envelope["properties"]["code"]["enum"],
                         list(hum_errors.ERROR_CODES))
        error = _schema("error.schema.json")
        self.assertEqual(error["properties"]["code"]["enum"],
                         list(hum_errors.ERROR_CODES))
        manifest = _schema("manifest.schema.json")
        tool = manifest["properties"]["tools"]["items"]
        self.assertEqual(tool["properties"]["register"]["enum"],
                         list(hum.REGISTERS))
        self.assertEqual(tool["properties"]["effect"]["enum"],
                         list(hum_capability.EFFECTS))
        token = _schema("capability-token.schema.json")
        self.assertEqual(
            token["properties"]["effects"]["items"]["enum"],
            list(hum_capability.EFFECTS))
        self.assertEqual(
            token["properties"]["registers"]["items"]["enum"],
            list(hum_capability.REGISTERS))
        self.assertEqual(
            token["properties"]["caveats"]["items"]
            ["properties"]["kind"]["enum"],
            list(hum_capability.CAVEAT_KINDS))
        bundle = _schema("bundle.schema.json")
        self.assertEqual(bundle["properties"]["kind"]["enum"],
                         list(hum_bundle.BUNDLE_KINDS))
        self.assertEqual(bundle["properties"]["priority"]["enum"],
                         list(hum_bundle.PRIORITIES))
        offer = _schema("algorithm-offer.schema.json")
        for purpose, subschema in offer["properties"]["algorithms"][
                "properties"].items():
            expected = sorted(
                e.id for e in hum_algorithms.REGISTRY.values()
                if e.purpose == purpose and e.status == "current"
                and e.implemented)
            self.assertEqual(subschema["items"]["enum"], expected,
                             purpose)
        rosetta = _schema("rosetta-manifest.schema.json")
        self.assertEqual(
            rosetta["properties"]["entries"]["items"]
            ["properties"]["kind"]["enum"],
            list(hum_rosetta.ENTRY_KINDS))

    def test_envelope_vectors(self):
        schema = _schema("envelope.schema.json")
        for vector in _vectors()["envelope"]:
            errors = hum_schema.validate(vector["envelope"], schema)
            if vector["valid"]:
                self.assertEqual(errors, [], vector["id"])
            else:
                self.assertNotEqual(errors, [], vector["id"])

    def test_manifest_vectors(self):
        schema = _schema("manifest.schema.json")
        for vector in _vectors()["manifest"]:
            if "error_code" in vector:
                with self.assertRaises(Exception):
                    parse_manifest(vector["input"])
                continue
            tools = parse_manifest(vector["input"])
            projection = {"tools": [t.to_dict() for t in tools]}
            self.assertEqual(
                hum_schema.validate(projection, schema), [],
                vector["id"])
        bad = {"tools": [{"name": "x", "language": "hum",
                          "register": ".nope", "effect": "read",
                          "params": [], "returns": "any", "doc": "",
                          "rhythm": {}, "layers": []}]}
        self.assertNotEqual(hum_schema.validate(bad, schema), [])

    def test_identity_record_vectors(self):
        schema = _schema("identity-record.schema.json")
        # record-fingerprint-mismatch is integrity-only: the shape
        # is valid, the fingerprint binding is not (SPEC-v1.8
        # section 18). Everything else structural must agree.
        integrity_only = {"record-fingerprint-mismatch"}
        for vector in _vectors()["identity"]:
            if vector["kind"] != "record":
                continue
            errors = hum_schema.validate(vector["record"], schema)
            if vector["valid"]:
                self.assertEqual(errors, [], vector["id"])
            elif vector["id"] in integrity_only:
                self.assertEqual(errors, [], vector["id"])
            else:
                self.assertNotEqual(errors, [], vector["id"])

    def test_bundle_vectors(self):
        schema = _schema("bundle.schema.json")
        # bundle-tampered-payload is integrity-only (bundle_id /
        # payload_size), not schema-expressible.
        integrity_only = {"bundle-tampered-payload"}
        for vector in _vectors()["bundle"]:
            if vector["kind"] != "bundle":
                continue
            errors = hum_schema.validate(vector["bundle"], schema)
            if vector["valid"]:
                self.assertEqual(errors, [], vector["id"])
            elif vector["id"] in integrity_only:
                self.assertEqual(errors, [], vector["id"])
            else:
                self.assertNotEqual(errors, [], vector["id"])
        valid = next(v["bundle"] for v in _vectors()["bundle"]
                     if v.get("valid"))
        mutated = dict(valid, surprise_field=1)
        self.assertNotEqual(hum_schema.validate(mutated, schema), [],
                            "bundle unknown fields must-reject")

    def test_capability_token_vectors(self):
        schema = _schema("capability-token.schema.json")
        for vector in _vectors()["capability"]:
            for token in vector["chain"]:
                # Deny vectors mostly deny semantically (widening,
                # expiry, audience) with structurally valid tokens;
                # unknown-caveat is structural and schema-rejected.
                errors = hum_schema.validate(token, schema)
                if vector["id"] == "unknown-caveat-deny":
                    self.assertNotEqual(errors, [], vector["id"])
                else:
                    self.assertEqual(errors, [], vector["id"])
        token = copy.deepcopy(_vectors()["capability"][0]["chain"][0])
        token["hum_capability"] = "2"
        self.assertNotEqual(hum_schema.validate(token, schema), [])
        token = copy.deepcopy(_vectors()["capability"][0]["chain"][0])
        token["extra"] = True
        self.assertNotEqual(hum_schema.validate(token, schema), [],
                            "token unknown fields must-reject")

    def test_session_hello_vectors(self):
        schema = _schema("session-hello.schema.json")
        for vector in _vectors()["session"]:
            if vector["kind"] != "hello":
                continue
            errors = hum_schema.validate(vector["hello"], schema)
            if vector["valid"]:
                self.assertEqual(errors, [], vector["id"])
            else:
                self.assertNotEqual(errors, [], vector["id"])

    def test_algorithm_offer_vectors(self):
        schema = _schema("algorithm-offer.schema.json")
        for vector in _vectors()["algorithms"]:
            for side in ("initiator", "responder", "offer"):
                if side not in vector:
                    continue
                errors = hum_schema.validate(vector[side], schema)
                if vector["kind"] == "negotiate":
                    self.assertEqual(errors, [], vector["id"])
                elif vector["kind"] == "validate-offer":
                    self.assertNotEqual(errors, [], vector["id"])

    def test_rosetta_manifest_schema(self):
        schema = _schema("rosetta-manifest.schema.json")
        archive = hum_rosetta.create_archive({"a.txt": b"hello"})
        manifest = hum_rosetta.read_archive(archive).manifest
        self.assertEqual(hum_schema.validate(manifest, schema), [])
        mutated = dict(manifest, hum_rosetta="2")
        self.assertNotEqual(hum_schema.validate(mutated, schema), [])
        mutated = dict(manifest, surprise=1)
        self.assertNotEqual(hum_schema.validate(mutated, schema), [])

    def test_error_schema(self):
        schema = _schema("error.schema.json")
        self.assertEqual(hum_schema.validate(
            {"error": "no", "code": "unknown_tool"}, schema), [])
        self.assertNotEqual(hum_schema.validate(
            {"error": "no", "code": "made_up_code"}, schema), [])

    def test_validator_subset_limits_are_honest(self):
        with self.assertRaises(ValueError):
            hum_schema.validate(1, {"if": {"const": 1}})
        with self.assertRaises(ValueError):
            hum_schema.validate(1, {"$ref": "https://example.com/x"})
        # bool is never an integer; 1.0 is not an integer here.
        self.assertNotEqual(hum_schema.validate(
            True, {"type": "integer"}), [])
        self.assertNotEqual(hum_schema.validate(
            1.0, {"type": "integer"}), [])
        self.assertEqual(hum_schema.validate(
            1, {"type": "integer"}), [])


class TestMigrationGoldens(unittest.TestCase):
    def test_envelope_01_vector_golden(self):
        legacy = next(v["envelope"] for v in _vectors()["envelope"]
                      if v["id"] == "v01-legacy")
        migrated, report = hum_migrate.migrate_envelope(legacy)
        self.assertEqual(migrated, {
            "hum": "0.2", "from": "machine-a", "tool": "fetch_signal",
            "args": {}, "register": ".kun", "base": 9})
        self.assertTrue(report.lossless, report.to_dict())
        validate_envelope(migrated)
        # Original untouched (pure function).
        self.assertEqual(legacy["hum"], "0.1")

    def test_envelope_01_historical_shape(self):
        # The exact 0.1.0 envelope shape (hum-0.1.tgz Machine.envelope).
        legacy = {"hum": "0.1", "from": "machine-a",
                  "tool": "fetch_signal",
                  "args": {"channel": "ante", "limit": 1},
                  "register": ".kun", "base": 9, "cell": 27,
                  "identity": 12345}
        migrated, report = hum_migrate.migrate_envelope(legacy)
        self.assertEqual(migrated["hum"], "0.2")
        self.assertEqual(migrated["identity"], 12345)
        self.assertTrue(report.lossless)

    def test_envelope_signature_drop_is_lossy_and_reported(self):
        signed = hum.sign_envelope(
            {"hum": "0.1", "from": "a", "tool": "t", "args": {}},
            "secret")
        migrated, report = hum_migrate.migrate_envelope(signed)
        self.assertNotIn("sig", migrated)
        self.assertFalse(report.lossless)
        self.assertTrue(any("sig" in item for item in report.lossy))

    def test_envelope_untranslatable_fails_closed(self):
        for bad in ({"hum": "9.9", "from": "a", "tool": "t"},
                    {"hum": "0.1", "from": "a", "tool": "t",
                     "sealed": {"v": 1}},
                    "not-a-dict"):
            with self.assertRaises(hum_migrate.MigrationError) as cm:
                hum_migrate.migrate_envelope(bad)
            self.assertEqual(cm.exception.code, "migration_failed")

    def test_reply_01_golden(self):
        reply, report = hum_migrate.migrate_reply(
            {"hum": "0.1", "from": "machine-a",
             "error": "no such tool: nope"})
        self.assertEqual(reply["hum"], "0.2")
        self.assertEqual(reply["code"], "hum_error")
        self.assertFalse(report.lossless)
        ok, report = hum_migrate.migrate_reply(
            {"hum": "0.1", "from": "machine-a", "tool": "t",
             "result": [1], "base": 9, "identity": 7})
        self.assertEqual(ok["result"], [1])
        self.assertTrue(report.lossless)

    def test_manifest_v0_golden(self):
        # SPEC-v0.md example, verbatim.
        text = ("@san relay(signal, to: comrads) { hold frequency }\n"
                "@kun build(ante) -> evolve\n"
                "@chan nurture(seed) -> grow\n")
        migrated, report = hum_migrate.migrate_manifest_text(text)
        tools = parse_manifest(migrated)
        self.assertEqual([t.name for t in tools],
                         ["relay", "build", "nurture"])
        self.assertEqual([t.register for t in tools],
                         [".san", ".kun", ".chan"])
        self.assertIn(".san relay(signal, to: comrads)", migrated)
        self.assertEqual(report.from_version, "v0")
        with self.assertRaises(hum_migrate.MigrationError):
            hum_migrate.migrate_manifest_text("@san not a manifest!!\n")

    def test_handshake_01_golden(self):
        record, report = hum_migrate.migrate_handshake(
            {"machine": "old-peer", "base": 9, "tools": ["t"],
             "identity": 7, "hum": "0.1"})
        self.assertEqual(record["supported_envelope_versions"],
                         ["0.1"])
        self.assertEqual(record["negotiated_envelope_version"], "0.1")
        self.assertEqual(record["capabilities"], [])
        self.assertIsNone(record["identity_record"])
        self.assertFalse(report.lossless)

    def test_bundle_wrapping_legacy_payload(self):
        legacy = {"hum": "0.1", "from": "earth", "tool": "t",
                  "args": {}, "register": ".kun", "base": 9}
        bundle = hum_bundle.make_bundle(
            "earth", "mars", legacy,
            created={"node": "earth", "lamport": 1,
                     "vector": {"earth": 1}})
        migrated, report = hum_migrate.migrate_bundle(bundle)
        self.assertEqual(migrated["payload"]["hum"], "0.2")
        self.assertNotEqual(migrated["bundle_id"], bundle["bundle_id"])
        hum_bundle.validate_bundle(migrated)

    def test_current_only_kinds_refuse_unknown_versions(self):
        token = copy.deepcopy(_vectors()["capability"][0]["chain"][0])
        migrated, report = hum_migrate.migrate_artifact(
            "capability-token", token)
        self.assertEqual(migrated, token)
        token["hum_capability"] = "2"
        with self.assertRaises(hum_migrate.MigrationError):
            hum_migrate.migrate_artifact("capability-token", token)
        with self.assertRaises(hum_migrate.MigrationError):
            hum_migrate.migrate_artifact("nonsense-kind", {})


class TestMixedVersionNegotiation(unittest.TestCase):
    def test_handshake_advertises_versions(self):
        record = Machine("machine-a").handshake_manifest()
        self.assertEqual(record["spec_version"], "3.0")
        self.assertEqual(record["supported_envelope_versions"],
                         ["0.1", "0.2"])
        self.assertEqual(record["versions"], hum.PROTOCOL_VERSIONS)

    def test_version_maps_agree(self):
        self.assertEqual(
            {k: list(v) for k, v in
             hum_migrate.SUPPORTED_VERSIONS.items()},
            hum.PROTOCOL_VERSIONS)
        self.assertEqual(hum_migrate.SPEC_VERSION, hum.SPEC_VERSION)
        self.assertEqual(hum.SPEC_VERSION, "3.0")

    def test_old_peer_negotiates_01(self):
        machine = Machine("machine-a")
        record = machine.register_peer(
            {"machine": "old-peer", "base": 9, "tools": [],
             "identity": 7, "hum": "0.1"})
        self.assertEqual(record["negotiated_envelope_version"], "0.1")
        env = machine.envelope("t", {}, envelope_version="0.1")
        self.assertEqual(env["hum"], "0.1")
        self.assertNotIn("nonce", env)
        self.assertNotIn("sig", env)
        validate_envelope(env)

    def test_unknown_version_peer_refused(self):
        machine = Machine("machine-a")
        with self.assertRaises(hum.HumError) as cm:
            machine.register_peer(
                {"machine": "future-peer", "tools": [], "hum": "9.9"})
        self.assertEqual(cm.exception.code, "version_not_negotiable")
        self.assertNotIn("future-peer", machine.peers)

    def test_protected_envelope_refuses_downgrade(self):
        machine = Machine("machine-a", secret="secret")
        with self.assertRaises(hum.HumError) as cm:
            machine.envelope("t", {}, envelope_version="0.1")
        self.assertEqual(cm.exception.code, "version_not_negotiable")
        plain = Machine("machine-b")
        with self.assertRaises(hum.HumError):
            plain.envelope("t", {}, envelope_version="0.1",
                           encrypt=True, recipient="x")
        with self.assertRaises(hum.HumError):
            plain.envelope("t", {}, envelope_version="9.9")

    def test_negotiate_versions_function(self):
        result = hum_migrate.negotiate_versions(
            hum_migrate.local_versions(),
            {"envelope": ["0.1"], "bundle": ["1"],
             "capability": ["2"]})
        self.assertEqual(result["selected"]["envelope"], "0.1")
        self.assertEqual(result["selected"]["bundle"], "1")
        self.assertIsNone(result["selected"]["capability"])
        self.assertIn("capability", result["failures"])
        with self.assertRaises(hum_migrate.MigrationError) as cm:
            hum_migrate.negotiate_versions(
                hum_migrate.local_versions(), {"envelope": ["9.9"]})
        self.assertEqual(cm.exception.code, "version_not_negotiable")
        self.assertEqual(
            hum_migrate.negotiate_envelope_version({"hum": "0.1"}),
            "0.1")
        with self.assertRaises(hum_migrate.MigrationError):
            hum_migrate.negotiate_envelope_version({"machine": "x"})

    def test_negotiate_reports_envelope_version(self):
        machine = Machine("machine-a")
        result = machine.negotiate(
            {"tools": [], "hum": "0.1", "base": 9})
        self.assertEqual(result["envelope_version"], "0.1")
        result = machine.negotiate(
            {"tools": [], "hum": "9.9", "base": 9})
        self.assertIsNone(result["envelope_version"])
        self.assertFalse(result["compatible"])


class TestRosettaAlignment(unittest.TestCase):
    def test_essentials_carry_full_registry(self):
        for code in hum_errors.ERROR_CODES:
            self.assertIn(code, hum_rosetta.SPEC_TEXT, code)
        self.assertIn("SPEC-v1.8", hum_rosetta.SPEC_TEXT)
        self.assertIn("version_not_negotiable",
                      hum_rosetta.SPEC_TEXT)
        self.assertIn("must-ignore", hum_rosetta.SPEC_TEXT)
        self.assertIn("must-reject", hum_rosetta.SPEC_TEXT)

    def test_essentials_ascii_and_version(self):
        hum_rosetta.SPEC_TEXT.encode("ascii")  # must not raise
        self.assertEqual(hum_rosetta.HUM_VERSION, hum.__version__)


class TestVersionConsistency(unittest.TestCase):
    def test_package_version(self):
        self.assertEqual(hum.__version__, "3.7.0")
        with open(os.path.join(ROOT, "pyproject.toml")) as f:
            self.assertIn('version = "3.7.0"', f.read())


if __name__ == "__main__":
    unittest.main()
