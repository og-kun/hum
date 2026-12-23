"""v3.7.0 language-expansion batch 3: CosmWasm.

Golden/structure tested ONLY. No CosmWasm toolchain/deps is
assumed or required; no compile or deployment claim is made.
The runner lists cosmwasm unavailable-with-reason. The spine
properties (owner-approved write gate, fail-closed capability
hook, audit events, funds rejection, no value surface) are
asserted structurally.
"""
import hashlib
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent

import hum_rosetta  # noqa: E402
from hum import parse_manifest  # noqa: E402
from hum_codegen import (  # noqa: E402
    cosmwasm_type, generate_cosmwasm,
    main as codegen_main)
from hum_ir import build_ir  # noqa: E402
from test_hum_ir_codegen import _types_tools  # noqa: E402

SAMPLE = ROOT / "examples" / "typescript" / "sample.hum"

GOLDENS = {
    "basic": "ae210fd9ad498b94a2d5a738dab3cef4489b7331470138afaa5be478ef2468b2",
    "types": "bbfc22091942d892132bd2f0ab87eb0a274acd3da32701aff85744359c5e57a4",
    "empty": "9c769f0cf0548a49f97b99670d59cbd21667a86b870777ef26c0345f2af34545",
}


def _sha(source):
    return hashlib.sha256(source.encode()).hexdigest()


class TestGoldensAndDeterminism(unittest.TestCase):
    def test_goldens(self):
        cases = {"basic": parse_manifest(SAMPLE.read_text()),
                 "types": _types_tools(), "empty": []}
        for case, tools in cases.items():
            self.assertEqual(
                _sha(generate_cosmwasm(tools)), GOLDENS[case], case)
            self.assertEqual(generate_cosmwasm(tools),
                             generate_cosmwasm(tools), case)
            self.assertEqual(generate_cosmwasm(build_ir(tools)),
                             generate_cosmwasm(tools), case)

    def test_example_drift(self):
        expected = generate_cosmwasm(
            parse_manifest(SAMPLE.read_text()),
            client_name="SampleClient")
        actual = (ROOT / "examples" / "cosmwasm" /
                  "sample_client_spine.rs").read_text()
        self.assertEqual(actual, expected)


class TestTypeMapping(unittest.TestCase):
    def test_native_and_degraded(self):
        self.assertEqual(cosmwasm_type("string"), "String")
        self.assertEqual(cosmwasm_type("integer"), "i64")
        self.assertEqual(cosmwasm_type("uint256"), "Uint128")
        self.assertEqual(cosmwasm_type("address"), "Addr")
        self.assertEqual(cosmwasm_type("bytes32"), "Binary")
        self.assertEqual(cosmwasm_type("boolean"), "bool")
        self.assertEqual(cosmwasm_type("array<integer>"),
                         "Vec<i64>")
        for degraded in ("number", "object", "any", "comrads",
                         "string|integer", "array<number>", ""):
            self.assertEqual(cosmwasm_type(degraded), "String",
                             degraded)
        self.assertEqual(cosmwasm_type("void"), "()")


class TestSpineStructure(unittest.TestCase):
    def setUp(self):
        self.src = generate_cosmwasm(
            parse_manifest(SAMPLE.read_text()),
            client_name="SampleClient")

    def test_entry_points_and_variants(self):
        for needle in ("pub fn instantiate", "pub fn execute",
                       "pub fn query", "enum ExecuteMsg",
                       "enum QueryMsg", "WriteNote {",
                       "SubscribeFeed {", "FetchUrl {"):
            self.assertIn(needle, self.src)

    def test_write_gate(self):
        self.assertIn("request_write(", self.src)
        self.assertIn("ApproveWrite", self.src)
        self.assertIn("ContractError::WriteNotApproved",
                      self.src)
        self.assertIn("request.executed = true;", self.src)
        # executed marked before hook call
        self.assertLess(
            self.src.index("request.executed = true;"),
            self.src.index("execute_approved_write(deps"))
        # write variant does not call execution hook directly
        write_fn = self.src.split("fn write_note(")[1]
        write_fn = write_fn.split("\nfn ")[0]
        self.assertNotIn("execute_approved_write", write_fn)

    def test_capability_fail_closed(self):
        hook = self.src.split("fn check_capability(")[1]
        hook = hook.split("\n}")[0]
        self.assertIn("false", hook)
        self.assertIn("require_capability(", self.src)

    def test_funds_rejected_no_value_surface(self):
        self.assertEqual(
            self.src.count("FundsNotAccepted"), 3)
        for banned in ("BankMsg", "CosmosMsg", "send_tokens",
                       "transfer(", "WasmMsg"):
            self.assertNotIn(banned, self.src)

    def test_audit_events(self):
        for event in ('"audit_call"', '"write_requested"',
                      '"write_approved"', '"write_executed"',
                      '"channel_subscribed"',
                      '"ownership_transferred"'):
            self.assertIn(event, self.src)
        # exact wire name + register travel in audit
        self.assertIn('"write_note"', self.src)
        self.assertIn('".san"', self.src)

    def test_two_step_ownership(self):
        self.assertIn("ProposeOwner", self.src)
        self.assertIn("AcceptOwnership", self.src)
        self.assertIn("NotPendingOwner", self.src)

    def test_read_hook_fail_closed(self):
        self.assertIn("fn execute_read_fetch_url(", self.src)
        self.assertIn("NotImplemented", self.src)


class TestHostileManifest(unittest.TestCase):
    def test_hostile_doc_stays_data(self):
        tools = parse_manifest(
            '.kun evil(x: string) -> string '
            '{ x"; fn hacked() // }\n')
        src = generate_cosmwasm(tools)
        # doc text only inside /// comment lines
        for line in src.splitlines():
            if "hacked" in line:
                self.assertTrue(
                    line.lstrip().startswith("///"), line)

    def test_bad_client_name(self):
        with self.assertRaises(ValueError):
            generate_cosmwasm([], client_name="not valid!")

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.rs"
            rc = codegen_main([str(SAMPLE), "--lang", "cosmwasm",
                               "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("enum ExecuteMsg", out.read_text())


class TestRunnerAndRosetta(unittest.TestCase):
    def test_runner_accounting(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "conformance_runner",
            ROOT / "tools" / "conformance_runner.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        names = [impl.name for impl in
                 module.default_implementations()]
        self.assertIn("cosmwasm", names)
        impl = [i for i in module.default_implementations()
                if i.name == "cosmwasm"][0]
        self.assertIn("generate_cosmwasm", impl.reason)
        self.assertIn("golden/structure", impl.reason)

    def test_rosetta_section(self):
        self.assertIn("18. LANGUAGE EXPANSION BATCH 3 (v3.7.0)",
                      hum_rosetta.SPEC_TEXT)
        self.assertIn("CosmWasm", hum_rosetta.SPEC_TEXT)


if __name__ == "__main__":
    unittest.main()
