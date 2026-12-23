"""v3.6.0 language-expansion batch 2: Move + Vyper + Cairo.

Verification levels, measured honestly per language: all three
targets are golden/structure tested ONLY. No Move, Vyper, or
Cairo toolchain is assumed or required; no compile or
deployment claim is made (and no Sui claim for the Aptos-style
Move target). The runner lists move/vyper/cairo
unavailable-with-reason. The spine properties (owner-approved
write gate, fail-closed capability hook, audit events, no value
surface) are asserted structurally for each target.
"""
import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent

import hum  # noqa: E402
import hum_errors  # noqa: E402
import hum_rosetta  # noqa: E402
from hum import Param, ToolDef, parse_manifest  # noqa: E402
from hum_codegen import (  # noqa: E402
    cairo_type, generate_cairo, generate_move, generate_vyper,
    main as codegen_main, move_type, vyper_type)
from hum_ir import build_ir  # noqa: E402
from test_hum_ir_codegen import _types_tools  # noqa: E402

SAMPLE = ROOT / "examples" / "typescript" / "sample.hum"

GENS = {"move": generate_move, "vyper": generate_vyper,
        "cairo": generate_cairo}


def _sha(source):
    return hashlib.sha256(source.encode()).hexdigest()


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


GOLDENS = {
    "basic:move": "c1e8083b1a7071f713eafd109cd5ae11d7b0172697996d12c79a174cd4fee72a",
    "basic:vyper": "4328aa2a1a3d97f4d1269f62c120545a3d4186e38d78d3c831dcd45a95c814f7",
    "basic:cairo": "aa4baec8938439586e0bed968ffff0f02cf747ea51d056c993fa664eb5f81309",
    "types:move": "b0f09e7ecd451fb6151d1fba165b81242d5e562cd6c64e14661ac824357ad5cc",
    "types:vyper": "f91f25cc5abf61da287fac89c1ce7d6cf1e0bd8fd91498becfe23c50567f6cfb",
    "types:cairo": "ab08d78aee4262300dd121867ce2f1cfd512cea89bae1319720763408463f407",
    "empty:move": "39284795289d7b0b2eeb8d901316fc883328a5e0e35f97d2202b0f8238f52b7f",
    "empty:vyper": "daa17a7d63c55d9d4397822f1e5a1e7746dd665ecc4a6c9c61a5790ae674e9e4",
    "empty:cairo": "7839413790fab44469f49b251293fb7bc170f892ee9743c104c4366cf7bdb4c4",
}


class TestGoldensAndDeterminism(unittest.TestCase):
    def test_goldens(self):
        cases = {"basic": parse_manifest(SAMPLE.read_text()),
                 "types": _types_tools(), "empty": []}
        for case, tools in cases.items():
            for lang, gen in GENS.items():
                key = f"{case}:{lang}"
                self.assertEqual(_sha(gen(tools)), GOLDENS[key],
                                 key)
                self.assertEqual(gen(tools), gen(tools), key)
                self.assertEqual(gen(build_ir(tools)), gen(tools),
                                 key)


class TestTypeMapping(unittest.TestCase):
    def test_move_native_and_degraded(self):
        self.assertEqual(move_type("string"), "String")
        self.assertEqual(move_type("integer"), "u64")
        self.assertEqual(move_type("uint256"), "u256")
        self.assertEqual(move_type("address"), "address")
        self.assertEqual(move_type("boolean"), "bool")
        self.assertEqual(move_type("array<integer>"),
                         "vector<u64>")
        self.assertEqual(move_type("array<array<string>>"),
                         "vector<vector<String>>")
        for degraded in ("number", "object", "any", "comrads",
                         "string|integer", "array<number>", ""):
            self.assertEqual(move_type(degraded), "vector<u8>",
                             degraded)
        self.assertEqual(move_type("void"), "void")

    def test_vyper_native_and_degraded(self):
        self.assertEqual(vyper_type("string"), "String[1024]")
        self.assertEqual(vyper_type("integer"), "int256")
        self.assertEqual(vyper_type("uint256"), "uint256")
        self.assertEqual(vyper_type("address"), "address")
        self.assertEqual(vyper_type("bytes32"), "bytes32")
        self.assertEqual(vyper_type("boolean"), "bool")
        self.assertEqual(vyper_type("array<integer>"),
                         "DynArray[int256, 64]")
        for degraded in ("number", "object", "any", "comrads",
                         "string|integer", "array<number>",
                         "array<array<string>>", ""):
            self.assertEqual(vyper_type(degraded),
                             "String[4096]", degraded)
        self.assertEqual(vyper_type("void"), "void")

    def test_cairo_native_and_degraded(self):
        self.assertEqual(cairo_type("string"), "ByteArray")
        self.assertEqual(cairo_type("integer"), "i128")
        self.assertEqual(cairo_type("uint256"), "u256")
        self.assertEqual(cairo_type("address"),
                         "ContractAddress")
        self.assertEqual(cairo_type("bytes32"), "felt252")
        self.assertEqual(cairo_type("boolean"), "bool")
        self.assertEqual(cairo_type("array<integer>"),
                         "Array<i128>")
        for degraded in ("number", "object", "any", "comrads",
                         "string|integer", "array<number>", ""):
            self.assertEqual(cairo_type(degraded), "ByteArray",
                             degraded)
        self.assertEqual(cairo_type("void"), "void")


# Per-language structural expectations. Each entry pins the
# write-gate shape, the single execution-hook call site, the
# default-deny capability hook, the audit events, and the
# forbidden value-transfer surface for that target.
LANGS = {
    "move": {
        "gen": generate_move,
        "shape": ["module hum::sample_client_spine {",
                  "struct Spine has key {",
                  "public fun fetch_url(",
                  "public fun write_note(",
                  "public fun subscribe_feed(",
                  'b"fetch_url"', 'b".san"', 'b".chan"',
                  "timeout: vector<u8>",
                  "maps to `vector<u8> (JSON text bytes)`"],
        "write_fn": "public fun write_note(",
        "next_fn": "public fun subscribe_feed(",
        "request_call": "request_write(caller_addr, tool_id, "
                        "args_hash)",
        "subscribe_call": "subscribe(caller_addr",
        "hook": "execute_approved_write(",
        "hook_calls": 2,  # execute_write call + declaration
        "execute_fn": "public entry fun execute_write(",
        "execute_end": "fun execute_approved_write(",
        "execute_needles": ["E_WRITE_NOT_APPROVED",
                            "E_WRITE_ALREADY_REJECTED",
                            "E_WRITE_ALREADY_EXECUTED",
                            "require_capability",
                            "request.executed = true;"],
        "approve_needle": "public entry fun approve_write(",
        "capability_fn": "fun check_capability(",
        "capability_end": "fun require_capability(",
        "deny": "false",
        "events": ["AuditCall", "WriteRequested",
                   "WriteApproved", "WriteRejected",
                   "WriteExecuted", "ChannelSubscribed",
                   "ChannelCancelled", "OwnershipProposed",
                   "OwnershipTransferred"],
        "event_decl": "struct {name} has drop, store",
        "event_emit": "event::emit({name} {{",
        "forbidden": ["coin::", "aptos_framework::coin",
                      "transfer(", "withdraw", "deposit"],
        "comment_prefix": ("///", "//"),
        "hostile_name": 'evil"; } module Pwned {',
        "hostile_doc": "break out\n} module Pwned {",
        "hostile_marker": "module Pwned",
        "example": "examples/move/sample_client_spine.move",
        "cli_file": "sample_client_spine.move",
    },
    "vyper": {
        "gen": generate_vyper,
        "shape": ["# pragma version ~=0.4.0",
                  "def fetch_url(",
                  "def write_note(",
                  "def subscribe_feed(",
                  'b"fetch_url"', '".san"', '".chan"',
                  "timeout: String[4096]",
                  "maps to `String[4096] (JSON text)`"],
        "write_fn": "def write_note(",
        "next_fn": "def subscribe_feed(",
        "request_call": "return self._request_write(tool_id, "
                        "args_hash)",
        "subscribe_call": "self._subscribe(tool_id",
        "hook": "_execute_approved_write(",
        "hook_calls": 2,
        "execute_fn": "def execute_write(",
        "execute_end": "def _execute_approved_write(",
        "execute_needles": ["write not approved",
                            "write rejected", "write executed",
                            "_require_capability",
                            "request.executed = True"],
        "approve_needle": "def approve_write(",
        "capability_fn": "def _check_capability(",
        "capability_end": "def _require_capability(",
        "deny": "return False",
        "events": ["AuditCall", "WriteRequested",
                   "WriteApproved", "WriteRejected",
                   "WriteExecuted", "ChannelSubscribed",
                   "ChannelCancelled", "OwnershipProposed",
                   "OwnershipTransferred"],
        "event_decl": "event {name}:",
        "event_emit": "log {name}(",
        "forbidden": ["@payable", "payable", "send(",
                      "raw_call", "selfdestruct", "tx.origin",
                      "msg.value"],
        "comment_prefix": ("#",),
        "hostile_name": 'evil"; } contract Pwned {',
        "hostile_doc": "break out\n} contract Pwned {",
        "hostile_marker": "contract Pwned",
        "example": "examples/vyper/SampleClient.vy",
        "cli_file": "SampleClient.vy",
    },
    "cairo": {
        "gen": generate_cairo,
        "shape": ["#[starknet::interface]",
                  "trait ISampleClient<TContractState> {",
                  "#[starknet::contract]",
                  "mod sample_client_spine {",
                  "fn fetch_url(", "fn write_note(",
                  "fn subscribe_feed(",
                  '"fetch_url"', '".san"', '".chan"',
                  "timeout: ByteArray",
                  "maps to `ByteArray (JSON text)`"],
        "write_fn": "fn write_note(",
        "next_fn": "fn subscribe_feed(",
        "request_call": "self.request_write(caller, tool_id, "
                        "args_hash)",
        "subscribe_call": "self.subscribe(caller",
        "hook": "execute_approved_write(",
        "hook_calls": 2,
        "execute_fn": "fn execute_write(",
        "execute_end": "fn cancel_subscription(",
        "execute_needles": ["write not approved",
                            "write rejected", "write executed",
                            "require_capability",
                            "request.executed = true;"],
        "approve_needle": "fn approve_write(",
        "capability_fn": "fn check_capability(",
        "capability_end": "fn require_capability(",
        "deny": "false",
        "events": ["AuditCall", "WriteRequested",
                   "WriteApproved", "WriteRejected",
                   "WriteExecuted", "ChannelSubscribed",
                   "ChannelCancelled", "OwnershipProposed",
                   "OwnershipTransferred"],
        "event_decl": "struct {name} {{",
        "event_emit": "Event::{name}(",
        "forbidden": ["transfer_from", "transfer(",
                      "erc20", "ERC20", "approve("],
        "comment_prefix": ("///", "//"),
        "hostile_name": 'evil"; } mod Pwned {',
        "hostile_doc": "break out\n} mod Pwned {",
        "hostile_marker": "mod Pwned",
        "example": "examples/cairo/sample_client_spine.cairo",
        "cli_file": "sample_client_spine.cairo",
    },
}


class TestGeneration(unittest.TestCase):
    def _sample(self, lang):
        return LANGS[lang]["gen"](
            parse_manifest(SAMPLE.read_text()),
            client_name="SampleClient")

    def test_shape_and_wire_exactness(self):
        for lang, spec in LANGS.items():
            source = self._sample(lang)
            for needle in spec["shape"]:
                self.assertIn(needle, source, f"{lang}: {needle}")

    def test_write_gate_never_bypassed(self):
        for lang, spec in LANGS.items():
            source = self._sample(lang)
            # The write tool function records a request; it
            # does not execute, and the execution hook is
            # reachable only from execute_write (one call site
            # + the declaration).
            write_body = source.rsplit(spec["write_fn"], 1)[1]
            write_body = write_body.split(spec["next_fn"])[0]
            self.assertIn(spec["request_call"], write_body, lang)
            self.assertNotIn(spec["hook"], write_body, lang)
            self.assertEqual(source.count(spec["hook"]),
                             spec["hook_calls"], lang)
            execute_body = source.rsplit(
                spec["execute_fn"], 1)[1].split(
                spec["execute_end"])[0]
            for needle in spec["execute_needles"]:
                self.assertIn(needle, execute_body,
                              f"{lang}: {needle}")
            self.assertIn(spec["approve_needle"], source, lang)

    def test_capability_default_deny_and_audit_events(self):
        for lang, spec in LANGS.items():
            source = self._sample(lang)
            hook = source.split(spec["capability_fn"])[1]
            hook = hook.split(spec["capability_end"])[0]
            self.assertIn(spec["deny"], hook, lang)
            for event in spec["events"]:
                self.assertIn(
                    spec["event_decl"].format(name=event),
                    source, f"{lang}: {event}")
                self.assertIn(
                    spec["event_emit"].format(name=event),
                    source, f"{lang}: {event}")

    def test_no_value_surface(self):
        for lang, spec in LANGS.items():
            source = spec["gen"](_types_tools())
            for forbidden in spec["forbidden"]:
                self.assertNotIn(forbidden, source,
                                 f"{lang}: {forbidden}")

    def test_write_channel_stays_behind_gate(self):
        tools = [ToolDef(name="live_write", language="hum",
                         register=".san", effect="channel",
                         params=[Param("x", "string")],
                         returns="boolean", doc="w")]
        for lang, spec in LANGS.items():
            source = spec["gen"](tools)
            self.assertIn(spec["request_call"], source, lang)
            self.assertNotIn(spec["subscribe_call"], source,
                             lang)
            self.assertIn("write gate wins", source, lang)

    def test_spine_name_collision_renamed(self):
        tools = [ToolDef(name="approve_write", language="hum",
                         register=".kun", effect="read",
                         params=[], returns="string", doc="")]
        for lang, spec in LANGS.items():
            source = spec["gen"](tools)
            self.assertIn("approve_write_tool", source, lang)
            self.assertIn(spec["approve_needle"], source, lang)

    def test_hostile_manifest_stays_data(self):
        for lang, spec in LANGS.items():
            tools = [ToolDef(
                name=spec["hostile_name"], language="hum",
                register=".kun", effect="read",
                params=[Param('x";', "string")],
                returns="string", doc=spec["hostile_doc"])]
            source = spec["gen"](tools)
            for line in source.splitlines():
                if spec["hostile_marker"] in line:
                    stripped = line.lstrip()
                    self.assertTrue(
                        stripped.startswith(
                            spec["comment_prefix"])
                        or '\\"' in line,
                        f"{lang}: {line}")

    def test_collisions_and_bad_client_names(self):
        dup = [ToolDef(name="fetch_url", language="hum",
                       register=".kun", effect="read", params=[],
                       returns="string", doc=""),
               ToolDef(name="fetch-url", language="hum",
                       register=".kun", effect="read", params=[],
                       returns="string", doc="")]
        for lang, spec in LANGS.items():
            with self.assertRaises(ValueError, msg=lang):
                spec["gen"](dup)
            for bad in ("lowercase", "!!!", ""):
                with self.assertRaises(ValueError, msg=lang):
                    spec["gen"]([], client_name=bad)

    def test_cli_and_example_drift(self):
        for lang, spec in LANGS.items():
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / spec["cli_file"]
                rc = codegen_main([str(SAMPLE), "--lang", lang,
                                   "--client", "SampleClient",
                                   "-o", str(out)])
                self.assertEqual(rc, 0, lang)
                self.assertEqual(out.read_text(),
                                 _read(spec["example"]), lang)
            self.assertEqual(
                _read(spec["example"]),
                spec["gen"](parse_manifest(SAMPLE.read_text()),
                            client_name="SampleClient"),
                lang)


def _load_runner():
    path = ROOT / "tools" / "conformance_runner.py"
    spec = importlib.util.spec_from_file_location(
        "conformance_runner_v36", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRunnerAccounting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = _load_runner()
        with open(ROOT / "conformance" / "vectors.json",
                  encoding="utf-8") as f:
            cls.doc = json.load(f)
        cls.vectors_path = str(
            ROOT / "conformance" / "vectors.json")
        cls.total = sum(len(v) for v in cls.doc.values()
                        if isinstance(v, list))

    def test_default_implementations(self):
        names = [impl.name for impl in
                 self.runner.default_implementations()]
        self.assertEqual(
            names,
            ["python", "go", "typescript", "rust", "cpp", "c",
             "ruby", "php", "solidity", "move", "vyper",
             "cairo", "cosmwasm", "html"])

    def test_chain_unavailable_with_reason(self):
        cases = [
            (self.runner.MoveImplementation, "Move",
             "aptos", "no Move toolchain"),
            (self.runner.VyperImplementation, "Vyper",
             "vyper", "no Vyper compiler"),
            (self.runner.CairoImplementation, "Cairo",
             "scarb", "no Cairo toolchain"),
        ]
        for cls, lang, tool, absent in cases:
            impl = cls()
            available, reason = impl.availability()
            self.assertFalse(available, lang)
            self.assertIn(f"no executable {lang}", reason)
            self.assertIn("golden/structure", reason)
            if shutil.which(tool) is None:
                self.assertIn(absent, reason)
            covered = impl.covered_sections(self.doc)
            self.assertTrue(
                all(r == reason for r in covered.values()),
                lang)
            report = self.runner.run_all(
                self.doc, self.vectors_path, [impl], timeout=60)
            entry = report["implementations"][impl.name]
            self.assertEqual(entry["passed"], 0, lang)
            self.assertEqual(entry["skipped"], self.total, lang)


class TestDocsAndVersion(unittest.TestCase):
    def test_docs_exist_and_state_limits(self):
        spec = _read("SPEC-v3.6-languages.md")
        for needle in ("golden/structure",
                       "never executes the write",
                       "cannot bypass fail-closed owner approval",
                       "no token launch", "SPEC_VERSION",
                       "no Sui claim"):
            self.assertIn(needle, spec, needle)
        languages = _read("docs/LANGUAGES.md")
        for needle in ("Tier table", "Move", "Vyper", "Cairo",
                       "golden/structure",
                       "claim exactly what was measured"):
            self.assertIn(needle, languages, needle)
        for lang in ("move", "vyper", "cairo"):
            readme = _read(f"examples/{lang}/README.md")
            self.assertIn("Golden/structure tested only",
                          readme, lang)
            self.assertIn("never executes the write", readme,
                          lang)
            self.assertIn(f"{lang}/", _read("examples/index.md"),
                          lang)
            self.assertIn(f"examples/{lang}/README.md",
                          _read("mkdocs.yml"), lang)
        self.assertIn("SPEC-v3.6-languages.md",
                      _read("README.md"))
        self.assertIn("SPEC-v3.6-languages.md",
                      _read("mkdocs.yml"))
        self.assertIn("LANGUAGE EXPANSION",
                      hum_rosetta.SPEC_TEXT)

    def test_version_3_6_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        self.assertIn('version = "3.7.0"',
                      _read("pyproject.toml"))
        self.assertIn("## [3.7.0]", _read("CHANGELOG.md"))
        self.assertIn("currently 3.7.x", _read("SECURITY.md"))
        baselines = json.loads(
            _read("benchmarks/baselines.json"))
        self.assertEqual(baselines["hum_version"], "3.7.0")
        self.assertTrue(
            (ROOT / "CHECKLIST-AUDIT-v3.6.md").exists())
        # No new error codes in v3.6: registry stays 343.
        self.assertEqual(len(hum_errors.ERROR_CODES), 343)


if __name__ == "__main__":
    unittest.main()
