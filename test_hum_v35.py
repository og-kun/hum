"""v3.5.0 language-expansion tier: Ruby + Solidity/EVM.

Verification levels, measured honestly per language:

- Ruby: golden/structure tested ONLY. No Ruby interpreter is
  assumed or required; nothing here claims execution
  verification. The runner lists ruby unavailable-with-reason
  when no interpreter is present and executes the sdk/ruby
  binary codec against the 61 binary vectors when one is.
- Solidity: golden/structure tested ONLY. No solc is assumed;
  no compile or deployment claim. The runner lists solidity
  unavailable-with-reason. The spine properties (owner-approved
  write gate, fail-closed capability hook, audit events, no
  value surface) are asserted structurally.
"""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent

import hum  # noqa: E402
import hum_binary  # noqa: E402
import hum_errors  # noqa: E402
import hum_rosetta  # noqa: E402
from hum import Param, ToolDef, parse_manifest  # noqa: E402
from hum_codegen import (  # noqa: E402
    generate_ruby, generate_solidity, generate_solidity_abi,
    main as codegen_main, ruby_type, solidity_type)
from hum_ir import build_ir  # noqa: E402
from test_hum_ir_codegen import _types_tools  # noqa: E402

SAMPLE = ROOT / "examples" / "typescript" / "sample.hum"


def _sha(source):
    return hashlib.sha256(source.encode()).hexdigest()


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


GOLDENS = {
    "basic:ruby": "dccac38a09e0665711e7463bf376169e33213d9431bc2f3e46e46304a6610f68",
    "basic:solidity": "6739a0f0161fe1c4c640de7f66df293d4f0867ef1101aed578934dc91240b2e6",
    "basic:solidity-abi": "67e1043a079e44dbed1af776ace2ed2679f5433b6a80e8a68d068bc41fd4c833",
    "types:ruby": "624570d5fb6356c6554075ad291c9946c97fd02b9a0d760434e308d80fb1cdbc",
    "types:solidity": "71965597b2ed8d8c5a1e9f9ff7e69dff4beb32b899d734c3b83bcbf2dc24606f",
    "types:solidity-abi": "378b75d2b1c6a83731f0c84d7a98aaa471cbeb05fb648f401bbd90e4d68570dd",
    "empty:ruby": "b92ef02f8dd3e1081580393d70bd9c859f885b70984ff0952d25909072866a62",
    "empty:solidity": "b92b1df755cfbda3aa3de2511b3107fbf173b04969b5b5956b4be79998644b26",
    "empty:solidity-abi": "bba22568023ca952c9be8dbc79efeb9acf5c854595b4b361003e3893cd7139ab",
}


class TestGoldensAndDeterminism(unittest.TestCase):
    def test_goldens(self):
        cases = {"basic": parse_manifest(SAMPLE.read_text()),
                 "types": _types_tools(), "empty": []}
        gens = {"ruby": generate_ruby,
                "solidity": generate_solidity,
                "solidity-abi": generate_solidity_abi}
        for case, tools in cases.items():
            for lang, gen in gens.items():
                key = f"{case}:{lang}"
                self.assertEqual(_sha(gen(tools)), GOLDENS[key], key)
                self.assertEqual(gen(tools), gen(tools), key)
                self.assertEqual(gen(build_ir(tools)), gen(tools),
                                 key)


class TestRubyTypeMapping(unittest.TestCase):
    def test_scalars_arrays_unions_catchall(self):
        self.assertEqual(ruby_type("string"), "String")
        self.assertEqual(ruby_type("integer"), "Integer")
        self.assertEqual(ruby_type("number"), "Float")
        self.assertEqual(ruby_type("boolean"), "Boolean")
        self.assertEqual(ruby_type("array<array<float>>"),
                         "Array<Array<Float>>")
        self.assertEqual(ruby_type("string|integer"),
                         "String | Integer")
        self.assertEqual(ruby_type("object"), "Hash")
        for catchall in ("any", "comrads", ""):
            self.assertEqual(ruby_type(catchall), "Object", catchall)


class TestRubyGeneration(unittest.TestCase):
    def test_shape_and_wire_exactness(self):
        source = generate_ruby(parse_manifest(SAMPLE.read_text()),
                               client_name="SampleClient")
        self.assertTrue(source.startswith(
            "# frozen_string_literal: true"))
        self.assertIn('require "json"', source)
        self.assertIn("class SampleClient", source)
        self.assertIn("class FetchUrlArgs", source)
        self.assertIn("def fetch_url(args)", source)
        self.assertIn("def stream_subscribe_feed(args, &on_item)",
                      source)
        self.assertIn('"fetch_url",', source)
        self.assertIn('".san",', source)
        self.assertIn('".chan",', source)
        self.assertIn("MAX_ARGS_BYTES = 1_048_576", source)

    def test_fail_closed_structure(self):
        source = generate_ruby(parse_manifest(SAMPLE.read_text()))
        for needle in ("check_string!", "check_number!",
                       "check_json_value!", "JSON.generate",
                       "JSON::GeneratorError",
                       "arguments exceed the args byte cap",
                       "no call transport configured for fetch_url",
                       "transport result is not JSON text",
                       "channel item is not JSON text"):
            self.assertIn(needle, source, needle)
        # Symbols refused, never coerced: no to_s/to_sym coercion
        # of payload values in the generated validation path.
        self.assertNotIn(".to_sym", source)

    def test_optional_keyword_and_union_fields(self):
        tools = [ToolDef(
            name="probe", language="hum", register=".kun",
            effect="read",
            params=[Param("class", "string"),
                    Param("limit", "integer", required=False),
                    Param("value", "string|integer"),
                    Param("tags", "array<string>")],
            returns="string", doc="probe")]
        source = generate_ruby(tools)
        self.assertIn("class_:", source)
        self.assertIn("limit: nil", source)
        self.assertIn("check_union!", source)
        self.assertIn("check_array!", source)
        self.assertIn('payload["class"] = @class_', source)
        self.assertIn('payload["limit"] = @limit unless '
                      '@limit.nil?', source)

    def test_hostile_manifest_stays_data(self):
        tools = [ToolDef(
            name='evil"#{system(1)}', language="hum",
            register=".kun", effect="read",
            params=[Param('x"#{y}', "string")],
            returns="string",
            doc='break out\nraise "pwned" #{1 + 1}')]
        source = generate_ruby(tools)
        # Interpolation is escaped in literals; doc lines are
        # comment-prefixed per physical line.
        self.assertIn('\\#{', source)
        for line in source.splitlines():
            if 'raise "pwned"' in line:
                self.assertTrue(line.lstrip().startswith("#"),
                                line)

    def test_collisions_and_bad_client_names(self):
        dup = [ToolDef(name="fetch_url", language="hum",
                       register=".kun", effect="read", params=[],
                       returns="string", doc=""),
               ToolDef(name="fetch-url", language="hum",
                       register=".kun", effect="read", params=[],
                       returns="string", doc="")]
        with self.assertRaises(ValueError):
            generate_ruby(dup)
        for bad in ("lowercase", "JSON", "!!!", ""):
            with self.assertRaises(ValueError):
                generate_ruby([], client_name=bad)

    def test_cli_and_example_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "client.rb"
            rc = codegen_main([str(SAMPLE), "--lang", "ruby",
                               "--client", "SampleClient",
                               "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(
                out.read_text(),
                generate_ruby(parse_manifest(SAMPLE.read_text()),
                              client_name="SampleClient"))
        self.assertEqual(
            _read("examples/ruby/client.rb"),
            generate_ruby(parse_manifest(SAMPLE.read_text()),
                          client_name="SampleClient"))


class TestRubyBinaryCodecStructure(unittest.TestCase):
    """The codec is golden/structure verified: constants, tags,
    caps, and error codes mirror hum_binary.py exactly. Execution
    happens through the runner when Ruby is present."""

    @classmethod
    def setUpClass(cls):
        cls.source = _read("sdk/ruby/hum_binary.rb")

    def test_constants_mirror_python(self):
        for name in ("TAG_NULL", "TAG_FALSE", "TAG_TRUE",
                     "TAG_INT", "TAG_FLOAT", "TAG_STRING",
                     "TAG_BYTES", "TAG_LIST", "TAG_DICT"):
            value = getattr(hum_binary, name)
            self.assertIn(f"{name} = 0x{value:02X}", self.source,
                          name)
        for name in ("MAX_ENCODED_BYTES", "MAX_DEPTH", "MAX_NODES",
                     "MAX_ITEMS", "MAX_KEY_BYTES"):
            value = getattr(hum_binary, name)
            spelled = f"{value:,}".replace(",", "_")
            self.assertIn(f"{name} = {spelled}", self.source, name)
        self.assertIn('".hum/binary-canonical/v1\\x00"',
                      self.source)
        self.assertIn('FRAME_MAGIC = "HUMB"', self.source)

    def test_error_codes_mirror_python(self):
        for code in hum_binary.ERROR_CODES:
            self.assertIn(code, self.source, code)
            self.assertTrue(hum_errors.is_registered(code), code)

    def test_strict_decoder_structure(self):
        for needle in ("binary_noncanonical", "binary_trailing",
                       "binary_truncated", "binary_bad_tag",
                       "valid_encoding?", "Encoding::BINARY",
                       "fixed_length_secure_compare",
                       "Digest::SHA256", "OpenSSL::HMAC"):
            self.assertIn(needle, self.source, needle)
        # No hand-rolled crypto: hashing/HMAC are stdlib calls.
        self.assertNotIn("def sha256", self.source.lower())


class TestSolidityTypeMapping(unittest.TestCase):
    def test_native_and_degraded(self):
        self.assertEqual(solidity_type("string"), "string")
        self.assertEqual(solidity_type("integer"), "int256")
        self.assertEqual(solidity_type("uint256"), "uint256")
        self.assertEqual(solidity_type("address"), "address")
        self.assertEqual(solidity_type("bytes32"), "bytes32")
        self.assertEqual(solidity_type("boolean"), "bool")
        self.assertEqual(solidity_type("array<integer>"),
                         "int256[]")
        self.assertEqual(solidity_type("array<array<string>>"),
                         "string[][]")
        for degraded in ("number", "object", "any", "comrads",
                         "string|integer", "array<number>", ""):
            self.assertEqual(solidity_type(degraded), "string",
                             degraded)
        self.assertEqual(solidity_type("void"), "void")


class TestSolidityGeneration(unittest.TestCase):
    def test_shape_and_wire_exactness(self):
        source = generate_solidity(
            parse_manifest(SAMPLE.read_text()),
            client_name="SampleClient")
        self.assertIn("// SPDX-License-Identifier: MIT", source)
        self.assertIn("pragma solidity ^0.8.24;", source)
        self.assertIn("interface ISampleClient", source)
        self.assertIn(
            "abstract contract SampleClientSpineAdapter "
            "is ISampleClient", source)
        self.assertIn("function fetchUrl(", source)
        self.assertIn("function writeNote(", source)
        self.assertIn("function subscribeFeed(", source)
        self.assertIn('keccak256(bytes("fetch_url"))', source)
        self.assertIn('".san"', source)
        self.assertIn('".chan"', source)
        # number degrades to JSON-text string with a note.
        self.assertIn("string calldata timeout", source)
        self.assertIn("maps to `string (JSON text)`", source)

    def test_write_gate_never_bypassed(self):
        source = generate_solidity(
            parse_manifest(SAMPLE.read_text()),
            client_name="SampleClient")
        # The write tool function records a request; it does not
        # execute, and the execution hook is reachable only from
        # executeWrite (one call site + the declaration).
        write_body = source.rsplit("function writeNote(", 1)[1]
        write_body = write_body.split("function subscribeFeed(")[0]
        self.assertIn("return _requestWrite(toolId, argsHash);",
                      write_body)
        self.assertNotIn("_executeApprovedWrite", write_body)
        self.assertEqual(source.count("_executeApprovedWrite("),
                         2)  # executeWrite call + declaration
        execute_body = source.split(
            "function executeWrite(")[1].split(
            "function _executeApprovedWrite(")[0]
        for needle in ("WriteNotApproved", "WriteAlreadyRejected",
                       "WriteAlreadyExecuted",
                       "_requireCapability",
                       "request.executed = true;"):
            self.assertIn(needle, execute_body, needle)
        # Approval is owner-only; capability never substitutes.
        self.assertIn("function approveWrite(bytes32 requestId)\n"
                      "        external onlyOwner", source)
        self.assertIn("function rejectWrite(bytes32 requestId)\n"
                      "        external onlyOwner", source)

    def test_capability_default_deny_and_audit_events(self):
        source = generate_solidity(
            parse_manifest(SAMPLE.read_text()))
        hook = source.split("function _checkCapability(")[1]
        hook = hook.split("function _requireCapability(")[0]
        self.assertIn("return false;", hook)
        for event in ("AuditCall", "WriteRequested",
                      "WriteApproved", "WriteRejected",
                      "WriteExecuted", "ChannelSubscribed",
                      "ChannelCancelled", "OwnershipProposed",
                      "OwnershipTransferred"):
            self.assertIn(f"event {event}(", source, event)
            self.assertIn(f"emit {event}(", source, event)

    def test_no_value_surface(self):
        source = generate_solidity(_types_tools())
        for forbidden in ("payable", "delegatecall",
                          "selfdestruct", "tx.origin",
                          "receive()", "fallback()",
                          ".transfer(", ".send(", ".call{"):
            self.assertNotIn(forbidden, source, forbidden)

    def test_write_channel_stays_behind_gate(self):
        tools = [ToolDef(name="live_write", language="hum",
                         register=".san", effect="channel",
                         params=[Param("x", "string")],
                         returns="boolean", doc="w")]
        source = generate_solidity(tools)
        body = source.rsplit("function liveWrite(", 1)[1]
        self.assertIn("return _requestWrite(toolId, argsHash);",
                      body)
        self.assertNotIn("_subscribe(toolId", body)
        self.assertIn("write gate wins", source)
        abi = json.loads(generate_solidity_abi(tools))
        fn = [e for e in abi if e.get("name") == "liveWrite"][0]
        self.assertEqual(fn["outputs"],
                         [{"name": "requestId", "type": "bytes32"}])

    def test_spine_name_collision_renamed(self):
        tools = [ToolDef(name="approve_write", language="hum",
                         register=".kun", effect="read", params=[],
                         returns="string", doc="")]
        source = generate_solidity(tools)
        self.assertIn("function approveWriteTool(", source)
        self.assertIn("function approveWrite(bytes32 requestId)",
                      source)

    def test_hostile_manifest_stays_data(self):
        tools = [ToolDef(
            name='evil"; } contract Pwned {', language="hum",
            register=".kun", effect="read",
            params=[Param('x";', "string")],
            returns="string",
            doc='break out\n} contract Pwned {')]
        source = generate_solidity(tools)
        self.assertNotIn("\n} contract Pwned", source)
        for line in source.splitlines():
            if "contract Pwned" in line:
                self.assertTrue(
                    line.lstrip().startswith("///")
                    or '\\"' in line, line)

    def test_collisions_and_bad_client_names(self):
        dup = [ToolDef(name="fetch_url", language="hum",
                       register=".kun", effect="read", params=[],
                       returns="string", doc=""),
               ToolDef(name="fetchUrl", language="hum",
                       register=".kun", effect="read", params=[],
                       returns="string", doc="")]
        with self.assertRaises(ValueError):
            generate_solidity(dup)
        for bad in ("lowercase", "!!!", ""):
            with self.assertRaises(ValueError):
                generate_solidity([], client_name=bad)
            with self.assertRaises(ValueError):
                generate_solidity_abi([], client_name=bad)

    def test_abi_matches_source_surface(self):
        tools = parse_manifest(SAMPLE.read_text())
        source = generate_solidity(tools,
                                   client_name="SampleClient")
        abi = json.loads(generate_solidity_abi(
            tools, client_name="SampleClient"))
        functions = [e for e in abi if e["type"] == "function"]
        for entry in functions:
            self.assertTrue(
                f"function {entry['name']}(" in source
                or f"address public {entry['name']};" in source,
                entry["name"])
            self.assertIn(entry["stateMutability"],
                          ("nonpayable", "view"))
        events = [e for e in abi if e["type"] == "event"]
        for entry in events:
            self.assertIn(f"event {entry['name']}(", source)
        errors = [e for e in abi if e["type"] == "error"]
        for entry in errors:
            self.assertIn(f"error {entry['name']}(", source)
        write_fn = [e for e in functions
                    if e["name"] == "writeNote"][0]
        self.assertEqual(write_fn["outputs"],
                         [{"name": "requestId",
                           "type": "bytes32"}])
        fetch_fn = [e for e in functions
                    if e["name"] == "fetchUrl"][0]
        self.assertEqual(
            [(i["name"], i["type"]) for i in fetch_fn["inputs"]],
            [("url", "string"), ("timeout", "string")])

    def test_cli_and_example_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "SampleClient.sol"
            rc = codegen_main([str(SAMPLE), "--lang", "solidity",
                               "--client", "SampleClient",
                               "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(out.read_text(), _read(
                "examples/solidity/SampleClient.sol"))
            abi_out = Path(tmp) / "SampleClient.abi.json"
            rc = codegen_main([str(SAMPLE),
                               "--lang", "solidity-abi",
                               "--client", "SampleClient",
                               "-o", str(abi_out)])
            self.assertEqual(rc, 0)
            self.assertEqual(abi_out.read_text(), _read(
                "examples/solidity/SampleClient.abi.json"))
        self.assertEqual(
            _read("examples/solidity/SampleClient.sol"),
            generate_solidity(parse_manifest(SAMPLE.read_text()),
                              client_name="SampleClient"))
        self.assertEqual(
            _read("examples/solidity/SampleClient.abi.json"),
            generate_solidity_abi(
                parse_manifest(SAMPLE.read_text()),
                client_name="SampleClient"))


def _load_runner():
    path = ROOT / "tools" / "conformance_runner.py"
    spec = importlib.util.spec_from_file_location(
        "conformance_runner_v35", path)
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
        cls.vectors_path = str(ROOT / "conformance" / "vectors.json")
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

    def test_ruby_accounting(self):
        impl = self.runner.RubyImplementation()
        covered = impl.covered_sections(self.doc)
        self.assertIsNone(covered["binary"])
        for section, reason in covered.items():
            if section != "binary":
                self.assertIn("does not implement", reason)
        if shutil.which("ruby") is None:
            available, reason = impl.availability()
            self.assertFalse(available)
            self.assertIn("no Ruby interpreter", reason)
            self.assertIn("golden/structure", reason)
            report = self.runner.run_all(
                self.doc, self.vectors_path, [impl], timeout=60)
            ruby = report["implementations"]["ruby"]
            self.assertEqual(ruby["passed"], 0)
            self.assertEqual(ruby["failed"], 0)
            self.assertEqual(ruby["skipped"], self.total)
        else:
            report = self.runner.run_all(
                self.doc, self.vectors_path, [impl], timeout=180)
            ruby = report["implementations"]["ruby"]
            self.assertEqual(ruby["failed"], 0, ruby["results"])
            self.assertEqual(ruby["passed"],
                             len(self.doc["binary"]))
            self.assertEqual(ruby["skipped"],
                             self.total - len(self.doc["binary"]))

    def test_solidity_unavailable_with_reason(self):
        impl = self.runner.SolidityImplementation()
        available, reason = impl.availability()
        self.assertFalse(available)
        self.assertIn("no executable Solidity", reason)
        self.assertIn("golden/structure", reason)
        if shutil.which("solc") is None:
            self.assertIn("no solc", reason)
        covered = impl.covered_sections(self.doc)
        self.assertTrue(all(r == reason for r in covered.values()))
        report = self.runner.run_all(
            self.doc, self.vectors_path, [impl], timeout=60)
        solidity = report["implementations"]["solidity"]
        self.assertEqual(solidity["passed"], 0)
        self.assertEqual(solidity["skipped"], self.total)


class TestDocsAndVersion(unittest.TestCase):
    def test_docs_exist_and_state_limits(self):
        spec = _read("SPEC-v3.5-languages.md")
        for needle in ("golden/structure tested",
                       "never executes the write",
                       "cannot bypass fail-closed owner approval",
                       "no token launch", "SPEC_VERSION"):
            self.assertIn(needle, spec, needle)
        languages = _read("docs/LANGUAGES.md")
        for needle in ("Tier table", "Ruby", "Solidity", "Move",
                       "golden/structure", "claim exactly what "
                       "was measured"):
            self.assertIn(needle, languages, needle)
        ruby_readme = _read("examples/ruby/README.md")
        self.assertIn("Golden/structure tested only", ruby_readme)
        solidity_readme = _read("examples/solidity/README.md")
        self.assertIn("Golden/structure tested only",
                      solidity_readme)
        self.assertIn("never executes the write",
                      solidity_readme)
        self.assertIn("SPEC-v3.5-languages.md", _read("README.md"))
        self.assertIn("LANGUAGES.md", _read("mkdocs.yml"))
        self.assertIn("SPEC-v3.5-languages.md", _read("mkdocs.yml"))
        self.assertIn("ruby/", _read("examples/index.md"))
        self.assertIn("solidity/", _read("examples/index.md"))
        self.assertIn("LANGUAGE EXPANSION", hum_rosetta.SPEC_TEXT)

    def test_version_3_5_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        self.assertIn('version = "3.7.0"', _read("pyproject.toml"))
        self.assertIn("## [3.5.0]", _read("CHANGELOG.md"))
        self.assertIn("currently 3.7.x", _read("SECURITY.md"))
        baselines = json.loads(_read("benchmarks/baselines.json"))
        self.assertEqual(baselines["hum_version"], "3.7.0")
        self.assertTrue((ROOT / "CHECKLIST-AUDIT-v3.5.md").exists())
        # No new error codes in v3.5: registry stays 343.
        self.assertEqual(len(hum_errors.ERROR_CODES), 343)


if __name__ == "__main__":
    unittest.main()
