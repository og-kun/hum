"""v2.6 poly-verbiage expansion: C++, PHP, HTML targets.

Verification levels, measured honestly per language:

- C++: compile-verified (g++/c++/clang++ -std=c++17 -Wall
  -Wextra -Werror, skip-with-reason when no compiler is present)
  plus runtime smoke tests, and the sdk/cpp canonical binary
  codec executes the conformance binary vectors byte-for-byte
  through tools/conformance_runner.py.
- PHP: golden-output tested ONLY. No PHP interpreter is assumed
  or required; nothing here claims execution verification. The
  runner lists php unavailable-with-reason.
- HTML: escaping/drift/golden tests, including hostile-manifest
  negatives (injection payloads must appear only escaped, the
  page must contain exactly the one static script). The runner
  lists html unavailable-with-reason: rendering is not a runtime.
"""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import hum  # noqa: E402
import hum_rosetta  # noqa: E402
from hum import Param, ToolDef, parse_manifest  # noqa: E402
from hum_codegen import (  # noqa: E402
    cpp_type, generate_cpp, generate_html,
    generate_html_components, generate_html_script, generate_php,
    main as codegen_main, php_type)
from hum_ir import build_ir  # noqa: E402
from test_hum_ir_codegen import _types_tools  # noqa: E402

SAMPLE = ROOT / "examples" / "typescript" / "sample.hum"


def _sha(source):
    return hashlib.sha256(source.encode()).hexdigest()


GOLDENS = {
    "basic:cpp": "f49cc4c61db36a0ed4a524dffe3aaf4f7227f047865779ab3969e88b8c836ebf",
    "basic:php": "bfc52c6bf6f01f4c36989b0ca2ed2dbd0ecd2eca6368a6b5abe2114e27568ea0",
    "basic:html": "9d973355db7560e860c13747da3f7597ba81f9e5a14ef7512082116769a20701",
    "basic:html-fragment": "b5bd01d7d4cf457bd6831f66c2b705f67640a6c1575114dceadf9b60be8bf089",
    "types:cpp": "b1c8351e91f859c1b2383f054df497bec399dedd8fe716722233ef7277f979cd",
    "types:php": "e74c4ac741e0e05a6d6a063ca39425e116326dd701cf35e2989ea79398cb8aad",
    "types:html": "df9b836c26d9bc388690d49e1f139cf4e3a97e7b7fe3935962d867989a82aba0",
    "types:html-fragment": "9c7f9bd8c180e29c845f897f9a76707378540bd38bb9aed7e4b6911a9df33431",
    "empty:cpp": "9cf4b50071472d2572552004d08f6c76c3d6cd9bde697d01a0bc51870f22be07",
    "empty:php": "cceb80fb69a1be25a220899cf3f9f678a4d67793db8e980d3e350f7d1385e487",
    "empty:html": "6662d1a0fd143e9b9bfab42472afc330fee03b26fe9c564de67b9bac6fcc216b",
    "empty:html-fragment": "dbb60d8705f3e461da6b5159fda9fe522033adcc19609d75ab95cf5e50ccafe9",
}


def _cpp_compiler():
    return (shutil.which("g++") or shutil.which("c++")
            or shutil.which("clang++"))


class TestGoldensAndDeterminism(unittest.TestCase):
    def test_goldens(self):
        cases = {"basic": parse_manifest(SAMPLE.read_text()),
                 "types": _types_tools(), "empty": []}
        gens = {"cpp": generate_cpp, "php": generate_php,
                "html": generate_html,
                "html-fragment": generate_html_components}
        for case, tools in cases.items():
            for lang, gen in gens.items():
                key = f"{case}:{lang}"
                self.assertEqual(_sha(gen(tools)), GOLDENS[key], key)
                # Deterministic, and IR input == ToolDef input.
                self.assertEqual(gen(tools), gen(tools), key)
                self.assertEqual(gen(build_ir(tools)), gen(tools), key)


class TestCppTypeMapping(unittest.TestCase):
    def test_scalars_vectors_and_catchall(self):
        self.assertEqual(cpp_type("string"), "std::string")
        self.assertEqual(cpp_type("integer"), "std::int64_t")
        self.assertEqual(cpp_type("number"), "double")
        self.assertEqual(cpp_type("boolean"), "bool")
        self.assertEqual(cpp_type("array<array<float>>"),
                         "std::vector<std::vector<double>>")
        self.assertEqual(cpp_type("string[]"),
                         "std::vector<std::string>")
        self.assertEqual(cpp_type("(string|integer)[]"),
                         "std::vector<JsonText>")
        for catchall in ("array", "object", "any", "comrads",
                         "string|integer", "void", ""):
            self.assertEqual(cpp_type(catchall), "JsonText", catchall)


class TestCppGeneration(unittest.TestCase):
    def test_shape_and_wire_exactness(self):
        source = generate_cpp(parse_manifest(SAMPLE.read_text()))
        self.assertIn("#ifndef HUM_CLIENT_HPP", source)
        self.assertIn("namespace hum_client {", source)
        self.assertIn("class HumClient {", source)
        self.assertIn("int fetch_url(", source)
        self.assertIn("int stream_subscribe_feed(", source)
        self.assertIn('"fetch_url"', source)
        self.assertIn('".san"', source)
        self.assertIn('".chan"', source)
        self.assertIn("std::function<int(", source)

    def test_optional_keyword_and_jsontext_fields(self):
        tools = [ToolDef(
            name="probe", language="hum", register=".kun",
            effect="read",
            params=[Param("class", "string"),
                    Param("limit", "integer", required=False),
                    Param("flags", "array<boolean>"),
                    Param("payload", "object"),
                    Param("maybe", "string|integer",
                          required=False)],
            returns="boolean")]
        source = generate_cpp(tools)
        self.assertIn("std::string class_;", source)
        self.assertIn("std::optional<std::int64_t> limit;", source)
        self.assertIn("std::vector<bool> flags;", source)
        self.assertIn("JsonText payload;", source)
        self.assertIn("std::optional<JsonText> maybe;", source)
        self.assertIn("if (args.limit.has_value())", source)

    def test_collisions_and_bad_client(self):
        tools = [ToolDef(name="read-signal", language="hum"),
                 ToolDef(name="read_signal", language="hum")]
        with self.assertRaises(ValueError):
            generate_cpp(tools)
        with self.assertRaises(ValueError):
            generate_cpp([], client_name="!!!")
        with self.assertRaises(ValueError):
            generate_cpp([], client_name="class")
        with self.assertRaises(ValueError):
            generate_cpp([], client_name="JsonText")

    def test_cli_and_example_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "client.hpp"
            rc = codegen_main([str(SAMPLE), "--lang", "cpp",
                               "--client", "SampleClient",
                               "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("class SampleClient", out.read_text())
        example = ROOT / "examples" / "cpp" / "client.hpp"
        expected = generate_cpp(parse_manifest(SAMPLE.read_text()),
                                client_name="SampleClient")
        self.assertEqual(example.read_text(), expected)


_SMOKE_CPP = r"""
#include "client.hpp"
#include <cassert>
#include <cmath>
#include <iostream>
#include <string>
int main() {
    std::string seen_tool, seen_reg, seen_args;
    int calls = 0;
    hum_client::HumClient client(
        [&](const std::string& tool, const std::string& reg,
            const std::string& args, std::string& out) {
            calls++;
            seen_tool = tool; seen_reg = reg; seen_args = args;
            out = "{\"ok\":true}";
            return 0;
        },
        [&](const std::string& tool, const std::string& reg,
            const std::string& args,
            hum_client::HumClient::ItemFn item_fn) {
            seen_tool = tool; seen_reg = reg; seen_args = args;
            if (item_fn("1")) return 5;
            if (item_fn("2")) return 5;
            return 0;
        });
    std::string out;
    hum_client::HumClient::FetchUrlArgs args{
        "https://x.test/?q=\"hi\"\n", 1.5};
    assert(client.fetch_url(args, out) == 0);
    assert(seen_tool == "fetch_url" && seen_reg == ".kun");
    assert(seen_args ==
        "{\"url\":\"https://x.test/?q=\\\"hi\\\"\\n\","
        "\"timeout\":1.5}");
    assert(out == "{\"ok\":true}");
    hum_client::HumClient::WriteNoteArgs write{"t", "b"};
    assert(client.write_note(write, out) == 0);
    assert(seen_reg == ".san");
    int items = 0;
    assert(client.stream_subscribe_feed(
        {"news"},
        [&](const std::string&) { items++; return 0; }) == 0);
    assert(items == 2 && seen_reg == ".chan");
    // Non-finite fails closed: nothing sent.
    int before = calls;
    hum_client::HumClient::FetchUrlArgs bad{"u", NAN};
    assert(client.fetch_url(bad, out) ==
           hum_client::kErrInvalid);
    assert(calls == before);
    // Args-cap overflow fails closed: nothing sent.
    hum_client::HumClient::FetchUrlArgs huge{
        std::string(hum_client::kMaxArgsBytes + 1, 'x'), 1.0};
    assert(client.fetch_url(huge, out) ==
           hum_client::kErrBuffer);
    assert(calls == before);
    // Missing transport fails closed.
    hum_client::HumClient no_transport(nullptr);
    assert(no_transport.fetch_url(args, out) ==
           hum_client::kErrInvalid);
    std::cout << "CPP SMOKE OK\n";
    return 0;
}
"""

_PROBE_CPP = r"""
#include "probe.hpp"
#include <cassert>
#include <iostream>
#include <string>
int main() {
    std::string seen_args;
    hum_client::HumClient client(
        [&](const std::string&, const std::string&,
            const std::string& args, std::string& out) {
            seen_args = args;
            out = "true";
            return 0;
        });
    std::string out;
    hum_client::HumClient::ProbeArgs args;
    args.class_ = "x";
    args.flags = {true, false, true};
    args.payload = hum_client::JsonText{"{\"k\":1}"};
    // limit and maybe absent: omitted, not null.
    assert(client.probe(args, out) == 0);
    assert(seen_args ==
        "{\"class\":\"x\",\"flags\":[true,false,true],"
        "\"payload\":{\"k\":1}}");
    args.limit = 3;
    args.maybe = hum_client::JsonText{std::nullopt};
    assert(client.probe(args, out) == 0);
    assert(seen_args ==
        "{\"class\":\"x\",\"limit\":3,"
        "\"flags\":[true,false,true],\"payload\":{\"k\":1},"
        "\"maybe\":null}");
    std::cout << "CPP PROBE OK\n";
    return 0;
}
"""


class TestCppCompileVerify(unittest.TestCase):
    def _build_and_run(self, tmp, header_name, header, main):
        compiler = _cpp_compiler()
        if not compiler:
            self.skipTest("no C++ compiler (g++/c++/clang++) on PATH")
        (tmp / header_name).write_text(header)
        (tmp / "main.cpp").write_text(main)
        exe = tmp / "smoke"
        build = subprocess.run(
            [compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
             "-I", str(tmp), "-o", str(exe), str(tmp / "main.cpp")],
            capture_output=True, text=True, timeout=180)
        self.assertEqual(build.returncode, 0, build.stderr)
        run = subprocess.run([str(exe)], capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout

    def test_compile_and_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            stdout = self._build_and_run(
                Path(tmp), "client.hpp",
                generate_cpp(parse_manifest(SAMPLE.read_text())),
                _SMOKE_CPP)
            self.assertIn("CPP SMOKE OK", stdout)

    def test_optional_vector_jsontext_runtime(self):
        tools = [ToolDef(
            name="probe", language="hum", register=".kun",
            effect="read",
            params=[Param("class", "string"),
                    Param("limit", "integer", required=False),
                    Param("flags", "array<boolean>"),
                    Param("payload", "object"),
                    Param("maybe", "string|integer",
                          required=False)],
            returns="boolean")]
        with tempfile.TemporaryDirectory() as tmp:
            stdout = self._build_and_run(
                Path(tmp), "probe.hpp", generate_cpp(tools),
                _PROBE_CPP)
            self.assertIn("CPP PROBE OK", stdout)

    def test_empty_and_types_compile(self):
        compiler = _cpp_compiler()
        if not compiler:
            self.skipTest("no C++ compiler (g++/c++/clang++) on PATH")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, tools in (("empty", []),
                                ("types", _types_tools())):
                (tmp / f"{name}.hpp").write_text(generate_cpp(tools))
                unit = tmp / f"{name}.cpp"
                unit.write_text(f'#include "{name}.hpp"\n'
                                "int main() { return 0; }\n")
                build = subprocess.run(
                    [compiler, "-std=c++17", "-Wall", "-Wextra",
                     "-Werror", "-fsyntax-only", str(unit)],
                    capture_output=True, text=True, timeout=180)
                self.assertEqual(build.returncode, 0,
                                 f"{name}: {build.stderr}")


_BINARY_SMOKE_CPP = r"""
#include "hum_binary.hpp"
#include <cassert>
#include <cmath>
#include <iostream>
#include <string>
#include <vector>
using namespace hum_binary;
static std::string hex(const std::vector<std::uint8_t>& bytes) {
    const char* digits = "0123456789abcdef";
    std::string out;
    for (std::uint8_t byte : bytes) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0x0f]);
    }
    return out;
}
static std::string reject_code(std::vector<std::uint8_t> data) {
    try {
        decode(data);
    } catch (const BinaryError& error) {
        return error.code;
    }
    return "decoded";
}
int main() {
    // Dict keys sort by UTF-8 bytes on encode (Python-pinned hex).
    Value dict = Value::dict({
        {"b", Value::integer(1)},
        {"a", Value::list({Value::boolean(true),
                           Value::null()})}});
    assert(hex(encode(dict)) == "080201610702020001620302");
    assert(decode(encode(dict)) == Value::dict({
        {"a", Value::list({Value::boolean(true),
                           Value::null()})},
        {"b", Value::integer(1)}}));
    // Full signed-128 range, exact decimal round-trip.
    Value minimum = Value::integer_decimal(
        "-170141183460469231731687303715884105728");
    assert(minimum.int_decimal() ==
           "-170141183460469231731687303715884105728");
    assert(hex(encode(minimum)) ==
           "03ffffffffffffffffffffffffffffffffffff03");
    assert(decode(encode(minimum)) == minimum);
    Value maximum = Value::integer_decimal(
        "170141183460469231731687303715884105727");
    assert(decode(encode(maximum)) == maximum);
    try {
        Value::integer_decimal(
            "170141183460469231731687303715884105728");
        assert(false);
    } catch (const BinaryError& error) {
        assert(error.code == "binary_too_large");
    }
    // -0.0 normalises on encode; framed round-trip; signing
    // bytes carry the domain prefix with its NUL.
    assert(encode(Value::floating(-0.0)) ==
           encode(Value::floating(0.0)));
    assert(decode_framed(encode_framed(dict)) ==
           decode(encode(dict)));
    std::vector<std::uint8_t> signing = signing_bytes(dict);
    assert(signing.size() == kDomainPrefixBytes +
                                 encode(dict).size());
    assert(signing[kDomainPrefixBytes - 1] == 0);
    // Strict decoder rejects, exact codes.
    assert(reject_code({0x03, 0x80, 0x00}) ==
           "binary_noncanonical");          // overlong varint
    assert(reject_code({0x00, 0x00}) == "binary_trailing");
    assert(reject_code({0x09}) == "binary_bad_tag");
    assert(reject_code({}) == "binary_truncated");
    assert(reject_code({0x05, 0x01, 0xff}) ==
           "binary_bad_utf8");
    assert(reject_code({0x04, 0x80, 0, 0, 0, 0, 0, 0, 0}) ==
           "binary_noncanonical");          // -0.0 pattern
    assert(reject_code({0x04, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0}) ==
           "binary_float");                 // NaN pattern
    // Encoder refuses, never repairs.
    try {
        encode(Value::floating(NAN));
        assert(false);
    } catch (const BinaryError& error) {
        assert(error.code == "binary_float");
    }
    try {
        encode(Value::dict({{"a", Value::integer(1)},
                            {"a", Value::integer(2)}}));
        assert(false);
    } catch (const BinaryError& error) {
        assert(error.code == "binary_noncanonical");
    }
    try {
        encode(Value::string(std::string("\xff", 1)));
        assert(false);
    } catch (const BinaryError& error) {
        assert(error.code == "binary_bad_utf8");
    }
    std::cout << "CPP BINARY OK\n";
    return 0;
}
"""


class TestCppBinaryCodec(unittest.TestCase):
    def test_compile_and_smoke(self):
        compiler = _cpp_compiler()
        if not compiler:
            self.skipTest("no C++ compiler (g++/c++/clang++) on PATH")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "main.cpp").write_text(_BINARY_SMOKE_CPP)
            exe = tmp / "smoke"
            build = subprocess.run(
                [compiler, "-std=c++17", "-Wall", "-Wextra",
                 "-Werror", "-I", str(ROOT / "sdk" / "cpp"),
                 "-o", str(exe), str(tmp / "main.cpp")],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(exe)], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("CPP BINARY OK", run.stdout)


class TestPhpTypeMapping(unittest.TestCase):
    def test_scalars_arrays_and_catchall(self):
        self.assertEqual(php_type("string"), "string")
        self.assertEqual(php_type("integer"), "int")
        self.assertEqual(php_type("number"), "float")
        self.assertEqual(php_type("boolean"), "bool")
        self.assertEqual(php_type("array<array<float>>"), "array")
        self.assertEqual(php_type("object"), "array")
        for catchall in ("any", "comrads", "string|integer",
                         "void", ""):
            self.assertEqual(php_type(catchall), "mixed", catchall)


class TestPhpGeneration(unittest.TestCase):
    """Golden/structure verification only -- no PHP execution is
    claimed or attempted anywhere in this suite."""

    def test_shape_and_wire_exactness(self):
        source = generate_php(parse_manifest(SAMPLE.read_text()))
        self.assertTrue(source.startswith(
            "<?php\n\ndeclare(strict_types=1);"))
        self.assertNotIn("?>", source)
        self.assertIn("final class FetchUrlArgs", source)
        self.assertIn("public string $url", source)
        self.assertIn("public float $timeout", source)
        self.assertIn("final class SampleClient"
                      if "SampleClient" in source else
                      "final class HumClient", source)
        self.assertIn("public function fetchUrl(", source)
        self.assertIn("public function streamSubscribeFeed(",
                      source)
        self.assertIn('"fetch_url", ".kun"', source)
        self.assertIn('"write_note", ".san"', source)
        self.assertIn('"subscribe_feed", ".chan"', source)

    def test_fail_closed_structure(self):
        source = generate_php(parse_manifest(SAMPLE.read_text()))
        # json_encode throwing (non-finite / invalid UTF-8) is
        # converted, never sent; cap overflow throws; missing
        # transport and non-string results throw.
        self.assertIn("JSON_THROW_ON_ERROR", source)
        self.assertIn("catch (JsonException $e)", source)
        self.assertIn("throw new InvalidArgumentException(",
                      source)
        self.assertIn("throw new LengthException(", source)
        self.assertIn("throw new LogicException(", source)
        self.assertIn("throw new UnexpectedValueException(",
                      source)
        self.assertIn("private const MAX_ARGS_BYTES = 1048576;",
                      source)

    def test_optional_and_doc_types(self):
        source = generate_php(_types_tools())
        self.assertIn("public mixed $a", source)
        self.assertIn("@param string|int $a", source)
        self.assertIn("@param list<list<float>> $b", source)
        self.assertIn("@param list<string|int> $c", source)
        self.assertIn("public ?bool $e", source)
        self.assertIn("public ?array $f", source)
        self.assertIn("if ($args->e !== null)", source)
        # Object field cast so an empty object stays {}.
        self.assertIn('(object) $args->f', source)
        # Doc comment breakout neutralised.
        self.assertIn("Complex * / doc", source)
        self.assertNotIn("Complex */ doc", source)

    def test_hostile_literals_stay_data(self):
        tools = [ToolDef(
            name='evil"$name\\', language="hum", register=".kun",
            effect="read",
            params=[Param("x", "string")], returns="string",
            doc="break */ out <?php echo 1;")]
        source = generate_php(tools)
        # $ and " and \ are escaped inside the double-quoted
        # literal, so the wire name cannot interpolate or break
        # out; the doc cannot close its comment.
        self.assertIn(r'"evil\"\$name\\"', source)
        self.assertIn("break * / out", source)

    def test_collisions_case_insensitive_and_bad_client(self):
        tools = [ToolDef(name="fetch_url", language="hum"),
                 ToolDef(name="fetchUrl", language="hum")]
        with self.assertRaises(ValueError):
            generate_php(tools)
        with self.assertRaises(ValueError):
            generate_php([], client_name="class")
        with self.assertRaises(ValueError):
            generate_php([], client_name="!!!")
        reserved = [ToolDef(name="encode_args", language="hum")]
        with self.assertRaises(ValueError):
            generate_php(reserved)

    def test_cli_and_example_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "client.php"
            rc = codegen_main([str(SAMPLE), "--lang", "php",
                               "--client", "SampleClient",
                               "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("final class SampleClient",
                          out.read_text())
        example = ROOT / "examples" / "php" / "client.php"
        expected = generate_php(parse_manifest(SAMPLE.read_text()),
                                client_name="SampleClient")
        self.assertEqual(example.read_text(), expected)


class _TagCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def _hostile_tools():
    return [ToolDef(
        name='x"><script>alert(1)</script>', language="hum",
        register=".san", effect="write",
        params=[Param('a" onmouseover="alert(2)', "string",
                      default='"><svg onload=alert(3)>'),
                Param("b", 'string"><script>alert(4)</script>',
                      required=False)],
        returns='object"><script>alert(5)</script>',
        doc="</hum-tool><script>alert(6)</script> & <b>bold</b>")]


class TestHtmlGeneration(unittest.TestCase):
    def test_shape(self):
        fragment = generate_html_components(
            parse_manifest(SAMPLE.read_text()),
            client_name="SampleClient")
        self.assertIn('<hum-machine name="SampleClient">', fragment)
        self.assertIn('<hum-tool name="fetch_url" register=".kun"',
                      fragment)
        self.assertIn('register=".san"', fragment)
        self.assertIn('data-channel="true"', fragment)
        self.assertIn('<hum-param name="url" type="string" required>',
                      fragment)
        self.assertNotIn("<script", fragment)
        page = generate_html(parse_manifest(SAMPLE.read_text()),
                             client_name="SampleClient")
        self.assertTrue(page.startswith("<!doctype html>"))
        self.assertEqual(page.count("<script>"), 1)
        self.assertIn("customElements.define", page)
        self.assertNotIn("innerHTML", page.replace(
            "no innerHTML", "").replace("never touches `innerHTML`",
                                        ""))
        script = generate_html_script()
        self.assertIn("hum-machine", script)
        self.assertNotIn("alert", script)

    def test_hostile_manifest_cannot_inject(self):
        tools = _hostile_tools()
        fragment = generate_html_components(
            tools, client_name='Evil"><script>alert(7)</script>')
        page = generate_html(
            tools, client_name='Evil"><script>alert(7)</script>',
            title='T</title><script>alert(8)</script>')
        for output in (fragment, page):
            self.assertNotIn("<script>alert", output)
            self.assertNotIn('onmouseover="alert', output)
            self.assertNotIn("<svg onload", output)
            self.assertNotIn("</hum-tool><script>", output)
            self.assertIn("&lt;script&gt;alert(1)", output)
            self.assertIn("&quot;", output)
        # Exactly the one static script in the page, none in the
        # fragment, and a real HTML parser sees the hostile wire
        # name round-trip as inert attribute data.
        self.assertEqual(page.count("<script>"), 1)
        self.assertEqual(fragment.count("<script"), 0)
        parser = _TagCollector()
        parser.feed(page)
        scripts = [t for t, _ in parser.tags if t == "script"]
        self.assertEqual(len(scripts), 1)
        tool_attrs = [a for t, a in parser.tags if t == "hum-tool"]
        self.assertEqual(len(tool_attrs), 1)
        self.assertEqual(tool_attrs[0]["name"],
                         'x"><script>alert(1)</script>')
        self.assertEqual(tool_attrs[0]["register"], ".san")
        param_attrs = [a for t, a in parser.tags
                       if t == "hum-param"]
        self.assertEqual(param_attrs[0]["name"],
                         'a" onmouseover="alert(2)')
        self.assertNotIn("onmouseover", param_attrs[0])

    def test_cli_and_example_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "index.html"
            rc = codegen_main([str(SAMPLE), "--lang", "html",
                               "--client", "SampleClient",
                               "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("<hum-machine", out.read_text())
            frag = Path(tmp) / "components.html"
            rc = codegen_main([str(SAMPLE),
                               "--lang", "html-fragment",
                               "--client", "SampleClient",
                               "-o", str(frag)])
            self.assertEqual(rc, 0)
            self.assertNotIn("<script", frag.read_text())
        tools = parse_manifest(SAMPLE.read_text())
        self.assertEqual(
            (ROOT / "examples" / "html" / "index.html").read_text(),
            generate_html(tools, client_name="SampleClient"))
        self.assertEqual(
            (ROOT / "examples" / "html"
             / "components.html").read_text(),
            generate_html_components(tools,
                                     client_name="SampleClient"))


def _load_runner():
    path = ROOT / "tools" / "conformance_runner.py"
    spec = importlib.util.spec_from_file_location(
        "conformance_runner_v26", path)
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

    def test_default_implementations(self):
        names = [impl.name for impl in
                 self.runner.default_implementations()]
        self.assertEqual(
            names,
            ["python", "go", "typescript", "rust", "cpp", "c",
             "ruby", "php", "solidity", "move", "vyper",
             "cairo", "cosmwasm", "html"])

    def test_unavailable_surfaces_honest_skip(self):
        # v2.8: C executes (sdk/c/hum_binary.h); php/html remain
        # unavailable-with-reason.
        for cls, token in (
                (self.runner.PhpImplementation,
                 "no PHP binary-format implementation"),
                (self.runner.HtmlImplementation,
                 "declarative manifest rendering")):
            available, reason = cls().availability()
            self.assertFalse(available, cls)
            self.assertIn(token, reason, cls)
            covered = cls().covered_sections(self.doc)
            self.assertTrue(
                all(r == reason for r in covered.values()), cls)

    def test_cpp_coverage_shape(self):
        covered = self.runner.CppImplementation().covered_sections(
            self.doc)
        self.assertIsNone(covered["binary"])
        for section, reason in covered.items():
            if section != "binary":
                self.assertIn("does not implement", reason)

    def test_cpp_real_run_binary_vectors(self):
        impl = self.runner.CppImplementation()
        if not impl.availability()[0]:
            self.skipTest("no C++ compiler (g++/c++/clang++) on PATH")
        report = self.runner.run_all(
            self.doc, self.vectors_path, [impl], timeout=180)
        cpp = report["implementations"]["cpp"]
        self.assertEqual(cpp["failed"], 0, cpp["results"])
        self.assertEqual(cpp["passed"], len(self.doc["binary"]))
        total = sum(len(v) for v in self.doc.values()
                    if isinstance(v, list))
        self.assertEqual(cpp["skipped"],
                         total - len(self.doc["binary"]))
        self.assertTrue(report["ok"])


class TestDocsAndVersion(unittest.TestCase):
    def test_docs_exist_and_state_limits(self):
        spec = (ROOT / "SPEC-v2.6-poly-verbiage.md").read_text()
        self.assertIn("golden-output only", spec)
        self.assertIn("hum_binary.hpp", spec)
        html_doc = (ROOT / "docs" / "HTML.md").read_text()
        self.assertIn("Escaping contract", html_doc)
        self.assertIn("Not a runtime", html_doc)
        php_readme = (ROOT / "examples" / "php"
                      / "README.md").read_text()
        self.assertIn("Golden-output tested only", php_readme)
        self.assertIn("not", php_readme.lower())

    def test_version_2_6_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        changelog = (ROOT / "CHANGELOG.md").read_text()
        self.assertIn("## [3.2.0]", changelog)
        self.assertTrue(
            (ROOT / "CHECKLIST-AUDIT-v2.6.md").exists())


if __name__ == "__main__":
    unittest.main()
