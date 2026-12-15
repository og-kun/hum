"""Tests for the Rust and Go skeleton SDK codegen (v0.7).

Python-side tests cover type mapping, generation shape, exact wire
names/registers, keyword escaping, collisions, the CLI, example
drift, and deterministic output. When cargo/go are available, a
richly-shaped generated client is also compile-checked in a temp
dir (cargo offline; Go stdlib only). When they are not, those tests
skip and only the structural assertions run -- that does not prove
the generated code compiles.
"""

import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from hum import Param, ToolDef, parse_manifest
from hum_codegen import generate_go, generate_rust, go_type, main, rust_type

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "examples" / "typescript" / "sample.hum"
RUST_EXAMPLE = ROOT / "examples" / "rust" / "client.rs"
GO_EXAMPLE = ROOT / "examples" / "go" / "client.go"

MANIFEST = """\
.kun fetch_url(url: string, timeout: number) -> string { fetch a page }
.san write_note(title: string, body: string) -> boolean { write a note }
.chan subscribe_feed(topic: string) -> object { subscribe to a feed }
"""


def balanced(source: str) -> bool:
    """Approximate brace/paren/bracket balance, skipping line/block
    comments and double-quoted/backtick literals. Generated Rust has
    no char literals, so single quotes need no handling. Compiler
    tests (when available) are the authoritative syntax check."""
    pairs = {"{": "}", "(": ")", "[": "]"}
    stack = []
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            i = n if end == -1 else end
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                return False
            i = end + 2
        elif ch in '"`':
            i += 1
            while i < n and source[i] != ch:
                i += 2 if source[i] == "\\" and ch == '"' else 1
            i += 1
        elif ch in pairs:
            stack.append(pairs[ch])
            i += 1
        elif ch in pairs.values():
            if not stack or stack.pop() != ch:
                return False
            i += 1
        else:
            i += 1
    return not stack


def tool(name, **kwargs):
    kwargs.setdefault("language", "hum")
    return ToolDef(name=name, **kwargs)


def rich_tools():
    """Shapes the sample manifest does not cover: keyword and
    non-identifier params, optionals, unions, no params, any result."""
    return [
        tool("odd_params", register=".kun", effect="read",
             returns="string|integer",
             params=[
                 Param("type", "string"),
                 Param("foo-bar", "integer", required=False, default=3),
                 Param("payload", "string|integer", required=False),
                 Param("tags", "string[]", required=False),
             ]),
        tool("ping", register=".kun", effect="read", returns="string"),
        tool("anything", register=".hum", effect="read", returns="any",
             params=[Param("value", "any")]),
        tool("subscribe_feed", register=".chan", effect="channel",
             returns="object", params=[Param("topic", "string")]),
    ]


class TestRustTypeMapping(unittest.TestCase):
    def test_scalar_mapping(self):
        self.assertEqual(rust_type("string"), "String")
        self.assertEqual(rust_type("integer"), "i64")
        self.assertEqual(rust_type("number"), "f64")
        self.assertEqual(rust_type("boolean"), "bool")
        self.assertEqual(rust_type("array"), "Vec<serde_json::Value>")
        self.assertEqual(
            rust_type("object"),
            "serde_json::Map<String, serde_json::Value>")
        self.assertEqual(rust_type("any"), "serde_json::Value")
        self.assertEqual(rust_type("unknown"), "serde_json::Value")
        self.assertEqual(rust_type("null"), "()")
        self.assertEqual(rust_type("void"), "()")

    def test_compound_union_and_domain_types(self):
        self.assertEqual(rust_type("string[]"), "Vec<String>")
        self.assertEqual(rust_type("integer[][]"), "Vec<Vec<i64>>")
        self.assertEqual(rust_type("array<boolean>"), "Vec<bool>")
        self.assertEqual(rust_type("string|integer"), "serde_json::Value")
        self.assertEqual(rust_type("array<string|integer>"),
                         "Vec<serde_json::Value>")
        self.assertEqual(rust_type("(string|integer)[]"),
                         "Vec<serde_json::Value>")
        # [] binds tighter than |: this is a union, not an array.
        self.assertEqual(rust_type("string|integer[]"),
                         "serde_json::Value")
        # Domain verbiage degrades honestly to Value.
        self.assertEqual(rust_type("comrads"), "serde_json::Value")
        self.assertEqual(rust_type(""), "serde_json::Value")


class TestGoTypeMapping(unittest.TestCase):
    def test_scalar_mapping(self):
        self.assertEqual(go_type("string"), "string")
        self.assertEqual(go_type("integer"), "int64")
        self.assertEqual(go_type("number"), "float64")
        self.assertEqual(go_type("boolean"), "bool")
        self.assertEqual(go_type("array"), "[]any")
        self.assertEqual(go_type("object"), "map[string]any")
        self.assertEqual(go_type("any"), "any")
        self.assertEqual(go_type("unknown"), "any")
        self.assertEqual(go_type("null"), "any")
        self.assertEqual(go_type("void"), "any")

    def test_compound_union_and_domain_types(self):
        self.assertEqual(go_type("string[]"), "[]string")
        self.assertEqual(go_type("integer[][]"), "[][]int64")
        self.assertEqual(go_type("array<boolean>"), "[]bool")
        self.assertEqual(go_type("string|integer"), "any")
        self.assertEqual(go_type("comrads"), "any")
        self.assertEqual(go_type(""), "any")


class TestGenerateRust(unittest.TestCase):
    def setUp(self):
        self.tools = parse_manifest(MANIFEST)
        self.source = generate_rust(self.tools, client_name="SampleClient")

    def test_header_names_only_serde_crates(self):
        self.assertIn("serde (with the derive feature) and serde_json",
                      self.source)
        self.assertIn("use serde::Serialize;", self.source)
        self.assertNotIn("use std::", self.source)

    def test_transport_trait_and_error(self):
        self.assertIn("pub trait HumTransport {", self.source)
        self.assertIn(
            "fn call(&self, tool: &str, register: &str, "
            "args: serde_json::Value)", self.source)
        self.assertIn("-> Result<serde_json::Value, HumError>;",
                      self.source)
        self.assertIn(
            "fn stream(&self, tool: &str, register: &str, "
            "args: serde_json::Value)", self.source)
        self.assertIn("-> Result<Vec<serde_json::Value>, HumError>;",
                      self.source)
        self.assertIn("pub struct HumError {", self.source)
        self.assertIn("impl std::error::Error for HumError {}",
                      self.source)
        self.assertIn("pub type HumResult<T> = Result<T, HumError>;",
                      self.source)

    def test_args_structs_and_result_aliases(self):
        self.assertIn(
            "#[derive(Debug, Clone, Default, PartialEq, Serialize)]",
            self.source)
        self.assertIn("pub struct FetchUrlArgs {", self.source)
        self.assertIn("    pub url: String,", self.source)
        self.assertIn("    pub timeout: f64,", self.source)
        self.assertIn("pub type FetchUrlResult = String;", self.source)
        self.assertIn("pub type WriteNoteResult = bool;", self.source)
        self.assertIn(
            "pub type SubscribeFeedResult = "
            "serde_json::Map<String, serde_json::Value>;", self.source)

    def test_methods_exact_wire_name_and_register(self):
        self.assertIn("pub struct SampleClient<T: HumTransport> {",
                      self.source)
        self.assertIn("pub fn fetch_url(&self, args: FetchUrlArgs)",
                      self.source)
        self.assertIn('self.transport.call("fetch_url", ".kun",',
                      self.source)
        self.assertIn('self.transport.call("write_note", ".san",',
                      self.source)
        # Channel tool: stream_ prefix, Vec of items, wire name as-is.
        self.assertIn(
            "pub fn stream_subscribe_feed(&self, "
            "args: SubscribeFeedArgs)", self.source)
        self.assertIn("-> Result<Vec<SubscribeFeedResult>, HumError> {",
                      self.source)
        self.assertIn('self.transport.stream("subscribe_feed", ".chan",',
                      self.source)
        self.assertTrue(balanced(self.source))

    def test_default_client_name(self):
        source = generate_rust(self.tools)
        self.assertIn("pub struct HumClient<T: HumTransport> {", source)

    def test_optional_keyword_and_rename(self):
        source = generate_rust(rich_tools())
        # Keyword param: trailing underscore + exact wire rename.
        self.assertIn('#[serde(rename = "type")]', source)
        self.assertIn("    pub type_: String,", source)
        # Non-identifier optional: snake_case field, rename, Option,
        # omitted when None, default noted.
        self.assertIn(
            '#[serde(rename = "foo-bar", '
            'skip_serializing_if = "Option::is_none")]', source)
        self.assertIn("    pub foo_bar: Option<i64>,", source)
        self.assertIn("Default: 3.", source)
        # Optional union/array: Option around the mapped type.
        self.assertIn("    pub payload: Option<serde_json::Value>,",
                      source)
        self.assertIn("    pub tags: Option<Vec<String>>,", source)
        self.assertIn(
            "Hum union type `string|integer` maps to "
            "`serde_json::Value`.", source)
        self.assertIn("pub type OddParamsResult = serde_json::Value;",
                      source)
        self.assertTrue(balanced(source))

    def test_camelcase_param_renamed_to_snake(self):
        source = generate_rust([tool(
            "fetch", params=[Param("maxCount", "integer"),
                             Param("class", "string")])])
        self.assertIn('#[serde(rename = "maxCount")]', source)
        self.assertIn("    pub max_count: i64,", source)
        # `class` is not a Rust keyword: no rename needed.
        self.assertIn("    pub class: String,", source)

    def test_no_params_and_any_result(self):
        source = generate_rust(rich_tools())
        self.assertIn("pub struct PingArgs {}", source)
        self.assertIn("pub fn ping(&self)", source)
        self.assertIn("serde_json::to_value(&(PingArgs {}))?", source)
        self.assertIn("pub type AnythingResult = serde_json::Value;",
                      source)

    def test_channel_by_register_and_dotted_wire_name(self):
        source = generate_rust([tool(
            "web.fetch", register=".chan", effect="read",
            returns="string", params=[Param("url", "string")])])
        self.assertIn("pub fn stream_web_fetch(", source)
        self.assertIn('"web.fetch", ".chan"', source)

    def test_keyword_tool_name_escaped(self):
        source = generate_rust([tool(
            "match", params=[Param("pattern", "string")])])
        self.assertIn("pub fn match_(&self, args: MatchArgs)", source)
        self.assertIn('"match", ".hum"', source)

    def test_empty_tool_list_still_generates_skeleton(self):
        source = generate_rust([], client_name="EmptyClient")
        self.assertIn("pub struct EmptyClient<T: HumTransport> {",
                      source)
        self.assertIn("pub trait HumTransport {", source)
        # No Args structs, so the Serialize import must be absent.
        self.assertNotIn("use serde::Serialize;", source)
        self.assertTrue(balanced(source))

    def test_doc_newline_cannot_break_out(self):
        source = generate_rust([tool(
            "fetch_url", returns="string",
            params=[Param("url", "string")],
            doc="evil\npub fn pwned() {}")])
        self.assertIn("/// evil\n/// pub fn pwned() {}", source)
        self.assertTrue(balanced(source))

    def test_deterministic(self):
        self.assertEqual(generate_rust(self.tools),
                         generate_rust(self.tools))
        self.assertEqual(generate_rust(rich_tools()),
                         generate_rust(rich_tools()))


class TestGenerateGo(unittest.TestCase):
    def setUp(self):
        self.tools = parse_manifest(MANIFEST)
        self.source = generate_go(self.tools, client_name="SampleClient")

    def test_package_transport_and_client(self):
        self.assertIn("package humclient", self.source)
        self.assertIn("Standard library only", self.source)
        self.assertIn("type Transport interface {", self.source)
        self.assertIn(
            "\tCall(tool, register string, args any) (any, error)",
            self.source)
        self.assertIn(
            "\tStream(tool, register string, args any) ([]any, error)",
            self.source)
        self.assertIn("type SampleClient struct {", self.source)
        self.assertIn(
            "func NewSampleClient(transport Transport) *SampleClient {",
            self.source)
        self.assertIn('import "fmt"', self.source)

    def test_args_structs_tags_and_result_aliases(self):
        self.assertIn("type FetchUrlArgs struct {", self.source)
        self.assertIn('\tUrl     string  `json:"url"`', self.source)
        self.assertIn('\tTimeout float64 `json:"timeout"`', self.source)
        self.assertIn("type FetchUrlResult = string", self.source)
        self.assertIn("type WriteNoteResult = bool", self.source)
        self.assertIn("type SubscribeFeedResult = map[string]any",
                      self.source)
        # gofmt-style tabs, no space indentation.
        self.assertNotIn("\n    ", self.source)

    def test_methods_exact_wire_name_and_register(self):
        self.assertIn(
            "func (c *SampleClient) FetchUrl(args FetchUrlArgs) "
            "(FetchUrlResult, error) {", self.source)
        self.assertIn('c.transport.Call("fetch_url", ".kun", args)',
                      self.source)
        self.assertIn('c.transport.Call("write_note", ".san", args)',
                      self.source)
        # Channel tool: Stream prefix, slice of items, wire as-is.
        self.assertIn(
            "func (c *SampleClient) StreamSubscribeFeed("
            "args SubscribeFeedArgs) ([]SubscribeFeedResult, error) {",
            self.source)
        self.assertIn(
            'c.transport.Stream("subscribe_feed", ".chan", args)',
            self.source)
        self.assertTrue(balanced(self.source))

    def test_default_client_and_package(self):
        source = generate_go(self.tools)
        self.assertIn("package humclient", source)
        self.assertIn("func NewHumClient(transport Transport) *HumClient {",
                      source)
        source = generate_go(self.tools, package="sampleclient")
        self.assertIn("package sampleclient", source)

    def test_optional_pointers_and_omitempty(self):
        source = generate_go(rich_tools())
        # Optional scalar: pointer + omitempty; wire name exact in tag.
        self.assertIn('`json:"foo-bar,omitempty"`', source)
        self.assertIn("*int64", source)
        self.assertIn("Default: 3.", source)
        # Optional union/array: no pointer, nil + omitempty.
        self.assertIn('Payload any      `json:"payload,omitempty"`',
                      source)
        self.assertIn('Tags    []string `json:"tags,omitempty"`', source)
        self.assertIn(
            "Hum union type `string|integer` maps to `any`.", source)
        self.assertIn("type OddParamsResult = any", source)
        # Required keyword-ish param is a plain exported field.
        self.assertIn('Type    string', source)
        self.assertIn('`json:"type"`', source)
        self.assertTrue(balanced(source))

    def test_no_params_and_any_result_no_assertion(self):
        source = generate_go(rich_tools())
        self.assertIn("type PingArgs struct{}", source)
        self.assertIn(
            "func (c *HumClient) Ping() (PingResult, error) {", source)
        self.assertIn('c.transport.Call("ping", ".kun", PingArgs{})',
                      source)
        self.assertIn("type AnythingResult = any", source)
        # any results pass through without a type assertion.
        self.assertIn("\treturn result, nil", source)

    def test_all_any_results_omit_fmt_import(self):
        source = generate_go([tool("anything", returns="any",
                                   params=[Param("value", "any")])])
        self.assertNotIn('import "fmt"', source)
        self.assertNotIn("import", source)
        self.assertTrue(balanced(source))

    def test_channel_by_register_and_dotted_wire_name(self):
        source = generate_go([tool(
            "web.fetch", register=".chan", effect="read",
            returns="string", params=[Param("url", "string")])])
        self.assertIn("func (c *HumClient) StreamWebFetch(", source)
        self.assertIn('"web.fetch", ".chan"', source)

    def test_empty_tool_list_still_generates_skeleton(self):
        source = generate_go([], client_name="EmptyClient")
        self.assertIn("package humclient", source)
        self.assertIn("type Transport interface {", source)
        self.assertIn(
            "func NewEmptyClient(transport Transport) *EmptyClient {",
            source)
        self.assertNotIn("import", source)
        self.assertTrue(balanced(source))

    def test_doc_newline_cannot_break_out(self):
        source = generate_go([tool(
            "fetch_url", returns="string",
            params=[Param("url", "string")],
            doc="evil\nfunc pwned() {}")])
        self.assertIn("// evil\n// func pwned() {}", source)
        self.assertTrue(balanced(source))

    def test_deterministic(self):
        self.assertEqual(generate_go(self.tools), generate_go(self.tools))
        self.assertEqual(generate_go(rich_tools()),
                         generate_go(rich_tools()))


class TestCollisions(unittest.TestCase):
    def test_duplicate_tool_name(self):
        for generate in (generate_rust, generate_go):
            with self.subTest(generate=generate.__name__):
                with self.assertRaises(ValueError):
                    generate([tool("fetch_url"), tool("fetch_url")])

    def test_method_collisions(self):
        # snake_case / PascalCase conversion collisions.
        for generate in (generate_rust, generate_go):
            with self.subTest(generate=generate.__name__):
                with self.assertRaises(ValueError):
                    generate([tool("fetch_url"), tool("fetch-url")])
                with self.assertRaises(ValueError):
                    generate([tool("fetch_url"), tool("fetchUrl")])

    def test_channel_prefix_collision(self):
        channel = tool("fetch_feed", register=".chan", effect="channel")
        plain = tool("stream_fetch_feed")
        with self.assertRaises(ValueError):
            generate_rust([channel, plain])
        with self.assertRaises(ValueError):
            generate_go([channel,
                         tool("streamFetchFeed")])

    def test_rust_reserved_method_and_names(self):
        with self.assertRaises(ValueError):
            generate_rust([tool("new")])
        # A channel tool named `new` is stream_new: fine.
        self.assertIn("stream_new", generate_rust(
            [tool("new", register=".chan", effect="channel")]))
        for bad in ("", "not a name", "123Client", "type", "match",
                    "HumTransport", "HumError", "HumResult"):
            with self.subTest(client_name=bad):
                with self.assertRaises(ValueError):
                    generate_rust([], client_name=bad)
        with self.assertRaises(ValueError):
            generate_rust([tool("fetch_url")],
                          client_name="FetchUrlArgs")

    def test_go_reserved_and_name_validation(self):
        for bad in ("", "not a name", "123Client", "humClient",
                    "_Client", "Transport"):
            with self.subTest(client_name=bad):
                with self.assertRaises(ValueError):
                    generate_go([], client_name=bad)
        for bad in ("", "not a package", "123pkg", "type", "package"):
            with self.subTest(package=bad):
                with self.assertRaises(ValueError):
                    generate_go([], package=bad)
        with self.assertRaises(ValueError):
            generate_go([tool("fetch_url")], client_name="FetchUrlArgs")

    def test_field_collisions_and_duplicate_params(self):
        colliding = tool("odd", params=[Param("foo-bar", "string"),
                                        Param("foo_bar", "string")])
        with self.assertRaises(ValueError):
            generate_rust([colliding])
        with self.assertRaises(ValueError):
            generate_go([colliding])
        # Rust keyword escaping can itself collide: type vs type_.
        with self.assertRaises(ValueError):
            generate_rust([tool("odd", params=[Param("type", "string"),
                                               Param("type_", "string")])])
        duplicate = tool("odd", params=[Param("url", "string"),
                                        Param("url", "string")])
        with self.assertRaises(ValueError):
            generate_rust([duplicate])
        with self.assertRaises(ValueError):
            generate_go([duplicate])

    def test_unusable_tool_name(self):
        with self.assertRaises(ValueError):
            generate_rust([tool("---")])
        with self.assertRaises(ValueError):
            generate_go([tool("---")])

    def test_go_unrepresentable_json_tag(self):
        with self.assertRaises(ValueError):
            generate_go([tool("odd", params=[Param("a`b", "string")])])


class TestCLI(unittest.TestCase):
    def test_cli_lang_rust_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            out = Path(tmp) / "client.rs"
            manifest.write_text(MANIFEST, encoding="utf-8")
            rc = main([str(manifest), "--lang", "rust",
                       "--client", "SampleClient", "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(
                out.read_text(encoding="utf-8"),
                generate_rust(parse_manifest(MANIFEST),
                              client_name="SampleClient"))

    def test_cli_lang_go_file_and_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            out = Path(tmp) / "client.go"
            manifest.write_text(MANIFEST, encoding="utf-8")
            rc = main([str(manifest), "--lang", "go",
                       "--client", "SampleClient",
                       "--package", "sampleclient", "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertEqual(
                out.read_text(encoding="utf-8"),
                generate_go(parse_manifest(MANIFEST),
                            client_name="SampleClient",
                            package="sampleclient"))

    def test_cli_lang_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            manifest.write_text(MANIFEST, encoding="utf-8")
            for lang, needle in (("rust", "pub trait HumTransport"),
                                 ("go", "package humclient")):
                with self.subTest(lang=lang):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = main([str(manifest), "--lang", lang])
                    self.assertEqual(rc, 0)
                    self.assertIn(needle, buf.getvalue())

    def test_cli_default_lang_is_typescript(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            manifest.write_text(MANIFEST, encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([str(manifest)])
            self.assertEqual(rc, 0)
            self.assertIn("export class HumClient extends HumBaseClient",
                          buf.getvalue())

    def test_cli_bad_lang_and_bad_names_return_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            manifest.write_text(MANIFEST, encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main([str(manifest), "--lang", "cobol"])
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main([str(manifest), "--lang", "go",
                          "--package", "not a package"]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main([str(manifest), "--lang", "rust",
                          "--client", "type"]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main([str(Path(tmp) / "missing.hum"),
                          "--lang", "rust"]), 1)


class TestExamples(unittest.TestCase):
    def test_rust_example_matches_regeneration(self):
        tools = parse_manifest(SAMPLE.read_text(encoding="utf-8"))
        expected = generate_rust(tools, client_name="SampleClient")
        actual = RUST_EXAMPLE.read_text(encoding="utf-8")
        self.assertEqual(actual, expected)
        self.assertTrue(balanced(actual))
        self.assertIn('self.transport.stream("subscribe_feed", ".chan",',
                      actual)

    def test_go_example_matches_regeneration(self):
        tools = parse_manifest(SAMPLE.read_text(encoding="utf-8"))
        expected = generate_go(tools, client_name="SampleClient")
        actual = GO_EXAMPLE.read_text(encoding="utf-8")
        self.assertEqual(actual, expected)
        self.assertTrue(balanced(actual))
        self.assertIn('c.transport.Stream("subscribe_feed", ".chan", args)',
                      actual)

    def test_example_readmes_note_skeleton_and_deps(self):
        rust_readme = (ROOT / "examples" / "rust" / "README.md") \
            .read_text(encoding="utf-8")
        self.assertIn("skeleton", rust_readme)
        self.assertIn("serde", rust_readme)
        self.assertIn("--lang rust", rust_readme)
        go_readme = (ROOT / "examples" / "go" / "README.md") \
            .read_text(encoding="utf-8")
        self.assertIn("skeleton", go_readme)
        self.assertIn("Standard library only", go_readme)
        self.assertIn("--lang go", go_readme)


@unittest.skipUnless(shutil.which("go"), "go not available")
class TestGoCompile(unittest.TestCase):
    def test_generated_go_builds_and_vets(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "client.go").write_text(
                generate_go(rich_tools(), client_name="SampleClient"),
                encoding="utf-8")
            (tmp_path / "go.mod").write_text(
                "module example.com/humclient\n\ngo 1.21\n",
                encoding="utf-8")
            env = dict(os.environ, GOPROXY="off",
                       GOCACHE=str(tmp_path / "gocache"),
                       GOPATH=str(tmp_path / "gopath"))
            for argv in (["go", "build", "./..."],
                         ["go", "vet", "./..."]):
                proc = subprocess.run(argv, cwd=tmp_path, env=env,
                                      capture_output=True, text=True,
                                      timeout=120)
                self.assertEqual(
                    proc.returncode, 0,
                    f"{argv}:\nstdout:\n{proc.stdout}\n"
                    f"stderr:\n{proc.stderr}")


@unittest.skipUnless(shutil.which("cargo"), "cargo not available")
class TestRustCompile(unittest.TestCase):
    def test_generated_rust_cargo_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "Cargo.toml").write_text(
                '[package]\nname = "humclient-check"\n'
                'version = "0.0.0"\nedition = "2021"\n\n'
                "[dependencies]\n"
                'serde = { version = "1", features = ["derive"] }\n'
                'serde_json = "1"\n',
                encoding="utf-8")
            src = tmp_path / "src"
            src.mkdir()
            (src / "lib.rs").write_text(
                generate_rust(rich_tools(), client_name="SampleClient"),
                encoding="utf-8")
            # rustup proxies need CARGO_HOME/RUSTUP_HOME when the
            # toolchain lives under HUM_TOOLCHAINS; reuse hum_compile's
            # env derivation so this test works with a self-contained
            # toolchain root and no default rustup config in $HOME.
            from hum_compile import _base_env
            proc = subprocess.run(
                ["cargo", "check", "--offline"], cwd=tmp_path,
                env=_base_env(),
                capture_output=True, text=True, timeout=300)
            if proc.returncode != 0 and any(
                    phrase in proc.stderr for phrase in (
                        "offline", "failed to download",
                        "no matching package", "not found in cache")):
                self.skipTest(
                    "serde/serde_json not in the local cargo cache; "
                    "cannot compile-check offline")
            self.assertEqual(
                proc.returncode, 0,
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
