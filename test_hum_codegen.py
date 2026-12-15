"""Tests for the TypeScript SDK: hum_codegen + sdk/typescript/hum.ts.

Python-side tests cover generation shape, collisions, the CLI, and
example drift. When Node is available, the runtime and a generated
client are also executed under ``node --experimental-strip-types``
against a stub fetch (no network, no tsc install). That proves the
emitted JavaScript semantics and NDJSON parsing; it does not prove
strict type-checking, which needs a real tsc run.
"""

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hum import Param, ToolDef, parse_manifest
from hum_codegen import generate_typescript, main, ts_type

ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / "sdk" / "typescript" / "hum.ts"
EXAMPLES = ROOT / "examples" / "typescript"

MANIFEST = """\
.kun fetch_url(url: string, timeout: number) -> string { fetch a page }
.san write_note(title: string, body: string) -> boolean { write a note }
.chan subscribe_feed(topic: string) -> object { subscribe to a feed }
"""


def balanced(source: str) -> bool:
    """Approximate brace/paren/bracket balance, skipping comments and
    string/template literals. The Node test is the authoritative
    syntax check; this catches grossly malformed generation cheaply."""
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
        elif ch in "\"'`":
            i += 1
            while i < n and source[i] != ch:
                i += 2 if source[i] == "\\" else 1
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


class TestTypeMapping(unittest.TestCase):
    def test_scalar_mapping(self):
        self.assertEqual(ts_type("string"), "string")
        self.assertEqual(ts_type("integer"), "number")
        self.assertEqual(ts_type("number"), "number")
        self.assertEqual(ts_type("boolean"), "boolean")
        self.assertEqual(ts_type("array"), "unknown[]")
        self.assertEqual(ts_type("object"), "Record<string, unknown>")
        self.assertEqual(ts_type("any"), "unknown")

    def test_compound_and_domain_types(self):
        self.assertEqual(ts_type("string[]"), "Array<string>")
        self.assertEqual(ts_type("array<integer>"), "Array<number>")
        self.assertEqual(ts_type("string|integer"), "string | number")
        # Domain verbiage degrades honestly, never to any.
        self.assertEqual(ts_type("comrads"), "unknown")
        self.assertEqual(ts_type("evolve"), "unknown")
        self.assertEqual(ts_type(""), "unknown")


class TestGenerateGolden(unittest.TestCase):
    def setUp(self):
        self.tools = parse_manifest(MANIFEST)
        self.source = generate_typescript(
            self.tools, client_name="SampleClient",
            import_path="../../sdk/typescript/hum")

    def test_import_and_client_shape(self):
        self.assertIn("HumClient as HumBaseClient", self.source)
        self.assertIn('from "../../sdk/typescript/hum";', self.source)
        self.assertIn(
            "export class SampleClient extends HumBaseClient {",
            self.source)
        self.assertIn("super(baseUrl, options);", self.source)

    def test_args_interface_and_result_alias(self):
        self.assertIn("export interface FetchUrlArgs {", self.source)
        self.assertIn("  url: string;", self.source)
        self.assertIn("  timeout: number;", self.source)
        self.assertIn("export type FetchUrlResult = string;", self.source)
        self.assertIn(
            "export type SubscribeFeedResult = "
            "Record<string, unknown>;", self.source)

    def test_doc_comments_carry_register_and_effect(self):
        self.assertIn("Arguments for `fetch_url` (.kun, read).", self.source)
        self.assertIn("fetch a page", self.source)
        self.assertIn("`write_note` (.san, write).", self.source)

    def test_promise_vs_streaming_methods(self):
        self.assertIn(
            "fetchUrl(args: FetchUrlArgs): Promise<FetchUrlResult> {",
            self.source)
        self.assertIn(
            'return this.call<FetchUrlResult, FetchUrlArgs>("fetch_url", args, '
            '{ register: ".kun" });', self.source)
        self.assertIn(
            'return this.call<WriteNoteResult, WriteNoteArgs>("write_note", args, '
            '{ register: ".san" });', self.source)
        # Channel tool: AsyncGenerator, wire name emitted as-is.
        self.assertIn(
            "subscribeFeed(args: SubscribeFeedArgs): "
            "AsyncGenerator<SubscribeFeedResult> {", self.source)
        self.assertIn(
            'return this.stream<SubscribeFeedResult, SubscribeFeedArgs>("subscribe_feed", '
            'args, { register: ".chan" });', self.source)

    def test_no_any_and_balanced(self):
        self.assertNotIn(": any", self.source)
        self.assertNotIn("as any", self.source)
        self.assertTrue(balanced(self.source))

    def test_default_client_name_does_not_collide_with_import(self):
        source = generate_typescript(self.tools)
        self.assertIn("export class HumClient extends HumBaseClient {",
                      source)
        self.assertIn('from "./hum";', source)

    def test_optional_required_and_default(self):
        tool = ToolDef(
            name="search_notes", language="python", register=".kun",
            effect="read", returns="array",
            params=[
                Param("query", "string", required=True),
                Param("limit", "integer", required=False, default=10),
                Param("exact", "boolean", required=False, default=False),
            ])
        source = generate_typescript([tool])
        self.assertIn("  query: string;", source)
        self.assertIn("  limit?: number;", source)
        self.assertIn("  exact?: boolean;", source)
        self.assertIn("Default: 10.", source)
        self.assertIn("Default: false.", source)
        self.assertIn("searchNotes(args: SearchNotesArgs)", source)

    def test_all_optional_args_may_be_omitted(self):
        tool = ToolDef(
            name="list_notes", language="python", register=".kun",
            effect="read", returns="array",
            params=[Param("limit", "integer", required=False, default=10)])
        source = generate_typescript([tool])
        self.assertIn("listNotes(args: ListNotesArgs = {})", source)

    def test_no_params_tool(self):
        tool = ToolDef(name="ping", language="hum", register=".kun",
                       effect="read", returns="string")
        source = generate_typescript([tool])
        self.assertIn(
            "export type PingArgs = Record<string, never>;", source)
        self.assertIn("ping(): Promise<PingResult> {", source)
        self.assertIn('this.call<PingResult, PingArgs>("ping", {},', source)

    def test_channel_by_register_even_if_effect_read(self):
        tool = ToolDef(
            name="fetch_feed", language="hum", register=".chan",
            effect="read", returns="object",
            params=[Param("topic", "string")])
        source = generate_typescript([tool])
        self.assertIn("fetchFeed(args: FetchFeedArgs): "
                      "AsyncGenerator<FetchFeedResult>", source)

    def test_dotted_tool_name_wire_literal_as_is(self):
        tool = ToolDef(
            name="web.fetch", language="hum", register=".kun",
            effect="read", returns="string",
            params=[Param("url", "string")])
        source = generate_typescript([tool])
        self.assertIn("webFetch(args: WebFetchArgs)", source)
        self.assertIn('"web.fetch"', source)

    def test_unusual_param_names_are_quoted(self):
        tool = ToolDef(
            name="odd_params", language="hum", register=".kun",
            effect="read", returns="any",
            params=[Param("foo-bar", "string"), Param("class", "string")])
        source = generate_typescript([tool])
        self.assertIn('"foo-bar": string;', source)
        self.assertIn('"class": string;', source)
        self.assertTrue(balanced(source))

    def test_doc_comment_cannot_break_out(self):
        tool = ToolDef(
            name="fetch_url", language="hum", register=".kun",
            effect="read", returns="string",
            params=[Param("url", "string")],
            doc="evil */ export const pwned = 1; /*")
        source = generate_typescript([tool])
        self.assertIn("evil * / export const pwned = 1; /*", source)
        self.assertTrue(balanced(source))

    def test_empty_tool_list_still_generates_client(self):
        source = generate_typescript([], client_name="EmptyClient")
        self.assertIn("export class EmptyClient extends HumBaseClient {",
                      source)
        self.assertTrue(balanced(source))


class TestCollisions(unittest.TestCase):
    def tool(self, name, **kwargs):
        kwargs.setdefault("language", "hum")
        return ToolDef(name=name, **kwargs)

    def test_duplicate_tool_name(self):
        with self.assertRaises(ValueError):
            generate_typescript([self.tool("fetch_url"),
                                 self.tool("fetch_url")])

    def test_camelcase_collision(self):
        with self.assertRaises(ValueError):
            generate_typescript([self.tool("fetch_url"),
                                 self.tool("fetchUrl")])
        with self.assertRaises(ValueError):
            generate_typescript([self.tool("fetch_url"),
                                 self.tool("fetch-url")])

    def test_reserved_method_names(self):
        for name in ("call", "stream", "constructor", "to_string"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    generate_typescript([self.tool(name)])

    def test_client_name_validation(self):
        for bad in ("", "not a name", "123Client", "class",
                    "HumBaseClient", "HumBaseClientOptions"):
            with self.subTest(client_name=bad):
                with self.assertRaises(ValueError):
                    generate_typescript([], client_name=bad)

    def test_client_name_colliding_with_tool_type(self):
        with self.assertRaises(ValueError):
            generate_typescript([self.tool("fetch_url")],
                                client_name="FetchUrlArgs")

    def test_duplicate_params(self):
        tool = self.tool(
            "fetch_url",
            params=[Param("url", "string"), Param("url", "string")])
        with self.assertRaises(ValueError):
            generate_typescript([tool])

    def test_unusable_tool_name(self):
        with self.assertRaises(ValueError):
            generate_typescript([self.tool("---")])

    def test_bad_import_path(self):
        with self.assertRaises(ValueError):
            generate_typescript([], import_path="  ")


class TestCLI(unittest.TestCase):
    def test_cli_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            out = Path(tmp) / "client.ts"
            manifest.write_text(MANIFEST, encoding="utf-8")
            rc = main([str(manifest), "-o", str(out),
                       "--client", "SampleClient",
                       "--import-path", "../../sdk/typescript/hum"])
            self.assertEqual(rc, 0)
            expected = generate_typescript(
                parse_manifest(MANIFEST), client_name="SampleClient",
                import_path="../../sdk/typescript/hum")
            self.assertEqual(out.read_text(encoding="utf-8"), expected)

    def test_cli_stdout_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            manifest.write_text(MANIFEST, encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([str(manifest)])
            self.assertEqual(rc, 0)
            self.assertIn("export class HumClient extends HumBaseClient",
                          buf.getvalue())
            self.assertIn('from "./hum";', buf.getvalue())

    def test_cli_bad_manifest_returns_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "bad.hum"
            manifest.write_text("this is not hum\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(manifest)]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main([str(Path(tmp) / "missing.hum")]), 1)

    def test_module_entry_point(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "sample.hum"
            manifest.write_text(MANIFEST, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "hum_codegen", str(manifest),
                 "--client", "SampleClient"],
                cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("export class SampleClient", proc.stdout)


class TestExamplesAndRuntimeSource(unittest.TestCase):
    def test_sample_manifest_shape(self):
        tools = parse_manifest(
            (EXAMPLES / "sample.hum").read_text(encoding="utf-8"))
        self.assertTrue(4 <= len(tools) <= 5)
        channels = [t for t in tools if t.register == ".chan"]
        writes = [t for t in tools if t.register == ".san"]
        self.assertEqual(len(channels), 1)
        self.assertEqual(channels[0].effect, "channel")
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0].effect, "write")

    def test_example_client_matches_regeneration(self):
        tools = parse_manifest(
            (EXAMPLES / "sample.hum").read_text(encoding="utf-8"))
        expected = generate_typescript(
            tools, client_name="SampleClient",
            import_path="../../sdk/typescript/hum")
        actual = (EXAMPLES / "client.ts").read_text(encoding="utf-8")
        self.assertEqual(actual, expected)
        self.assertIn('from "../../sdk/typescript/hum";', actual)

    def test_example_ts_shows_call_and_streaming(self):
        source = (EXAMPLES / "example.ts").read_text(encoding="utf-8")
        self.assertIn("await client.fetchUrl(", source)
        self.assertIn("await client.writeNote(", source)
        self.assertIn("for await (const item of "
                      "client.subscribeFeed(", source)
        self.assertTrue(balanced(source))

    def test_runtime_exports_and_no_any(self):
        source = RUNTIME.read_text(encoding="utf-8")
        for needle in ("export interface HumEnvelope",
                       "export interface HumReply",
                       "export type HumStreamEvent",
                       "export class HumError extends Error",
                       "export class HumClient",
                       "async call<",
                       "async *stream<",
                       '"/hum/stream"',
                       "application/x-ndjson"):
            self.assertIn(needle, source)
        self.assertNotIn(": any", source)
        self.assertNotIn("as any", source)
        self.assertTrue(balanced(source))

    def test_generated_and_runtime_balanced(self):
        self.assertTrue(balanced(
            (EXAMPLES / "client.ts").read_text(encoding="utf-8")))


NODE_SCRIPT = r"""
import assert from "node:assert/strict";
import { HumClient, HumError } from __HUM_TS_URL__;

const enc = new TextEncoder();
function ndjsonResponse(lines, chunkSize = 7) {
  const bytes = enc.encode(lines.join("\n") + "\n");
  const stream = new ReadableStream({
    start(controller) {
      for (let i = 0; i < bytes.length; i += chunkSize) {
        controller.enqueue(bytes.slice(i, i + chunkSize));
      }
      controller.close();
    },
  });
  return { ok: true, status: 200, body: stream,
           json: async () => { throw new Error("not json"); },
           text: async () => "" };
}
function jsonResponse(obj, ok = true, status = 200) {
  return { ok, status, body: null,
           json: async () => obj, text: async () => JSON.stringify(obj) };
}

// --- call: envelope shape, trailing-slash trim, result unwrap ---
{
  const seen = [];
  const client = new HumClient("http://peer.test:8909/", {
    name: "node-test",
    fetch: async (url, init) => {
      seen.push({ url, init });
      return jsonResponse({ hum: "0.2", result: { hello: "world" } });
    },
  });
  const result = await client.call("fetch_url", { url: "https://x/" });
  assert.deepEqual(result, { hello: "world" });
  assert.equal(seen[0].url, "http://peer.test:8909/hum");
  assert.equal(seen[0].init.method, "POST");
  const env = JSON.parse(seen[0].init.body);
  assert.equal(env.hum, "0.2");
  assert.equal(env.from, "node-test");
  assert.equal(env.tool, "fetch_url");
  assert.deepEqual(env.args, { url: "https://x/" });
  assert.equal(env.register, ".kun");
  assert.equal(env.base, 9);
  assert.equal(typeof env.ts, "number");
  assert.equal(typeof env.nonce, "string");
  assert.ok(env.nonce.length >= 16);
}

// --- call: error reply throws HumError with code/hint ---
{
  const client = new HumClient("http://peer.test:8909", {
    fetch: async () => jsonResponse(
      { error: "no such tool", code: "unknown_tool", hint: "list tools" },
      false, 400),
  });
  await assert.rejects(client.call("nope", {}), (err) => {
    assert.ok(err instanceof HumError);
    assert.equal(err.code, "unknown_tool");
    assert.equal(err.hint, "list tools");
    assert.equal(err.message, "no such tool");
    return true;
  });
}

// --- stream: chunk boundaries, blank lines, multibyte, end event ---
{
  const seen = [];
  const client = new HumClient("http://peer.test:8909", {
    fetch: async (url, init) => {
      seen.push({ url, init });
      return ndjsonResponse([
        JSON.stringify({ event: "item", result: 1 }),
        "",
        JSON.stringify({ event: "item", result: "café ☕" }),
        JSON.stringify({ event: "item", result: { n: 3 } }),
        JSON.stringify({ event: "end" }),
      ]);
    },
  });
  const items = [];
  for await (const item of client.stream("subscribe_feed",
                                          { topic: "ante" })) {
    items.push(item);
  }
  assert.deepEqual(items, [1, "café ☕", { n: 3 }]);
  assert.equal(seen[0].url, "http://peer.test:8909/hum/stream");
  assert.equal(JSON.parse(seen[0].init.body).tool, "subscribe_feed");
}

// --- stream: error event throws after yielding earlier items ---
{
  const client = new HumClient("http://peer.test:8909", {
    fetch: async () => ndjsonResponse([
      JSON.stringify({ event: "item", result: "first" }),
      JSON.stringify({ event: "error", error: "feed died",
                       code: "channel_closed", hint: "resubscribe" }),
    ], 1024),
  });
  const items = [];
  await assert.rejects(async () => {
    for await (const item of client.stream("subscribe_feed", {})) {
      items.push(item);
    }
  }, (err) => {
    assert.ok(err instanceof HumError);
    assert.equal(err.code, "channel_closed");
    assert.equal(err.hint, "resubscribe");
    return true;
  });
  assert.deepEqual(items, ["first"]);
}

// --- stream: breaking out cancels the response body ---
{
  let cancelled = false;
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(
        enc.encode(JSON.stringify({ event: "item", result: 1 }) + "\n"));
    },
    cancel() { cancelled = true; },
  });
  const client = new HumClient("http://peer.test:8909", {
    fetch: async () => ({ ok: true, status: 200, body,
                          json: async () => ({}), text: async () => "" }),
  });
  for await (const item of client.stream("subscribe_feed", {})) {
    assert.equal(item, 1);
    break;
  }
  assert.equal(cancelled, true);
}

// --- generated client: typed methods route + declare registers ---
{
  const { SampleClient } = await import(process.argv[2]);
  const seen = [];
  const client = new SampleClient("http://peer.test:8909", {
    name: "generated-test",
    fetch: async (url, init) => {
      const env = JSON.parse(init.body);
      seen.push({ url, env });
      if (url.endsWith("/hum/stream")) {
        return ndjsonResponse([
          JSON.stringify({ event: "item", result: { topic: "ante" } }),
          JSON.stringify({ event: "end" }),
        ], 1024);
      }
      if (env.tool === "fetch_url") {
        return jsonResponse({ hum: "0.2", result: "PAGE" });
      }
      if (env.tool === "write_note") {
        return jsonResponse({ hum: "0.2", result: true });
      }
      return jsonResponse({ error: "?", code: "unknown_tool" },
                          false, 400);
    },
  });
  assert.equal(await client.fetchUrl(
    { url: "https://example.com/", timeout: 10 }), "PAGE");
  assert.equal(await client.writeNote(
    { title: "t", body: "b" }), true);
  const items = [];
  for await (const item of client.subscribeFeed({ topic: "ante" })) {
    items.push(item);
  }
  assert.deepEqual(items, [{ topic: "ante" }]);
  assert.deepEqual(seen.map((s) => [s.env.tool, s.env.register]), [
    ["fetch_url", ".kun"],
    ["write_note", ".san"],
    ["subscribe_feed", ".chan"],
  ]);
}

console.log("NODE_OK");
"""


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestNodeRuntime(unittest.TestCase):
    def test_runtime_and_generated_client_under_node(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Generated client identical to the example except the
            # runtime specifier points at the real file: Node's type
            # stripping needs an explicit .ts path, bundlers/tsc
            # resolve the extensionless specifier in client.ts.
            tools = parse_manifest(
                (EXAMPLES / "sample.hum").read_text(encoding="utf-8"))
            client_source = generate_typescript(
                tools, client_name="SampleClient",
                import_path=RUNTIME.as_uri())
            client_path = tmp_path / "client.ts"
            client_path.write_text(client_source, encoding="utf-8")
            script = NODE_SCRIPT.replace(
                "__HUM_TS_URL__", json.dumps(RUNTIME.as_uri()))
            script_path = tmp_path / "exercise.mjs"
            script_path.write_text(script, encoding="utf-8")
            proc = subprocess.run(
                ["node", "--experimental-strip-types", str(script_path),
                 client_path.as_uri()],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(
                proc.returncode, 0,
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertIn("NODE_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
