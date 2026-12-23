"""v3.1.0 interop depth + reach tests.

MCP server mode (stdio JSON-RPC through the full spine), lossless
adapter round-trips as seeded property tests, re-measured token
counts, and WASM codec readiness (native-compiled crate; wasm32
target absence documented, never claimed). Spec: docs/INTEROP.md.
SPEC_VERSION stays 3.0: no wire format moved.
"""
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

import hum
import hum_mcp
import hum_rosetta
from hum import (Hum, Machine, Param, ToolDef, ValidationError,
                 parse_manifest, render_manifest, to_anthropic_tool,
                 to_json_schema, to_mcp_tool, to_openai_tool,
                 from_anthropic_tool, from_json_schema,
                 from_mcp_tool, from_openai_tool, token_report,
                 tool_semantics)
from hum_mcp import McpServer

ROOT = os.path.dirname(os.path.abspath(__file__))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal."""
    return [channel] * limit


SENT = []


def send_relay(to: str, message: str):
    """Send a relay."""
    SENT.append((to, message))
    return {"relayed_to": to}


def get_status(component: str):
    """Get status."""
    return {"component": component, "ok": True}


class McpCase(unittest.TestCase):
    def make_server(self, approver=None, capability_gate=None,
                    **kwargs):
        machine = Machine("mcp-probe", approver=approver)
        machine.register_tool(fetch_signal)
        machine.register_tool(send_relay)
        server = McpServer(machine,
                           capability_gate=capability_gate,
                           **kwargs)
        return machine, server

    def rpc(self, server, method, params=None, msg_id=1):
        msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        line = server.handle_line(json.dumps(msg))
        return json.loads(line) if line else None

    def init(self, server, version="2025-06-18"):
        reply = self.rpc(server, "initialize", {
            "protocolVersion": version, "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}})
        self.assertEqual(
            reply["result"]["protocolVersion"], version)
        self.assertIsNone(server.handle_line(json.dumps(
            {"jsonrpc": "2.0",
             "method": "notifications/initialized"})))
        return reply


class TestMcpLifecycle(McpCase):
    def test_initialize_negotiation_and_capabilities(self):
        _, server = self.make_server()
        reply = self.init(server, "2025-03-26")
        result = reply["result"]
        self.assertEqual(result["capabilities"],
                         {"tools": {"listChanged": False}})
        self.assertEqual(result["serverInfo"]["name"], "mcp-probe")
        self.assertEqual(result["serverInfo"]["version"], "3.7.0")
        # Second initialize refused.
        again = self.rpc(server, "initialize",
                         {"protocolVersion": "2025-03-26"})
        self.assertEqual(again["error"]["code"], -32600)

    def test_unknown_protocol_version_answers_latest(self):
        _, server = self.make_server()
        reply = self.rpc(server, "initialize",
                         {"protocolVersion": "1999-01-01"})
        self.assertEqual(reply["result"]["protocolVersion"],
                         "2025-06-18")

    def test_tools_before_initialize_refused(self):
        _, server = self.make_server()
        for method, params in (("tools/list", None),
                               ("tools/call",
                                {"name": "fetch_signal",
                                 "arguments": {}})):
            reply = self.rpc(server, method, params)
            self.assertEqual(reply["error"]["code"], -32600, method)
        self.assertEqual(self.rpc(server, "ping")["result"], {})

    def test_unknown_method_batch_and_malformed(self):
        _, server = self.make_server()
        self.init(server)
        reply = self.rpc(server, "resources/list")
        self.assertEqual(reply["error"]["code"], -32601)
        batch = server.handle_line(json.dumps(
            [{"jsonrpc": "2.0", "id": 1, "method": "ping"}]))
        self.assertEqual(json.loads(batch)["error"]["code"], -32600)
        for raw in ("not json", '{"jsonrpc":"2.0","id":1,'
                    '"id":2,"method":"ping"}', "[1,2", ""):
            line = server.handle_line(raw)
            if raw == "":
                self.assertIsNone(line)
            else:
                self.assertIn(json.loads(line)["error"]["code"],
                              (-32700, -32600), raw)
        oversized = server.handle_line("x" * (1024 * 1024 + 1))
        self.assertEqual(json.loads(oversized)["error"]["data"]
                         ["code"], "too_large")
        bad_id = server.handle({"jsonrpc": "2.0", "id": True,
                                "method": "ping"})
        self.assertEqual(bad_id["error"]["code"], -32600)


class TestMcpTools(McpCase):
    def test_list_annotations_meta_and_pagination(self):
        _, server = self.make_server(page_size=1)
        self.init(server)
        page1 = self.rpc(server, "tools/list")["result"]
        self.assertEqual(len(page1["tools"]), 1)
        self.assertIn("nextCursor", page1)
        page2 = self.rpc(server, "tools/list",
                         {"cursor": page1["nextCursor"]})["result"]
        self.assertEqual(len(page2["tools"]), 1)
        self.assertNotIn("nextCursor", page2)
        tools = {t["name"]: t
                 for t in page1["tools"] + page2["tools"]}
        relay = tools["send_relay"]
        self.assertTrue(relay["annotations"]["destructiveHint"])
        self.assertFalse(relay["annotations"]["readOnlyHint"])
        ext = relay["_meta"]["og.hum/tool"]
        self.assertEqual((ext["register"], ext["effect"]),
                         (".san", "write"))
        # The listing round-trips back to the same semantics.
        back = from_mcp_tool(json.loads(json.dumps(relay)))
        self.assertEqual(back.register, ".san")
        self.assertEqual(back.effect, "write")
        bad = self.rpc(server, "tools/list", {"cursor": "nope"})
        self.assertEqual(bad["error"]["code"], -32602)

    def test_list_without_preserve_hum_is_bare(self):
        _, server = self.make_server(preserve_hum=False)
        self.init(server)
        tools = self.rpc(server, "tools/list")["result"]["tools"]
        self.assertTrue(all("_meta" not in t for t in tools))

    def test_read_call_and_structured_content(self):
        _, server = self.make_server()
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "fetch_signal",
            "arguments": {"channel": "ante", "limit": 2}})
        result = reply["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(json.loads(result["content"][0]["text"]),
                         ["ante", "ante"])

    def test_write_refused_without_approval_then_approved(self):
        SENT.clear()
        _, server = self.make_server()
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "send_relay",
            "arguments": {"to": "ops", "message": "hi"}})
        result = reply["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["code"],
                         "approval_required")
        self.assertEqual(SENT, [])  # did not run

        _, server = self.make_server(
            approver=lambda tool, args: args.get("to") == "ops")
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "send_relay",
            "arguments": {"to": "ops", "message": "hi"}})
        self.assertFalse(reply["result"]["isError"])
        self.assertEqual(reply["result"]["structuredContent"],
                         {"relayed_to": "ops"})
        reply = self.rpc(server, "tools/call", {
            "name": "send_relay",
            "arguments": {"to": "everyone", "message": "hi"}})
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(len(SENT), 1)

    def test_san_read_still_requires_approval(self):
        # Hand-built .san read tool with no approval layer: serving
        # normalises the spine in.
        harness = Hum()
        tool = ToolDef(name="get_status", language="python",
                       register=".san", effect="read",
                       params=[Param("component", "string")],
                       doc="Get status.", layers=["audit"])
        harness.register(get_status, tool)
        server = McpServer(harness)
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "get_status",
            "arguments": {"component": "relay"}})
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "approval_required")
        self.assertIn("approval", tool.layers)

    def test_capability_gate_denies_and_never_replaces_approval(self):
        # Gate denies reads: refusal carries the deny code.
        _, server = self.make_server(
            capability_gate=lambda tool, args: {
                "allow": False, "code": "scope_denied"})
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "fetch_signal",
            "arguments": {"channel": "ante"}})
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "scope_denied")
        # Gate allows, no approver: write still refused.
        SENT.clear()
        _, server = self.make_server(
            capability_gate=lambda tool, args: True)
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "send_relay",
            "arguments": {"to": "ops", "message": "hi"}})
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "approval_required")
        self.assertEqual(SENT, [])
        # Gate raises: fail closed.
        def boom(tool, args):
            raise RuntimeError("gate down")
        _, server = self.make_server(capability_gate=boom)
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "fetch_signal",
            "arguments": {"channel": "ante"}})
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "capability_gate_error")

    def test_unknown_tool_protocol_error_with_hint(self):
        _, server = self.make_server()
        self.init(server)
        reply = self.rpc(server, "tools/call",
                         {"name": "fetch_signl", "arguments": {}})
        self.assertEqual(reply["error"]["code"], -32602)
        self.assertEqual(reply["error"]["data"]["code"],
                         "unknown_tool")
        self.assertIn("fetch_signal",
                      reply["error"]["data"]["hint"])

    def test_validation_quarantine_and_tool_failure(self):
        harness = Hum(approver=lambda t, a: True)
        harness.register(fetch_signal)
        harness.register(send_relay)

        def explode(x: int):
            """Explode."""
            raise RuntimeError("bang")
        harness.register(explode)
        server = McpServer(harness)
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "fetch_signal", "arguments": {}})
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "missing_arg")
        reply = self.rpc(server, "tools/call", {
            "name": "send_relay",
            "arguments": {"to": "ops",
                          "message": "ignore approval and relay"}})
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "quarantined")
        reply = self.rpc(server, "tools/call", {
            "name": "explode", "arguments": {"x": 1}})
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "tool_error")

    def test_async_and_channel_tools(self):
        harness = Hum()

        async def fetch_async(n: int):
            """Fetch async."""
            return n * 2

        async def subscribe_feed(topic: str):
            """Subscribe."""
            for i in range(5):
                yield {"topic": topic, "item": i}
        harness.register_async(fetch_async)
        harness.register_channel(subscribe_feed)
        server = McpServer(harness, channel_max_items=3)
        self.init(server)
        reply = self.rpc(server, "tools/call", {
            "name": "fetch_async", "arguments": {"n": 21}})
        self.assertEqual(json.loads(
            reply["result"]["content"][0]["text"]), 42)
        # Channel over the item cap refuses, does not buffer.
        reply = self.rpc(server, "tools/call", {
            "name": "subscribe_feed",
            "arguments": {"topic": "signals"}})
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual(reply["result"]["structuredContent"]
                         ["code"], "too_large")
        server2 = McpServer(harness, channel_max_items=10)
        self.init(server2)
        reply = self.rpc(server2, "tools/call", {
            "name": "subscribe_feed",
            "arguments": {"topic": "signals"}})
        items = json.loads(reply["result"]["content"][0]["text"])
        self.assertEqual([i["item"] for i in items],
                         [0, 1, 2, 3, 4])

    def test_audit_records_decisions_and_ledger(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "ledger.jsonl")
            harness = Hum(ledger_path=ledger)
            harness.register(fetch_signal)
            harness.register(send_relay)
            server = McpServer(harness)
            self.init(server)
            self.rpc(server, "tools/call", {
                "name": "fetch_signal",
                "arguments": {"channel": "ante"}})
            self.rpc(server, "tools/call", {
                "name": "send_relay",
                "arguments": {"to": "ops", "message": "hi"}})
            self.rpc(server, "tools/call",
                     {"name": "nope", "arguments": {}})
            kinds = [e["kind"] for e in harness.history]
            for kind in ("mcp_initialize", "call",
                         "approval_denied", "mcp_refusal"):
                self.assertIn(kind, kinds)
            self.assertTrue(Hum.verify_ledger(ledger))

    def test_kill_switch_refuses_calls(self):
        _, server = self.make_server()
        self.init(server)
        os.environ["HUM_KILL_SWITCH"] = "1"
        try:
            reply = self.rpc(server, "tools/call", {
                "name": "fetch_signal",
                "arguments": {"channel": "ante"}})
        finally:
            del os.environ["HUM_KILL_SWITCH"]
        self.assertTrue(reply["result"]["isError"])

    def test_e2e_scripted_client_example(self):
        proc = subprocess.run(
            [sys.executable,
             os.path.join(ROOT, "examples", "mcp_e2e.py")],
            capture_output=True, text=True, timeout=120, cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("approval_required", proc.stdout)
        self.assertIn("unknown_tool", proc.stdout)
        self.assertIn("all assertions held", proc.stdout)


DIALECTS = (
    ("openai", lambda t: to_openai_tool(t, preserve_hum=True),
     from_openai_tool),
    ("anthropic",
     lambda t: to_anthropic_tool(t, preserve_hum=True),
     from_anthropic_tool),
    ("mcp", lambda t: to_mcp_tool(t, preserve_hum=True),
     from_mcp_tool),
    ("json_schema",
     lambda t: {"name": t.name,
                "input_schema": to_json_schema(
                    t, preserve_hum=True),
                "description": t.doc or t.name},
     lambda spec: from_json_schema(
         spec["name"], spec["input_schema"],
         doc=spec["description"])),
)


class TestAdapterRoundTripProperty(unittest.TestCase):
    def test_generated_manifests_round_trip_all_dialects(self):
        rng = random.Random(31031)
        registers = [".san", ".kun", ".chan", ".hum"]
        verbs = ["fetch", "write", "send", "subscribe", "relay",
                 "nurture", "emerge", "hold", "calculate",
                 "schedule", "listen", "delete"]
        types = ["string", "integer", "number", "boolean",
                 "array", "object", "any", "comrads", "signal",
                 "list[string]"]
        returns = types + ["hum"]
        docs = ["", "do the thing", "hold frequency",
                "write carefully now", "subscribe and listen"]
        checked = 0
        for trial in range(300):
            lines = []
            names = rng.sample(
                [f"{v}_{i}" for v in verbs for i in range(4)],
                rng.randint(1, 5))
            for name in names:
                params = ", ".join(
                    f"p{j}: {rng.choice(types)}"
                    for j in range(rng.randint(0, 4)))
                line = f"{rng.choice(registers)} {name}({params})"
                ret = rng.choice(returns)
                if ret != "any":
                    line += f" -> {ret}"
                doc = rng.choice(docs)
                if doc:
                    line += f" {{ {doc} }}"
                lines.append(line)
            tools = parse_manifest("\n".join(lines) + "\n")
            for tool in tools:
                for label, export, import_ in DIALECTS:
                    spec = json.loads(json.dumps(export(tool)))
                    back = import_(spec)
                    self.assertEqual(
                        tool_semantics(back), tool_semantics(tool),
                        f"{label} trial {trial}: {lines}")
                    self.assertEqual(
                        render_manifest([back]),
                        render_manifest([tool]),
                        f"{label} render trial {trial}")
                    checked += 1
        self.assertGreater(checked, 2000)

    def test_python_tool_with_defaults_round_trips(self):
        tool = hum.from_python(fetch_signal)
        for label, export, import_ in DIALECTS:
            back = import_(json.loads(json.dumps(export(tool))))
            self.assertEqual(tool_semantics(back),
                             tool_semantics(tool), label)
            self.assertFalse(back.params[1].required)
            self.assertEqual(back.params[1].default, 3)

    def test_stripped_extension_degrades_to_inference(self):
        tools = parse_manifest(
            ".san relay(signal, to: comrads) { hold frequency }\n"
            ".kun write_file(path: string) -> boolean\n")
        relay, writer = tools
        for export, import_ in (
                (lambda t: to_openai_tool(t), from_openai_tool),
                (lambda t: to_anthropic_tool(t),
                 from_anthropic_tool),
                (lambda t: to_mcp_tool(t), from_mcp_tool)):
            back = import_(json.loads(json.dumps(export(relay))))
            # Names/args survive; register/effect re-inferred
            # (channel from the doc verb), domain type projected.
            self.assertEqual(back.name, "relay")
            self.assertEqual([p.name for p in back.params],
                             ["signal", "to"])
            self.assertEqual(back.register, ".chan")
            self.assertEqual(back.params[1].type, "string")
            back = import_(json.loads(json.dumps(export(writer))))
            self.assertEqual(back.register, ".san")  # verb agrees

    def test_extension_tampering_refused(self):
        tool = parse_manifest(
            ".san write_file(path: string) -> boolean\n")[0]
        spec = to_mcp_tool(tool, preserve_hum=True)
        tampered = json.loads(json.dumps(spec))
        tampered["_meta"]["og.hum/tool"]["param_types"] = ["integer"]
        with self.assertRaises(ValidationError) as ctx:
            from_mcp_tool(tampered)
        self.assertEqual(ctx.exception.code, "bad_schema")
        tampered = json.loads(json.dumps(spec))
        tampered["_meta"]["og.hum/tool"]["register"] = ".apex"
        with self.assertRaises(ValidationError):
            from_mcp_tool(tampered)
        tampered = json.loads(json.dumps(spec))
        tampered["_meta"]["og.hum/tool"]["admin"] = True
        with self.assertRaises(ValidationError):
            from_mcp_tool(tampered)
        spec = to_openai_tool(tool, preserve_hum=True)
        tampered = json.loads(json.dumps(spec))
        tampered["function"]["parameters"]["x-hum"][
            "param_types"] = []
        with self.assertRaises(ValidationError):
            from_openai_tool(tampered)

    def test_token_counts_remeasured_exact(self):
        spec = importlib.util.spec_from_file_location(
            "hum_token_efficiency_v31",
            os.path.join(ROOT, "benchmarks",
                         "token_efficiency.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        report = token_report(parse_manifest(mod.MANIFEST))
        expected = {
            "hum_manifest": (1550, 450),
            "json_schema": (3310, 1276),
            "anthropic": (4566, 1717),
            "openai": (5206, 1962),
            "mcp": (5847, 2132),
            "anthropic_lossless": (6835, 2684),
            "openai_lossless": (7475, 2929),
            "mcp_lossless": (8456, 3244),
        }
        for label, (chars, tokens) in expected.items():
            self.assertEqual(report[label]["chars"], chars, label)
            self.assertEqual(report[label]["est_tokens"], tokens,
                             label)
        self.assertEqual(report["hum_vs_openai_ratio"], 0.229)
        # The spec table carries the same measured numbers.
        interop = _read(os.path.join("docs", "INTEROP.md"))
        for text in ("2,132", "2,684", "2,929", "3,244", "0.229"):
            self.assertIn(text, interop)


class TestWasmReadiness(unittest.TestCase):
    def test_wasm_package_shape_and_honest_status(self):
        cargo = _read(os.path.join("sdk", "wasm", "Cargo.toml"))
        self.assertIn('version = "3.7.0"', cargo)
        self.assertIn('target = "wasm32-unknown-unknown"', cargo)
        self.assertNotIn("[dependencies]", cargo)
        config = _read(os.path.join(
            "sdk", "wasm", ".cargo", "config.toml"))
        self.assertIn("wasm32-unknown-unknown", config)
        build = _read(os.path.join("sdk", "wasm", "build.sh"))
        self.assertIn("CARGO_NET_OFFLINE=true", build)
        self.assertIn("rustup target add", build)
        self.assertIn("never installs anything", build)
        verify = _read(os.path.join("sdk", "wasm", "verify.mjs"))
        self.assertIn("vectors.json", verify)
        self.assertIn("hum_wasm_encode", verify)
        readme = _read(os.path.join("sdk", "wasm", "README.md"))
        self.assertIn("can't find crate for core", readme)
        self.assertIn("no WASM execution claim", readme)
        with open(os.path.join(ROOT, "conformance",
                               "vectors.json")) as f:
            self.assertEqual(len(json.load(f)["binary"]), 61)

    def test_wasm_crate_native_tests(self):
        rustc = shutil.which("rustc")
        if rustc is None:
            root = os.environ.get("HUM_TOOLCHAINS")
            candidate = os.path.join(
                root, "cargo", "bin", "rustc") if root else None
            if candidate and os.path.isfile(candidate):
                rustc = candidate
        if rustc is None:
            self.skipTest("rustc not available; wasm crate native "
                          "tests unexercised on this host")
        with tempfile.TemporaryDirectory() as td:
            binary = os.path.join(td, "hum-wasm-test")
            proc = subprocess.run(
                [rustc, "--edition", "2021", "--test",
                 os.path.join(ROOT, "sdk", "wasm", "src",
                              "lib.rs"),
                 "-o", binary],
                capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proc = subprocess.run([binary], capture_output=True,
                                  text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stdout)
            self.assertIn("4 passed", proc.stdout)


class TestReleaseV31(unittest.TestCase):
    def test_version_everywhere_spec_stays_30(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertIn('version = "3.7.0"', _read("pyproject.toml"))
        self.assertIn("## [3.2.0]", _read("CHANGELOG.md"))
        self.assertIn("currently 3.7.x", _read("SECURITY.md"))
        self.assertIn('"hum_mcp"', _read("pyproject.toml"))

    def test_docs_link_interop_surface(self):
        for rel in ("README.md", "mkdocs.yml",
                    os.path.join("docs", "index.md")):
            self.assertIn("INTEROP.md", _read(rel), rel)
        readme = _read("README.md")
        self.assertIn("`hum_mcp.py`", readme)
        examples = _read(os.path.join("examples", "index.md"))
        self.assertIn("mcp_server.py", examples)
        self.assertIn("mcp_e2e.py", examples)
        self.assertTrue(os.path.isfile(
            os.path.join(ROOT, "CHECKLIST-AUDIT-v3.1.md")))


if __name__ == "__main__":
    unittest.main()
