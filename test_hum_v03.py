import asyncio
import unittest

import hum
from hum import (Hum, Machine, ApprovalRequired, ValidationError,
                 parse_manifest, render_manifest, serve_machine,
                 call_remote, RemoteClient, estimate_tokens,
                 token_report, to_openai_tool, to_anthropic_tool,
                 to_mcp_tool, to_json_schema, from_openai_tool,
                 from_anthropic_tool, from_mcp_tool, from_json_schema)

MANIFEST = """
.kun fetch_url(url: string, timeout: number) -> string { fetch a page }
.san write_file(path: string, content: string) -> boolean { write file }
.chan subscribe_feed(topic: string) -> object { subscribe }
"""


def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal."""
    return [channel] * limit


class TestAdapters(unittest.TestCase):
    def setUp(self):
        self.tools = parse_manifest(MANIFEST)

    def test_openai_shape_and_roundtrip(self):
        spec = to_openai_tool(self.tools[0])
        self.assertEqual(spec["type"], "function")
        self.assertEqual(spec["function"]["name"], "fetch_url")
        self.assertEqual(
            spec["function"]["parameters"]["required"],
            ["url", "timeout"])
        back = from_openai_tool(spec)
        self.assertEqual(back.name, "fetch_url")
        self.assertEqual([p.name for p in back.params],
                         ["url", "timeout"])
        self.assertEqual(back.params[1].type, "number")

    def test_anthropic_and_mcp_roundtrip(self):
        for to_fn, from_fn, key in (
                (to_anthropic_tool, from_anthropic_tool, "input_schema"),
                (to_mcp_tool, from_mcp_tool, "inputSchema")):
            spec = to_fn(self.tools[1])
            self.assertIn(key, spec)
            back = from_fn(spec)
            self.assertEqual(back.name, "write_file")
            self.assertEqual(back.effect, "write")  # verb inference
            self.assertEqual(back.register, ".san")

    def test_json_schema_import_optional_and_default(self):
        tool = from_json_schema("search_web", {
            "type": "object",
            "properties": {"query": {"type": "string"},
                           "limit": {"type": "integer", "default": 10}},
            "required": ["query"]})
        self.assertTrue(tool.params[0].required)
        self.assertFalse(tool.params[1].required)
        self.assertEqual(tool.params[1].default, 10)
        schema = to_json_schema(tool)
        self.assertEqual(schema["required"], ["query"])

    def test_python_tool_exports(self):
        tool = hum.from_python(fetch_signal)
        spec = to_openai_tool(tool)
        self.assertEqual(
            spec["function"]["parameters"]["properties"]["limit"]
            ["default"], 3)


class TestTokens(unittest.TestCase):
    def test_estimate_and_report(self):
        self.assertGreater(estimate_tokens('{"a": "b", "c": [1,2]}'), 5)
        report = token_report(parse_manifest(MANIFEST))
        self.assertLess(report["hum_manifest"]["est_tokens"],
                        report["openai"]["est_tokens"])
        self.assertLess(report["hum_vs_openai_ratio"], 0.5)


class TestHints(unittest.TestCase):
    def setUp(self):
        self.h = Hum(approver=lambda t, a: True)
        self.h.register(fetch_signal)

    def test_missing_arg_hint(self):
        with self.assertRaises(ValidationError) as cm:
            self.h.call("fetch_signal", {})
        self.assertIn("channel", cm.exception.hint)
        self.assertEqual(cm.exception.to_dict()["code"], "missing_arg")
        self.assertIn("hint", cm.exception.to_dict())

    def test_wrong_type_hint(self):
        with self.assertRaises(ValidationError) as cm:
            self.h.call("fetch_signal",
                        {"channel": "x", "limit": "lots"})
        self.assertIn("integer", cm.exception.hint)

    def test_unknown_tool_suggests_closest(self):
        with self.assertRaises(ValidationError) as cm:
            self.h.call("fetch_signl", {})
        self.assertIn("fetch_signal", cm.exception.hint)

    def test_unknown_arg_suggests_closest(self):
        with self.assertRaises(ValidationError) as cm:
            self.h.call("fetch_signal", {"chanel": "x"})
        self.assertIn("channel", cm.exception.hint)

    def test_machine_unknown_tool_hint_on_wire(self):
        m = Machine("m")
        m.register_tool(fetch_signal)
        reply = m.receive({"hum": "0.2", "from": "peer",
                           "tool": "fetch_signl", "args": {},
                           "register": ".kun", "base": 9})
        self.assertEqual(reply["code"], "unknown_tool")
        self.assertIn("fetch_signal", reply["hint"])


class TestNegotiate(unittest.TestCase):
    def test_negotiate_manifest_and_machine(self):
        a = Machine("a")
        a.register_tool(fetch_signal)
        result = a.negotiate(MANIFEST)
        self.assertEqual(result["shared_tools"], [])
        self.assertIn("fetch_url", result["missing_here"])
        self.assertIn("fetch_signal", result["missing_there"])
        b = Machine("b")
        b.register_tool(fetch_signal)
        result = a.negotiate(b)
        self.assertEqual(result["shared_tools"], ["fetch_signal"])
        self.assertTrue(result["compatible"])
        self.assertEqual(result["base"], 9)


class TestBatchAsyncCache(unittest.TestCase):
    def test_call_many_partial_failure(self):
        h = Hum()
        h.register(fetch_signal)
        out = h.call_many([
            {"tool": "fetch_signal", "args": {"channel": "x"}},
            {"tool": "nope", "args": {}},
            ("fetch_signal", {"channel": "y", "limit": 1})])
        self.assertEqual([o["ok"] for o in out], [True, False, True])
        self.assertEqual(out[1]["code"], "unknown_tool")
        self.assertIn("hint", out[1])

    def test_acall_and_timeout(self):
        h = Hum()

        async def fetch_slow(n: int):
            await asyncio.sleep(0.2)
            return n

        h.register_async(fetch_slow)
        self.assertEqual(
            asyncio.run(h.acall("fetch_slow", {"n": 7})), 7)
        with self.assertRaises(hum.HumTimeoutError):
            asyncio.run(h.acall("fetch_slow", {"n": 7}, timeout=0.01))

    def test_acall_many_concurrent(self):
        h = Hum()

        async def fetch_n(n: int):
            await asyncio.sleep(0.02)
            return n * 2

        h.register_async(fetch_n)
        out = asyncio.run(h.acall_many(
            [{"tool": "fetch_n", "args": {"n": i}} for i in range(5)]))
        self.assertEqual([o["result"] for o in out], [0, 2, 4, 6, 8])

    def test_async_tool_via_sync_call_refused_with_hint(self):
        h = Hum()

        async def fetch_a():
            return 1

        wrapped = h.register_async(fetch_a)
        with self.assertRaises(hum.HumError) as cm:
            wrapped()
        self.assertIn("acall", cm.exception.hint)

    def test_cache_read_only_opt_in(self):
        calls = [0]
        h = Hum(cache_ttl=60)

        @h.register
        def get_count(x: int):
            calls[0] += 1
            return x

        for _ in range(5):
            self.assertEqual(get_count(x=1), 1)
        self.assertEqual(calls[0], 1)
        self.assertEqual(h.cache_stats["hits"], 4)
        get_count(x=2)
        self.assertEqual(calls[0], 2)
        h.clear_cache()
        get_count(x=1)
        self.assertEqual(calls[0], 3)

    def test_history_bounded(self):
        h = Hum(history_limit=10)
        h.register(fetch_signal)
        for _ in range(30):
            h.call("fetch_signal", {"channel": "x"})
        self.assertLessEqual(len(h.history), 10)


class TestRemoteReuse(unittest.TestCase):
    def test_remote_client_keepalive_and_batch(self):
        srv_machine = Machine("srv")
        srv_machine.register_tool(fetch_signal)
        server, port = serve_machine(srv_machine)
        try:
            client = RemoteClient(Machine("cli"),
                                  f"http://127.0.0.1:{port}")
            reply = client.call("fetch_signal", {"channel": "a"})
            self.assertEqual(reply["result"], ["a"] * 3)
            out = client.call_many([
                {"tool": "fetch_signal",
                 "args": {"channel": "b", "limit": 1}},
                {"tool": "fetch_signal",
                 "args": {"channel": "c", "limit": 2}}])
            self.assertTrue(all(o["ok"] for o in out))
            client.close()
            # pooled call_remote still works
            reply = call_remote(Machine("cli2"),
                                f"http://127.0.0.1:{port}",
                                "fetch_signal", {"channel": "d"})
            self.assertEqual(reply["result"], ["d"] * 3)
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
