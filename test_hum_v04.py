"""v0.4 tests: .chan streaming transport (local + real HTTP)."""
import asyncio
import unittest

from hum import (ApprovalRequired, Hum, HumError, HumTimeoutError,
                 Machine, serve_machine, stream_remote)


def run(coro):
    return asyncio.run(coro)


class TestChannelLocal(unittest.TestCase):
    def test_async_generator_channel(self):
        m = Machine("a")

        @m.register_tool
        async def listen_ticks(n: int = 3):
            """Stream ticks."""
            for i in range(n):
                yield i

        tool = m.hum.tools["listen_ticks"]
        self.assertEqual((tool.register, tool.effect), (".chan", "channel"))
        self.assertTrue(m.hum.is_channel("listen_ticks"))
        self.assertEqual(run(_collect(m.astream("listen_ticks", {"n": 3}))),
                         [0, 1, 2])

    def test_sync_generator_and_plain_value(self):
        h = Hum()

        @h.register_channel
        def stream_words():
            yield "a"
            yield "b"

        self.assertEqual(run(_collect(h.astream("stream_words"))),
                         ["a", "b"])

    def test_validation_and_unknown_tool(self):
        m = Machine("a")

        @m.register_channel
        async def listen_x(n: int):
            yield n

        with self.assertRaises(HumError) as ctx:
            run(_collect(m.astream("listen_x", {"n": "notanint!"})))
        self.assertTrue(ctx.exception.code)
        with self.assertRaises(HumError) as ctx:
            run(_collect(m.astream("listen_y", {})))
        self.assertEqual(ctx.exception.code, "unknown_tool")
        self.assertIn("listen_x", ctx.exception.hint)

    def test_write_channel_fail_closed_then_approved(self):
        # A write-effect channel keeps .san + approval spine.
        m = Machine("a")  # no approver: fail closed

        @m.register_channel
        async def save_stream(n: int = 2):
            for i in range(n):
                yield i

        self.assertEqual(m.hum.tools["save_stream"].register, ".san")
        with self.assertRaises(ApprovalRequired):
            run(_collect(m.astream("save_stream", {})))

        m2 = Machine("b", approver=lambda tool, args: True)

        @m2.register_channel
        async def save_stream2(n: int = 2):
            for i in range(n):
                yield i

        self.assertEqual(run(_collect(m2.astream("save_stream2", {}))),
                         [0, 1])

    def test_backpressure_bounded_queue(self):
        produced = []

        async def scenario():
            h = Hum()

            @h.register_channel
            async def stream_fast():
                for i in range(100):
                    produced.append(i)
                    yield i

            seen = []
            agen = h.astream("stream_fast", queue_size=2)
            async for item in agen:
                seen.append(item)
                await asyncio.sleep(0.005)
                # Producer may run ahead only by queue + in-flight item.
                self.assertLessEqual(len(produced) - len(seen), 4)
                if len(seen) >= 10:
                    break
            await agen.aclose()
            return seen

        self.assertEqual(run(scenario()), list(range(10)))
        self.assertLess(len(produced), 20)

    def test_early_break_cancels_producer(self):
        state = {"closed": False, "produced": 0}

        async def scenario():
            h = Hum()

            @h.register_channel
            async def stream_forever():
                try:
                    while True:
                        state["produced"] += 1
                        yield state["produced"]
                        await asyncio.sleep(0.001)
                finally:
                    state["closed"] = True

            agen = h.astream("stream_forever", queue_size=2)
            first = [await agen.__anext__() for _ in range(3)]
            await agen.aclose()
            await asyncio.sleep(0.05)
            return first

        self.assertEqual(run(scenario()), [1, 2, 3])
        self.assertTrue(state["closed"])

    def test_idle_timeout(self):
        async def scenario():
            h = Hum()

            @h.register_channel
            async def listen_slow():
                yield 1
                await asyncio.sleep(5)
                yield 2

            out = []
            with self.assertRaises(HumTimeoutError):
                async for item in h.astream("listen_slow", timeout=0.1):
                    out.append(item)
            return out

        self.assertEqual(run(scenario()), [1])

    def test_producer_error_surfaces_in_order(self):
        async def scenario():
            h = Hum()

            @h.register_channel
            async def stream_boom():
                yield 1
                raise ValueError("boom")

            out = []
            with self.assertRaises(ValueError):
                async for item in h.astream("stream_boom"):
                    out.append(item)
            return out

        self.assertEqual(run(scenario()), [1])


class TestChannelHTTP(unittest.TestCase):
    def setUp(self):
        self.a = Machine("machine-a")

        @self.a.register_tool
        async def listen_ticks(n: int = 3):
            for i in range(n):
                await asyncio.sleep(0.005)
                yield {"tick": i}

        @self.a.register_channel
        async def save_stream(n: int = 2):
            for i in range(n):
                yield i

        self.server, self.port = serve_machine(self.a)
        self.url = f"http://127.0.0.1:{self.port}"
        self.b = Machine("machine-b")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_stream_remote_real_server(self):
        items = run(_collect(stream_remote(
            self.b, self.url, "listen_ticks", {"n": 4})))
        self.assertEqual(items, [{"tick": i} for i in range(4)])

    def test_stream_remote_unknown_tool_error(self):
        with self.assertRaises(HumError) as ctx:
            run(_collect(stream_remote(self.b, self.url, "nope", {})))
        self.assertEqual(ctx.exception.code, "unknown_tool")

    def test_stream_remote_write_fail_closed(self):
        with self.assertRaises(ApprovalRequired):
            run(_collect(stream_remote(
                self.b, self.url, "save_stream", {}, register=".san")))

    def test_stream_remote_early_break_disconnects(self):
        async def scenario():
            agen = stream_remote(self.b, self.url, "listen_ticks",
                                 {"n": 50})
            first = await agen.__anext__()
            await agen.aclose()
            await asyncio.sleep(0.3)  # let peer see disconnect, cancel
            return first

        self.assertEqual(run(scenario()), {"tick": 0})
        # Server still healthy after disconnect.
        items = run(_collect(stream_remote(
            self.b, self.url, "listen_ticks", {"n": 2})))
        self.assertEqual(len(items), 2)

    def test_handshake_lists_channels(self):
        from hum import remote_handshake
        hs = remote_handshake(self.url)
        self.assertIn("listen_ticks", hs["channels"])
        self.assertEqual(hs["version"], "2.1.0")


async def _collect(agen):
    return [item async for item in agen]


if __name__ == "__main__":
    unittest.main()
