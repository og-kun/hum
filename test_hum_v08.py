"""v0.8: sealed streaming + padding buckets (integration)."""
import asyncio
import base64
import json
import unittest
import urllib.request

from hum import (Machine, HumError, serve_machine, stream_remote,
                 validate_envelope)
from hum_crypto import EncryptionKeypair, seal_payload, open_payload


class TestPadding(unittest.TestCase):
    def setUp(self):
        self.kp = EncryptionKeypair.generate("dest")

    def test_buckets(self):
        for bucket in (256, 1024, 4096):
            sealed = seal_payload(self.kp.public_record(), b"hello",
                                  padding=bucket)
            self.assertEqual(
                len(base64.b64decode(sealed["ciphertext"])), bucket)
            self.assertEqual(open_payload(self.kp, sealed), b"hello")

    def test_auto_bucket_and_large(self):
        sealed = seal_payload(self.kp.public_record(), b"x" * 300,
                              padding=True)
        self.assertEqual(sealed["padding"], 1024)
        self.assertEqual(open_payload(self.kp, sealed), b"x" * 300)
        big = b"y" * 5000
        sealed = seal_payload(self.kp.public_record(), big,
                              padding=True)
        self.assertEqual(sealed["padding"], 8192)
        self.assertEqual(open_payload(self.kp, sealed), big)

    def test_too_small_bucket_fails(self):
        with self.assertRaises(Exception) as cm:
            seal_payload(self.kp.public_record(), b"x" * 300,
                         padding=256)
        self.assertEqual(cm.exception.code, "bad_padding")

    def test_unpadded_still_v07_wire(self):
        sealed = seal_payload(self.kp.public_record(), b"hello")
        self.assertNotIn("padding", sealed)
        self.assertEqual(open_payload(self.kp, sealed), b"hello")

    def test_envelope_padding_validation(self):
        a = Machine("a", encryption=True)
        b = Machine("b", encryption=True)
        env = a.envelope("t", {"x": 1}, recipient=b, encrypt=True,
                         padding=256)
        validate_envelope(env)
        self.assertEqual(env["sealed"]["padding"], 256)
        bad = dict(env, padding=123)
        with self.assertRaises(HumError):
            validate_envelope(bad)


class TestSealedStreaming(unittest.TestCase):
    def _machines(self):
        a = Machine("a", encryption=True)
        b = Machine("b", encryption=True)

        @b.register_channel
        async def ticks(n: int):
            for i in range(n):
                yield {"secret": i}

        @b.register_channel
        async def boom():
            yield 1
            raise RuntimeError("hidden failure")

        return a, b

    def test_sealed_items_and_error_over_http(self):
        a, b = self._machines()
        server, port = serve_machine(b)
        url = f"http://127.0.0.1:{port}"
        try:
            async def collect():
                return [x async for x in stream_remote(
                    a, url, "ticks", {"n": 3}, encrypt=True,
                    padding=256)]
            self.assertEqual(asyncio.run(collect()),
                             [{"secret": i} for i in range(3)])

            async def collect_err():
                return [x async for x in stream_remote(
                    a, url, "boom", {}, encrypt=True)]
            with self.assertRaises(HumError) as cm:
                asyncio.run(collect_err())
            self.assertEqual(cm.exception.code, "tool_error")
            self.assertIn("hidden failure", str(cm.exception))
        finally:
            server.shutdown()

    def test_wire_carries_no_plaintext(self):
        a, b = self._machines()
        server, port = serve_machine(b)
        try:
            env = a.envelope("ticks", {"n": 2}, register=".chan",
                             recipient=b, encrypt=True, padding=256)
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/hum/stream",
                data=json.dumps(env).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read().decode()
            self.assertNotIn("secret", body)
            lines = [json.loads(x) for x in body.splitlines()
                     if x.strip()]
            self.assertEqual([x["event"] for x in lines],
                             ["item", "item", "end"])
            for line in lines:
                self.assertIn("sealed_item", line)
                self.assertNotIn("result", line)
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()


class TestMachineSessions(unittest.TestCase):
    def test_session_envelope_roundtrip_and_fallback(self):
        a = Machine("a", encryption=True)
        b = Machine("b", encryption=True)

        @b.register_tool
        def get_secret(x: int):
            return x * 2

        self.assertEqual(a.establish_session(b), "session-v1")
        env = a.envelope("get_secret", {"x": 21}, session="b",
                         padding=256)
        self.assertEqual(env["args"], {})
        self.assertEqual(env["session_sealed"]["padding"], 256)
        self.assertEqual(b.receive(env)["result"], 42)
        # replay of the same envelope fails at the session layer
        reply = b.receive(env)
        self.assertEqual(reply.get("code"), "session_replay")
        # peer without session capability -> explicit fallback
        c = Machine("c")
        c.capabilities = ["sealed-v1"]
        self.assertEqual(a.establish_session(c), "sealed-v1")
        self.assertNotIn("c", a.sessions)

    def test_session_stream_request_opens(self):
        a = Machine("a", encryption=True)
        b = Machine("b", encryption=True)

        @b.register_channel
        async def ticks(n: int):
            for i in range(n):
                yield i

        a.establish_session(b)
        env = a.envelope("ticks", {"n": 2}, register=".chan",
                         session="b")

        async def collect():
            return [r async for r in b.receive_stream(env)]
        replies = asyncio.run(collect())
        self.assertEqual([r.get("result") for r in replies[:2]],
                         [0, 1])
        self.assertEqual(replies[-1]["event"], "end")
