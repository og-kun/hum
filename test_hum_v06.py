"""v0.6: identity, replay, TLS, rate limiting, circuit breaking."""
import os
import shutil
import tempfile
import time
import unittest

from hum import (HumError, Machine, call_remote, remote_handshake,
                 serve_machine_tls, sign_origin)
from hum_identity import (CircuitBreaker, MachineIdentity, RateLimiter,
                          ReplayGuard, TokenBucket, TrustRegistry,
                          ed25519_available, generate_self_signed_cert)


def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal."""
    return [channel] * limit


class TestIdentity(unittest.TestCase):
    def test_generate_backend_and_sign_verify(self):
        ident = MachineIdentity.generate("machine-a")
        expected = "ed25519-openssl" if ed25519_available() else "hmac"
        self.assertEqual(ident.backend, expected)
        sig = ident.sign(b"hello")
        secret = ident._private if ident.backend == "hmac" else None
        self.assertTrue(MachineIdentity.verify(
            ident.public_record(), b"hello", sig, peer_secret=secret))
        self.assertFalse(MachineIdentity.verify(
            ident.public_record(), b"tampered", sig, peer_secret=secret))

    def test_hmac_fallback_needs_peer_secret(self):
        ident = MachineIdentity.generate("machine-a", backend="hmac")
        sig = ident.sign(b"data")
        self.assertFalse(MachineIdentity.verify(
            ident.public_record(), b"data", sig))  # no secret: honest no
        self.assertTrue(MachineIdentity.verify(
            ident.public_record(), b"data", sig,
            peer_secret=ident._private))

    def test_tofu_pin_and_identity_changed(self):
        reg = TrustRegistry()
        a = MachineIdentity.generate("machine-a", backend="hmac")
        reg.pin(a.public_record())
        reg.pin(a.public_record())  # same again: fine
        impostor = MachineIdentity.generate("machine-a", backend="hmac")
        with self.assertRaises(Exception) as cm:
            reg.pin(impostor.public_record())
        self.assertEqual(cm.exception.code, "identity_changed")
        reg.pin(impostor.public_record(), replace=True)  # rotation

    def test_identity_persistence_0600(self):
        with tempfile.TemporaryDirectory() as td:
            a = MachineIdentity.load_or_generate(td, "machine-a",
                                                 backend="hmac")
            mode = os.stat(os.path.join(td, "identity.json")).st_mode
            self.assertEqual(mode & 0o777, 0o600)
            b = MachineIdentity.load_or_generate(td, "machine-a")
            self.assertEqual(a.fingerprint, b.fingerprint)


class TestOriginAuth(unittest.TestCase):
    def test_origin_survives_relay(self):
        a = Machine("machine-a", identity=True)
        b = Machine("machine-b", identity=True)
        c = Machine("machine-c", identity=True, require_identity=True)
        c.register_tool(fetch_signal)
        b.register_peer(c)
        a.register_peer(b)
        reply = a.route_call("fetch_signal", {"channel": "ante"})
        self.assertEqual(reply["result"], ["ante"] * 3)
        # c pinned a's identity from the envelope (TOFU)
        self.assertIn("machine-a", c.trust.pins)

    def test_tampered_args_rejected(self):
        a = Machine("machine-a", identity=True)
        b = Machine("machine-b", require_identity=True)
        b.register_tool(fetch_signal)
        env = a.envelope("fetch_signal", {"channel": "ante"})
        env["args"] = {"channel": "evil"}
        with self.assertRaises(HumError) as cm:
            b.receive(env)
        self.assertEqual(cm.exception.code, "origin_signature_error")

    def test_require_identity_rejects_unsigned(self):
        a = Machine("machine-a")
        b = Machine("machine-b", require_identity=True)
        b.register_tool(fetch_signal)
        with self.assertRaises(HumError) as cm:
            b.receive(a.envelope("fetch_signal", {"channel": "x"}))
        self.assertEqual(cm.exception.code, "identity_required")

    def test_identity_changed_on_handshake(self):
        b = Machine("machine-b")
        a1 = Machine("machine-a", identity=True)
        b.register_peer(a1)
        a2 = Machine("machine-a", identity=True)  # new key, same name
        with self.assertRaises(HumError) as cm:
            b.register_peer(a2)
        self.assertEqual(cm.exception.code, "identity_changed")

    def test_hmac_identity_with_peer_secret(self):
        ident = MachineIdentity.from_secret("machine-a", b"s" * 32)
        a = Machine("machine-a", identity=ident)
        b = Machine("machine-b", require_identity=True,
                    peer_secrets={"machine-a": b"s" * 32})
        b.register_tool(fetch_signal)
        reply = a.call_peer(b, "fetch_signal", {"channel": "ante"})
        self.assertEqual(reply["result"], ["ante"] * 3)


class TestReplay(unittest.TestCase):
    def test_replay_rejected(self):
        a = Machine("machine-a", secret="shared-secret")
        b = Machine("machine-b", secret="shared-secret")
        b.register_tool(fetch_signal)
        env = a.envelope("fetch_signal", {"channel": "ante"})
        self.assertIn("result", b.receive(dict(env)))
        with self.assertRaises(HumError) as cm:
            b.receive(dict(env))
        self.assertEqual(cm.exception.code, "replay_detected")

    def test_stale_envelope_rejected(self):
        guard = ReplayGuard(window=60)
        env = {"from": "peer", "ts": time.time() - 3600, "nonce": "n1"}
        with self.assertRaises(Exception) as cm:
            guard.check(env)
        self.assertEqual(cm.exception.code, "stale_envelope")

    def test_unsigned_not_replay_checked(self):
        a = Machine("machine-a")
        b = Machine("machine-b")
        b.register_tool(fetch_signal)
        env = a.envelope("fetch_signal", {"channel": "ante"})
        b.receive(dict(env))
        self.assertIn("result", b.receive(dict(env)))  # legacy path


class TestRateLimitAndCircuit(unittest.TestCase):
    def test_token_bucket(self):
        bucket = TokenBucket(rate=1.0, burst=2)
        self.assertTrue(bucket.allow())
        self.assertTrue(bucket.allow())
        self.assertFalse(bucket.allow())

    def test_peer_rate_limit_reply(self):
        a = Machine("machine-a")
        b = Machine("machine-b", peer_rate=(0.001, 1))
        b.register_tool(fetch_signal)
        first = a.call_peer(b, "fetch_signal", {"channel": "x"})
        self.assertIn("result", first)
        second = a.call_peer(b, "fetch_signal", {"channel": "x"})
        self.assertEqual(second["code"], "rate_limited")

    def test_tool_rate_limit(self):
        limiter = RateLimiter(tool_rate=(0.001, 1))
        self.assertIsNone(limiter.check("peer", "fetch_signal"))
        self.assertEqual(limiter.check("peer", "fetch_signal"), "tool")
        self.assertIsNone(limiter.check("peer", "other_tool"))

    def test_circuit_breaker_half_open(self):
        cb = CircuitBreaker(threshold=2, cooldown=0.05)
        self.assertTrue(cb.allow("peer"))
        cb.record_failure("peer")
        cb.record_failure("peer")
        self.assertEqual(cb.state("peer"), "open")
        self.assertFalse(cb.allow("peer"))
        time.sleep(0.06)
        self.assertTrue(cb.allow("peer"))       # half-open probe
        self.assertFalse(cb.allow("peer"))      # only one probe
        cb.record_success("peer")
        self.assertEqual(cb.state("peer"), "closed")

    def test_route_skips_open_circuit(self):
        a = Machine("machine-a", circuit_threshold=1,
                    circuit_cooldown=60)
        bad = Machine("machine-b")
        good = Machine("machine-c")
        bad.register_tool(fetch_signal)
        good.register_tool(fetch_signal)
        a.register_peer(bad)
        a.register_peer(good)
        a.circuit.record_failure("machine-b")
        reply = a.route_call("fetch_signal", {"channel": "ante"})
        self.assertEqual(reply["result"], ["ante"] * 3)
        self.assertEqual(reply["from"], "machine-c")


@unittest.skipUnless(shutil.which("openssl"), "openssl required")
class TestTLS(unittest.TestCase):
    def test_tls_loopback_with_cafile(self):
        with tempfile.TemporaryDirectory() as td:
            cert, key = generate_self_signed_cert(td, "localhost")
            self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)
            server_machine = Machine("machine-a", identity=True)
            server_machine.register_tool(fetch_signal)
            server, port = serve_machine_tls(server_machine, cert, key)
            try:
                client = Machine("machine-b", identity=True)
                hs = remote_handshake(f"https://127.0.0.1:{port}",
                                      tls_cafile=cert)
                self.assertEqual(hs["machine"], "machine-a")
                self.assertIsNotNone(hs["identity_record"])
                reply = call_remote(
                    client, f"https://127.0.0.1:{port}", "fetch_signal",
                    {"channel": "ante"}, tls_cafile=cert)
                self.assertEqual(reply["result"], ["ante"] * 3)
            finally:
                server.shutdown()

    def test_tls_verify_rejects_self_signed_without_ca(self):
        with tempfile.TemporaryDirectory() as td:
            cert, key = generate_self_signed_cert(td, "localhost")
            server_machine = Machine("machine-a")
            server_machine.register_tool(fetch_signal)
            server, port = serve_machine_tls(server_machine, cert, key)
            try:
                with self.assertRaises(Exception):
                    remote_handshake(f"https://127.0.0.1:{port}",
                                     timeout=5)
            finally:
                server.shutdown()


class TestStatePersistence(unittest.TestCase):
    def test_identity_and_pins_survive_state(self):
        with tempfile.TemporaryDirectory() as td:
            a = Machine("machine-a", state_dir=td)
            a.register_tool(fetch_signal)
            peer = Machine("machine-b", identity=True)
            a.register_peer(peer)
            fingerprint = a.machine_identity.fingerprint
            a.save_state()
            loaded = Machine.load_state(td)
            self.assertEqual(loaded.machine_identity.fingerprint,
                             fingerprint)
            self.assertIn("machine-b", loaded.trust.pins)
            with open(os.path.join(td, "state.json")) as f:
                self.assertNotIn("private", f.read())


if __name__ == "__main__":
    unittest.main()
