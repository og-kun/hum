"""v1.7 resource-bound proving tests.

Each test names the bound it proves; SPEC-v1.7-hardening.md's
bounds table references these tests.
"""
import unittest

from hum import (BasedValue, Hum, HumVM, Machine, PheromoneField,
                 assemble, nd_project, parse_manifest,
                 validate_envelope)
from hum_algorithms import validate_offer
from hum_binary import from_json_notation
from hum_bundle import BundleStore, SeenSet, reassemble
from hum_capability import canonical_bytes
from hum_codegen import generate_typescript
from hum_crypto import validate_sealed
from hum_grammar import generate_gbnf, validate_gbnf
from hum_identity import RateLimiter, TrustRegistry
from hum_rosetta import canonical_json, xor_parity
from hum_session import SessionEndpoint


def code_of(fn):
    try:
        fn()
    except Exception as exc:
        return getattr(exc, "code", type(exc).__name__)
    return None


class TestBounds(unittest.TestCase):
    def test_envelope_sender_and_identity_bounds(self):
        env = {"hum": "0.2", "from": "x" * 5000, "tool": "t",
               "args": {}, "register": ".kun", "base": 9}
        self.assertEqual(code_of(lambda: validate_envelope(env)),
                         "bad_field")
        env["from"] = "peer"
        env["identity"] = 2 ** 5000
        self.assertEqual(code_of(lambda: validate_envelope(env)),
                         "too_large")

    def test_manifest_tool_count_bound(self):
        manifest = "\n".join(
            f".kun tool_{i}(x: string) -> object {{ t }}"
            for i in range(5000))
        self.assertEqual(code_of(lambda: parse_manifest(manifest)),
                         "too_large")

    def test_grammar_and_codegen_tool_bounds(self):
        tools = [{"name": f"tool_{i}", "params": []}
                 for i in range(5000)]
        self.assertTrue(code_of(lambda: generate_gbnf(tools)))
        self.assertTrue(code_of(
            lambda: generate_typescript(tools)))
        self.assertTrue(validate_gbnf("x" * 2_000_000))

    def test_sealed_padding_bound(self):
        sealed = {"v": 1,
                  "alg": "x25519-hkdf-sha256-aes256ctr-hmacsha256",
                  "recipient": "machine-b",
                  "recipient_fingerprint": "4f" * 32,
                  "ephemeral_public_key": "fake",
                  "iv": "AAECAwQFBgcICQoLDA0ODw==",
                  "ciphertext": "ZmFrZQ==",
                  "tag": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                  "padding": -4096}
        self.assertTrue(code_of(lambda: validate_sealed(sealed)))
        sealed["padding"] = 2 ** 70
        self.assertTrue(code_of(lambda: validate_sealed(sealed)))

    def test_session_seq_padding_bounds_no_overflow(self):
        alice = SessionEndpoint("alice", "bob")
        bob = SessionEndpoint("bob", "alice")
        alice.complete(bob.accept(alice.start()))
        sealed = alice.seal(b"hi")
        for field in ("seq", "padding"):
            bad = dict(sealed)
            bad[field] = 2 ** 70
            self.assertTrue(code_of(lambda: bob.open(bad)),
                            field)
        self.assertEqual(bob.open(sealed), b"hi")

    def test_bundle_tick_and_seen_bounds(self):
        store = BundleStore("node")
        self.assertTrue(code_of(lambda: store.tick(10 ** 13)))
        self.assertTrue(code_of(lambda: SeenSet(10 ** 9)))
        self.assertTrue(code_of(lambda: reassemble(123)))
        self.assertTrue(code_of(lambda: reassemble([{}] * 200000)))

    def test_capability_canonical_bound(self):
        self.assertTrue(code_of(
            lambda: canonical_bytes({"x": "y" * 2_000_000})))
        deep = current = {}
        for _ in range(200):
            current["a"] = {}
            current = current["a"]
        self.assertTrue(code_of(lambda: canonical_bytes(deep)))

    def test_algorithm_offer_bound(self):
        offer = {"type": "hum-alg-offer", "v": 1, "from": "alice",
                 "nonce": "00" * 16,
                 "algorithms": {"signature": ["x" * 100000]}}
        self.assertTrue(code_of(lambda: validate_offer(offer)))

    def test_binary_notation_bounds(self):
        self.assertTrue(code_of(
            lambda: from_json_notation({"$int": "9" * 100000})))
        self.assertTrue(code_of(
            lambda: from_json_notation({"$bytes": "ab" * 20_000_000})))

    def test_rosetta_bounds(self):
        self.assertTrue(code_of(lambda: xor_parity(b"abc", 0)))
        self.assertTrue(code_of(
            lambda: xor_parity(b"abc", 10 ** 9)))
        deep = current = {}
        for _ in range(500):
            current["a"] = {}
            current = current["a"]
        self.assertTrue(code_of(lambda: canonical_json(deep)))

    def test_vm_bounds(self):
        vm = HumVM()
        self.assertTrue(code_of(
            lambda: vm.run([("LOAD", 99, 1), ("HALT", 0, 0)])))
        self.assertTrue(code_of(
            lambda: vm.run([("LOAD", 0, 2 ** 5000)])))
        self.assertTrue(code_of(lambda: assemble("LOAD 0 " + "9" * 5000)))
        self.assertTrue(code_of(
            lambda: vm.run([("HALT", 0, 0)] * 200000)))

    def test_field_nd_based_bounds(self):
        self.assertTrue(code_of(
            lambda: PheromoneField(size=100000, channels=100000)))
        self.assertTrue(code_of(lambda: nd_project((1,), 10 ** 7)))
        self.assertTrue(code_of(
            lambda: BasedValue.parse("1" * 100000, 9)))
        self.assertTrue(code_of(lambda: BasedValue(2 ** 20000)))

    def test_peer_and_session_registry_bounds(self):
        machine = Machine("hub")
        for i in range(1024):
            machine.peers[f"peer-{i}"] = {"machine": f"peer-{i}"}
        self.assertEqual(code_of(lambda: machine.register_peer(
            {"machine": "one-more"})), "too_many_peers")

    def test_rate_bucket_and_trust_pin_bounds(self):
        limiter = RateLimiter(peer_rate=(1.0, 1))
        for i in range(4096):
            limiter.check(f"peer-{i}", "tool")
        # New peer past cap is refused (bounded), not allocated.
        self.assertTrue(limiter.check("peer-new", "tool"))
        registry = TrustRegistry()
        for i in range(4096):
            registry.pin({"name": f"peer-{i}", "backend": "hmac",
                          "fingerprint": f"{i:064x}",
                          "public_key": None})
        self.assertEqual(code_of(lambda: registry.pin(
            {"name": "one-more", "backend": "hmac",
             "fingerprint": "f" * 64, "public_key": None})),
            "too_many_peers")

    def test_harness_config_bounds(self):
        self.assertTrue(code_of(lambda: Hum(history_limit=-1)))
        self.assertTrue(code_of(lambda: Hum(cache_ttl=float("nan"))))
        hum = Hum(approver=lambda *a: True)
        self.assertTrue(code_of(
            lambda: hum.call_many([("x", {})] * 5000)))


if __name__ == "__main__":
    unittest.main()
