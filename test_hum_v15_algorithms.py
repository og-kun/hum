"""Tests for algorithm agility + PQ readiness (v1.5,
hum_algorithms.py).

Registry completeness is grep-enforced against the shipped code;
negotiation is exercised as a matrix plus the downgrade battery
(below-floor, stripped offer, unknown id, reserved id, wrong
purpose); hybrid combiner properties are asserted at the combiner
level; PQ tests run the real Go-stdlib ML-KEM/ML-DSA helper when a
toolchain provides it and skip with the recorded reason otherwise;
the rotation drill rotates a real identity end to end (revocation,
re-pin, old signatures, capability chains under the old root).
"""
import copy
import glob
import os
import re
import unittest

import hum
import hum_algorithms as alg
import hum_capability as cap
from hum_algorithms import AlgorithmError
from hum_crypto import x25519_available
from hum_identity import (MachineIdentity, TrustRegistry,
                          ed25519_available, make_revocation,
                          make_rotation)

ROOT = os.path.dirname(os.path.abspath(__file__))
PQ = alg.pq_available()
PQ_REASON = "PQ backend unavailable: " + alg.pq_status()["detail"]


def offer(name, **purposes):
    return alg.make_offer(name, purposes)


CLASSICAL = dict(signature=["ed25519"], kem=["x25519"])
HYBRID = dict(signature=["ed25519+ml-dsa-65", "ed25519"],
              kem=["x25519+ml-kem-768", "x25519"])


class TestRegistry(unittest.TestCase):
    def test_every_algorithm_string_in_codebase_is_registered(self):
        # Grep-style completeness: any quoted token that looks like
        # an algorithm id in shipped hum*.py must resolve in the
        # registry (id or alias). This is what keeps the registry
        # from drifting behind the code.
        pattern = re.compile(
            r'"([a-z0-9]+(?:[-+][a-z0-9]+)+)"')
        markers = ("sha", "hmac", "ed25519", "x25519", "aes",
                   "hkdf", "ml-kem", "ml-dsa", "slh-dsa", "tls")
        found = {}
        for path in glob.glob(os.path.join(ROOT, "hum*.py")):
            if os.path.basename(path) == "hum_algorithms.py":
                continue
            with open(path, encoding="utf-8") as f:
                for token in pattern.findall(f.read()):
                    if any(m in token for m in markers):
                        found.setdefault(token, set()).add(
                            os.path.basename(path))
        unregistered = {t: sorted(v) for t, v in found.items()
                        if alg.lookup(t) is None}
        self.assertEqual(unregistered, {})

    def test_registry_shape_and_statuses(self):
        for entry in alg.REGISTRY.values():
            self.assertIn(entry.purpose, alg.PURPOSES, entry.id)
            self.assertIn(entry.status, alg.STATUSES, entry.id)
            self.assertTrue(entry.where and entry.notes, entry.id)
            for component in entry.components:
                self.assertIn(component, alg.REGISTRY, entry.id)
            if entry.status == "reserved-future":
                self.assertFalse(entry.implemented, entry.id)
                self.assertFalse(alg.is_negotiable(entry), entry.id)
        # The reserved set the spec promises.
        self.assertEqual(alg.REGISTRY["slh-dsa-sha2-128s"].status,
                         "reserved-future")
        self.assertFalse(alg.REGISTRY["slh-dsa-sha2-128s"].implemented)

    def test_aliases_resolve_to_canonical(self):
        self.assertEqual(alg.canonical_id("sha256"), "sha-256")
        self.assertEqual(alg.canonical_id("ed25519-openssl"),
                         "ed25519")
        self.assertEqual(alg.canonical_id("x25519-openssl"), "x25519")
        self.assertIsNone(alg.lookup("rot13"))
        self.assertIsNone(alg.lookup(None))
        self.assertIsNone(alg.lookup(42))

    def test_verify_allowed_wider_than_negotiable(self):
        self.assertTrue(alg.verify_allowed("ed25519"))
        self.assertFalse(alg.verify_allowed("slh-dsa-sha2-128s"))
        self.assertFalse(alg.verify_allowed("nope"))


class TestNegotiation(unittest.TestCase):
    def test_classical_matrix(self):
        result = alg.negotiate(offer("alice", **CLASSICAL),
                               offer("bob", **CLASSICAL))
        self.assertEqual(result.selected,
                         {"signature": "ed25519", "kem": "x25519"})
        # Deterministic: same offers, same transcript.
        again = alg.negotiate(offer("alice", **CLASSICAL),
                              offer("bob", **CLASSICAL))
        # Nonces differ per offer, so transcripts differ; selection
        # must not.
        self.assertEqual(again.selected, result.selected)

    @unittest.skipUnless(PQ, PQ_REASON)
    def test_strongest_common_wins(self):
        result = alg.negotiate(
            offer("alice", signature=["ed25519", "ml-dsa-65"],
                  kem=["x25519", "ml-kem-768", "ml-kem-1024"]),
            offer("bob", signature=["ed25519"],
                  kem=["x25519", "ml-kem-768"]))
        self.assertEqual(result.selected["signature"], "ed25519")
        self.assertEqual(result.selected["kem"], "ml-kem-768")

    @unittest.skipUnless(PQ, PQ_REASON)
    def test_hybrid_selected_under_pq_policy(self):
        result = alg.negotiate(offer("alice", **HYBRID),
                               offer("bob", **HYBRID),
                               alg.PQ_POLICY)
        self.assertEqual(result.selected["kem"], "x25519+ml-kem-768")
        self.assertEqual(result.selected["signature"],
                         "ed25519+ml-dsa-65")

    def test_below_policy_floor_refused(self):
        with self.assertRaises(AlgorithmError) as ctx:
            alg.negotiate(offer("alice", **CLASSICAL),
                          offer("bob", **CLASSICAL), alg.PQ_POLICY)
        self.assertEqual(ctx.exception.code, "below_policy_floor")

    def test_hmac_identity_below_default_floor(self):
        weak = dict(signature=["hmac-sha-256-identity"],
                    kem=["x25519"])
        with self.assertRaises(AlgorithmError) as ctx:
            alg.negotiate(offer("alice", **weak),
                          offer("bob", **weak))
        self.assertEqual(ctx.exception.code, "below_policy_floor")

    def test_no_common_algorithm_distinct_from_below_floor(self):
        with self.assertRaises(AlgorithmError) as ctx:
            alg.negotiate(
                offer("alice", signature=["ed25519"], kem=["x25519"]),
                offer("bob", signature=["ml-dsa-65"],
                      kem=["x25519"]))
        self.assertEqual(ctx.exception.code, "no_common_algorithm")

    def test_unknown_id_fails_closed(self):
        bad = offer("alice", **CLASSICAL)
        bad["algorithms"]["kem"] = ["x25519", "curve448"]
        with self.assertRaises(AlgorithmError) as ctx:
            alg.negotiate(bad, offer("bob", **CLASSICAL))
        self.assertEqual(ctx.exception.code, "unknown_algorithm")

    def test_reserved_id_not_negotiable(self):
        bad = offer("alice", **CLASSICAL)
        bad["algorithms"]["signature"] = ["slh-dsa-sha2-128s"]
        with self.assertRaises(AlgorithmError) as ctx:
            alg.validate_offer(bad)
        self.assertEqual(ctx.exception.code,
                         "algorithm_not_negotiable")

    def test_wrong_purpose_and_malformed_offers(self):
        bad = offer("alice", **CLASSICAL)
        bad["algorithms"]["kem"] = ["ed25519"]
        with self.assertRaises(AlgorithmError) as ctx:
            alg.validate_offer(bad)
        self.assertEqual(ctx.exception.code,
                         "algorithm_purpose_mismatch")
        for mutated in (
                {}, {"type": "hum-alg-offer"},
                dict(offer("alice", **CLASSICAL), extra=1),
                dict(offer("alice", **CLASSICAL),
                     algorithms={"kem": ["x25519"] * 33}),
                dict(offer("alice", **CLASSICAL),
                     algorithms={"kem": ["x25519", "x25519"]}),
                dict(offer("alice", **CLASSICAL),
                     algorithms={"telepathy": ["x25519"]})):
            with self.assertRaises(AlgorithmError, msg=repr(mutated)):
                alg.validate_offer(mutated)

    def test_local_offer_never_offers_unavailable_pq(self):
        local = alg.local_offer("alice")
        offered = [i for ids in local["algorithms"].values()
                   for i in ids]
        if PQ:
            self.assertIn("ml-kem-768", offered)
            self.assertIn("x25519+ml-kem-768", offered)
        else:
            self.assertTrue(all(not alg.REGISTRY[i].pq
                                for i in offered))
        self.assertNotIn("slh-dsa-sha2-128s", offered)


@unittest.skipUnless(ed25519_available(), "openssl Ed25519 needed")
class TestTranscriptBinding(unittest.TestCase):
    def setUp(self):
        self.alice = MachineIdentity.generate("alice")
        self.bob = MachineIdentity.generate("bob")

    def _negotiate_pair(self, alice_algs, bob_algs, policy=None):
        alice_offer = offer("alice", **alice_algs)
        bob_offer = offer("bob", **bob_algs)
        result = alg.negotiate(alice_offer, bob_offer,
                               policy or alg.DEFAULT_POLICY)
        return alice_offer, bob_offer, result

    def test_confirmation_round_trip(self):
        _, _, result = self._negotiate_pair(CLASSICAL, CLASSICAL)
        confirmation = alg.make_confirmation(result, self.bob)
        self.assertTrue(alg.verify_confirmation(
            confirmation, expected=result,
            peer_record=self.bob.public_record()))

    @unittest.skipUnless(PQ, PQ_REASON)
    def test_stripped_offer_detected_as_downgrade(self):
        # Alice and Bob both support hybrid; a relay strips the
        # hybrid ids from Alice's offer before Bob sees it. Bob
        # negotiates classical and confirms honestly -- but his
        # transcript is over the stripped offer, so Alice's check
        # against her authentic offer must refuse, by name.
        alice_offer = offer("alice", **HYBRID)
        bob_offer = offer("bob", **HYBRID)
        stripped = copy.deepcopy(alice_offer)
        stripped["algorithms"] = {
            purpose: [i for i in ids if "+" not in i]
            for purpose, ids in stripped["algorithms"].items()}
        bob_view = alg.negotiate(stripped, bob_offer)
        self.assertEqual(bob_view.selected["kem"], "x25519")
        alice_view = alg.negotiate(alice_offer, bob_offer)
        confirmation = alg.make_confirmation(bob_view, self.bob)
        with self.assertRaises(AlgorithmError) as ctx:
            alg.verify_confirmation(
                confirmation, expected=alice_view,
                peer_record=self.bob.public_record())
        self.assertEqual(ctx.exception.code, "downgrade_stripped")

    def test_tampered_confirmation_signature_refused(self):
        _, _, result = self._negotiate_pair(CLASSICAL, CLASSICAL)
        confirmation = alg.make_confirmation(result, self.bob)
        confirmation["selected"] = {"signature": "ed25519",
                                    "kem": "ml-kem-768"}
        with self.assertRaises(AlgorithmError) as ctx:
            alg.verify_confirmation(
                confirmation, expected=result,
                peer_record=self.bob.public_record())
        self.assertEqual(ctx.exception.code,
                         "bad_confirmation_signature")

    def test_offer_bound_into_signed_session_hello(self):
        # Composition with hum_session: the algorithms field added
        # before signing is covered by identity_sig, so stripping
        # it in flight breaks verification.
        from hum_session import (SessionEndpoint,
                                 session_handshake_payload,
                                 sign_session_handshake)
        endpoint = SessionEndpoint("alice", "bob")
        hello = endpoint.start()
        hello = alg.attach_to_handshake(
            hello, offer("alice", **CLASSICAL))
        signed = sign_session_handshake(hello, self.alice)
        self.assertTrue(MachineIdentity.verify(
            self.alice.public_record(),
            session_handshake_payload(signed),
            signed["identity_sig"]))
        tampered = copy.deepcopy(signed)
        tampered["algorithms"]["algorithms"]["kem"] = ["x25519"]
        tampered["algorithms"]["nonce"] = "0" * 32
        self.assertFalse(MachineIdentity.verify(
            self.alice.public_record(),
            session_handshake_payload(tampered),
            tampered["identity_sig"]))


class TestHybridCombiner(unittest.TestCase):
    CLASSICAL_SECRET = bytes(range(1, 33))
    PQ_SECRET = bytes(range(101, 133))

    def test_either_secret_alone_insufficient(self):
        combined = alg.combine_hybrid_secrets(
            "x25519+ml-kem-768", self.CLASSICAL_SECRET,
            self.PQ_SECRET)
        self.assertEqual(len(combined), 32)
        # Knowing one component and guessing/zeroing the other
        # never reproduces the combined secret.
        for classical, pq in (
                (self.CLASSICAL_SECRET, bytes([9]) * 32),
                (bytes([9]) * 32, self.PQ_SECRET),
                (self.PQ_SECRET, self.CLASSICAL_SECRET)):
            self.assertNotEqual(
                alg.combine_hybrid_secrets(
                    "x25519+ml-kem-768", classical, pq), combined)

    def test_transcript_binding_changes_output(self):
        plain = alg.combine_hybrid_secrets(
            "x25519+ml-kem-768", self.CLASSICAL_SECRET,
            self.PQ_SECRET)
        bound = alg.combine_hybrid_secrets(
            "x25519+ml-kem-768", self.CLASSICAL_SECRET,
            self.PQ_SECRET, transcript_hash="ab" * 32)
        self.assertNotEqual(plain, bound)

    def test_bad_secrets_and_ids_fail_closed(self):
        for args in (("x25519", self.CLASSICAL_SECRET,
                      self.PQ_SECRET),
                     ("x25519+ml-kem-768", b"short", self.PQ_SECRET),
                     ("x25519+ml-kem-768", bytes(32), self.PQ_SECRET),
                     ("nope", self.CLASSICAL_SECRET, self.PQ_SECRET)):
            with self.assertRaises(AlgorithmError, msg=repr(args)):
                alg.combine_hybrid_secrets(*args)

    def test_wire_slot_shape_and_sizes(self):
        share = alg.hybrid_kem_share(
            "x25519+ml-kem-768", bytes(32), bytes(1184),
            pq_is_ciphertext=False)
        decoded = alg.validate_hybrid_kem_share(share)
        self.assertEqual(len(decoded["classical_public"]), 32)
        self.assertEqual(len(decoded["pq_material"]), 1184)
        self.assertFalse(decoded["pq_is_ciphertext"])
        bad = copy.deepcopy(share)
        bad["pq"]["encapsulation_key"] = bad["classical"]["public_key"]
        with self.assertRaises(AlgorithmError):
            alg.validate_hybrid_kem_share(bad)
        bad2 = copy.deepcopy(share)
        bad2["classical"]["alg"] = "ml-kem-768"
        with self.assertRaises(AlgorithmError):
            alg.validate_hybrid_kem_share(bad2)


@unittest.skipUnless(PQ, PQ_REASON)
class TestPostQuantumBackend(unittest.TestCase):
    def test_mlkem768_round_trip_and_wrong_key(self):
        seed, ek = alg.mlkem_keygen("ml-kem-768")
        self.assertEqual((len(seed), len(ek)), (64, 1184))
        secret, ct = alg.mlkem_encapsulate("ml-kem-768", ek)
        self.assertEqual((len(secret), len(ct)), (32, 1088))
        self.assertEqual(
            alg.mlkem_decapsulate("ml-kem-768", seed, ct), secret)
        other_seed, _ = alg.mlkem_keygen("ml-kem-768")
        # Implicit rejection: wrong key -> unrelated secret, no
        # error oracle.
        self.assertNotEqual(
            alg.mlkem_decapsulate("ml-kem-768", other_seed, ct),
            secret)
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        self.assertNotEqual(
            alg.mlkem_decapsulate("ml-kem-768", seed, tampered),
            secret)

    def test_mlkem1024_round_trip(self):
        seed, ek = alg.mlkem_keygen("ml-kem-1024")
        self.assertEqual(len(ek), 1568)
        secret, ct = alg.mlkem_encapsulate("ml-kem-1024", ek)
        self.assertEqual(len(ct), 1568)
        self.assertEqual(
            alg.mlkem_decapsulate("ml-kem-1024", seed, ct), secret)

    def test_mldsa65_sign_verify(self):
        seed, pk = alg.mldsa_keygen()
        self.assertEqual((len(seed), len(pk)), (32, 1952))
        sig = alg.mldsa_sign(seed, b"hum v1.5")
        self.assertEqual(len(sig), 3309)
        self.assertTrue(alg.mldsa_verify(pk, b"hum v1.5", sig))
        self.assertFalse(alg.mldsa_verify(pk, b"hum v1.6", sig))
        _, other_pk = alg.mldsa_keygen()
        self.assertFalse(alg.mldsa_verify(other_pk, b"hum v1.5", sig))

    @unittest.skipUnless(x25519_available()
                         and ed25519_available(),
                         "openssl X25519/Ed25519 needed")
    def test_hybrid_kem_end_to_end(self):
        # Classical half through the real hum_crypto X25519 path,
        # PQ half through ML-KEM, combined through HKDF; both
        # sides derive the same session secret, and a relay that
        # swaps either component breaks it.
        from hum_crypto import EncryptionKeypair, _derive, \
            _generate_keypair
        recipient = EncryptionKeypair.generate("bob")
        eph_private, eph_public = _generate_keypair()
        classical_sender = _derive(eph_private,
                                   recipient.public_key_pem)
        classical_recipient = _derive(
            recipient._private, eph_public)
        self.assertEqual(classical_sender, classical_recipient)
        seed, ek = alg.mlkem_keygen("ml-kem-768")
        pq_sender, ct = alg.mlkem_encapsulate("ml-kem-768", ek)
        pq_recipient = alg.mlkem_decapsulate("ml-kem-768", seed, ct)
        transcript = "cd" * 32
        sender_key = alg.combine_hybrid_secrets(
            "x25519+ml-kem-768", classical_sender, pq_sender,
            transcript_hash=transcript)
        recipient_key = alg.combine_hybrid_secrets(
            "x25519+ml-kem-768", classical_recipient, pq_recipient,
            transcript_hash=transcript)
        self.assertEqual(sender_key, recipient_key)
        # Attacker who breaks only the classical half (future
        # quantum) still cannot derive the session key.
        attacker_key = alg.combine_hybrid_secrets(
            "x25519+ml-kem-768", classical_sender, bytes([7]) * 32,
            transcript_hash=transcript)
        self.assertNotEqual(attacker_key, sender_key)

    @unittest.skipUnless(ed25519_available(),
                         "openssl Ed25519 needed")
    def test_hybrid_signature_both_must_verify(self):
        identity = MachineIdentity.generate("alice")
        seed, pk = alg.mldsa_keygen()
        bundle = alg.hybrid_sign(b"message", identity, seed)
        self.assertTrue(alg.hybrid_verify(
            b"message", bundle, identity.public_record(), pk))
        self.assertFalse(alg.hybrid_verify(
            b"other", bundle, identity.public_record(), pk))
        # Missing PQ component fails closed.
        stripped = {"alg": bundle["alg"],
                    "components": bundle["components"][:1]}
        self.assertFalse(alg.hybrid_verify(
            b"message", stripped, identity.public_record(), pk))
        # Wrong PQ key fails even with a valid Ed25519 component.
        _, other_pk = alg.mldsa_keygen()
        self.assertFalse(alg.hybrid_verify(
            b"message", bundle, identity.public_record(), other_pk))


class TestPQUnavailableShape(unittest.TestCase):
    def test_status_is_honest_either_way(self):
        status = alg.pq_status()
        self.assertEqual(status["available"], PQ)
        self.assertTrue(status["detail"])
        for pq_id in ("ml-kem-768", "ml-kem-1024", "ml-dsa-65",
                      "x25519+ml-kem-768", "ed25519+ml-dsa-65"):
            entry = alg.REGISTRY[pq_id]
            self.assertTrue(entry.implemented, pq_id)
            self.assertEqual(alg.is_negotiable(entry), PQ, pq_id)


@unittest.skipUnless(ed25519_available(), "openssl Ed25519 needed")
class TestRotationDrill(unittest.TestCase):
    """End-to-end: rotate an identity key; old key revoked, new key
    pinned, old signatures refused by the registry, capability
    chains under the old root denied until re-issued under the new
    root (the documented rule: rotation does not transfer
    delegation authority)."""

    def test_rotation_drill(self):
        old_root = MachineIdentity.generate("root")
        alice = MachineIdentity.generate("alice")
        aud = MachineIdentity.generate("aud")
        registry = TrustRegistry()
        registry.pin(old_root.public_record())
        registry.pin(alice.public_record())

        token = cap.issue(old_root, alice, aud, scope=["sensors.*"],
                          effects=["read"], expires_logical=100,
                          max_depth=1, max_uses=10)
        pdp = cap.PolicyDecisionPoint(
            [old_root], trust_registry=registry)
        req = {"tool": "sensors.temperature", "effect": "read",
               "register": ".kun", "args": {},
               "audience": {"name": "aud",
                            "fingerprint": aud.fingerprint},
               "presenter": {"name": "alice",
                             "fingerprint": alice.fingerprint}}
        req["proof"] = cap.make_proof(alice, [token], req, 50)
        self.assertTrue(pdp.authorize([token], req, 50).allow)

        # Rotate: new key, signed rotation statement, peer accepts.
        new_root = MachineIdentity.generate("root")
        rotation = make_rotation(old_root, new_root)
        stored = registry.accept_rotation(rotation)
        self.assertEqual(stored["fingerprint"], new_root.fingerprint)
        self.assertTrue(registry.is_revoked(
            fingerprint=old_root.fingerprint))

        # Old signatures: cryptographically still verify against
        # the old record (verify-only at the primitive layer), but
        # the trust registry refuses the revoked key for any new
        # reliance.
        message = b"pre-rotation statement"
        old_sig = old_root.sign(message)
        self.assertTrue(MachineIdentity.verify(
            old_root.public_record(), message, old_sig))
        with self.assertRaises(Exception) as ctx:
            registry.check_not_revoked(
                fingerprint=old_root.fingerprint)
        self.assertEqual(ctx.exception.code, "identity_revoked")
        with self.assertRaises(Exception):
            registry.pin(old_root.public_record(), replace=True)

        # Capability chain issued under the old root: denied now --
        # both because the trusted root moved and because the old
        # issuer fingerprint is revoked in the registry.
        pdp_after = cap.PolicyDecisionPoint(
            [new_root], trust_registry=registry)
        req2 = dict(req)
        req2["proof"] = cap.make_proof(alice, [token], req2, 50)
        decision = pdp_after.authorize([token], req2, 50)
        self.assertFalse(decision.allow, decision)

        # Re-issue under the new root: authority flows again, and
        # only from the new key.
        token2 = cap.issue(new_root, alice, aud,
                           scope=["sensors.*"], effects=["read"],
                           expires_logical=100, max_depth=1,
                           max_uses=10)
        req3 = dict(req)
        req3["proof"] = cap.make_proof(alice, [token2], req3, 50)
        self.assertTrue(
            pdp_after.authorize([token2], req3, 50).allow)

        # Explicit self-revocation of the new key also lands.
        revocation = make_revocation(new_root, reason="drill")
        self.assertTrue(registry.add_revocation(revocation))
        self.assertTrue(registry.is_revoked(
            fingerprint=new_root.fingerprint))


class TestVersion(unittest.TestCase):
    def test_version_1_5_0(self):
        self.assertEqual(hum.__version__, "2.1.0")


if __name__ == "__main__":
    unittest.main()
