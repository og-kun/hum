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
        # SLH-DSA graduated from reserved to current/implemented
        # (optional OpenSSL >= 3.5 backend); the reserved set is
        # now the hybrid-KEM composite wire slot only.
        self.assertEqual(alg.REGISTRY["slh-dsa-sha2-128s"].status,
                         "current")
        self.assertTrue(alg.REGISTRY["slh-dsa-sha2-128s"].implemented)
        reserved = [e.id for e in alg.REGISTRY.values()
                    if e.status == "reserved-future"]
        self.assertEqual(
            reserved,
            ["x25519+ml-kem-768-hkdf-sha256-aes256ctr-hmacsha256"])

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
        self.assertTrue(alg.verify_allowed("slh-dsa-sha2-128s"))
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
        bad["algorithms"]["aead-or-composite"] = [
            "x25519+ml-kem-768-hkdf-sha256-aes256ctr-hmacsha256"]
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
            self.assertNotIn("ml-kem-768", offered)
            self.assertNotIn("ml-dsa-65", offered)
        # Per-backend availability: SLH-DSA is offered exactly
        # when its OpenSSL backend is present, independent of PQ.
        self.assertEqual("slh-dsa-sha2-128s" in offered,
                         alg.slh_available())
        self.assertEqual("ed25519+slh-dsa-sha2-128s" in offered,
                         alg.slh_available())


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


SLH = alg.slh_available()
SLH_REASON = "SLH-DSA backend unavailable: " + alg.slh_status()["detail"]


class TestSlhDsaBackendShape(unittest.TestCase):
    """Shape/encoding tests that run everywhere; the real
    sign/verify round trip skips with the recorded reason where
    OpenSSL < 3.5 (mirrors the ML-KEM/ML-DSA pattern)."""

    def test_status_is_honest_either_way(self):
        status = alg.slh_status()
        self.assertEqual(status["available"], SLH)
        self.assertTrue(status["detail"])
        for slh_id in ("slh-dsa-sha2-128s",
                       "ed25519+slh-dsa-sha2-128s"):
            entry = alg.REGISTRY[slh_id]
            self.assertTrue(entry.implemented, slh_id)
            self.assertEqual(entry.status, "current", slh_id)
            self.assertEqual(alg.is_negotiable(entry), SLH, slh_id)
            self.assertEqual(alg.backend_available(entry), SLH,
                             slh_id)

    def test_rfc9909_der_round_trip_and_strictness(self):
        secret = bytes(range(64))
        public = secret[32:]
        self.assertEqual(
            alg._slh_parse_pkcs8_der(alg._slh_pkcs8_der(secret)),
            secret)
        self.assertEqual(
            alg._slh_parse_spki_der(alg._slh_spki_der(public)),
            public)
        self.assertEqual(len(alg._slh_pkcs8_der(secret)), 84)
        self.assertEqual(len(alg._slh_spki_der(public)), 50)
        # OID 2.16.840.1.101.3.4.3.20, parameters absent.
        self.assertIn(bytes.fromhex("0609608648016503040314"),
                      alg._slh_spki_der(public))
        for bad in (b"", alg._slh_pkcs8_der(secret) + b"\x00",
                    alg._slh_spki_der(public),
                    bytes([alg._slh_pkcs8_der(secret)[0] ^ 1])
                    + alg._slh_pkcs8_der(secret)[1:]):
            with self.assertRaises(AlgorithmError):
                alg._slh_parse_pkcs8_der(bad)

    def test_bad_lengths_fail_closed(self):
        with self.assertRaises(AlgorithmError) as ctx:
            alg.slhdsa_sign(b"short", b"msg")
        self.assertEqual(ctx.exception.code, "bad_hybrid_secret")
        self.assertFalse(alg.slhdsa_verify(b"short", b"msg",
                                           b"x" * 7856))
        self.assertFalse(alg.slhdsa_verify(b"x" * 32, b"msg",
                                           b"short"))

    @unittest.skipIf(SLH, "backend present; unavailable-path "
                           "test not applicable")
    def test_unavailable_fails_closed_with_code(self):
        with self.assertRaises(AlgorithmError) as ctx:
            alg.slhdsa_keygen()
        self.assertEqual(ctx.exception.code, "pq_unavailable")
        with self.assertRaises(AlgorithmError) as ctx:
            alg.slhdsa_sign(b"x" * 64, b"msg")
        self.assertEqual(ctx.exception.code, "pq_unavailable")
        self.assertFalse(alg.slhdsa_verify(b"x" * 32, b"msg",
                                           b"x" * 7856))
        # Negotiating SLH-DSA here is a failed negotiation, not
        # a promise -- even if both offers carry it.
        both = dict(signature=["slh-dsa-sha2-128s", "ed25519"],
                    kem=["x25519"])
        with self.assertRaises(AlgorithmError) as ctx:
            alg.negotiate(offer("alice", **both),
                          offer("bob", **both))
        self.assertEqual(ctx.exception.code, "pq_unavailable")


class TestSlhDsaFakeBackendWiring(unittest.TestCase):
    """Exercise the full OpenSSL-CLI wiring (detection, PEM/DER,
    temp key files, sign/verify plumbing) against a fake openssl
    that speaks the documented 3.5 CLI shape with deterministic
    bytes. This proves the plumbing everywhere; it does not prove
    the primitive -- that is TestSlhDsaRealBackend, which runs
    only where a real OpenSSL >= 3.5 is present."""

    def test_wiring_end_to_end(self):
        import stat
        import tempfile
        secret = bytes(range(64))
        fake = (
            "#!/usr/bin/env python3\n"
            "import sys, hashlib\n"
            f"SECRET = bytes.fromhex('{secret.hex()}')\n"
            "args = sys.argv[1:]\n"
            "def pem(label, der):\n"
            "    import base64\n"
            "    b = base64.b64encode(der).decode()\n"
            "    lines = [b[i:i+64] for i in range(0, len(b), 64)]\n"
            "    return ('-----BEGIN ' + label + '-----\\n'\n"
            "            + '\\n'.join(lines)\n"
            "            + '\\n-----END ' + label + '-----\\n')\n"
            "OID = bytes.fromhex('0609608648016503040314')\n"
            "ALG = b'\\x30\\x0b' + OID\n"
            "if args[:2] == ['list', '-signature-algorithms']:\n"
            "    print('SLH-DSA-SHA2-128s')\n"
            "elif args[0] == 'genpkey':\n"
            "    der = (b'\\x30\\x52\\x02\\x01\\x00' + ALG\n"
            "           + b'\\x04\\x40' + SECRET)\n"
            "    sys.stdout.write(pem('PRIVATE KEY', der))\n"
            "elif args[0] == 'pkey':\n"
            "    der = (b'\\x30\\x30' + ALG + b'\\x03\\x21\\x00'\n"
            "           + SECRET[32:])\n"
            "    sys.stdout.write(pem('PUBLIC KEY', der))\n"
            "elif args[0] == 'pkeyutl' and '-sign' in args:\n"
            "    msg = open(args[args.index('-in') + 1], 'rb').read()\n"
            "    key = open(args[args.index('-inkey') + 1], 'rb').read()\n"
            "    assert b'PRIVATE KEY' in key\n"
            "    sig = hashlib.shake_256(SECRET + msg).digest(7856)\n"
            "    sys.stdout.buffer.write(sig)\n"
            "elif args[0] == 'pkeyutl' and '-verify' in args:\n"
            "    msg = open(args[args.index('-in') + 1], 'rb').read()\n"
            "    sig = open(args[args.index('-sigfile') + 1],"
            " 'rb').read()\n"
            "    want = hashlib.shake_256(SECRET + msg).digest(7856)\n"
            "    sys.exit(0 if sig == want else 1)\n"
            "else:\n"
            "    sys.exit(2)\n")
        with tempfile.TemporaryDirectory() as td:
            exe = os.path.join(td, "openssl")
            with open(exe, "w") as f:
                f.write(fake)
            os.chmod(exe, stat.S_IRWXU)
            old_env = os.environ.get("HUM_OPENSSL")
            old_state = dict(alg._SLH_STATE)
            os.environ["HUM_OPENSSL"] = exe
            alg._SLH_STATE.update(checked=False, available=False,
                                  detail="not probed yet")
            try:
                self.assertTrue(alg.slh_available())
                got_secret, got_public = alg.slhdsa_keygen()
                self.assertEqual(got_secret, secret)
                self.assertEqual(got_public, secret[32:])
                sig = alg.slhdsa_sign(got_secret, b"wiring")
                self.assertEqual(len(sig), 7856)
                self.assertTrue(
                    alg.slhdsa_verify(got_public, b"wiring", sig))
                self.assertFalse(
                    alg.slhdsa_verify(got_public, b"other", sig))
            finally:
                if old_env is None:
                    os.environ.pop("HUM_OPENSSL", None)
                else:
                    os.environ["HUM_OPENSSL"] = old_env
                alg._SLH_STATE.update(old_state)


@unittest.skipUnless(SLH, SLH_REASON)
class TestSlhDsaRealBackend(unittest.TestCase):
    def test_keygen_sign_verify(self):
        secret, public = alg.slhdsa_keygen()
        self.assertEqual((len(secret), len(public)), (64, 32))
        self.assertEqual(public, secret[32:])
        sig = alg.slhdsa_sign(secret, b"hum slh-dsa")
        self.assertEqual(len(sig), 7856)
        self.assertTrue(alg.slhdsa_verify(public, b"hum slh-dsa",
                                          sig))
        self.assertFalse(alg.slhdsa_verify(public, b"hum other",
                                           sig))
        _, other_public = alg.slhdsa_keygen()
        self.assertFalse(alg.slhdsa_verify(other_public,
                                           b"hum slh-dsa", sig))
        tampered = bytes([sig[0] ^ 1]) + sig[1:]
        self.assertFalse(alg.slhdsa_verify(public, b"hum slh-dsa",
                                           tampered))

    @unittest.skipUnless(ed25519_available(),
                         "openssl Ed25519 needed")
    def test_hybrid_slh_both_must_verify(self):
        identity = MachineIdentity.generate("alice")
        secret, public = alg.slhdsa_keygen()
        bundle = alg.hybrid_sign_slh(b"message", identity, secret)
        self.assertTrue(alg.hybrid_verify_slh(
            b"message", bundle, identity.public_record(), public))
        stripped = {"alg": bundle["alg"],
                    "components": bundle["components"][:1]}
        self.assertFalse(alg.hybrid_verify_slh(
            b"message", stripped, identity.public_record(), public))
        _, other_public = alg.slhdsa_keygen()
        self.assertFalse(alg.hybrid_verify_slh(
            b"message", bundle, identity.public_record(),
            other_public))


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
        self.assertEqual(hum.__version__, "3.7.0")


if __name__ == "__main__":
    unittest.main()
