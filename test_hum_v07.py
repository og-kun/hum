"""v0.7: E2E encryption, revocation/rotation, identity CLI."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from hum import Machine, main, validate_envelope
from hum_crypto import (EncryptionKeypair, open_payload, seal_payload,
                        x25519_available)
from hum_identity import (IdentityError, MachineIdentity,
                          TrustRegistry, make_revocation,
                          verify_revocation)

needs_x25519 = unittest.skipUnless(
    x25519_available(), "openssl X25519 unavailable")


def trio():
    a = Machine("a", identity=True, encryption=True)
    b = Machine("b", identity=True, encryption=True)
    c = Machine("c", identity=True, encryption=True,
                approver=lambda tool, args: True)
    return a, b, c


@needs_x25519
class TestSealedPayload(unittest.TestCase):
    def setUp(self):
        self.dest = EncryptionKeypair.generate("dest")
        self.other = EncryptionKeypair.generate("other")

    def test_round_trip_and_ciphertext_only(self):
        sealed = seal_payload(self.dest.public_record(),
                              b'{"args":{"secret":"hunter2"}}',
                              aad=b"aad")
        self.assertNotIn("hunter2", json.dumps(sealed))
        self.assertEqual(
            open_payload(self.dest, sealed, aad=b"aad"),
            b'{"args":{"secret":"hunter2"}}')

    def test_wrong_recipient_fails(self):
        sealed = seal_payload(self.dest.public_record(), b"x")
        with self.assertRaises(IdentityError) as ctx:
            open_payload(self.other, sealed)
        self.assertEqual(ctx.exception.code, "wrong_recipient")

    def test_tamper_and_aad_mismatch_fail(self):
        sealed = seal_payload(self.dest.public_record(), b"payload",
                              aad=b"aad")
        tampered = dict(sealed)
        raw = bytearray(__import__("base64").b64decode(
            sealed["ciphertext"]))
        raw[0] ^= 1
        tampered["ciphertext"] = __import__("base64").b64encode(
            bytes(raw)).decode()
        for bad, aad in ((tampered, b"aad"), (sealed, b"other")):
            with self.assertRaises(IdentityError) as ctx:
                open_payload(self.dest, bad, aad=aad)
            self.assertEqual(ctx.exception.code, "decrypt_failed")

    def test_rotation_grace(self):
        sealed_old = seal_payload(self.dest.public_record(), b"old")
        old_fp = self.dest.fingerprint
        self.dest.rotate()
        self.assertNotEqual(self.dest.fingerprint, old_fp)
        self.assertEqual(open_payload(self.dest, sealed_old), b"old")
        sealed_new = seal_payload(self.dest.public_record(), b"new")
        self.assertEqual(open_payload(self.dest, sealed_new), b"new")

    def test_persistence_0600(self):
        with tempfile.TemporaryDirectory() as td:
            self.dest.save(td)
            mode = os.stat(os.path.join(
                td, "encryption.json")).st_mode & 0o777
            self.assertEqual(mode, 0o600)
            loaded = EncryptionKeypair.load(td)
            self.assertEqual(loaded.fingerprint,
                             self.dest.fingerprint)


@needs_x25519
class TestE2EFederation(unittest.TestCase):
    def test_relay_sees_only_ciphertext(self):
        a, b, c = trio()
        seen = {}

        @c.register_tool
        def save_secret(text: str) -> str:
            seen["text"] = text
            return "saved:" + text

        a.handshake(b)
        b.handshake(c)
        a.refresh_peer("b")  # learn c transitively, incl. seal record
        env = a.envelope("save_secret", {"text": "hunter2-secret"},
                         recipient="c", encrypt=True)
        self.assertEqual(env["args"], {})
        self.assertNotIn("hunter2-secret", json.dumps(env))
        raw_reply = b.receive(env)  # b relays, cannot read args
        self.assertNotIn("hunter2-secret", json.dumps(raw_reply))
        self.assertIn("sealed_result", raw_reply)
        self.assertEqual(seen["text"], "hunter2-secret")
        self.assertEqual(a._open_reply(raw_reply)["result"],
                         "saved:hunter2-secret")

    def test_route_call_encrypts_by_default(self):
        a, b, c = trio()

        @c.register_tool
        def echo_secret(text: str) -> str:
            return text

        a.handshake(b)
        b.handshake(c)
        a.refresh_peer("b")
        reply = a.route_call("echo_secret", {"text": "hunter2"})
        self.assertEqual(reply["result"], "hunter2")

    def test_approval_spine_at_destination(self):
        a = Machine("a", identity=True, encryption=True)
        c = Machine("c", identity=True, encryption=True)  # no approver

        @c.register_tool
        def save_secret(text: str) -> str:
            return text

        a.handshake(c)
        reply = a.call_peer(c, "save_secret", {"text": "x"})
        self.assertEqual(reply["code"], "approval_required")

    def test_require_encryption_fails_closed(self):
        a = Machine("a", identity=True)
        c = Machine("c", identity=True, encryption=True,
                    require_encryption=True,
                    approver=lambda tool, args: True)

        @c.register_tool
        def get_thing(name: str) -> str:
            return name

        a.handshake(c)
        reply = a.call_peer(c, "get_thing", {"name": "x"},
                            encrypt=False)
        self.assertEqual(reply["code"], "encryption_required")
        reply = a.route_call("get_thing", {"name": "x"},
                             encrypt=True)
        self.assertEqual(reply["result"], "x")

    def test_wrong_recipient_machine_fails(self):
        a, b, c = trio()

        @c.register_tool
        def get_thing(name: str) -> str:
            return name

        a.handshake(b)
        a.handshake(c)
        env = a.envelope("get_thing", {"name": "x"}, recipient=c,
                         encrypt=True)
        # Addressed to c by name+fingerprint; b must relay, and a
        # machine claiming c's name with a different key must refuse.
        impostor = Machine("c", identity=True, encryption=True)
        reply = impostor.receive(env)
        self.assertEqual(reply["code"], "wrong_recipient")

    def test_sealed_envelope_validation(self):
        a, b, c = trio()
        env = a.envelope("t", {"x": 1}, recipient=c, encrypt=True)
        validate_envelope(env)
        bad = dict(env, args={"x": 1})
        with self.assertRaises(Exception):
            validate_envelope(bad)


class TestRevocation(unittest.TestCase):
    def test_self_revocation_round_trip(self):
        ident = MachineIdentity.generate("m")
        record = make_revocation(ident, reason="compromised")
        self.assertTrue(verify_revocation(record))
        trust = TrustRegistry()
        self.assertTrue(trust.add_revocation(record))
        self.assertTrue(trust.is_revoked(
            fingerprint=ident.fingerprint))
        with self.assertRaises(IdentityError) as ctx:
            trust.pin(ident.public_record())
        self.assertEqual(ctx.exception.code, "identity_revoked")

    def test_untrusted_third_party_revocation_refused(self):
        victim = MachineIdentity.generate("victim")
        attacker = MachineIdentity.generate("attacker")
        record = make_revocation(
            victim, issuer=attacker,
            revoked_record=victim.public_record())
        trust = TrustRegistry()
        self.assertFalse(trust.add_revocation(record))
        self.assertFalse(trust.is_revoked(
            fingerprint=victim.fingerprint))

    def test_revocation_gossips_and_blocks_envelopes(self):
        a, b, c = trio()

        @c.register_tool
        def get_thing(name: str) -> str:
            return name

        a.handshake(b)
        b.handshake(c)
        # a revokes itself; b learns via gossip, c learns from b.
        record = a.revoke_self(reason="compromised")
        b.gossip_definitions(a)
        self.assertTrue(b.trust.is_revoked(
            fingerprint=a.machine_identity.fingerprint))
        c.gossip_definitions(b)
        self.assertTrue(c.trust.is_revoked(
            fingerprint=a.machine_identity.fingerprint))
        env = a.envelope("get_thing", {"name": "x"})
        with self.assertRaises(Exception) as ctx:
            c.receive(env)
        self.assertEqual(ctx.exception.code, "identity_revoked")
        self.assertTrue(verify_revocation(record))

    def test_rotation_statement_repin(self):
        a, b, c = trio()
        a.handshake(b)
        old_fp = a.machine_identity.fingerprint
        statement = a.rotate_identity()
        self.assertNotEqual(a.machine_identity.fingerprint, old_fp)
        stored = b.accept_rotation(statement)
        self.assertEqual(stored["fingerprint"],
                         a.machine_identity.fingerprint)
        self.assertTrue(b.trust.is_revoked(fingerprint=old_fp))
        # New envelopes verify under the rotated identity.
        @b.register_tool
        def get_thing(name: str) -> str:
            return name
        reply = a.call_peer(b, "get_thing", {"name": "x"})
        self.assertEqual(reply["result"], "x")


@needs_x25519
class TestIdentityCLIAndState(unittest.TestCase):
    def test_state_round_trip_with_revocations(self):
        with tempfile.TemporaryDirectory() as td:
            m = Machine("m", state_dir=td)
            self.assertIsNotNone(m.encryption_keypair)
            record = m.revoke_self(reason="test")
            m.save_state()
            loaded = Machine.load_state(td)
            self.assertEqual(loaded.encryption_keypair.fingerprint,
                             m.encryption_keypair.fingerprint)
            self.assertTrue(loaded.trust.is_revoked(
                fingerprint=m.machine_identity.fingerprint))
            self.assertTrue(verify_revocation(record))

    def test_cli_identity_show_rotate_revoke(self):
        with tempfile.TemporaryDirectory() as td:
            Machine("m", state_dir=td).save_state()
            for action in ("show", "rotate", "revoke"):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = main(["identity", action,
                               "--state-dir", td])
                self.assertEqual(rc, 0, action)
                payload = json.loads(out.getvalue())
                if action == "show":
                    self.assertIn("encryption", payload)
                elif action == "rotate":
                    self.assertIn("rotation", payload)
                else:
                    self.assertIn("revocation", payload)


if __name__ == "__main__":
    unittest.main()
