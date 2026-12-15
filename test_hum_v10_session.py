"""v0.10: session identity binding.

Hellos/replies (initial + rekey) are signed by the sender's pinned
MachineIdentity and verified against trust-registry pins before any
endpoint state changes, so a relay cannot MITM establishment or
impersonate a pinned peer. No identity + no pin still establishes
unauthenticated (v0.8 behaviour, documented).
"""
import json
import unittest

from hum import HumError, Machine
from hum_crypto import x25519_available
from hum_identity import (IdentityError, MachineIdentity,
                          ed25519_available)
from hum_session import (SessionEndpoint, session_handshake_payload,
                         sign_session_handshake)

needs_x25519 = unittest.skipUnless(
    x25519_available(), "openssl X25519 unavailable")
# identity=True generates Ed25519 when available, else HMAC (whose
# verification needs pairwise peer_secrets -- covered separately).
needs_signed = unittest.skipUnless(
    x25519_available() and ed25519_available(),
    "openssl X25519/Ed25519 unavailable")


def wire(msg):
    """Transport round-trip: only JSON survives the carrier."""
    return json.loads(json.dumps(msg))


def make_machine(name, **kwargs):
    machine = Machine(name, **kwargs)

    @machine.register_tool
    def get_secret(x: int):
        return x * 2

    return machine


def make_pair(a_kwargs=None, b_kwargs=None):
    # None = identity=True; {} = deliberately no identity.
    a = make_machine(
        "alice", **({"identity": True} if a_kwargs is None
                    else a_kwargs))
    b = make_machine(
        "bob", **({"identity": True} if b_kwargs is None
                  else b_kwargs))
    return a, b


def envelope_roundtrip(test, sender, receiver, peer_name, x=21):
    env = sender.envelope("get_secret", {"x": x}, session=peer_name,
                          padding=256)
    test.assertEqual(env["args"], {})  # sealed, relay sees no args
    test.assertIn("session_sealed", env)
    test.assertEqual(receiver.receive(env)["result"], x * 2)


class SessionTestCase(unittest.TestCase):
    def assert_refused(self, code, fn, *args, **kwargs):
        with self.assertRaises((HumError, IdentityError)) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code)
        return ctx.exception


@needs_signed
class TestSignedEstablishment(SessionTestCase):
    def test_establish_session_signed_envelope_roundtrip(self):
        a, b = make_pair()
        self.assertEqual(a.establish_session(b), "session-v1")
        # Each side TOFU-pinned the other's identity.
        self.assertEqual(a.trust.get("bob")["fingerprint"],
                         b.machine_identity.fingerprint)
        self.assertEqual(b.trust.get("alice")["fingerprint"],
                         a.machine_identity.fingerprint)
        for endpoint, peer in ((a.sessions["bob"], b),
                               (b.sessions["alice"], a)):
            self.assertTrue(endpoint.established)
            self.assertTrue(endpoint.identity_authenticated)
            self.assertEqual(
                endpoint.peer_identity_fingerprint,
                peer.machine_identity.fingerprint)
        envelope_roundtrip(self, a, b, "bob")
        envelope_roundtrip(self, b, a, "alice", x=5)

    def test_transport_hello_reply_json_roundtrip(self):
        a, b = make_pair()
        hello = wire(a.start_session_hello("bob"))
        self.assertEqual(hello["identity_record"],
                         a.machine_identity.public_record())
        self.assertTrue(MachineIdentity.verify(
            hello["identity_record"],
            session_handshake_payload(hello), hello["identity_sig"]))
        reply = wire(b.accept_session_hello(hello))
        self.assertEqual(reply["identity_record"],
                         b.machine_identity.public_record())
        endpoint = a.complete_session_hello(reply)
        self.assertTrue(endpoint.identity_authenticated)
        self.assertTrue(b.sessions["alice"].identity_authenticated)
        envelope_roundtrip(self, a, b, "bob")

    def test_sign_helper_does_not_mutate_input(self):
        a, _b = make_pair()
        raw = {"type": "hum-session-hello", "from": "alice"}
        signed = sign_session_handshake(raw, a.machine_identity)
        self.assertNotIn("identity_sig", raw)
        self.assertNotIn("identity_record", raw)
        self.assertEqual(signed["identity_record"]["name"], "alice")
        # Payload excludes the signature itself, covers the rest.
        self.assertNotIn(b"identity_sig",
                         session_handshake_payload(signed))

    def test_tofu_pin_only_after_valid_signature(self):
        a, b = make_pair()
        hello = a.start_session_hello("bob")
        tampered = dict(hello, session_id="0" * 32)
        self.assert_refused("session_identity_error",
                            b.accept_session_hello, wire(tampered))
        # A bad signature must not poison the pin or install state.
        self.assertIsNone(b.trust.get("alice"))
        self.assertNotIn("alice", b.sessions)
        reply = b.accept_session_hello(wire(hello))
        self.assertEqual(b.trust.get("alice")["fingerprint"],
                         a.machine_identity.fingerprint)
        a.complete_session_hello(wire(reply))
        envelope_roundtrip(self, a, b, "bob")

    def test_one_sided_identity_authenticates_one_side(self):
        a, b = make_pair(b_kwargs={})
        self.assertEqual(a.establish_session(b), "session-v1")
        # Bob authenticated Alice (and pinned her); Alice has no
        # identity for Bob, so her side is unauthenticated until
        # she pins or requires identity.
        self.assertTrue(b.sessions["alice"].identity_authenticated)
        self.assertIsNone(a.trust.get("bob"))
        self.assertFalse(a.sessions["bob"].identity_authenticated)
        envelope_roundtrip(self, a, b, "bob")

    def test_reestablish_replaces_close_session_keeps_pin(self):
        a, b = make_pair()
        a.establish_session(b)
        first_id = a.sessions["bob"].session_id
        a.establish_session(b)  # owner-initiated: replaces both sides
        self.assertNotEqual(a.sessions["bob"].session_id, first_id)
        envelope_roundtrip(self, a, b, "bob")
        self.assertTrue(a.close_session("bob"))
        self.assertFalse(a.close_session("bob"))
        self.assertNotIn("bob", a.sessions)
        # Closing never un-pins: unsigned hello still refused below
        # in TestRelayMITM; here the pin simply survives.
        self.assertEqual(a.trust.get("bob")["fingerprint"],
                         b.machine_identity.fingerprint)


@needs_x25519
class TestBackwardCompat(SessionTestCase):
    def test_no_identity_no_pin_establishes_unauthenticated(self):
        a, b = make_pair(a_kwargs={}, b_kwargs={})
        hello = wire(a.start_session_hello("bob"))
        self.assertNotIn("identity_record", hello)
        self.assertNotIn("identity_sig", hello)
        reply = wire(b.accept_session_hello(hello))
        self.assertNotIn("identity_sig", reply)
        a.complete_session_hello(reply)
        self.assertFalse(a.sessions["bob"].identity_authenticated)
        self.assertFalse(b.sessions["alice"].identity_authenticated)
        envelope_roundtrip(self, a, b, "bob")
        # In-process path agrees.
        c, d = make_machine("carol"), make_machine("dave")
        self.assertEqual(c.establish_session(d), "session-v1")
        envelope_roundtrip(self, c, d, "dave")

    def test_hmac_identity_needs_peer_secrets(self):
        alice_id = MachineIdentity.from_secret("alice", b"a" * 32)
        bob_id = MachineIdentity.from_secret("bob", b"b" * 32)
        # Without the pairwise secret a signed HMAC hello is
        # unverifiable and refused, never silently accepted/pinned.
        a = make_machine("alice", identity=alice_id)
        b = make_machine("bob", identity=bob_id)
        hello = a.start_session_hello("bob")
        self.assert_refused("session_identity_error",
                            b.accept_session_hello, wire(hello))
        self.assertIsNone(b.trust.get("alice"))
        # With peer_secrets configured both ways it binds like
        # Ed25519.
        a2 = make_machine("alice", identity=alice_id,
                          peer_secrets={"bob": b"b" * 32})
        b2 = make_machine("bob", identity=bob_id,
                          peer_secrets={"alice": b"a" * 32})
        self.assertEqual(a2.establish_session(b2), "session-v1")
        self.assertTrue(a2.sessions["bob"].identity_authenticated)
        self.assertTrue(b2.sessions["alice"].identity_authenticated)
        envelope_roundtrip(self, a2, b2, "bob")


@needs_signed
class TestRelayMITM(SessionTestCase):
    def test_attacker_same_name_refused_by_responder(self):
        a, b = make_pair()
        a.establish_session(b)  # bob pins the real alice
        live = b.sessions["alice"]
        attacker = make_machine("alice", identity=True)
        hello = wire(attacker.start_session_hello("bob"))
        self.assert_refused("identity_changed",
                            b.accept_session_hello, hello)
        # Live session untouched and still usable.
        self.assertIs(b.sessions["alice"], live)
        envelope_roundtrip(self, a, b, "bob")

    def test_attacker_same_name_refused_by_initiator(self):
        a, b = make_pair()
        a.establish_session(b)  # alice pins the real bob
        a.close_session("bob")
        b.close_session("alice")
        attacker = make_machine("bob", identity=True)
        hello = wire(a.start_session_hello("bob"))
        forged_reply = wire(attacker.accept_session_hello(hello))
        self.assert_refused("identity_changed",
                            a.complete_session_hello, forged_reply)
        self.assertNotIn("bob", a.sessions)
        # Pending hello survives: the genuine reply still completes.
        reply = wire(b.accept_session_hello(hello))
        a.complete_session_hello(reply)
        envelope_roundtrip(self, a, b, "bob")

    def test_tampered_ephemeral_key_refused_when_pinned(self):
        a, b = make_pair()
        b.trust.pin(a.machine_identity.public_record())
        hello = a.start_session_hello("bob")
        # Relay swaps in its own ephemeral key to MITM the DH.
        relay = SessionEndpoint("alice", "bob")
        tampered = dict(hello, ephemeral_public_key=
                        relay.start()["ephemeral_public_key"])
        self.assert_refused("session_identity_error",
                            b.accept_session_hello, wire(tampered))
        self.assertNotIn("alice", b.sessions)
        reply = b.accept_session_hello(wire(hello))
        a.complete_session_hello(wire(reply))
        envelope_roundtrip(self, a, b, "bob")

    def test_tampered_hello_fields_break_signature(self):
        a, b = make_pair()
        hello = a.start_session_hello("bob")
        attacker = make_machine("alice", identity=True)
        tampers = {
            "session_id": dict(hello, session_id="f" * 32),
            "epoch": dict(hello, epoch=2),
            "to": dict(hello, to="mallory"),
            "from": dict(hello, **{"from": "mallory"}),
            "capabilities": dict(
                hello, capabilities=["session-v1", "padding", "x"]),
            "identity_record": dict(
                hello, identity_record=
                attacker.machine_identity.public_record()),
            "identity_sig": dict(hello, identity_sig="AAAA"),
            "sig_stripped_record_kept": {
                k: v for k, v in hello.items()
                if k != "identity_sig"},
        }
        for field, bad in tampers.items():
            with self.subTest(field=field):
                self.assert_refused("session_identity_error",
                                    b.accept_session_hello, wire(bad))
                self.assertIsNone(b.trust.get("alice"))
                self.assertNotIn("alice", b.sessions)
        # The genuine hello is unaffected by the relay's copies.
        reply = b.accept_session_hello(wire(hello))
        a.complete_session_hello(wire(reply))
        envelope_roundtrip(self, a, b, "bob")

    def test_unsigned_hello_refused_when_pinned(self):
        a, b = make_pair()
        a.establish_session(b)
        b.close_session("alice")
        raw = SessionEndpoint("alice", "bob")  # no identity at all
        self.assert_refused("session_identity_error",
                            b.accept_session_hello, wire(raw.start()))
        self.assertNotIn("alice", b.sessions)

    def test_unsigned_reply_refused_when_pinned(self):
        a, b = make_pair()
        a.trust.pin(b.machine_identity.public_record())
        hello = wire(a.start_session_hello("bob"))
        raw_bob = SessionEndpoint("bob", "alice")
        unsigned_reply = wire(raw_bob.accept(hello))
        self.assert_refused("session_identity_error",
                            a.complete_session_hello, unsigned_reply)
        self.assertNotIn("bob", a.sessions)
        reply = wire(b.accept_session_hello(hello))
        a.complete_session_hello(reply)
        envelope_roundtrip(self, a, b, "bob")

    def test_unsigned_refused_require_identity(self):
        # Responder requires identity; unsigned initiator refused
        # even with no pin.
        _a, b = make_pair(b_kwargs={"require_identity": True})
        raw = SessionEndpoint("alice", "bob")
        self.assert_refused("session_identity_error",
                            b.accept_session_hello, wire(raw.start()))
        self.assertNotIn("alice", b.sessions)
        # Initiator requires identity; identity-less responder's
        # unsigned reply refused at complete time.
        a2, b2 = make_pair(
            a_kwargs={"identity": True, "require_identity": True},
            b_kwargs={})
        hello = wire(a2.start_session_hello("bob"))
        reply = wire(b2.accept_session_hello(hello))
        self.assert_refused("session_identity_error",
                            a2.complete_session_hello, reply)
        self.assertNotIn("bob", a2.sessions)

    def test_establish_refuses_changed_identity_and_rolls_back(self):
        a, b = make_pair()
        a.establish_session(b)
        a.close_session("bob")
        b.close_session("alice")
        impostor = make_machine("alice", identity=True)
        self.assert_refused("identity_changed",
                            impostor.establish_session, b)
        # No half-open session or pending hello on either side, and
        # bob's pin still names the real alice.
        self.assertNotIn("bob", impostor.sessions)
        self.assertNotIn("bob", impostor._pending_sessions)
        self.assertNotIn("alice", b.sessions)
        self.assertEqual(b.trust.get("alice")["fingerprint"],
                         a.machine_identity.fingerprint)
        # The real alice can still establish.
        self.assertEqual(a.establish_session(b), "session-v1")
        envelope_roundtrip(self, a, b, "bob")

    def test_revoked_identity_refused(self):
        a, b = make_pair()
        self.assertTrue(b.accept_revocation(a.revoke_self("test")))
        hello = wire(a.start_session_hello("bob"))
        self.assert_refused("identity_revoked",
                            b.accept_session_hello, hello)
        self.assertNotIn("alice", b.sessions)

    def test_replayed_hello_cannot_displace_live_session(self):
        a, b = make_pair()
        hello = wire(a.start_session_hello("bob"))
        reply = wire(b.accept_session_hello(hello))
        a.complete_session_hello(reply)
        live = b.sessions["alice"]
        # Relay replays the captured (genuinely signed) hello.
        self.assert_refused("bad_session",
                            b.accept_session_hello, wire(hello))
        self.assertIs(b.sessions["alice"], live)
        envelope_roundtrip(self, a, b, "bob")


@needs_signed
class TestSignedRekey(SessionTestCase):
    def setUp(self):
        self.a, self.b = make_pair()
        self.a.establish_session(self.b)
        envelope_roundtrip(self, self.a, self.b, "bob")

    def test_signed_rekey_json_roundtrip(self):
        hello = wire(self.a.start_session_rekey("bob"))
        self.assertEqual(hello["epoch"], 2)
        self.assertEqual(hello["identity_record"]["name"], "alice")
        self.assertIn("identity_sig", hello)
        reply = wire(self.b.accept_session_rekey(hello))
        self.assertEqual(reply["identity_record"]["name"], "bob")
        self.assertIn("identity_sig", reply)
        self.a.complete_session_rekey(reply)
        self.assertEqual(self.a.sessions["bob"].epoch, 2)
        self.assertEqual(self.b.sessions["alice"].epoch, 2)
        self.assertTrue(
            self.a.sessions["bob"].identity_authenticated)
        envelope_roundtrip(self, self.a, self.b, "bob", x=9)
        envelope_roundtrip(self, self.b, self.a, "alice", x=9)

    def test_tampered_rekey_hello_refused_epoch_intact(self):
        hello = self.a.start_session_rekey("bob")
        relay = SessionEndpoint("alice", "bob")
        tampered = dict(hello, ephemeral_public_key=
                        relay.start()["ephemeral_public_key"])
        self.assert_refused("session_identity_error",
                            self.b.accept_session_rekey, wire(tampered))
        self.assertEqual(self.b.sessions["alice"].epoch, 1)
        # Genuine hello still completes the rekey.
        reply = wire(self.b.accept_session_rekey(wire(hello)))
        self.a.complete_session_rekey(reply)
        self.assertEqual(self.a.sessions["bob"].epoch, 2)
        envelope_roundtrip(self, self.a, self.b, "bob")

    def test_unsigned_rekey_hello_refused_when_pinned(self):
        # Raw endpoint rekey hello carries no signature.
        hello = self.a.sessions["bob"].rekey()
        self.assertNotIn("identity_sig", hello)
        self.assert_refused("session_identity_error",
                            self.b.accept_session_rekey, wire(hello))
        self.assertEqual(self.b.sessions["alice"].epoch, 1)
        # Signing the same hello (pending state is unchanged) works.
        signed = sign_session_handshake(
            hello, self.a.machine_identity)
        reply = wire(self.b.accept_session_rekey(wire(signed)))
        self.a.complete_session_rekey(reply)
        self.assertEqual(self.a.sessions["bob"].epoch, 2)
        envelope_roundtrip(self, self.a, self.b, "bob")

    def test_tampered_rekey_reply_refused_then_genuine(self):
        hello = wire(self.a.start_session_rekey("bob"))
        reply = self.b.accept_session_rekey(hello)
        relay = SessionEndpoint("bob", "alice")
        tampered = dict(reply, ephemeral_public_key=
                        relay.start()["ephemeral_public_key"])
        self.assert_refused("session_identity_error",
                            self.a.complete_session_rekey,
                            wire(tampered))
        # Initiator stays on the old epoch with its pending rekey.
        self.assertEqual(self.a.sessions["bob"].epoch, 1)
        self.a.complete_session_rekey(wire(reply))
        self.assertEqual(self.a.sessions["bob"].epoch, 2)
        envelope_roundtrip(self, self.a, self.b, "bob")

    def test_attacker_rekey_hello_refused(self):
        attacker = make_machine("alice", identity=True)
        forged = wire(attacker.start_session_hello("bob"))
        self.assert_refused("identity_changed",
                            self.b.accept_session_rekey, forged)
        self.assertEqual(self.b.sessions["alice"].epoch, 1)
        envelope_roundtrip(self, self.a, self.b, "bob")


if __name__ == "__main__":
    unittest.main()
