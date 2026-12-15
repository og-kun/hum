"""v0.8: forward-secret sessions + padding (hum_session)."""
import base64
import json
import unittest

from hum_crypto import x25519_available
from hum_identity import IdentityError
from hum_session import (PADDING_BUCKETS, SESSION_ALG, SessionEndpoint,
                         negotiate_session, pad_payload, unpad_payload)

needs_x25519 = unittest.skipUnless(
    x25519_available(), "openssl X25519 unavailable")


def make_pair(a_kwargs=None, b_kwargs=None):
    a = SessionEndpoint("alice", peer_name="bob", **(a_kwargs or {}))
    b = SessionEndpoint("bob", peer_name="alice", **(b_kwargs or {}))
    hello = a.start()
    reply = b.accept(hello)
    a.complete(reply)
    return a, b, hello, reply


def ct_len(sealed):
    return len(base64.b64decode(sealed["ciphertext"]))


@needs_x25519
class TestHandshake(unittest.TestCase):
    def test_handshake_both_sides(self):
        a, b, hello, reply = make_pair()
        self.assertEqual(hello["type"], "hum-session-hello")
        self.assertEqual(hello["v"], 1)
        self.assertEqual(hello["from"], "alice")
        self.assertEqual(hello["epoch"], 1)
        self.assertIn("session-v1", hello["capabilities"])
        self.assertIn("padding", hello["capabilities"])
        self.assertTrue(hello["ephemeral_public_key"])
        self.assertEqual(reply["type"], "hum-session-reply")
        self.assertEqual(reply["session_id"], hello["session_id"])
        self.assertNotEqual(reply["ephemeral_public_key"],
                            hello["ephemeral_public_key"])
        for endpoint, peer in ((a, "bob"), (b, "alice")):
            self.assertTrue(endpoint.established)
            self.assertEqual(endpoint.session_id, hello["session_id"])
            self.assertEqual(endpoint.epoch, 1)
            self.assertEqual(endpoint.peer_name, peer)
        # Ephemeral private keys are wiped once keys are derived.
        self.assertIsNone(a._pending_private)
        self.assertIsNone(b._pending_private)

    def test_seal_open_before_establishment_fails(self):
        a = SessionEndpoint("alice")
        with self.assertRaises(IdentityError) as ctx:
            a.seal(b"too soon")
        self.assertEqual(ctx.exception.code, "session_not_established")
        hello = a.start()
        with self.assertRaises(IdentityError) as ctx:
            a.seal(b"still pending")
        self.assertEqual(ctx.exception.code, "session_not_established")
        b = SessionEndpoint("bob")
        b.accept(hello)
        with self.assertRaises(IdentityError) as ctx:
            b.open({"v": 1, "alg": SESSION_ALG,
                    "session_id": "someone-else", "epoch": 1, "seq": 1,
                    "iv": "", "ciphertext": "", "tag": "",
                    "padding": 0})
        self.assertEqual(ctx.exception.code, "bad_session")

    def test_bad_hello_rejected(self):
        a = SessionEndpoint("alice", peer_name="bob")
        hello = a.start()
        b = SessionEndpoint("bob", peer_name="alice")
        for bad in (dict(hello, type="nope"),
                    dict(hello, **{"from": "mallory"}),
                    dict(hello, capabilities=["sealed-v1"]),
                    dict(hello, ephemeral_public_key="not a pem")):
            with self.assertRaises(IdentityError) as ctx:
                b.accept(bad)
            self.assertEqual(ctx.exception.code, "bad_session")
            self.assertFalse(b.established)
        # A clean hello still works after the failures.
        reply = b.accept(hello)
        a.complete(reply)
        self.assertTrue(a.established and b.established)


@needs_x25519
class TestSealOpen(unittest.TestCase):
    def test_bidirectional_seal_open(self):
        a, b, _hello, _reply = make_pair()
        sealed = a.seal(b"hello bob", aad=b"ctx")
        self.assertEqual(sealed["v"], 1)
        self.assertEqual(sealed["alg"], SESSION_ALG)
        self.assertEqual(sealed["session_id"], a.session_id)
        self.assertEqual(sealed["epoch"], 1)
        self.assertEqual(sealed["seq"], 1)
        self.assertEqual(sealed["padding"], 0)
        self.assertEqual(b.open(sealed, aad=b"ctx"), b"hello bob")

        reply = b.seal(b"hello alice")
        self.assertEqual(reply["seq"], 1)  # per-direction seq
        self.assertEqual(a.open(reply), b"hello alice")

        second = a.seal(b"again")
        self.assertEqual(second["seq"], 2)
        self.assertEqual(b.open(second), b"again")
        # Empty payload round-trips through the length frame.
        self.assertEqual(b.open(a.seal(b"")), b"")

    def test_relay_sees_no_plaintext(self):
        a, b, hello, reply = make_pair()
        sealed = a.seal(b"the secret is hunter2", padding=True)
        wire = json.dumps([hello, reply, sealed])
        self.assertNotIn("hunter2", wire)
        self.assertNotIn("the secret", wire)
        self.assertEqual(b.open(sealed), b"the secret is hunter2")

    def test_tamper_and_aad_mismatch_fail(self):
        a, b, _h, _r = make_pair()
        sealed = a.seal(b"payload", aad=b"aad")
        raw = bytearray(base64.b64decode(sealed["ciphertext"]))
        raw[0] ^= 1
        tampered = dict(
            sealed,
            ciphertext=base64.b64encode(bytes(raw)).decode())
        for bad, aad in ((tampered, b"aad"), (sealed, b"other-aad"),
                         (dict(sealed, seq=99), b"aad"),
                         (dict(sealed, padding=256), b"aad")):
            with self.assertRaises(IdentityError) as ctx:
                b.open(bad, aad=aad)
            self.assertEqual(ctx.exception.code, "decrypt_failed")
        # Failed opens do not burn the genuine message's seq.
        self.assertEqual(b.open(sealed, aad=b"aad"), b"payload")

    def test_replay_and_out_of_order_fail(self):
        a, b, _h, _r = make_pair()
        first = a.seal(b"first")
        second = a.seal(b"second")
        self.assertEqual(b.open(second), b"second")
        with self.assertRaises(IdentityError) as ctx:
            b.open(first)  # older seq after a newer one
        self.assertEqual(ctx.exception.code, "session_replay")
        with self.assertRaises(IdentityError) as ctx:
            b.open(second)  # exact replay
        self.assertEqual(ctx.exception.code, "session_replay")


@needs_x25519
class TestRekeyAndClose(unittest.TestCase):
    def test_rekey_epoch_increments_and_old_epoch_fails(self):
        a, b, _h, _r = make_pair()
        self.assertEqual(b.open(a.seal(b"epoch one")), b"epoch one")
        stale = a.seal(b"sealed before rekey, opened after")
        old_send_key = a._send_enc_key
        self.assertTrue(any(old_send_key))

        hello = a.rekey()
        self.assertEqual(hello["session_id"], a.session_id)
        self.assertEqual(hello["epoch"], 2)
        reply = b.accept_rekey(hello)
        self.assertEqual(b.epoch, 2)
        a.complete_rekey(reply)
        self.assertEqual(a.epoch, 2)
        # Old key material was overwritten in place, not just dropped.
        self.assertTrue(all(byte == 0 for byte in old_send_key))

        with self.assertRaises(IdentityError) as ctx:
            b.open(stale)
        self.assertEqual(ctx.exception.code, "bad_session")

        # New epoch works both ways; seq keeps increasing across it.
        sealed = a.seal(b"epoch two")
        self.assertEqual(sealed["epoch"], 2)
        self.assertEqual(sealed["seq"], 3)
        self.assertEqual(b.open(sealed), b"epoch two")
        self.assertEqual(a.open(b.seal(b"back at you")), b"back at you")

    def test_responder_can_initiate_rekey(self):
        a, b, _h, _r = make_pair()
        self.assertEqual(a.open(b.seal(b"hi")), b"hi")
        hello = b.rekey()
        reply = a.accept_rekey(hello)
        b.complete_rekey(reply)
        self.assertEqual((a.epoch, b.epoch), (2, 2))
        self.assertEqual(b.open(a.seal(b"still works")), b"still works")
        self.assertEqual(a.open(b.seal(b"both ways")), b"both ways")

    def test_simultaneous_rekey_initiator_wins(self):
        a, b, _h, _r = make_pair()
        hello_a = a.rekey()
        hello_b = b.rekey()
        with self.assertRaises(IdentityError) as ctx:
            a.accept_rekey(hello_b)
        self.assertEqual(ctx.exception.code, "bad_session")
        # Responder abandons its own pending rekey and accepts.
        reply = b.accept_rekey(hello_a)
        a.complete_rekey(reply)
        self.assertEqual((a.epoch, b.epoch), (2, 2))
        self.assertEqual(b.open(a.seal(b"converged")), b"converged")
        self.assertEqual(a.open(b.seal(b"both ways")), b"both ways")

    def test_max_messages_triggers_needs_rekey(self):
        a, b, _h, _r = make_pair(a_kwargs={"max_messages": 2})
        self.assertFalse(a.needs_rekey())
        b.open(a.seal(b"one"))
        self.assertFalse(a.needs_rekey())
        b.open(a.seal(b"two"))
        self.assertTrue(a.needs_rekey())
        hello = a.rekey()
        a.complete_rekey(b.accept_rekey(hello))
        self.assertFalse(a.needs_rekey())

    def test_max_age_triggers_needs_rekey(self):
        now = [1000.0]
        a, _b, _h, _r = make_pair(
            a_kwargs={"max_age": 60, "clock": lambda: now[0]})
        self.assertFalse(a.needs_rekey())
        now[0] += 61
        self.assertTrue(a.needs_rekey())

    def test_close_wipes_keys_and_refuses_use(self):
        a, b, _h, _r = make_pair()
        sealed = b.seal(b"for alice")
        key_refs = [a._send_enc_key, a._send_mac_key,
                    a._recv_enc_key, a._recv_mac_key]
        self.assertTrue(all(any(key) for key in key_refs))
        a.close()
        a.close()  # idempotent
        self.assertTrue(a.closed)
        self.assertFalse(a.established)
        self.assertFalse(a.needs_rekey())
        for key in key_refs:
            self.assertTrue(all(byte == 0 for byte in key))
        self.assertIsNone(a._send_enc_key)
        self.assertIsNone(a._recv_mac_key)
        for action in (lambda: a.seal(b"x"),
                       lambda: a.open(sealed),
                       lambda: a.rekey(),
                       lambda: a.start()):
            with self.assertRaises(IdentityError) as ctx:
                action()
            self.assertEqual(ctx.exception.code, "session_closed")


class TestPadding(unittest.TestCase):
    def test_pad_unpad_framing(self):
        self.assertEqual(unpad_payload(pad_payload(b"abc")), b"abc")
        self.assertEqual(len(pad_payload(b"abc")), 7)  # 4-byte frame
        self.assertEqual(unpad_payload(pad_payload(b"")), b"")
        for bucket in PADDING_BUCKETS:
            padded = pad_payload(b"abc", bucket=bucket)
            self.assertEqual(len(padded), bucket)
            self.assertEqual(unpad_payload(padded), b"abc")
        # Auto picks the smallest bucket that fits the framed payload.
        self.assertEqual(len(pad_payload(b"x" * 10, bucket=True)), 256)
        self.assertEqual(len(pad_payload(b"x" * 300, bucket=True)), 1024)
        self.assertEqual(len(pad_payload(b"x" * 2000, bucket=True)), 4096)
        # Above the largest bucket: next multiple of 4096.
        big = pad_payload(b"x" * 5000, bucket=True)
        self.assertEqual(len(big), 8192)
        self.assertEqual(unpad_payload(big), b"x" * 5000)

    def test_bad_padding_rejected(self):
        with self.assertRaises(IdentityError) as ctx:
            pad_payload(b"x" * 300, bucket=256)  # framed > bucket
        self.assertEqual(ctx.exception.code, "bad_padding")
        for bad_bucket in (False, 512, "256", -1):
            with self.assertRaises(IdentityError) as ctx:
                pad_payload(b"x", bucket=bad_bucket)
            self.assertEqual(ctx.exception.code, "bad_padding")
        for bad in (b"", b"\x00\x00", (10).to_bytes(4, "big") + b"short",
                    pad_payload(b"abc", bucket=256)[:-1] + b"\x01"):
            with self.assertRaises(IdentityError) as ctx:
                unpad_payload(bad)
            self.assertEqual(ctx.exception.code, "bad_padding")


@needs_x25519
class TestPaddedSeal(unittest.TestCase):
    def test_padding_bucket_ciphertext_lengths_and_roundtrip(self):
        a, b, _h, _r = make_pair()
        for bucket in (256, 1024, 4096):
            sealed = a.seal(b"small secret", padding=bucket)
            self.assertEqual(sealed["padding"], bucket)
            self.assertEqual(ct_len(sealed), bucket)
            self.assertEqual(b.open(sealed), b"small secret")
        # Auto bucket: smallest that fits.
        sealed = a.seal(b"x" * 300, padding=True)
        self.assertEqual(sealed["padding"], 1024)
        self.assertEqual(ct_len(sealed), 1024)
        self.assertEqual(b.open(sealed), b"x" * 300)
        # Larger than the largest bucket pads to a 4096 multiple.
        sealed = a.seal(b"y" * 5000, padding=True)
        self.assertEqual(sealed["padding"], 8192)
        self.assertEqual(ct_len(sealed), 8192)
        self.assertEqual(b.open(sealed), b"y" * 5000)
        # Unpadded ciphertext is exactly framed length.
        sealed = a.seal(b"12345")
        self.assertEqual(sealed["padding"], 0)
        self.assertEqual(ct_len(sealed), 9)
        self.assertEqual(b.open(sealed), b"12345")

    def test_exact_bucket_too_small_fails_without_burning_seq(self):
        a, b, _h, _r = make_pair()
        with self.assertRaises(IdentityError) as ctx:
            a.seal(b"x" * 300, padding=256)
        self.assertEqual(ctx.exception.code, "bad_padding")
        sealed = a.seal(b"fits")
        self.assertEqual(sealed["seq"], 1)
        self.assertEqual(b.open(sealed), b"fits")


class TestNegotiate(unittest.TestCase):
    def test_negotiate_session_and_fallback(self):
        self.assertEqual(
            negotiate_session(["session-v1", "padding"],
                              ["padding", "session-v1"]),
            "session-v1")
        self.assertEqual(
            negotiate_session(["session-v1"], ["sealed-v1"]),
            "sealed-v1")
        self.assertEqual(negotiate_session([], ["session-v1"]),
                         "sealed-v1")
        self.assertEqual(negotiate_session(None, None), "sealed-v1")


if __name__ == "__main__":
    unittest.main()
