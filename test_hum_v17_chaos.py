"""v1.7 chaos suite: hostile peers, broken networks, dying disks,
lying clocks. Deterministic; no real network, no sleeping.

Every scenario asserts exactly-once or explicit failure -- a write
tool (counting tool) must never double-execute, security state must
never silently reset, and logical time must govern authority.
"""
import asyncio
import copy
import json
import os
import tempfile
import time
import unittest
from unittest import mock

from hum import (Hum, Machine, ValidationError, validate_envelope)
from hum_bundle import (BundleError, BundleStore, fragment_bundle,
                        make_bundle, reassemble, validate_bundle)
from hum_capability import (UseTracker, authorize, issue)
from hum_identity import MachineIdentity
from hum_rosetta import RosettaError, create_archive, read_archive
from hum_session import SessionEndpoint


def counting_machine(name="dest", approver=None, **kwargs):
    machine = Machine(name, approver=approver or (lambda *a: True),
                      **kwargs)
    calls = {"write": 0, "read": 0}

    def write_note(text: str) -> dict:
        calls["write"] += 1
        return {"written": text}

    def fetch_signal(channel: str) -> dict:
        calls["read"] += 1
        return {"channel": channel}

    machine.register_tool(write_note)
    machine.register_tool(fetch_signal)
    return machine, calls


def envelope(sender="peer", tool="write_note", args=None, **extra):
    env = {"hum": "0.2", "from": sender, "tool": tool,
           "args": args if args is not None else {"text": "hi"},
           "register": ".san", "base": 9, "identity": 0,
           "ts": time.time(), "nonce": "chaos-nonce-1"}
    env.update(extra)
    return env


class TestEnvelopeChaos(unittest.TestCase):
    def test_duplicate_unsigned_write_executes_once(self):
        machine, calls = counting_machine()
        env = envelope()
        first = machine.receive(copy.deepcopy(env))
        second = machine.receive(copy.deepcopy(env))
        self.assertEqual(calls["write"], 1)
        self.assertNotIn("error", first)
        self.assertEqual(second.get("code"), "replay_detected")

    def test_duplicate_unsigned_read_keeps_legacy_replay(self):
        machine, calls = counting_machine()
        env = envelope(tool="fetch_signal",
                       args={"channel": "ante"}, register=".kun")
        machine.receive(copy.deepcopy(env))
        machine.receive(copy.deepcopy(env))
        self.assertEqual(calls["read"], 2)

    def test_duplicate_signed_write_executes_once(self):
        machine, calls = counting_machine(secret=b"chaos-secret")
        sender = Machine("peer", secret=b"chaos-secret")
        env = sender.envelope("write_note", {"text": "hi"}, ".san")
        machine.receive(copy.deepcopy(env))
        with self.assertRaises(Exception) as ctx:
            machine.receive(copy.deepcopy(env))
        self.assertEqual(getattr(ctx.exception, "code", None),
                         "replay_detected")
        self.assertEqual(calls["write"], 1)

    def test_corrupted_envelope_never_executes(self):
        machine, calls = counting_machine()
        for mutate in (
                lambda e: e.update(tool="write_note\x00"),
                lambda e: e.update(args={"text": ["x"] * 200000}),
                lambda e: e.update(**{"from": "x" * 5000}),
                lambda e: e.update(ts=float("inf")),
                lambda e: e.update(identity=2 ** 5000)):
            env = envelope()
            mutate(env)
            try:
                reply = machine.receive(env)
                self.assertIn("error", reply)
            except Exception as exc:
                self.assertTrue(getattr(exc, "code", None),
                                f"unstructured {exc!r}")
        self.assertEqual(calls["write"], 0)

    def test_deeply_nested_args_refused_not_recursion(self):
        machine, calls = counting_machine()
        nested = current = {}
        for _ in range(500):
            current["a"] = {}
            current = current["a"]
        env = envelope(args={"text": nested})
        with self.assertRaises(Exception) as ctx:
            machine.receive(env)
        self.assertIn(getattr(ctx.exception, "code", None),
                      ("too_large", "bad_envelope", "too_deep"))
        self.assertEqual(calls["write"], 0)

    def test_reordered_and_duplicated_batch_isolated(self):
        hum = Hum(approver=lambda *a: True)
        calls = {"n": 0}

        def write_note(text: str) -> dict:
            calls["n"] += 1
            return {"ok": text}

        hum.register(write_note)
        results = hum.call_many([
            ("write_note", {"text": "a"}), 123, "junk",
            {"tool": "write_note", "args": {"text": "b"}},
            {"tool": 42, "args": {}}])
        self.assertEqual(calls["n"], 2)
        self.assertEqual([r["ok"] for r in results],
                         [True, False, False, True, False])
        with self.assertRaises(Exception):
            hum.call_many(None)
        with self.assertRaises(Exception):
            hum.call_many("abc")
        with self.assertRaises(Exception):
            hum.call_many([("write_note", {"text": "x"})] * 2000)
        self.assertEqual(calls["n"], 2)


class TestApprovalChaos(unittest.TestCase):
    def test_approver_refusal_exception_timeout_never_execute(self):
        for approver in (lambda *a: False,
                         lambda *a: (_ for _ in ()).throw(
                             RuntimeError("approver died")),
                         lambda *a: (_ for _ in ()).throw(
                             TimeoutError("approver timed out"))):
            machine, calls = counting_machine(approver=approver)
            reply = machine.receive(envelope())
            self.assertIn("error", reply)
            self.assertEqual(calls["write"], 0)


class TestBundleChaos(unittest.TestCase):
    def _bundle(self, dest="mars", payload=None):
        return make_bundle(
            "earth", dest,
            payload or {"hum": "0.2", "from": "earth",
                        "tool": "write_note",
                        "args": {"text": "hi"}, "register": ".san",
                        "base": 9},
            created={"node": "earth", "lamport": 1,
                     "vector": {"earth": 1}},
            max_hops=16, max_age=10000, custody=True)

    def test_duplicate_bundle_delivers_once(self):
        store = BundleStore("mars")
        bundle = self._bundle()
        first = store.receive(copy.deepcopy(bundle))
        second = store.receive(copy.deepcopy(bundle))
        self.assertEqual(first["status"], "delivered")
        self.assertEqual(second["status"], "duplicate")
        self.assertNotIn("payload", second)

    def test_corrupted_bundle_refused(self):
        store = BundleStore("mars")
        bundle = self._bundle()
        bundle["payload"]["args"]["text"] = "tampered"
        with self.assertRaises(BundleError):
            store.receive(bundle)
        self.assertEqual(len(store), 0)

    def test_reordered_fragments_reassemble(self):
        bundle = self._bundle(payload={
            "hum": "0.2", "from": "earth", "tool": "write_note",
            "args": {"text": "x" * 5000}, "register": ".san",
            "base": 9})
        fragments = fragment_bundle(bundle, 1000)
        self.assertGreater(len(fragments), 1)
        restored = reassemble(list(reversed(fragments)))
        self.assertEqual(restored["bundle_id"], bundle["bundle_id"])
        with self.assertRaises(BundleError):
            reassemble(fragments[:-1])  # dropped fragment: explicit

    def test_forged_unsigned_custody_ack_refused(self):
        earth = BundleStore("earth")
        bundle = earth.create("mars", self._bundle()["payload"],
                              custody=True)
        mars = BundleStore("mars")
        result = mars.receive(copy.deepcopy(bundle))
        ack = result["custody_ack"]
        # Unsigned external ack must not release custody (v1.7).
        forged = earth.apply_custody_ack(copy.deepcopy(ack))
        self.assertEqual(forged["status"], "refused")
        self.assertIn(bundle["bundle_id"], earth.bundle_ids())

    def test_peer_death_mid_custody_recovers_from_disk(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            relay = BundleStore("relay", path=path)
            bundle = self._bundle(dest="mars")
            relay.receive(copy.deepcopy(bundle))
            self.assertIn(bundle["bundle_id"], relay.bundle_ids())
            del relay  # peer death: process gone, disk remains
            revived = BundleStore("relay", path=path)
            self.assertIn(bundle["bundle_id"], revived.bundle_ids())
            mars = BundleStore("mars")
            result = revived.forward_to(mars, bundle["bundle_id"])
            self.assertEqual(result["status"], "delivered")

    def test_disk_full_persist_rolls_back(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            store = BundleStore("mars", path=path)
            bundle = self._bundle()
            with mock.patch("hum_bundle.atomic_write_bytes",
                            side_effect=OSError("disk full")):
                with self.assertRaises(BundleError) as ctx:
                    store.receive(copy.deepcopy(bundle))
            self.assertEqual(ctx.exception.code, "store_io")
            # Rolled back: not delivered, retry succeeds exactly once.
            self.assertEqual(len(store.delivered), 0)
            retry = store.receive(copy.deepcopy(bundle))
            self.assertEqual(retry["status"], "delivered")
            again = store.receive(copy.deepcopy(bundle))
            self.assertEqual(again["status"], "duplicate")

    def test_corrupt_store_security_state_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            store = BundleStore("mars", path=path)
            store.receive(self._bundle())
            with open(path, encoding="utf-8") as handle:
                state = json.load(handle)
            state["delivered"] = ["not-a-bundle-id"]
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
            with self.assertRaises(BundleError) as ctx:
                BundleStore("mars", path=path)
            self.assertEqual(ctx.exception.code, "store_corrupt")

    def test_bundle_flood_quota_and_legitimate_peer(self):
        store = BundleStore("relay", max_bundles=100,
                            per_source_quota=5)
        for i in range(20):
            bundle = make_bundle(
                "flooder", "mars",
                {"hum": "0.2", "from": "flooder",
                 "tool": "fetch_signal", "args": {"channel": str(i)},
                 "register": ".kun", "base": 9},
                created={"node": "flooder", "lamport": i + 1,
                         "vector": {"flooder": i + 1}},
                max_hops=16, max_age=10000)
            store.receive(bundle)
        flooder_held = [b for b in store.bundle_ids()
                        if store.get(b)["source"] == "flooder"]
        self.assertLessEqual(len(flooder_held), 5)
        legit = self._bundle(dest="mars")
        result = store.receive(legit)
        self.assertIn(result["status"], ("stored", "delivered"))


class TestDiskChaos(unittest.TestCase):
    def test_readonly_audit_log_write_never_executes(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "ledger.jsonl")
            hum = Hum(approver=lambda *a: True, ledger_path=ledger)
            calls = {"n": 0}

            def write_note(text: str) -> dict:
                calls["n"] += 1
                return {"ok": True}

            hum.register(write_note)
            hum.wrap("write_note")(text="first")
            self.assertEqual(calls["n"], 1)
            # Ledger becomes unwritable (disk/FS failure). A
            # directory in its place fails even for root, unlike
            # chmod in a root test container.
            os.unlink(ledger)
            os.mkdir(ledger)
            with self.assertRaises(Exception) as ctx:
                hum.wrap("write_note")(text="second")
            self.assertEqual(
                getattr(ctx.exception, "code", None),
                "audit_unavailable")
            self.assertEqual(calls["n"], 1)  # never executed unaudited

    def test_corrupt_capability_tracker_refused(self):
        tracker = UseTracker()
        state = tracker.to_dict()
        state["uses"] = {"x" * 5000: 1}
        with self.assertRaises(Exception) as ctx:
            UseTracker.from_dict(state)
        self.assertTrue(getattr(ctx.exception, "code", None))
        state = tracker.to_dict()
        state["surprise"] = True
        with self.assertRaises(Exception):
            UseTracker.from_dict(state)

    def test_corrupt_rosetta_never_wrong_bytes(self):
        archive = create_archive({"note.txt": b"important\n"})
        for offset in (0, 100, len(archive) // 2, len(archive) - 1):
            damaged = bytearray(archive)
            damaged[offset] ^= 0xFF
            try:
                recovered = read_archive(bytes(damaged))
                entry = recovered.entries.get("note.txt")
                self.assertIn(entry, (None, b"important\n"))
            except RosettaError:
                pass  # explicit refusal is correct
        with self.assertRaises(RosettaError):
            read_archive(b"not an archive at all")

    def test_corrupt_trust_state_refused_on_load(self):
        with tempfile.TemporaryDirectory() as td:
            machine, _calls = counting_machine(state_dir=td)
            machine.save_state()
            state_path = os.path.join(td, "state.json")
            with open(state_path, encoding="utf-8") as handle:
                state = json.load(handle)
            state["trust_pins"] = {"peer": {
                "name": "peer", "backend": "hmac",
                "fingerprint": "zz", "public_key": None}}
            with open(state_path, "w", encoding="utf-8") as handle:
                json.dump(state, handle)
            with self.assertRaises(Exception) as ctx:
                Machine.load_state(td)
            self.assertEqual(getattr(ctx.exception, "code", None),
                             "state_corrupt")


class TestClockChaos(unittest.TestCase):
    def test_bundle_logical_age_ignores_wall_hint(self):
        store = BundleStore("relay")
        bundle = make_bundle(
            "earth", "mars",
            {"hum": "0.2", "from": "earth", "tool": "fetch_signal",
             "args": {"channel": "ante"}, "register": ".kun",
             "base": 9},
            created={"node": "earth", "lamport": 1,
                     "vector": {"earth": 1}},
            max_hops=16, max_age=5, wall_hint=10 ** 15)
        store.receive(bundle)
        # Wall clock claims year 33658; logical age still governs.
        expired = store.tick(10)
        self.assertIn(bundle["bundle_id"],
                      [b["bundle_id"] for b in expired]
                      if expired and isinstance(expired[0], dict)
                      else expired)

    def test_capability_expiry_logical_not_wall(self):
        issuer = MachineIdentity.from_secret("issuer", "chaos-issuer-secret-0123456789")
        subject = MachineIdentity.from_secret("subject",
                                              "chaos-subject-secret-0123456789")
        token = issue(issuer, subject, subject, ["fetch_signal"],
                      ["read"], expires_logical=100,
                      token_id="cd" * 16)
        request = {"tool": "fetch_signal", "effect": "read",
                   "register": ".kun", "args": {"channel": "ante"},
                   "audience": {"name": "subject",
                                "fingerprint": subject.fingerprint},
                   "presenter": {"name": "subject",
                                 "fingerprint": subject.fingerprint}}
        context = {"trusted_roots": [issuer.fingerprint],
                   "peer_secrets": {"issuer": "chaos-issuer-secret-0123456789",
                                    "subject": "chaos-subject-secret-0123456789"},
                   "require_pop": False, "consume": False}
        with mock.patch("time.time", return_value=0):
            early = authorize([token], request,
                              {**context, "logical_now": 50})
        with mock.patch("time.time", return_value=10 ** 12):
            late = authorize([token], request,
                             {**context, "logical_now": 101})
            still = authorize([token], request,
                              {**context, "logical_now": 50})
        self.assertTrue(early.allow, early)
        self.assertFalse(late.allow)   # logical expiry governs
        self.assertTrue(still.allow)   # wall jump gains/loses nothing

    def test_session_wall_clock_backward_no_authority(self):
        clock = {"now": 1000.0}
        alice = SessionEndpoint("alice", "bob",
                                clock=lambda: clock["now"])
        bob = SessionEndpoint("bob", "alice",
                              clock=lambda: clock["now"])
        reply = bob.accept(alice.start())
        alice.complete(reply)
        sealed = alice.seal(b"hello")
        self.assertEqual(bob.open(sealed), b"hello")
        # Replay after wall clock jumps backward: seq still refuses.
        clock["now"] = 0.0
        with self.assertRaises(Exception):
            bob.open(sealed)
        clock["now"] = 10 ** 12
        # Forward jump expires the session by age: rekey required,
        # no silent authority extension.
        self.assertTrue(alice.needs_rekey())


class TestSessionStreamChaos(unittest.TestCase):
    def test_peer_death_mid_session_state_consistent(self):
        alice_machine, _ = counting_machine("alice")
        bob_machine, calls = counting_machine("bob")
        alice_machine.establish_session(bob_machine)
        bob_machine.close_session("alice")  # peer death
        env = alice_machine.envelope(
            "write_note", {"text": "hi"}, ".san", session="bob")
        reply = bob_machine.receive(env)
        self.assertIn("error", reply)
        self.assertEqual(calls["write"], 0)
        # Re-establish cleanly after death.
        alice_machine.close_session("bob")
        alice_machine.establish_session(bob_machine)
        env = alice_machine.envelope(
            "write_note", {"text": "hi"}, ".san", session="bob")
        reply = bob_machine.receive(env)
        self.assertNotIn("error", reply)
        self.assertEqual(calls["write"], 1)

    def test_stream_producer_death_explicit_error(self):
        machine = Machine("streamer")

        async def stream_items(count: int):
            yield {"n": 1}
            raise RuntimeError("producer died")

        machine.register_channel(stream_items)

        async def collect():
            events = []
            env = {"hum": "0.2", "from": "peer",
                   "tool": "stream_items", "args": {"count": 3},
                   "register": ".chan", "base": 9, "identity": 0,
                   "ts": time.time(), "nonce": "stream-1"}
            async for reply in machine.receive_stream(env):
                events.append(reply.get("event"))
            return events

        events = asyncio.run(collect())
        self.assertEqual(events[0], "item")
        self.assertEqual(events[-1], "error")

    def test_session_flood_cap_established_never_displaced(self):
        machine, _ = counting_machine("hub")
        for i in range(5):
            peer = Machine(f"peer-{i}")
            machine.establish_session(peer)
        self.assertEqual(len(machine.sessions), 5)
        # A replayed hello from an established peer is refused.
        hello_peer = Machine("peer-0")
        hello = hello_peer.start_session_hello("hub")
        with self.assertRaises(Exception):
            machine.accept_session_hello(hello)
        self.assertEqual(len(machine.sessions), 5)


class TestResourceChaos(unittest.TestCase):
    def test_envelope_flood_rate_limited_legitimate_served(self):
        machine, calls = counting_machine(
            peer_rate=(0.001, 3))  # burst 3, near-zero refill
        replies = []
        for i in range(10):
            env = envelope(tool="fetch_signal",
                           args={"channel": "ante"}, register=".kun",
                           nonce=f"flood-{i}")
            replies.append(machine.receive(env))
        limited = [r for r in replies
                   if r.get("code") == "rate_limited"]
        self.assertTrue(limited, replies)
        legit = envelope(sender="legit", tool="fetch_signal",
                         args={"channel": "ante"}, register=".kun",
                         nonce="legit-1")
        reply = machine.receive(legit)
        self.assertNotIn("error", reply)

    def test_giant_declared_lengths_refused(self):
        from hum_binary import BinaryError, decode
        from hum_crypto import validate_sealed
        # Declared huge list, tiny actual payload.
        with self.assertRaises(BinaryError):
            decode(bytes([0x90]) + (10 ** 9).to_bytes(5, "little"))
        sealed = {"v": 1,
                  "alg": "x25519-hkdf-sha256-aes256ctr-hmacsha256",
                  "recipient": "machine-b",
                  "recipient_fingerprint": "4f" * 32,
                  "ephemeral_public_key": "x" * 9000,
                  "iv": "AAECAwQFBgcICQoLDA0ODw==",
                  "ciphertext": "ZmFrZQ==",
                  "tag": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                  "padding": -4096}
        with self.assertRaises(Exception) as ctx:
            validate_sealed(sealed)
        self.assertTrue(getattr(ctx.exception, "code", None))

    def test_validate_envelope_bounds(self):
        env = envelope()
        env["args"] = {"text": "x" * 2_000_000}
        with self.assertRaises(Exception) as ctx:
            validate_envelope(env)
        self.assertEqual(getattr(ctx.exception, "code", None),
                         "too_large")


if __name__ == "__main__":
    unittest.main()
