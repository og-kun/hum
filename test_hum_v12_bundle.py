"""v1.2 delay-tolerant bundle layer: simulation tests.

Deterministic, no sleeping, no network. "Mars latency" is modelled
as logical steps and partitions between in-process stores; wall
clocks are modelled as adversarial values in ``wall_hint`` that must
never influence ordering, expiry, or delivery.
"""
import copy
import json
import os
import random
import tempfile
import unittest

from hum_bundle import (
    BundleError, BundleStore, LamportClock, SeenSet, VectorClock,
    bundle_id_of, bundle_size, compare_vectors, fragment_bundle,
    is_expired, make_bundle, reassemble, sign_bundle, validate_bundle,
    verify_bundle_signature,
)


def envelope(tool="fetch_signal", **args):
    return {"hum": "0.2", "from": "earth", "tool": tool,
            "args": args or {"channel": "ante"}, "register": ".kun",
            "base": 9}


class LogicalClockTests(unittest.TestCase):
    def test_lamport_causal_order_despite_wall_skew(self):
        # Wall clocks: earth says t=1_000_000, mars says t=-50 (jumped
        # backwards), relay says t=7. Ordering must follow causality.
        earth, relay, mars = (LamportClock(n)
                              for n in ("earth", "relay", "mars"))
        wall = {"earth": 1_000_000, "relay": 7, "mars": -50}
        send = earth.tick()
        relay.update(send)
        forward = relay.tick()
        mars.update(forward)
        receive = mars.tick()
        self.assertLess(send, forward)
        self.assertLess(forward, receive)
        # Wall order disagrees (mars "earliest"); logical order wins.
        self.assertLess(wall["mars"], wall["earth"])

    def test_lamport_total_order_tiebreak_deterministic(self):
        a = {"node": "b-node", "lamport": 3}
        b = {"node": "a-node", "lamport": 3}
        self.assertLess(LamportClock.order_key_of(b),
                        LamportClock.order_key_of(a))

    def test_vector_clock_concurrency_and_merge(self):
        a, b = VectorClock("a"), VectorClock("b")
        a.tick(); a.tick()
        b.tick()
        self.assertEqual(a.compare(b), "concurrent")
        self.assertEqual(compare_vectors({"a": 1}, {"a": 2}), "before")
        self.assertEqual(compare_vectors({"a": 2}, {"a": 2}), "equal")
        self.assertEqual(compare_vectors({"a": 2}, {"a": 1}), "after")
        merged = b.merge(a)
        self.assertEqual(merged, {"a": 2, "b": 2})
        self.assertEqual(a.compare(b), "before")
        self.assertTrue(a.happens_before(b))

    def test_clock_validation_fail_closed(self):
        with self.assertRaises(BundleError):
            LamportClock("x", -1)
        with self.assertRaises(BundleError):
            VectorClock("x", {"y": True})
        with self.assertRaises(BundleError):
            compare_vectors({"a": 1}, {"b": -2})


class BundleFormatTests(unittest.TestCase):
    def setUp(self):
        self.store = BundleStore("earth")

    def test_content_addressed_id_and_round_trip(self):
        b = self.store.create("mars", envelope(), priority="expedited",
                              custody=True, max_hops=8, max_age=500)
        self.assertEqual(b["bundle_id"], bundle_id_of(b))
        wire = json.loads(json.dumps(b))  # survives JSON transport
        self.assertEqual(validate_bundle(wire)["bundle_id"],
                         b["bundle_id"])
        self.assertEqual(wire["created"]["node"], "earth")
        self.assertIn("vector", wire["created"])
        self.assertEqual(wire["lifetime"],
                         {"max_hops": 8, "max_age": 500})

    def test_tamper_rejected_fail_closed(self):
        b = self.store.create("mars", envelope())
        for mutate in (
                lambda x: x["payload"]["args"].update(channel="evil"),
                lambda x: x.update(destination="elsewhere"),
                lambda x: x.update(priority="expedited"),
                lambda x: x["lifetime"].update(max_hops=9999),
                lambda x: x.update(source="impostor")):
            bad = copy.deepcopy(b)
            mutate(bad)
            with self.assertRaises(BundleError) as cm:
                validate_bundle(bad)
            self.assertEqual(cm.exception.code, "bundle_tampered")
            with self.assertRaises(BundleError):
                BundleStore("mars").receive(bad)

    def test_unknown_version_and_field_fail_closed(self):
        b = self.store.create("mars", envelope())
        bad = dict(b, hum_bundle="99")
        with self.assertRaises(BundleError) as cm:
            validate_bundle(bad)
        self.assertEqual(cm.exception.code, "bad_bundle_version")
        bad = dict(b, surprise=True)
        with self.assertRaises(BundleError):
            validate_bundle(bad)

    def test_mutable_fields_bounded_by_budget(self):
        b = self.store.create("mars", envelope(), max_hops=4)
        relayed = copy.deepcopy(b)
        relayed["hops_remaining"] = 2      # legitimate decrement
        relayed["age"] = 10
        relayed["custodian"] = "relay"
        relayed["wall_hint"] = -999999     # untrusted, ignored
        validate_bundle(relayed)           # id still matches
        relayed["hops_remaining"] = 5      # widening the budget: no
        with self.assertRaises(BundleError):
            validate_bundle(relayed)

    def test_signed_bundle_reuses_identity(self):
        from hum_identity import MachineIdentity
        ident = MachineIdentity.from_secret("earth", b"s" * 32)
        store = BundleStore("earth", identity=ident)
        b = store.create("mars", envelope())
        self.assertIn("sig", b)
        self.assertTrue(verify_bundle_signature(b, peer_secret=b"s" * 32))
        self.assertFalse(verify_bundle_signature(b))  # HMAC needs secret
        self.assertFalse(verify_bundle_signature(
            b, peer_secret=b"x" * 32))
        # Signature survives relay mutation of mutable fields.
        relayed = copy.deepcopy(b)
        relayed["hops_remaining"] -= 1
        relayed["custodian"] = "relay"
        self.assertTrue(verify_bundle_signature(
            relayed, peer_secret=b"s" * 32))
        # A store requiring signatures refuses unsigned bundles.
        strict = BundleStore("mars", require_signature=True,
                             peer_secret=b"s" * 32)
        unsigned = BundleStore("earth").create("mars", envelope())
        with self.assertRaises(BundleError) as cm:
            strict.receive(unsigned)
        self.assertEqual(cm.exception.code, "signature_error")
        self.assertEqual(strict.receive(b)["status"], "delivered")
        # sign_bundle on an existing unsigned bundle.
        signed = sign_bundle(unsigned, ident)
        self.assertTrue(verify_bundle_signature(
            signed, peer_secret=b"s" * 32))


class MarsLatencySimulationTests(unittest.TestCase):
    def test_partition_then_heal_exactly_once(self):
        earth = BundleStore("earth")
        relay = BundleStore("relay")
        mars = BundleStore("mars")
        bundles = [earth.create("mars", envelope(n=i), custody=False)
                   for i in range(5)]
        # Partition: earth can reach relay, relay cannot reach mars.
        # Bundles accumulate; logical time passes (22 light-minutes
        # modelled as ticks); duplicates and reordering on the
        # earth->relay leg must not matter.
        rng = random.Random(42)
        wire = []
        for b in bundles:
            wire.extend([copy.deepcopy(b)] * 3)  # triplicated
        rng.shuffle(wire)
        for w in wire:
            relay.receive(w)
        self.assertEqual(len(relay), 5)  # duplicates suppressed
        relay.tick(22)
        earth.tick(22)
        # Heal: relay forwards everything, again duplicated/reordered.
        delivered = []
        outbound = []
        while True:
            nxt = relay.next_forward()
            if nxt is None:
                break
            outbound.append(nxt)
            relay._remove(nxt["bundle_id"])  # handed to the link
        outbound = outbound * 2
        rng.shuffle(outbound)
        for w in outbound:
            r = mars.receive(w)
            if r["status"] == "delivered":
                delivered.append(r["payload"]["args"]["n"])
        self.assertEqual(sorted(delivered), [0, 1, 2, 3, 4])
        self.assertEqual(len(delivered), 5)  # exactly once each

    def test_clock_skew_scenario(self):
        # Destination wall clock is a year behind, relay's jumps
        # forward mid-flight. Delivery and expiry ignore wall_hint.
        earth = BundleStore("earth")
        relay = BundleStore("relay")
        mars = BundleStore("mars")
        b = earth.create("mars", envelope(), max_age=100,
                         wall_hint=1_800_000_000)
        wire = copy.deepcopy(b)
        wire["wall_hint"] = 1_900_000_000   # relay clock jumps ahead
        relay.receive(wire)
        relay.tick(50)                      # half the age budget
        wire2 = relay.next_forward()
        wire2["wall_hint"] = 1_700_000_000  # mars clock a year behind
        r = mars.receive(wire2)
        self.assertEqual(r["status"], "delivered")
        # And a bundle whose logical age budget runs out expires even
        # though its wall hint claims it was just created.
        old = earth.create("mars", envelope(), max_age=5,
                           wall_hint=9_999_999_999)
        relay.receive(old)
        expired = relay.tick(6)
        self.assertIn(old["bundle_id"], expired)
        self.assertNotIn(old["bundle_id"], relay)

    def test_custody_chain_with_relay_death_and_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            a = BundleStore("a")
            b_path = os.path.join(td, "b-store.json")
            b = BundleStore("b", path=b_path)
            c = BundleStore("c")
            bundle = a.create("c", envelope(), custody=True)
            r = a.forward_to(b)
            self.assertEqual(r["custody"], "transferred")
            self.assertEqual(len(a), 0)     # a released responsibility
            self.assertEqual(len(b), 1)
            # B dies after accepting custody; a fresh process on the
            # same state file recovers the responsibility exactly.
            del b
            b2 = BundleStore("b", path=b_path)
            self.assertIn(bundle["bundle_id"], b2)
            self.assertEqual(
                b2.get(bundle["bundle_id"])["custodian"], "b")
            r = b2.forward_to(c)
            self.assertEqual(r["status"], "delivered")
            self.assertEqual(r["custody"], "transferred")
            self.assertEqual(len(b2), 0)

    def test_custody_refusal_sender_retains(self):
        a, b = BundleStore("a"), BundleStore("b")
        bundle = a.create("c", envelope(), custody=True)
        r = a.forward_to(b, accept_custody=False)
        self.assertEqual(r["status"], "refused")
        self.assertEqual(r["code"], "custody_refused")
        self.assertEqual(r["custody"], "retained")
        self.assertIn(bundle["bundle_id"], a)   # still a's problem
        self.assertEqual(len(b), 0)

    def test_hop_budget_expiry(self):
        a, b, c, d = (BundleStore(n) for n in "abcd")
        bundle = a.create("d", envelope(), max_hops=1)
        r = a.forward_to(b)          # consumes the single hop
        self.assertEqual(r["status"], "stored")
        r = b.forward_to(c, bundle["bundle_id"])  # no hops left
        self.assertEqual(r["status"], "expired")
        self.assertEqual(r["code"], "hop_limit")
        self.assertEqual(len(c), 0)
        # But zero hops remaining still delivers at the destination.
        direct = a.create("b", envelope(), max_hops=0)
        r = a.forward_to(b, direct["bundle_id"])
        self.assertEqual(r["status"], "delivered")

    def test_priority_queueing(self):
        relay = BundleStore("relay")
        src = BundleStore("earth")
        bulk = src.create("mars", envelope(n="bulk"), priority="bulk")
        normal = src.create("mars", envelope(n="n"), priority="normal")
        fast = src.create("mars", envelope(n="f"),
                          priority="expedited")
        for b in (bulk, normal, fast):
            relay.receive(b)
        order = []
        while relay.next_forward() is not None:
            nxt = relay.next_forward()
            order.append(nxt["bundle_id"])
            relay._remove(nxt["bundle_id"])
        self.assertEqual(order, [fast["bundle_id"], normal["bundle_id"],
                                 bulk["bundle_id"]])


class StoreBoundsTests(unittest.TestCase):
    def test_eviction_expired_then_lowest_priority_oldest(self):
        store = BundleStore("relay", max_bundles=3)
        src = BundleStore("earth")
        old_bulk = src.create("mars", envelope(n=1), priority="bulk",
                              max_age=2)
        new_bulk = src.create("mars", envelope(n=2), priority="bulk")
        normal = src.create("mars", envelope(n=3), priority="normal")
        for b in (old_bulk, new_bulk, normal):
            store.receive(b)
        store.tick(3)  # old_bulk expires out from under the bound
        self.assertNotIn(old_bulk["bundle_id"], store)
        extra = src.create("mars", envelope(n=4), priority="normal")
        store.receive(extra)
        self.assertEqual(len(store), 3)
        # Now full again: an expedited arrival evicts lowest-priority
        # oldest (new_bulk), never the normal bundles.
        fast = src.create("mars", envelope(n=5), priority="expedited")
        store.receive(fast)
        self.assertNotIn(new_bulk["bundle_id"], store)
        self.assertIn(normal["bundle_id"], store)
        self.assertIn(fast["bundle_id"], store)

    def test_lower_priority_never_evicts_higher(self):
        store = BundleStore("relay", max_bundles=1)
        src = BundleStore("earth")
        fast = src.create("mars", envelope(), priority="expedited")
        store.receive(fast)
        bulk = src.create("mars", envelope(n=2), priority="bulk")
        r = store.receive(bulk)
        self.assertEqual(r["status"], "refused")
        self.assertEqual(r["code"], "store_full")
        self.assertIn(fast["bundle_id"], store)

    def test_custody_held_never_evicted(self):
        store = BundleStore("relay", max_bundles=1)
        src = BundleStore("earth")
        held = src.create("mars", envelope(), custody=True,
                          priority="bulk")
        store.receive(held)  # relay now holds custody
        fast = src.create("mars", envelope(n=2), priority="expedited")
        r = store.receive(fast)
        self.assertEqual(r["status"], "refused")
        self.assertIn(held["bundle_id"], store)

    def test_per_source_quota(self):
        store = BundleStore("relay", max_bundles=100,
                            per_source_quota=2)
        src_a, src_b = BundleStore("a"), BundleStore("b")
        for i in range(2):
            store.receive(src_a.create("mars", envelope(n=i)))
        r = store.receive(src_a.create("mars", envelope(n=3)))
        # a's own oldest bulk/normal bundle makes room for a, or the
        # quota refuses — it must never evict b's bundles. Here a's
        # bundles are evictable, so admission succeeds by evicting
        # a's oldest.
        self.assertEqual(r["status"], "stored")
        a_held = [bid for bid in store.bundle_ids()
                  if store.get(bid)["source"] == "a"]
        self.assertEqual(len(a_held), 2)
        store.receive(src_b.create("mars", envelope(n=9)))
        self.assertEqual(len(store), 3)

    def test_byte_bound(self):
        src = BundleStore("earth")
        b1 = src.create("mars", envelope(data="x" * 500))
        store = BundleStore("relay", max_bytes=bundle_size(b1))
        self.assertEqual(store.receive(b1)["status"], "stored")
        b2 = src.create("mars", envelope(data="y" * 500),
                        priority="bulk")
        r = store.receive(b2)
        self.assertEqual(r["status"], "refused")  # equal prio victim
        # would be b1 (older, same priority) — policy allows evicting
        # same-priority older; assert the bound itself always holds.
        self.assertLessEqual(store.total_bytes(), store.max_bytes)

    def test_seen_set_bounded(self):
        s = SeenSet(capacity=3)
        for i in range(5):
            s.add(f"id-{i}")
        self.assertEqual(len(s), 3)
        self.assertNotIn("id-0", s)
        self.assertFalse(s.add("id-4"))  # duplicate reported


class PersistenceTests(unittest.TestCase):
    def test_crash_recovery_exact(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            store = BundleStore("relay", path=path)
            src = BundleStore("earth")
            keep = [src.create("mars", envelope(n=i)) for i in range(3)]
            dying = src.create("mars", envelope(n=99), max_age=1)
            for b in keep + [dying]:
                store.receive(b)
            store.tick(2)  # dying expires before the crash
            lamport_before = store.lamport.value
            del store      # crash: no clean shutdown exists or is needed
            reopened = BundleStore("relay", path=path)
            self.assertEqual(reopened.bundle_ids(),
                             sorted(b["bundle_id"] for b in keep))
            self.assertGreaterEqual(reopened.lamport.value,
                                    lamport_before)
            # Delivered-before-crash bundles are not redelivered.
            mars_path = os.path.join(td, "mars.json")
            mars = BundleStore("mars", path=mars_path)
            self.assertEqual(mars.receive(keep[0])["status"],
                             "delivered")
            del mars
            mars2 = BundleStore("mars", path=mars_path)
            self.assertEqual(mars2.receive(keep[0])["status"],
                             "duplicate")

    def test_corrupt_entry_quarantined_never_delivered(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            store = BundleStore("mars", path=path)
            src = BundleStore("earth")
            good = src.create("mars", envelope(n=1))
            bad = src.create("mars", envelope(n=2))
            store.put(good)
            store.put(bad)
            del store
            # Corrupt one stored entry on disk (payload edited, id
            # now stale) — the classic bit-rot/tamper case.
            with open(path) as f:
                state = json.load(f)
            for entry in state["bundles"]:
                if entry["bundle_id"] == bad["bundle_id"]:
                    entry["payload"]["args"]["n"] = 666
            with open(path, "w") as f:
                json.dump(state, f)
            reopened = BundleStore("mars", path=path)
            self.assertEqual(len(reopened.quarantine), 1)
            self.assertEqual(reopened.quarantine[0]["reason"],
                             "bundle_tampered")
            delivered = reopened.deliver_local()
            self.assertEqual([d["payload"]["args"]["n"]
                              for d in delivered], [1])

    def test_wholly_corrupt_store_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "store.json")
            with open(path, "w") as f:
                f.write("{not json")
            with self.assertRaises(BundleError) as cm:
                BundleStore("relay", path=path)
            self.assertEqual(cm.exception.code, "store_corrupt")


class FragmentationTests(unittest.TestCase):
    def test_tiny_mtu_out_of_order_reassembly(self):
        src = BundleStore("earth")
        big = envelope(data="x" * 5000)
        bundle = src.create("mars", big)
        frags = fragment_bundle(bundle, 256)
        self.assertGreater(len(frags), 10)
        for f in frags:
            validate_bundle(f)
            self.assertLessEqual(
                len(f["fragment"]["data"]), 4 * ((256 + 2) // 3))
        shuffled = frags[:]
        random.Random(7).shuffle(shuffled)
        mars = BundleStore("mars")
        for f in shuffled:
            self.assertEqual(mars.receive(f)["status"], "stored")
        out = mars.reassemble_local()
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["status"], "delivered")
        self.assertEqual(out[0]["payload"], big)
        # Exactly once: second pass delivers nothing.
        self.assertEqual(mars.reassemble_local(), [])

    def test_missing_fragment_refuses_partial(self):
        src = BundleStore("earth")
        bundle = src.create("mars", envelope(data="y" * 1000))
        frags = fragment_bundle(bundle, 128)
        with self.assertRaises(BundleError) as cm:
            reassemble(frags[:-1])
        self.assertEqual(cm.exception.code, "fragment_missing")
        mars = BundleStore("mars")
        for f in frags[:-1]:
            mars.receive(f)
        self.assertEqual(mars.reassemble_local(), [])  # waits, no partial
        mars.receive(frags[-1])
        self.assertEqual(len(mars.reassemble_local()), 1)

    def test_corrupt_fragment_rejected(self):
        src = BundleStore("earth")
        bundle = src.create("mars", envelope(data="z" * 1000))
        frags = fragment_bundle(bundle, 128)
        bad = copy.deepcopy(frags[0])
        raw = bytearray(__import__("base64").b64decode(
            bad["fragment"]["data"]))
        raw[0] ^= 0xFF
        bad["fragment"]["data"] = __import__("base64").b64encode(
            bytes(raw)).decode()
        with self.assertRaises(BundleError) as cm:
            validate_bundle(bad)
        self.assertEqual(cm.exception.code, "bundle_tampered")
        with self.assertRaises(BundleError):
            reassemble([bad] + frags[1:])


class AntiEntropyTests(unittest.TestCase):
    def test_sync_transfers_only_missing_and_is_byte_efficient(self):
        earth, relay = BundleStore("earth"), BundleStore("relay")
        shared = [earth.create("mars", envelope(data="s" * 2000, n=i))
                  for i in range(20)]
        for b in shared:
            relay.receive(b)
        new = [earth.create("mars", envelope(data="n" * 2000, n=i))
               for i in range(2)]
        stats = earth.sync_with(relay)
        self.assertEqual(stats["sent"], 2)
        self.assertEqual(stats["received"], 0)
        self.assertEqual(len(relay), 22)
        # Summary + 2 bundles must beat naive full transfer (42
        # bundles) by a wide margin.
        self.assertLess(stats["bytes_total"], stats["bytes_naive"] // 4)
        # Second sync is a no-op apart from summaries.
        stats2 = earth.sync_with(relay)
        self.assertEqual((stats2["sent"], stats2["received"]), (0, 0))
        self.assertEqual(stats2["bytes_bundles"], 0)

    def test_sync_heals_partition_both_directions(self):
        a, b = BundleStore("a"), BundleStore("b")
        a.create("mars", envelope(n=1))
        b.create("mars", envelope(n=2))
        stats = a.sync_with(b)
        self.assertEqual((stats["sent"], stats["received"]), (1, 1))
        self.assertEqual(a.bundle_ids(), b.bundle_ids())


class AuditTests(unittest.TestCase):
    def test_events_audited(self):
        a, b = BundleStore("a"), BundleStore("b")
        bundle = a.create("b", envelope(), custody=True)
        a.forward_to(b)
        events_a = [e["event"] for e in a.audit]
        events_b = [e["event"] for e in b.audit]
        self.assertIn("stored", events_a)
        self.assertIn("custody_released", events_a)
        self.assertIn("delivered", events_b)


if __name__ == "__main__":
    unittest.main()
