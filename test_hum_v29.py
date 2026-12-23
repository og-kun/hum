"""v2.9.0 efficiency + deeper verification tests.

Optimisation equivalence (canonical JSON/binary/manifest outputs
byte-identical to reference derivations), seeded property tests
(capability attenuation never widens, bundle custody loses and
duplicates nothing under randomised partition/merge sequences,
INFRAS ledger conservation under randomised entry/merge
sequences), and a bounded in-suite soak with crash-artifact
checks. All seeded and deterministic; no network, no wall-clock
dependence beyond the soak's own small budget. INFRAS remains
testnet design only -- no token, sale, mainnet, or value.
"""
import base64
import copy
import json
import os
import random
import tempfile
import unittest
from pathlib import Path

import hum
import hum_binary as hb
import hum_capability as cap
import hum_fuzz
import hum_infras as infras
import hum_rosetta
from hum_bundle import BundleStore
from hum_identity import MachineIdentity

ROOT = Path(__file__).resolve().parent
NAMES = ("root", "alice", "bob", "carol", "aud", "agency",
         "agency-b")
SECRETS = {n: (n.encode() * 8)[:32] for n in NAMES}


def ident(name):
    return MachineIdentity.from_secret(name, SECRETS[name])


def ref_canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def random_json(rng, depth=0):
    choices = ["str", "int", "float", "bool", "none"]
    if depth < 3:
        choices += ["list", "dict"]
    kind = rng.choice(choices)
    if kind == "str":
        return rng.choice(["", "ante", "caf\u00e9", "\u65e5\u672c",
                           "a/b", "x" * rng.randint(0, 40)])
    if kind == "int":
        return rng.choice([0, 1, -1, rng.randint(-10**12, 10**12),
                           2**53 - 1])
    if kind == "float":
        return rng.choice([0.0, -0.0, 1.5, -2.25, 1e20, 3.14159])
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "none":
        return None
    if kind == "list":
        return [random_json(rng, depth + 1)
                for _ in range(rng.randint(0, 4))]
    return {f"k{i}_{rng.choice(['a', 'z', 'é'])}":
            random_json(rng, depth + 1)
            for i in range(rng.randint(0, 4))}


class TestOptimisationEquivalence(unittest.TestCase):
    def test_canonical_matches_reference_randomised(self):
        rng = random.Random(2901)
        for _ in range(300):
            env = {"tool": "fetch_signal",
                   "args": random_json(rng),
                   "nonce": f"n{rng.randint(0, 999)}"}
            if rng.random() < 0.5:
                env["sig"] = "deadbeef"
            expected = ref_canonical(
                {k: v for k, v in env.items() if k != "sig"})
            self.assertEqual(hum._canonical(env), expected)
            self.assertEqual(cap.canonical_bytes(env),
                             ref_canonical(env))

    def test_canonical_refusals_unchanged(self):
        for bad in ({"x": float("nan")}, {"x": float("inf")},
                    {1: "x"}, {"x": b"bytes"},
                    {"x": "\ud800"}, {"x": 2**5000}):
            with self.assertRaises(hum.HumError):
                hum._canonical(bad)
            with self.assertRaises(cap.CapabilityError):
                cap.canonical_bytes(bad)

    def test_binary_roundtrip_randomised(self):
        rng = random.Random(2902)

        def value(depth=0):
            kind = rng.choice(
                ["none", "bool", "int", "float", "str", "bytes"]
                + (["list", "dict"] if depth < 3 else []))
            if kind == "none":
                return None
            if kind == "bool":
                return rng.choice([True, False])
            if kind == "int":
                return rng.choice([0, -1, 63, 64, -64, 8191,
                                   rng.randint(-2**127, 2**127 - 1)])
            if kind == "float":
                return rng.choice([0.0, 1.5, -2.25, 1e-300, 1e300])
            if kind == "str":
                return rng.choice(["", "ante", "caf\u00e9", "x" * 200])
            if kind == "bytes":
                return bytes(rng.randrange(256)
                             for _ in range(rng.randint(0, 40)))
            if kind == "list":
                return [value(depth + 1)
                        for _ in range(rng.randint(0, 4))]
            return {f"key{i}": value(depth + 1)
                    for i in range(rng.randint(0, 4))}

        for _ in range(400):
            v = value()
            encoded = hb.encode(v)
            self.assertEqual(hb.encode(v), encoded)  # deterministic
            self.assertTrue(hb.is_canonical(encoded))
            self.assertEqual(hb.decode(encoded), v)
            self.assertEqual(hb.decode(bytearray(encoded)), v)

    def test_binary_caps_and_refusals_unchanged(self):
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.encode({"x": "y" * 100}, max_bytes=10)
        self.assertEqual(ctx.exception.code, "binary_too_large")
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.encode([[[["deep"]]]], max_depth=2)
        self.assertEqual(ctx.exception.code, "binary_too_deep")
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.decode(b"\x05\x81\x00x")  # non-minimal varint
        self.assertEqual(ctx.exception.code, "binary_noncanonical")
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.decode(b"\x05")  # truncated length
        self.assertEqual(ctx.exception.code, "binary_truncated")
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.decode(hb.encode(1) + b"\x00")
        self.assertEqual(ctx.exception.code, "binary_trailing")

    def test_manifest_roundtrip_and_effect_reference(self):
        rng = random.Random(2903)
        verbs = ["fetch", "write", "listen", "build", "relay",
                 "delete", "get", "stream", "nurture", "search"]
        lines = []
        for i in range(30):
            verb = rng.choice(verbs)
            lines.append(
                f".{rng.choice(['san', 'kun', 'chan', 'hum'])} "
                f"{verb}_tool_{i}(limit: integer, q: string) "
                f"-> result {{ {verb} things }}")
        text = "\n".join(lines) + "\n"
        tools = hum.parse_manifest(text)
        again = hum.parse_manifest(hum.render_manifest(tools))
        self.assertEqual(
            [(t.name, t.register, t.effect, t.returns,
              [(p.name, p.type) for p in t.params], t.doc)
             for t in tools],
            [(t.name, t.register, t.effect, t.returns,
              [(p.name, p.type) for p in t.params], t.doc)
             for t in again])
        # infer_effect against the pre-v2.9 reference derivation.
        import re
        for name in ("fetchSignal", "write_file", "listenNow",
                     "build", "relay_signal", "deleteOld"):
            spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)
            words = re.findall(r"[a-z]+", (spaced + " ").lower())
            lead = words[0] if words else ""
            expected = ("write" if lead in hum.WRITE_VERBS else
                        "channel" if lead in hum.CHANNEL_VERBS else
                        "read" if lead in hum.READ_VERBS else "write")  # unknown gated, round 7
            self.assertEqual(hum.infer_effect(name), expected)

    def test_audit_entry_hash_reference(self):
        entry = {"t": 1700000000.0, "kind": "call",
                 "name": "fetch_signal",
                 "detail": {"args": {"limit": 10}}}
        import hashlib
        expected = hashlib.sha256(
            ("genesis" + json.dumps(entry, sort_keys=True,
                                    default=str)).encode()
        ).hexdigest()
        self.assertEqual(
            hum.Hum._entry_hash(dict(entry), "genesis"), expected)

    def test_next_forward_selection_reference(self):
        store = BundleStore("earth")
        rng = random.Random(2904)
        for i in range(40):
            store.create("mars",
                         {"hum": "0.2", "from": "earth",
                          "tool": "fetch_signal", "args": {},
                          "nonce": f"n{i}"},
                         custody=True,
                         priority=rng.choice(
                             ["bulk", "normal", "expedited"]))
        held = [store.get(bid) for bid in store.bundle_ids()]
        rank = {"bulk": 0, "normal": 1, "expedited": 2}
        expected = min(
            held, key=lambda b: (-rank[b["priority"]],
                                 b["created"]["lamport"],
                                 b["bundle_id"]))
        self.assertEqual(store.next_forward()["bundle_id"],
                         expected["bundle_id"])


class TestCapabilityAttenuationProperty(unittest.TestCase):
    def _root(self, rng, **over):
        kw = dict(scope=["*"], effects=["read", "write"],
                  registers=[".san", ".kun", ".chan", ".hum"],
                  expires_logical=1000, max_depth=3, max_uses=50,
                  caveats=[
                      {"kind": "arg_max", "arg": "limit",
                       "value": 100},
                      {"kind": "arg_min", "arg": "limit",
                       "value": 0},
                      {"kind": "arg_prefix", "arg": "channel",
                       "value": "ante"},
                      {"kind": "arg_max_len", "arg": "channel",
                       "value": 32},
                      {"kind": "arg_enum", "arg": "mode",
                       "value": ["a", "b", "c"]}])
        kw.update(over)
        return cap.issue(ident("root"), ident("alice"),
                         ident("aud"), **kw)

    def _narrow_caveats(self, rng, limit_hi, limit_lo, prefix,
                        max_len, enum):
        return [
            {"kind": "arg_max", "arg": "limit", "value": limit_hi},
            {"kind": "arg_min", "arg": "limit", "value": limit_lo},
            {"kind": "arg_prefix", "arg": "channel",
             "value": prefix},
            {"kind": "arg_max_len", "arg": "channel",
             "value": max_len},
            {"kind": "arg_enum", "arg": "mode", "value": enum}]

    def test_randomised_narrowing_chains_never_widen(self):
        rng = random.Random(2910)
        scopes = ["*", "fetch.*", "fetch_signal", "sensors.*",
                  "sensors.temp"]
        for trial in range(40):
            root = self._root(rng)
            hi = rng.randint(1, 100)
            lo = rng.randint(0, min(hi, 10))
            child = cap.delegate(
                root, ident("alice"), ident("bob"),
                scope=[rng.choice(scopes)],
                effects=rng.choice([["read"], ["read", "write"]]),
                registers=rng.choice(
                    [[".kun"], [".san", ".kun"],
                     [".san", ".kun", ".chan", ".hum"]]),
                expires_logical=rng.randint(500, 1000),
                max_uses=rng.randint(1, 50),
                caveats=self._narrow_caveats(
                    rng, hi, lo,
                    rng.choice(["ante", "ante-", "ante-main"]),
                    rng.randint(4, 32),
                    rng.choice([["a"], ["a", "b"], ["b", "c"],
                                ["a", "b", "c"]])))
            cap.check_attenuation(root, child)  # must not raise
            leaf = cap.verify_chain([root, child], [ident("root")],
                                    peer_secrets=SECRETS)
            self.assertEqual(leaf["token_id"], child["token_id"],
                             f"trial {trial}")

    def test_randomised_widening_attempts_refused(self):
        rng = random.Random(2911)
        widenings = ["expiry", "uses", "arg_max", "arg_min",
                      "prefix", "max_len", "enum", "drop_caveat",
                      "effects", "registers"]
        for trial in range(60):
            root = self._root(rng)
            kind = widenings[trial % len(widenings)]
            caveats = self._narrow_caveats(
                rng, 100, 0, "ante", 32, ["a", "b", "c"])
            kw = dict(scope=["fetch_signal"], caveats=caveats)
            if kind == "expiry":
                kw["expires_logical"] = 1001 + rng.randint(0, 999)
            elif kind == "uses":
                kw["max_uses"] = 51 + rng.randint(0, 99)
            elif kind == "arg_max":
                caveats[0]["value"] = 101 + rng.randint(0, 99)
            elif kind == "arg_min":
                caveats[1]["value"] = -1 - rng.randint(0, 9)
            elif kind == "prefix":
                caveats[2]["value"] = rng.choice(["ant", "other", ""])
            elif kind == "max_len":
                caveats[3]["value"] = 33 + rng.randint(0, 99)
            elif kind == "enum":
                caveats[4]["value"] = ["a", "d"]
            elif kind == "drop_caveat":
                kw["caveats"] = caveats[:rng.randint(0, 4)]
            elif kind == "effects":
                kw["effects"] = ["read", "write", "channel"]
            elif kind == "registers":
                root = self._root(rng, registers=[".kun"])
                kw["registers"] = [".kun", ".san"]
            with self.assertRaises(cap.CapabilityError,
                                   msg=f"{kind} trial {trial}"):
                cap.delegate(root, ident("alice"), ident("bob"),
                             **kw)


class TestBundleCustodyStateMachine(unittest.TestCase):
    def test_no_loss_no_duplicate_delivery_randomised(self):
        rng = random.Random(2920)
        for trial in range(12):
            stores = {name: BundleStore(name)
                      for name in ("earth", "relay", "mars")}
            created = {}   # bundle_id -> nonce
            delivered = []  # nonces, in delivery order
            counter = 0

            def note(result):
                if isinstance(result, dict) \
                        and result.get("status") == "delivered" \
                        and result.get("kind") == "data":
                    delivered.append(
                        result["payload"]["nonce"])

            def reconcile():
                # sync_with delivers internally without returning
                # payloads; the destination's delivered set is
                # the record of those deliveries.
                for bid in stores["mars"].delivered.to_list():
                    nonce = created.get(bid)
                    if nonce is not None \
                            and nonce not in delivered:
                        delivered.append(nonce)

            for _step in range(60):
                op = rng.choice(
                    ["create", "forward", "forward", "sync",
                     "duplicate", "partition"])
                if op == "create" or not created:
                    counter += 1
                    nonce = f"t{trial}-n{counter}"
                    bundle = stores["earth"].create(
                        "mars",
                        {"hum": "0.2", "from": "earth",
                         "tool": "fetch_signal", "args": {},
                         "nonce": nonce},
                        custody=True, max_hops=64)
                    created[bundle["bundle_id"]] = nonce
                elif op == "forward":
                    src, dst = rng.choice(
                        [("earth", "relay"), ("relay", "mars"),
                         ("earth", "mars"), ("relay", "earth")])
                    note(stores[src].forward_to(stores[dst]))
                elif op == "sync":
                    a, b = rng.choice(
                        [("earth", "relay"), ("relay", "mars"),
                         ("earth", "mars")])
                    stores[a].sync_with(stores[b])
                    for result in stores["mars"].deliver_local():
                        note(result)
                elif op == "duplicate":
                    # Re-offer a held copy to its holder and to
                    # the destination: duplicates absorbed.
                    holders = [s for s in stores.values()
                               if len(s) > 0]
                    if holders:
                        holder = rng.choice(holders)
                        bid = rng.choice(holder.bundle_ids())
                        wire = holder.get(bid)
                        if wire["kind"] == "data":
                            note(holder.receive(copy.deepcopy(wire)))
                            note(stores["mars"].receive(
                                copy.deepcopy(wire)))
                # partition: do nothing this step.
                reconcile()
                # Invariants after every step: delivery at most
                # once, and every created bundle is either
                # delivered or still held somewhere (no loss).
                self.assertEqual(len(delivered),
                                 len(set(delivered)),
                                 f"duplicate delivery trial {trial}")
                held_ids = set()
                for store in stores.values():
                    held_ids.update(store.bundle_ids())
                for bid, nonce in created.items():
                    self.assertTrue(
                        nonce in delivered or bid in held_ids,
                        f"bundle {nonce} lost, trial {trial}")
            # Drain: forward/sync until everything delivered or
            # no progress; custody must not strand a bundle.
            for _ in range(200):
                if len(delivered) == len(created):
                    break
                progressed = False
                for result in stores["mars"].deliver_local():
                    note(result)
                    progressed = True
                for name in ("earth", "relay"):
                    for bid in list(stores[name].bundle_ids()):
                        held = stores[name].get(bid)
                        if held is None or held["kind"] != "data":
                            continue
                        result = stores[name].forward_to(
                            stores["mars"], bundle_id=bid)
                        note(result)
                        if result.get("status") in (
                                "delivered", "duplicate"):
                            progressed = True
                reconcile()
                if not progressed:
                    break
            self.assertEqual(sorted(delivered),
                             sorted(created.values()),
                             f"trial {trial} drain")


class TestInfrasConservationProperty(unittest.TestCase):
    def _ledger(self, node, author):
        return infras.InfrasLedger(
            node, ident(author), approver=lambda summary: True,
            peer_secrets=dict(SECRETS))

    def test_randomised_entry_merge_conservation(self):
        rng = random.Random(2930)
        for trial in range(10):
            led_a = self._ledger("node-a", "agency")
            led_b = self._ledger("node-b", "agency-b")
            total = rng.choice([50_000, 100_000, 200_000])
            approp = led_a.append_appropriation(
                "flow-1", "agency-x", "housing", total)
            alloc_amount = rng.randint(total // 2, total)
            alloc = led_a.append_allocation(
                "flow-1", approp["entry_hash"], "agency-x",
                "housing", alloc_amount)
            led_b.import_segment(led_a.export_segment())
            # Partition: each side disburses within its local
            # view of the allocation; amounts chosen so the
            # merged total may or may not overspend -- either
            # way conservation must be *reported* exactly.
            spent = {"a": 0, "b": 0}
            for side, led in (("a", led_a), ("b", led_b)):
                remaining = alloc_amount
                for i in range(rng.randint(1, 4)):
                    if remaining <= 0:
                        break
                    amount = rng.randint(1, remaining)
                    remaining -= amount
                    spent[side] += amount
                    commitment, _ = \
                        infras.make_recipient_commitment(
                            f"citizen-{trial}-{side}-{i}",
                            salt=bytes([trial, i, ord(side)]) * 8)
                    nullifier = infras.make_nullifier(
                        bytes([trial + 1, i, ord(side)]) * 11,
                        "housing-2026-12")
                    led.append_disbursement(
                        "flow-1", alloc["entry_hash"], "agency-x",
                        "housing", amount, commitment, nullifier,
                        f"disb-{trial}-{side}-{i}")
            # Merge both ways; idempotent re-import.
            led_a.import_segment(led_b.export_segment())
            led_b.import_segment(led_a.export_segment())
            again = led_a.import_segment(led_b.export_segment())
            self.assertEqual(again["added"], 0)
            # Convergence: same entries, same root, integrity ok.
            self.assertEqual(led_a.merkle_root(),
                             led_b.merkle_root())
            self.assertTrue(led_a.verify()["ok"])
            totals = led_a.flow_totals("flow-1")["amounts_minor"]
            self.assertEqual(totals["appropriation"], total)
            self.assertEqual(totals["allocation"], alloc_amount)
            self.assertEqual(totals["disbursement"],
                             spent["a"] + spent["b"])
            # Conservation: overspend iff merged disbursements
            # exceed the allocation, flagged exactly then.
            kinds = {c["kind"] for c in led_a.conflicts()}
            if spent["a"] + spent["b"] > alloc_amount:
                self.assertIn("flow_overspend", kinds)
            else:
                self.assertNotIn("flow_overspend", kinds)
                self.assertLessEqual(totals["disbursement"],
                                     totals["allocation"])
                self.assertLessEqual(totals["allocation"],
                                     totals["appropriation"])
            # Join heads; totals unchanged by the merge entry.
            if len(led_a.heads()) > 1:
                led_a.append_merge("flow-1", "agency-x", "housing")
                led_b.import_segment(led_a.export_segment())
                self.assertEqual(len(led_a.heads()), 1)
                self.assertEqual(led_a.merkle_root(),
                                 led_b.merkle_root())
                self.assertEqual(
                    led_a.flow_totals("flow-1")["amounts_minor"],
                    totals)


class TestBoundedSoak(unittest.TestCase):
    def test_bounded_soak_corpus_and_no_crash_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = os.path.join(tmp, "corpus")
            crashes = os.path.join(tmp, "crashes")
            result = hum_fuzz.run_soak(
                seconds=2.0, seed=2900, slice_iterations=50,
                corpus_out=corpus, crash_dir=crashes)
            self.assertGreater(result["executed"], 0)
            self.assertEqual(set(result["surfaces"]),
                             set(hum_fuzz.SURFACES))
            self.assertGreater(result["corpus_files_saved"], 0)
            # Corpus growth is text (.b64 for binary surfaces).
            for dirpath, _dirs, files in os.walk(corpus):
                for name in files:
                    with open(os.path.join(dirpath, name),
                              "rb") as handle:
                        handle.read().decode("utf-8")
            self.assertFalse(os.path.exists(crashes)
                             and os.listdir(crashes))

    def test_soak_crash_artifact_written_and_propagates(self):
        original = hum_fuzz.run_guided_campaign

        def boom(surface, **kwargs):
            raise hum_fuzz.FuzzFailure(
                surface, kwargs.get("seed", 1), 7,
                b"\x00\xffseed", "injected failure")

        hum_fuzz.run_guided_campaign = boom
        try:
            with tempfile.TemporaryDirectory() as tmp:
                crashes = os.path.join(tmp, "crashes")
                with self.assertRaises(hum_fuzz.FuzzFailure):
                    hum_fuzz.run_soak(
                        ["binary"], seconds=5.0, seed=2900,
                        slice_iterations=10, crash_dir=crashes)
                names = os.listdir(crashes)
                self.assertEqual(len(names), 1)
                self.assertTrue(names[0].startswith(
                    "crash-binary-2900-7"))
                with open(os.path.join(crashes, names[0]),
                          encoding="utf-8") as handle:
                    artifact = json.load(handle)
                self.assertEqual(artifact["surface"], "binary")
                self.assertEqual(artifact["seed"], 2900)
                self.assertEqual(artifact["iteration"], 7)
                self.assertEqual(
                    base64.b64decode(artifact["input_base64"]),
                    b"\x00\xffseed")
        finally:
            hum_fuzz.run_guided_campaign = original


class TestVersion29(unittest.TestCase):
    def test_version_everywhere(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        with open(ROOT / "CHANGELOG.md", encoding="utf-8") as f:
            self.assertIn("## [3.2.0]", f.read())
        with open(ROOT / "benchmarks" / "baselines.json",
                  encoding="utf-8") as f:
            self.assertEqual(json.load(f)["hum_version"], "3.7.0")


if __name__ == "__main__":
    unittest.main()
