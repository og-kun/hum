"""v2.7 INFRAS design layer: testnet audit-ledger prototype.

Covers tamper detection, Merkle proof verification by an
independent verifier code path (re-derived here from
SPEC-v2.7-infras.md, not by calling the module's verifier),
recipient privacy (identity not recoverable from public
entries, selective opening), partition/merge with conflict
detection, double-disbursement refusal and merge-time flagging,
flow conservation, metering hooks, DTN bundle transport,
finality classification, and capability/owner-approval gating
through the .hum spine. Deterministic: HMAC identities from
fixed test secrets, logical ticks only, no network, no wall
clock. Testnet only -- no token, sale, mainnet, or value.
"""
import copy
import hashlib
import json
import unittest
from pathlib import Path

import hum
import hum_capability as cap
import hum_infras as infras
import hum_rosetta
from hum_identity import MachineIdentity, ed25519_available

ROOT = Path(__file__).resolve().parent
NAMES = ("root", "agency", "agency-b", "aud", "witness-1",
         "witness-2", "mallory")
SECRETS = {name: (name.encode() * 8)[:32] for name in NAMES}


def ident(name):
    return MachineIdentity.from_secret(name, SECRETS[name])


def ledger(node="node-a", author="agency", approver=None, **kw):
    if approver is None:
        approver = lambda summary: True  # noqa: E731
    kw.setdefault("peer_secrets", dict(SECRETS))
    return infras.InfrasLedger(node, ident(author),
                               approver=approver, **kw)


def funded(led, amount=100_000, allocation=60_000):
    appropriation = led.append_appropriation(
        "flow-1", "agency-x", "housing", amount,
        memo="testnet appropriation")
    alloc = led.append_allocation(
        "flow-1", appropriation["entry_hash"], "agency-x",
        "housing", allocation)
    return appropriation, alloc


def disburse(led, alloc, amount=5_000, recipient="citizen-123",
             scope="housing-2026-12", disb_id="disb-1",
             secret=b"e" * 32):
    commitment, opening = infras.make_recipient_commitment(
        recipient)
    nullifier = infras.make_nullifier(secret, scope)
    entry = led.append_disbursement(
        "flow-1", alloc["entry_hash"], "agency-x", "housing",
        amount, commitment, nullifier, disb_id)
    return entry, commitment, opening, nullifier


# -- independent verifier, re-derived from the spec text -----------
def spec_canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def spec_entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(
        b"hum-infras-entry-hash-v1\0"
        + spec_canonical(body)).hexdigest()


def spec_merkle_root(entry_hashes):
    if not entry_hashes:
        return hashlib.sha256(
            b"hum-infras-merkle-empty-v1\0").hexdigest()
    level = [hashlib.sha256(
        b"hum-infras-merkle-leaf-v1\0"
        + bytes.fromhex(h)).digest() for h in entry_hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha256(
                b"hum-infras-merkle-node-v1\0" + level[i]
                + right).digest())
        level = nxt
    return level[0].hex()


def spec_verify_proof(entry_hash, proof):
    node = hashlib.sha256(
        b"hum-infras-merkle-leaf-v1\0"
        + bytes.fromhex(entry_hash)).digest()
    for sib in proof["siblings"]:
        sib_bytes = bytes.fromhex(sib["hash"])
        node = hashlib.sha256(
            b"hum-infras-merkle-node-v1\0"
            + (node + sib_bytes if sib["side"] == "right"
               else sib_bytes + node)).digest()
    return node.hex() == proof["root"]


class TestFlowAndTrace(unittest.TestCase):
    def test_end_to_end_trace_and_totals(self):
        led = ledger()
        appropriation, alloc = funded(led)
        entry, _, _, _ = disburse(led, alloc)
        trace = led.trace_flow("flow-1")
        self.assertEqual([e["kind"] for e in trace],
                         ["appropriation", "allocation",
                          "disbursement"])
        self.assertEqual(trace[1]["flow_parent"],
                         appropriation["entry_hash"])
        self.assertEqual(trace[2]["flow_parent"],
                         alloc["entry_hash"])
        totals = led.flow_totals("flow-1")
        self.assertEqual(totals["amounts_minor"]["appropriation"],
                         100_000)
        self.assertEqual(totals["amounts_minor"]["disbursement"],
                         5_000)
        self.assertTrue(totals["testnet"])
        report = led.verify()
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["conflicts"], [])
        self.assertEqual(report["entries"], 3)
        # Hash chain: each entry extends the previous head.
        self.assertEqual(trace[0]["parents"], [])
        self.assertEqual(trace[1]["parents"],
                         [trace[0]["entry_hash"]])
        self.assertEqual(trace[2]["parents"],
                         [trace[1]["entry_hash"]])
        self.assertEqual(entry["unit"], "testnet-unit")
        self.assertIs(entry["testnet"], True)

    def test_local_overspend_refused(self):
        led = ledger()
        _, alloc = funded(led, allocation=6_000)
        disburse(led, alloc, amount=5_000)
        with self.assertRaises(infras.InfrasError) as ctx:
            disburse(led, alloc, amount=2_000,
                     recipient="citizen-456", disb_id="disb-2",
                     secret=b"f" * 32)
        self.assertEqual(ctx.exception.code, "flow_overspend")

    def test_agency_and_program_mismatch_refused(self):
        led = ledger()
        _, alloc = funded(led)
        commitment, _ = infras.make_recipient_commitment("c-1")
        nullifier = infras.make_nullifier(b"e" * 32, "s-1")
        with self.assertRaises(infras.InfrasError) as ctx:
            led.append_disbursement(
                "flow-1", alloc["entry_hash"], "other-agency",
                "housing", 100, commitment, nullifier, "d-1")
        self.assertEqual(ctx.exception.code, "agency_mismatch")
        with self.assertRaises(infras.InfrasError) as ctx:
            led.append_disbursement(
                "flow-1", alloc["entry_hash"], "agency-x",
                "food", 100, commitment, nullifier, "d-1")
        self.assertEqual(ctx.exception.code, "program_mismatch")

    def test_unknown_flow_parent_refused(self):
        led = ledger()
        funded(led)
        with self.assertRaises(infras.InfrasError) as ctx:
            led.append_allocation("flow-1", "0" * 64, "agency-x",
                                  "housing", 100)
        self.assertEqual(ctx.exception.code,
                         "missing_flow_parent")

    def test_correction_is_new_entry_never_edit(self):
        led = ledger()
        appropriation, alloc = funded(led)
        entry, _, _, _ = disburse(led, alloc)
        correction = led.append_correction(
            "flow-1", "agency-x", "housing", entry["entry_hash"],
            memo="amount was a testnet fixture error")
        self.assertEqual(correction["target_hash"],
                         entry["entry_hash"])
        self.assertEqual(led.get(entry["entry_hash"]), entry)
        self.assertTrue(led.verify()["ok"])
        with self.assertRaises(infras.InfrasError):
            led.append_correction("flow-1", "agency-x", "housing",
                                  "f" * 64, memo="no such entry")


class TestTamperDetection(unittest.TestCase):
    def setUp(self):
        self.led = ledger()
        _, alloc = funded(self.led)
        self.entry, _, _, _ = disburse(self.led, alloc)

    def test_amount_tamper_breaks_hash(self):
        tampered = copy.deepcopy(self.entry)
        tampered["amount_minor"] = 999_999
        report = infras.verify_entry(tampered,
                                     peer_secrets=SECRETS)
        self.assertFalse(report["ok"])
        self.assertFalse(report["hash_ok"])
        self.assertIn("hash_mismatch", report["errors"])

    def test_agency_tamper_breaks_hash(self):
        tampered = copy.deepcopy(self.entry)
        tampered["agency"] = "agency-y"
        self.assertFalse(infras.verify_entry(
            tampered, peer_secrets=SECRETS)["ok"])

    def test_rehashed_tamper_breaks_signature(self):
        # Attacker who knows the format recomputes entry_hash;
        # without the author key the signature still fails.
        tampered = copy.deepcopy(self.entry)
        tampered["amount_minor"] = 999_999
        tampered["entry_hash"] = spec_entry_hash(tampered)
        report = infras.verify_entry(tampered,
                                     peer_secrets=SECRETS)
        self.assertTrue(report["hash_ok"])
        self.assertEqual(report["signature"], "invalid")
        self.assertFalse(report["ok"])

    def test_commitment_swap_detected(self):
        tampered = copy.deepcopy(self.entry)
        other, _ = infras.make_recipient_commitment("citizen-999")
        tampered["recipient_commitment"] = other
        self.assertFalse(infras.verify_entry(
            tampered, peer_secrets=SECRETS)["ok"])

    def test_whole_ledger_tamper_reported(self):
        entries = self.led.entries()
        entries[1]["amount_minor"] += 1
        report = infras.verify_entries(entries,
                                       peer_secrets=SECRETS)
        self.assertFalse(report["ok"])
        codes = {e["code"] for e in report["errors"]}
        self.assertIn("hash_mismatch", codes)

    def test_missing_parent_reported(self):
        entries = self.led.entries()[1:]
        report = infras.verify_entries(entries,
                                       peer_secrets=SECRETS)
        self.assertFalse(report["ok"])
        codes = {e["code"] for e in report["errors"]}
        self.assertIn("missing_parent", codes)

    def test_structural_refusals(self):
        for mutate in (
                lambda e: e.update(testnet=False),
                lambda e: e.update(hum_infras="2"),
                lambda e: e.update(extra_field=1),
                lambda e: e.update(amount_minor=True),
                lambda e: e.update(amount_minor=-5),
                lambda e: e.update(kind="mint"),
                lambda e: e.pop("agency")):
            bad = copy.deepcopy(self.entry)
            mutate(bad)
            with self.assertRaises(infras.InfrasError):
                infras.validate_entry(bad)
            self.assertFalse(infras.verify_entry(
                bad, peer_secrets=SECRETS)["ok"])

    def test_hmac_without_secret_is_unverifiable_not_ok(self):
        report = infras.verify_entry(self.entry)
        self.assertTrue(report["hash_ok"])
        self.assertEqual(report["signature"], "unverifiable")
        self.assertFalse(report["ok"])

    @unittest.skipUnless(ed25519_available(),
                         "openssl Ed25519 unavailable")
    def test_ed25519_entry_verifies_standalone(self):
        author = MachineIdentity.generate(
            "agency-ed", backend="ed25519-openssl")
        led = infras.InfrasLedger(
            "node-ed", author, approver=lambda s: True)
        entry = led.append_appropriation(
            "flow-ed", "agency-x", "housing", 1000)
        # No secrets at all: the embedded public key suffices.
        report = infras.verify_entry(entry)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["signature"], "verified")


class TestMerkleProofs(unittest.TestCase):
    def setUp(self):
        self.led = ledger()
        _, alloc = funded(self.led)
        self.disbursements = []
        for i in range(5):
            entry, _, _, _ = disburse(
                self.led, alloc, amount=1_000,
                recipient=f"citizen-{i}", disb_id=f"disb-{i}",
                secret=bytes([65 + i]) * 32)
            self.disbursements.append(entry)

    def test_root_matches_independent_spec_derivation(self):
        hashes = [e["entry_hash"] for e in self.led.entries()]
        self.assertEqual(self.led.merkle_root(),
                         spec_merkle_root(hashes))
        self.assertEqual(infras.merkle_root([]),
                         spec_merkle_root([]))

    def test_every_proof_verifies_independently(self):
        root = self.led.merkle_root()
        for entry in self.led.entries():
            proof = self.led.proof_for(entry["entry_hash"])
            self.assertTrue(
                spec_verify_proof(entry["entry_hash"], proof))
            self.assertTrue(infras.verify_inclusion_proof(
                entry["entry_hash"], proof, expected_root=root))
            self.assertEqual(
                spec_entry_hash(entry), entry["entry_hash"])

    def test_proof_tampering_rejected(self):
        entry = self.disbursements[0]
        proof = self.led.proof_for(entry["entry_hash"])
        root = self.led.merkle_root()
        bad_sibling = copy.deepcopy(proof)
        bad_sibling["siblings"][0]["hash"] = "0" * 64
        self.assertFalse(infras.verify_inclusion_proof(
            entry["entry_hash"], bad_sibling,
            expected_root=root))
        bad_root = copy.deepcopy(proof)
        bad_root["root"] = "0" * 64
        self.assertFalse(infras.verify_inclusion_proof(
            entry["entry_hash"], bad_root))
        # Proof for one entry must not verify another.
        other = self.disbursements[1]
        self.assertFalse(infras.verify_inclusion_proof(
            other["entry_hash"], proof, expected_root=root))
        # Wrong pinned root rejects even a well-formed proof.
        self.assertFalse(infras.verify_inclusion_proof(
            entry["entry_hash"], proof, expected_root="0" * 64))
        # Index/side forgery rejects.
        bad_index = copy.deepcopy(proof)
        bad_index["index"] = (proof["index"] + 1) \
            % proof["tree_size"]
        self.assertFalse(infras.verify_inclusion_proof(
            entry["entry_hash"], bad_index, expected_root=root))
        for junk in (None, {}, {"format": "x"}, "proof"):
            self.assertFalse(infras.verify_inclusion_proof(
                entry["entry_hash"], junk))

    def test_proof_for_absent_entry_refused(self):
        with self.assertRaises(infras.InfrasError):
            self.led.proof_for("a" * 64)


class TestPrivacy(unittest.TestCase):
    def test_recipient_identity_not_in_public_entry(self):
        led = ledger()
        _, alloc = funded(led)
        entry, commitment, opening, nullifier = disburse(
            led, alloc, recipient="citizen-secret-identity")
        public = json.dumps(led.entries())
        self.assertNotIn("citizen-secret-identity", public)
        self.assertNotIn(opening["salt_hex"], public)
        self.assertIn(commitment, public)
        self.assertIn(nullifier, public)
        # Agency/program/amount ARE public: governments auditable.
        self.assertEqual(entry["agency"], "agency-x")
        self.assertEqual(entry["program"], "housing")
        self.assertEqual(entry["amount_minor"], 5_000)

    def test_selective_opening(self):
        commitment, opening = infras.make_recipient_commitment(
            "citizen-123")
        self.assertTrue(infras.verify_commitment_opening(
            commitment, "recipient", "citizen-123",
            opening["salt_hex"]))
        self.assertFalse(infras.verify_commitment_opening(
            commitment, "recipient", "citizen-124",
            opening["salt_hex"]))
        self.assertFalse(infras.verify_commitment_opening(
            commitment, "recipient", "citizen-123",
            (b"x" * 32).hex()))
        # Domain separation: a recipient opening never opens as
        # a meter commitment.
        self.assertFalse(infras.verify_commitment_opening(
            commitment, "meter", "citizen-123",
            opening["salt_hex"]))

    def test_salt_defeats_dictionary_guess(self):
        commitment, _ = infras.make_recipient_commitment(
            "citizen-123")
        unsalted = hashlib.sha256(b"citizen-123").hexdigest()
        self.assertNotEqual(commitment, unsalted)
        # Same identifier, fresh salt: unlinkable commitments.
        again, _ = infras.make_recipient_commitment("citizen-123")
        self.assertNotEqual(commitment, again)
        with self.assertRaises(infras.InfrasError):
            infras.make_recipient_commitment(
                "citizen-123", salt=b"short")

    def test_nullifier_scope_unlinkability(self):
        secret = b"e" * 32
        dec = infras.make_nullifier(secret, "housing-2026-12")
        jan = infras.make_nullifier(secret, "housing-2027-01")
        self.assertNotEqual(dec, jan)
        self.assertEqual(
            dec, infras.make_nullifier(secret, "housing-2026-12"))
        with self.assertRaises(infras.InfrasError):
            infras.make_nullifier(b"short", "housing-2026-12")

    def test_double_disbursement_refused_locally(self):
        led = ledger()
        _, alloc = funded(led)
        disburse(led, alloc)
        with self.assertRaises(infras.InfrasError) as ctx:
            disburse(led, alloc, disb_id="disb-2")
        self.assertEqual(ctx.exception.code,
                         "double_disbursement")
        with self.assertRaises(infras.InfrasError) as ctx:
            disburse(led, alloc, recipient="citizen-456",
                     secret=b"f" * 32)  # same disb_id "disb-1"
        self.assertEqual(ctx.exception.code,
                         "duplicate_disbursement_id")


class TestPartitionMerge(unittest.TestCase):
    def _partitioned_pair(self):
        led_a = ledger(node="node-a", author="agency")
        _, alloc = funded(led_a, allocation=6_000)
        led_b = ledger(node="node-b", author="agency-b")
        led_b.import_segment(led_a.export_segment())
        return led_a, led_b, alloc

    def test_partition_double_disbursement_detected_on_merge(self):
        led_a, led_b, alloc = self._partitioned_pair()
        # Same entitlement claimed in both partitions, each
        # locally valid, together an overspend + double claim.
        disburse(led_a, alloc, amount=5_000, disb_id="disb-a")
        disburse(led_b, alloc, amount=5_000, disb_id="disb-b")
        self.assertEqual(led_a.conflicts(), [])
        self.assertEqual(led_b.conflicts(), [])
        report = led_a.import_segment(led_b.export_segment())
        self.assertEqual(report["added"], 1)
        kinds = {c["kind"] for c in report["conflicts"]}
        self.assertIn("double_disbursement", kinds)
        self.assertIn("flow_overspend", kinds)
        double = next(c for c in report["conflicts"]
                      if c["kind"] == "double_disbursement")
        self.assertEqual(len(double["entries"]), 2)
        # Integrity still holds; conflicts are semantic, and
        # history was not rewritten to hide them.
        verify = led_a.verify()
        self.assertTrue(verify["ok"], verify)
        self.assertTrue(verify["conflicts"])
        self.assertEqual(len(led_a.heads()), 2)

    def test_merge_entry_joins_heads(self):
        led_a, led_b, alloc = self._partitioned_pair()
        disburse(led_a, alloc, amount=1_000, disb_id="disb-a")
        disburse(led_b, alloc, amount=1_000,
                 recipient="citizen-456", disb_id="disb-b",
                 secret=b"f" * 32)
        led_a.import_segment(led_b.export_segment())
        self.assertEqual(len(led_a.heads()), 2)
        # Ordinary appends refuse until the fork is joined.
        with self.assertRaises(infras.InfrasError) as ctx:
            led_a.append_appropriation("flow-2", "agency-x",
                                       "food", 100)
        self.assertEqual(ctx.exception.code, "merge_required")
        merge = led_a.append_merge("flow-1", "agency-x",
                                   "housing",
                                   memo="partitions rejoined")
        self.assertEqual(len(merge["parents"]), 2)
        self.assertEqual(led_a.heads(), [merge["entry_hash"]])
        self.assertTrue(led_a.verify()["ok"])
        self.assertEqual(led_a.conflicts(), [])
        # Both sides converge to the same root after exchanging.
        led_b.import_segment(led_a.export_segment())
        self.assertEqual(led_a.merkle_root(), led_b.merkle_root())

    def test_import_is_idempotent_and_deterministic(self):
        led_a, led_b, alloc = self._partitioned_pair()
        disburse(led_b, alloc, amount=1_000, disb_id="disb-b")
        segment = led_b.export_segment()
        first = led_a.import_segment(segment)
        root = led_a.merkle_root()
        second = led_a.import_segment(segment)
        self.assertEqual(first["added"], 1)
        self.assertEqual(second["added"], 0)
        self.assertGreater(second["duplicates"], 0)
        self.assertEqual(led_a.merkle_root(), root)

    def test_unverified_import_refused_wholesale(self):
        led_a, led_b, alloc = self._partitioned_pair()
        disburse(led_b, alloc, amount=1_000, disb_id="disb-b")
        segment = led_b.export_segment()
        segment["entries"][-1]["amount_minor"] = 999_999
        before = led_a.merkle_root()
        with self.assertRaises(infras.InfrasError) as ctx:
            led_a.import_segment(segment)
        self.assertEqual(ctx.exception.code, "import_unverified")
        self.assertEqual(led_a.merkle_root(), before)

    def test_import_missing_parent_refused(self):
        led_a = ledger()
        _, alloc = funded(led_a)
        disburse(led_a, alloc)
        segment = led_a.export_segment()
        segment["entries"] = segment["entries"][-1:]
        led_b = ledger(node="node-b", author="agency-b")
        with self.assertRaises(infras.InfrasError) as ctx:
            led_b.import_segment(segment)
        self.assertEqual(ctx.exception.code, "missing_parent")


class TestMetering(unittest.TestCase):
    def test_metering_totals_and_privacy(self):
        led = ledger()
        commitment, opening = infras.make_meter_commitment(
            "meter-household-7")
        led.append_metering("flow-util", "utility-x", "energy",
                            commitment, 120, "kWh-testnet", 1)
        led.append_metering("flow-util", "utility-x", "energy",
                            commitment, 95, "kWh-testnet", 2)
        totals = led.metering_totals(program="energy")
        self.assertEqual(totals, [{"program": "energy",
                                   "unit": "kWh-testnet",
                                   "quantity": 215}])
        public = json.dumps(led.entries())
        self.assertNotIn("meter-household-7", public)
        self.assertNotIn(opening["salt_hex"], public)
        self.assertTrue(led.verify()["ok"])

    def test_meter_counter_must_strictly_increase(self):
        led = ledger()
        commitment, _ = infras.make_meter_commitment("meter-1")
        led.append_metering("flow-util", "utility-x", "energy",
                            commitment, 10, "kWh-testnet", 5)
        for counter in (5, 4):
            with self.assertRaises(infras.InfrasError) as ctx:
                led.append_metering(
                    "flow-util", "utility-x", "energy",
                    commitment, 10, "kWh-testnet", counter)
            self.assertEqual(ctx.exception.code,
                             "meter_counter_reuse")

    def test_meter_counter_reuse_conflict_on_merge(self):
        led_a = ledger(node="node-a", author="agency")
        commitment, _ = infras.make_meter_commitment("meter-1")
        led_a.append_metering("flow-util", "utility-x", "energy",
                              commitment, 10, "kWh-testnet", 1)
        led_b = ledger(node="node-b", author="agency-b")
        led_b.import_segment(led_a.export_segment())
        led_a.append_metering("flow-util", "utility-x", "energy",
                              commitment, 11, "kWh-testnet", 2)
        led_b.append_metering("flow-util", "utility-x", "energy",
                              commitment, 99, "kWh-testnet", 2)
        report = led_a.import_segment(led_b.export_segment())
        kinds = {c["kind"] for c in report["conflicts"]}
        self.assertIn("meter_counter_reuse", kinds)


class TestDtnTransport(unittest.TestCase):
    def test_bundle_round_trip(self):
        led_a = ledger()
        _, alloc = funded(led_a)
        disburse(led_a, alloc)
        bundle = led_a.export_bundle("node-b")
        self.assertEqual(bundle["kind"], "data")
        led_b = ledger(node="node-b", author="agency-b")
        report = led_b.import_bundle(bundle)
        self.assertEqual(report["added"], 3)
        self.assertEqual(led_a.merkle_root(), led_b.merkle_root())
        self.assertTrue(led_b.verify()["ok"])

    def test_tampered_bundle_refused(self):
        led_a = ledger()
        funded(led_a)
        bundle = led_a.export_bundle("node-b")
        bundle["payload"]["hum_infras_segment"]["entries"][0][
            "amount_minor"] = 999_999
        led_b = ledger(node="node-b", author="agency-b")
        with self.assertRaises(Exception):
            led_b.import_bundle(bundle)
        self.assertEqual(led_b.entries(), [])

    def test_non_segment_bundle_refused(self):
        from hum_bundle import make_bundle
        bundle = make_bundle(
            "node-a", "node-b", {"hello": "world"},
            created={"node": "node-a", "lamport": 1,
                     "vector": {"node-a": 1}})
        led_b = ledger(node="node-b", author="agency-b")
        with self.assertRaises(infras.InfrasError) as ctx:
            led_b.import_bundle(bundle)
        self.assertEqual(ctx.exception.code, "bad_segment_bundle")


class TestFinality(unittest.TestCase):
    def test_finality_levels(self):
        led = ledger()
        funded(led)
        bare = led.make_checkpoint()
        report = infras.verify_checkpoint(bare,
                                          peer_secrets=SECRETS)
        self.assertTrue(report["valid"])
        self.assertEqual(report["finality"], "provisional")
        witnessed = led.make_checkpoint(
            witnesses=[ident("witness-1"), ident("witness-2")])
        report = infras.verify_checkpoint(witnessed,
                                          peer_secrets=SECRETS)
        self.assertEqual(report["finality"], "partition-final")
        self.assertEqual(report["witnesses_verified"], 2)
        # Duplicate witness does not reach the threshold.
        dup = led.make_checkpoint(
            witnesses=[ident("witness-1"), ident("witness-1")])
        report = infras.verify_checkpoint(dup,
                                          peer_secrets=SECRETS)
        self.assertEqual(report["finality"], "provisional")
        self.assertEqual(report["witnesses_verified"], 1)

    def test_anchored_after_partition_heads_join(self):
        led_a = ledger(node="node-a", author="agency")
        _, alloc = funded(led_a)
        led_b = ledger(node="node-b", author="agency-b")
        led_b.import_segment(led_a.export_segment())
        disburse(led_a, alloc, amount=1_000, disb_id="disb-a")
        disburse(led_b, alloc, amount=1_000,
                 recipient="citizen-456", disb_id="disb-b",
                 secret=b"f" * 32)
        led_a.import_segment(led_b.export_segment())
        self.assertEqual(len(led_a.heads()), 2)
        checkpoint = led_a.make_checkpoint(
            witnesses=[ident("witness-1"), ident("witness-2")])
        report = infras.verify_checkpoint(checkpoint,
                                          peer_secrets=SECRETS)
        self.assertEqual(report["finality"], "anchored")

    def test_tampered_checkpoint_invalid(self):
        led = ledger()
        funded(led)
        checkpoint = led.make_checkpoint(
            witnesses=[ident("witness-1"), ident("witness-2")])
        checkpoint["merkle_root"] = "0" * 64
        report = infras.verify_checkpoint(checkpoint,
                                          peer_secrets=SECRETS)
        self.assertFalse(report["valid"])
        self.assertEqual(report["finality"], "provisional")


class TestSpineGating(unittest.TestCase):
    def test_no_approver_no_write(self):
        led = infras.InfrasLedger("node-a", ident("agency"),
                                  peer_secrets=dict(SECRETS))
        with self.assertRaises(infras.InfrasError) as ctx:
            led.append_appropriation("flow-1", "agency-x",
                                     "housing", 100)
        self.assertEqual(ctx.exception.code, "approval_required")
        self.assertEqual(led.entries(), [])
        self.assertEqual(led.audit_log[-1]["decision"], "deny")

    def test_approver_denial_and_audit(self):
        seen = []
        led = ledger(approver=lambda s: seen.append(s) or False)
        with self.assertRaises(infras.InfrasError) as ctx:
            led.append_appropriation("flow-1", "agency-x",
                                     "housing", 100)
        self.assertEqual(ctx.exception.code, "approval_denied")
        self.assertEqual(led.entries(), [])
        self.assertTrue(seen[0]["testnet"])
        self.assertIn("no token launch", seen[0]["label"])

    def _capability_ledger(self, scope):
        root, agency, aud = ident("root"), ident("agency"), \
            ident("aud")
        token = cap.issue(root, agency, aud, scope=scope,
                          effects=["write"], expires_logical=100,
                          max_uses=10)
        pdp = cap.PolicyDecisionPoint([root],
                                      peer_secrets=dict(SECRETS))
        led = infras.InfrasLedger(
            "node-a", agency, approver=lambda s: True, pdp=pdp,
            capability_chain=[token], subject_identity=agency,
            audience=aud, logical_now=50,
            peer_secrets=dict(SECRETS))
        return led, pdp, token

    def test_capability_allow_and_audit(self):
        led, pdp, token = self._capability_ledger(["infras.*"])
        led.append_appropriation("flow-1", "agency-x", "housing",
                                 100)
        self.assertEqual(len(led.entries()), 1)
        kinds = [a["kind"] for a in led.audit_log]
        self.assertIn("capability_decision", kinds)
        self.assertEqual(led.audit_log[-1]["decision"], "allow")
        self.assertEqual(pdp.tracker.uses(token["token_id"]), 1)

    def test_capability_scope_denied(self):
        led, _, _ = self._capability_ledger(["sensors.*"])
        with self.assertRaises(infras.InfrasError):
            led.append_appropriation("flow-1", "agency-x",
                                     "housing", 100)
        self.assertEqual(led.entries(), [])
        self.assertEqual(led.audit_log[-1]["decision"], "deny")

    def test_capability_configured_but_missing_chain_denied(self):
        pdp = cap.PolicyDecisionPoint([ident("root")],
                                      peer_secrets=dict(SECRETS))
        led = infras.InfrasLedger(
            "node-a", ident("agency"), approver=lambda s: True,
            pdp=pdp, peer_secrets=dict(SECRETS))
        with self.assertRaises(infras.InfrasError) as ctx:
            led.append_appropriation("flow-1", "agency-x",
                                     "housing", 100)
        self.assertEqual(ctx.exception.code,
                         "capability_required")

    def test_invalid_draft_consumes_no_capability(self):
        led, pdp, token = self._capability_ledger(["infras.*"])
        with self.assertRaises(infras.InfrasError):
            led.append_appropriation("flow-1", "agency-x",
                                     "housing", -5)
        self.assertEqual(pdp.tracker.uses(token["token_id"]), 0)


class TestDocsAndVersion(unittest.TestCase):
    def test_docs_exist_and_state_limits(self):
        spec = (ROOT / "SPEC-v2.7-infras.md").read_text()
        self.assertIn("not a token launch", spec)
        self.assertIn("no mainnet", spec)
        self.assertIn("proposal", spec)
        self.assertIn("Logos", spec)
        self.assertIn("zero-knowledge slot", spec)
        self.assertIn("Open questions for the owner", spec)
        doc = (ROOT / "docs" / "INFRAS.md").read_text()
        self.assertIn("not a token launch", doc)
        self.assertIn("Verify one disbursement yourself", doc)
        self.assertIn("no value", infras.TESTNET_LABEL)

    def test_version_2_7_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        changelog = (ROOT / "CHANGELOG.md").read_text()
        self.assertIn("## [3.2.0]", changelog)
        self.assertTrue(
            (ROOT / "CHECKLIST-AUDIT-v2.7.md").exists())


if __name__ == "__main__":
    unittest.main()
