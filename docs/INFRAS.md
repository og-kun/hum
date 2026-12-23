# INFRAS — the auditable infrastructure layer (testnet)

INFRAS (short for infrastructure) is the design in
[SPEC-v2.7-infras.md](../SPEC-v2.7-infras.md): a
space-infrastructure-forward, perfectly and easily auditable
public-funds ledger — trace public money from appropriation to
agency to program to disbursement, keep citizens receiving
social services private, account for commodities and utilities
by signed metering, and keep working across interplanetary
latency and network partitions.

**Hard limit, first:** this is design plus a workspace testnet
prototype (`hum_infras.py`). It is not a token launch, not a
sale, not a mainnet, and promises no value to anyone. Amounts
are testnet accounting units. Every entry says `testnet: true`,
and the prototype refuses entries that do not.

How INFRAS relates to Logos (the blockchain / store of value /
governance / utility substrate named in the Hum Bible) is a
proposal in the spec, section 1 — Logos as substrate and
governance layer, INFRAS as the auditable application layer on
top — awaiting the owner's ruling. It is not a silent
replacement.

## The idea in one trace

1. A legislature **appropriates** testnet units to an agency
   program. That entry is public and signed.
2. The agency **allocates** part of it onward. Public, signed,
   and it cannot allocate more than it was appropriated —
   children of an entry may not exceed the entry.
3. The program **disburses** to a citizen. Agency, program, and
   amount are public; the citizen is a salted hash commitment
   plus a nullifier. Their name never enters the ledger. If the
   same entitlement is claimed twice in one period, the same
   nullifier appears twice and anyone can see the double
   disbursement — without seeing who it was.
4. Utilities post signed **metering** entries (meter by
   commitment, monotonic counter, quantity, unit), so energy,
   water, or propellant totals reconcile in the same trail.
5. Mistakes are **correction** entries naming their target.
   Nothing is ever edited; the hash chain makes edits evident.

## Verify one disbursement yourself (non-expert walkthrough)

You need: the disbursement entry, its inclusion proof, and a
checkpoint root you trust (for example published by several
independent witnesses). You do not need the whole ledger, an
account, or permission.

```python
import hum_infras as infras

# 1. The entry itself: hash and agency signature.
report = infras.verify_entry(entry, peer_secrets=secrets)
assert report["ok"], report["errors"]

# 2. The entry is really in the ledger the checkpoint covers:
#    recompute the Merkle root from the proof's siblings and
#    compare with the pinned checkpoint root.
assert infras.verify_inclusion_proof(
    entry["entry_hash"], proof,
    expected_root=checkpoint["merkle_root"])

# 3. The checkpoint is really final to the level claimed.
finality = infras.verify_checkpoint(
    checkpoint, peer_secrets=secrets, witness_threshold=2)
print(finality["finality"])  # provisional / partition-final /
                             # anchored -- see the spec, section 6
```

Or verify a whole exported ledger at once — structure, hashes,
signatures, parents, heights, plus conflicts (double
disbursement, flow overspend, meter counter reuse) reported
separately from integrity errors:

```python
report = infras.verify_entries(segment["entries"],
                               peer_secrets=secrets)
print(report["ok"], report["conflicts"], report["merkle_root"])
```

Ed25519-signed agency entries verify standalone from the public
key in the entry. HMAC-signed testnet entries need the pairwise
secret and are reported `unverifiable` without it — never
pretend-verified.

## Privacy, stated exactly

- Public: agency, program, amount, flow ancestry, logical
  timing, the disbursing agency's identity.
- Private: who received it. The commitment opens only with the
  recipient identifier plus a high-entropy salt, held by the
  recipient, disclosable selectively to a chosen auditor
  (`verify_commitment_opening`).
- Not hidden: the amount. Amount + program + timing can
  correlate, especially in small programs. Hiding amounts while
  proving conservation, and proving eligibility without an
  opening, need real zero-knowledge machinery — the spec
  (section 5.4) marks that slot honestly instead of inventing
  cryptography. No hand-rolled crypto anywhere in this layer.

## Partitions and finality

Nodes exchange ledger segments inside DTN bundles
(`export_bundle` / `import_bundle`, the v1.2 bundle layer):
logical clocks, no wall-clock dependence, store-carry-forward.
Partitioned nodes keep appending; on merge, entry sets union,
ordering is deterministic (`height`, then hash), forks join by
an explicit merge entry, and conflicts that prevention could
not stop across a partition — double disbursements, overspends
— are detected and named, never silently resolved.

Finality levels keep everyone honest about what is known:
**provisional** (local claim), **partition-final** (witnessed
checkpoint within one partition), **anchored** (checkpoint
joining previously separate heads). This reports finality; it
is not a consensus protocol. Who may witness, how Sybil
identities are resisted, and what spending is allowed under
partition are open questions for the owner in the spec,
section 10 — along with the Logos relationship and the privacy
mechanism slot.

## Writes go through the .hum spine

Every append and import requires owner approval (no approver
configured = refused, fail-closed) and, when a capability
policy decision point is configured, an attenuable capability
token authorising `infras.append` / `infras.import` as a `.san`
write. Decisions are audited by hash. Manifests are data, only
registered tools run, identity stays outside the self — the
constitutional spine is unchanged.
