# .hum v2.7 — INFRAS design layer (testnet prototype)

Status: additive design specification for package 2.7.0. The
frozen protocol specification remains SPEC-v1.8; no wire format,
envelope, register, or error-code change is introduced here. This
document specifies the INFRAS design and the workspace testnet
prototype in `hum_infras.py`. The constitutional spine is
unchanged: manifests are data, only registered tools run, writes
require owner approval, every call is audited, everything fails
closed, defensive only, identity outside self. No cryptography
is hand-rolled anywhere in this layer.

## 0. Hard limit: design + testnet only

INFRAS (short for infrastructure, named by Zach 2026-12-16) is a
vision: a space-infrastructure-forward blockchain and currency
design, perfectly and easily auditable, that could one day audit
governments and hold them accountable, and serve social services,
commodities, and utilities as a jump-start toward a cosmic
spacefaring civilization.

**This release delivers design documents and a workspace-only
prototype/testnet (no token launch, no sale, no mainnet, no
value). It is not a token launch, not a sale, not a
mainnet, and not an offering of any kind. Nothing here promises
value, return, redeemability, or future issuance. Prototype
amounts are integer testnet accounting units with no monetary
value, and every prototype entry, segment, proof, and checkpoint
is labelled `testnet: true`.** Any future real deployment would
be a separate, explicit owner decision, under applicable law,
with independent security, legal, and economic review. This
specification does not substitute for any of that, and no code
in this release moves real money or real entitlements.

## 1. Relationship to Logos — a proposal for the owner

The Hum Bible already names the substrate: "Underneath
everything is the **Logos**: the blockchain is Logos, the store
of value is Logos, the governance token is Logos, the utility
token is Logos. Everything is Logos." INFRAS arrives later and
must not silently replace that. The following reconciliation is
a **proposal, clearly marked, for Zach to accept, amend, or
reject** — it is not settled fact and the prototype does not
depend on the answer:

- **Logos = substrate / governance layer.** The chain, store of
  value, governance, and utility functions named in the Bible;
  the White Encyclopedia's append-only, hash-chained, signed
  record is described there as "the Logos governance substrate."
- **INFRAS = auditable infrastructure-currency application
  layer** built on that substrate: the public-funds audit
  ledger, selective-disclosure disbursements, metering hooks,
  and delay-tolerant finality specified here. INFRAS entries
  would anchor into Logos checkpoints; INFRAS does not redefine
  Logos governance.

Alternative readings the owner may prefer: INFRAS as the public
name of the Logos chain itself; INFRAS as a sibling chain with
cross-anchoring; or Logos retained purely as the philosophical
name with INFRAS as the only engineering name. Section 10 lists
this as open question 1. Until the owner rules, documents must
present the relationship as proposed, never as decided.

## 2. Design goals and non-goals

Goals:

1. **Perfectly and easily auditable public funds.** Anyone, with
   a standalone verifier and no permission, can trace public
   money end to end — appropriation -> agency -> program ->
   disbursement — and check that no step invents or loses units.
2. **Citizens are not exposed; governments are.** Agencies,
   programs, and amounts are public. A person receiving social
   services appears only as a salted commitment and a nullifier.
3. **Delay-tolerant by construction.** Interplanetary latency,
   partitions, and nodes with no shared wall clock are the
   normal case, building on the DTN bundle layer (v1.2), not an
   error path.
4. **Infrastructure-native.** Commodity and utility metering
   (energy, water, bandwidth, propellant, habitat services) are
   first-class signed ledger inputs, so space infrastructure can
   account for itself in the same audit trail as public funds.
5. **Existing primitives only.** SHA-256 (hashlib), canonical
   JSON, and `MachineIdentity` signatures (Ed25519 via OpenSSL,
   HMAC pairwise). No hand-rolled cryptography, no invented
   zero-knowledge. Where real ZK would be needed, section 5
   specifies the slot honestly instead of faking it.

Non-goals for this release: any live network, any consensus
protocol claim, any monetary policy, any price or value claim,
any real personal or government data, or any change to
the frozen SPEC-v1.8 wire formats.

## 3. The transparent audit ledger

### 3.1 Entries

The ledger is an append-only set of signed, hash-chained
entries. Unpartitioned, it is a linear chain; partitioned, it
is a hash-linked DAG joined by explicit `merge` entries —
history is never rewritten to force linearity. Each entry
carries, in canonical JSON:

- `hum_infras: "1"`, `testnet: true` (non-testnet entries are
  refused by the prototype, fail-closed);
- `kind`: `appropriation` | `allocation` | `disbursement` |
  `metering` | `correction` | `merge`;
- `height` and `parents` (hashes of the heads it extends;
  genesis has none; a merge joins two or more);
- `node` and a Lamport `lamport` stamp — logical time only;
  no wall clock is read for any decision;
- the public-funds trace: `flow_id`, `flow_parent` (hash of
  the entry this one draws on), `agency`, `program`,
  `amount_minor` (integer minor units; no floats, ever), `unit`;
- for disbursements only: `recipient_commitment`, `nullifier`,
  `disbursement_id` (section 5);
- for metering only: a `meter` record (section 7);
- for corrections only: `target_hash` and a public `memo`
  reason — corrections are new entries, never edits;
- `author` (public identity record) and `author_sig` over the
  domain-separated canonical entry;
- `entry_hash`: SHA-256 over the canonical entry including the
  signature. Editing any field breaks the hash, the signature,
  every child that names it as parent, and every Merkle proof.

### 3.2 End-to-end public-funds trace

An appropriation opens a flow (`flow_parent: null`). Allocations
draw on an appropriation or a parent allocation; disbursements
draw on an allocation for the same agency and program.
Conservation rule: the children of any flow entry may not sum
to more than that entry's amount. Locally this is enforced at
append time (overspend is refused). Across a partition it
cannot be prevented — two partitions can each spend against
the same allocation in good faith — so after a merge it is
*detected* and reported as a `flow_overspend` conflict for
governance resolution by correction entries. Detection with
proof is the honest guarantee; pretending prevention across a
partition would be a lie, and this design does not tell it.

An auditor traces a flow by `flow_id` and checks: every
disbursement's ancestry reaches an appropriation; agency and
program are consistent down the chain; conservation holds at
every node; every entry hash and signature verifies; and the
entries are included under a checkpoint root the auditor trusts
(section 4). Agencies cannot quietly redirect funds between
programs, because the program is inside the signed entry and
the disbursement must match its allocation's program.

### 3.3 Canonical order

Every honest verifier derives the same order from the same
entry set: sort by `(height, entry_hash)`. Parents always have
strictly smaller height, so this is a topological order. The
Merkle tree (section 4) is built over entry hashes in this
order, so two nodes that have merged the same entries compute
the same root with no coordination.

## 4. Merkle proofs a non-expert can verify

Leaves are `SHA-256("hum-infras-merkle-leaf-v1\0" ||
entry_hash_bytes)`; internal nodes are
`SHA-256("hum-infras-merkle-node-v1\0" || left || right)`; an
odd level duplicates its last node; the empty tree root is
`SHA-256("hum-infras-merkle-empty-v1\0")`. Domain separation
means a leaf can never be reinterpreted as an internal node.

An inclusion proof is plain JSON: format, entry hash, index,
tree size, sibling hashes with sides, and the root. The
standalone verifier (`verify_inclusion_proof`, re-implementable
from this section alone in a page of code in any language)
recomputes the root from the entry hash and siblings, checks
the sibling count and side sequence against the index and tree
size, and compares against a root the verifier pins from a
trusted checkpoint — so the prover need not be trusted at all.
`docs/INFRAS.md` walks a non-expert through checking one
disbursement by hand-sized steps. Whole-ledger verification
(`verify_entries`) additionally checks structure, hashes,
signatures, parent existence and heights, and reports semantic
conflicts separately from integrity errors: an integrity-valid
ledger can still carry partition conflicts, and the two must
never be conflated.

Signature honesty: Ed25519 author entries verify from the
embedded public key, standalone. HMAC-backend entries verify
only with the pairwise secret and are reported `unverifiable`
without it — never pretend-verified. A public deployment must
use asymmetric author identities for agency entries; HMAC is a
testnet convenience.

## 5. Selective-disclosure privacy

### 5.1 What is public, what is not

Public, by design: agency, program, amount, flow ancestry,
timing in logical stamps, author identity of the disbursing
agency, recipient commitment, nullifier, disbursement id.
Governments and agencies get no privacy in this design; that is
the point.

Never in an entry: a citizen's name or identifier, the salt
that opens their commitment, or the entitlement secret behind
their nullifier. The prototype API does not even accept a
recipient identifier at disbursement time — only the commitment
and nullifier computed beforehand.

### 5.2 Commitments and openings

A recipient commitment is
`SHA-256("hum-infras-recipient-commitment-v1\0" || salt || "\0"
|| recipient_id)` with a salt of at least 128 bits. The holder
keeps the opening (identifier + salt) private and can disclose
it selectively — to a caseworker, an auditor, a court — proving
"this disbursement was mine" without the public ledger
revealing it to everyone. Meter commitments use a separate
domain so a household meter and a benefit recipient can never
be linked by commitment equality. Salts are load-bearing:
identifiers are low-entropy, and an unsalted hash would be a
dictionary-attackable pseudonym, not a commitment.

### 5.3 Nullifiers and double disbursement

A nullifier is `SHA-256("hum-infras-nullifier-v1\0" ||
entitlement_secret || "\0" || scope)`, where scope names the
program period (for example a benefit month). The same
entitlement claimed twice in one scope produces the same
nullifier, so a double disbursement is detectable by anyone,
while different scopes are unlinkable. Locally a duplicate
nullifier is refused; after a partition merge it is flagged as
a `double_disbursement` conflict with both entries named.
Disbursement ids are likewise unique and checked the same way.

### 5.4 The zero-knowledge slot (honest gap)

Salted commitments hide *who*; they do not hide *how much*, and
they cannot prove eligibility ("this recipient qualified")
without revealing the opening. Amount + program + timing
correlation is a real privacy leak (section 8). A production
design would need, at exactly these slots:

- **Amount hiding with conservation proofs** (for example
  Pedersen commitments with range proofs, or an equivalent
  audited construction), so disbursement amounts are hidden
  from the public while any verifier can still check that
  children sum to no more than the parent — or, if amounts must
  stay public for government accountability, a deliberate
  owner/policy decision to accept the correlation risk.
- **Eligibility proofs** (a real ZK proof system, chosen and
  reviewed as a dependency, never hand-rolled here) so a
  disbursement proves entitlement without an opening.
- **Unlinkability hardening**: batched/epoch disbursements,
  standard amount buckets, and relay privacy, none of which a
  ledger format alone provides.

Until those exist, claims must stay exact: this prototype gives
commitment privacy for identity, not ZK privacy for amounts or
eligibility. Open question 2 (section 10).

## 6. Delay-tolerant consensus and finality

Transport is the v1.2 DTN bundle layer: ledger segments ride
inside bundles (`segment_to_bundle` / `bundle_to_segment`) with
content-addressed ids, logical-clock creation stamps, lifetime
budgets in hops/age, and optional custody. A segment is a set
of entries plus the source node's heads and root; import is
set union after full verification of every new entry (hash,
signature, known parents) — anything unverifiable refuses the
whole import, no partial merge. Oversize segments fail closed
at the bundle payload cap and must be split with `since_hashes`
slices. No wall clock participates: ordering is height +
Lamport + hash, expiry is bundle budgets, and a node whose
clock is wrong, absent, or adversarial cannot break ordering.

Finality is reported in levels from signed checkpoints
(Merkle root, tree size, heads, author signature, witness
countersignatures):

- **provisional** — local entries under no qualifying
  checkpoint. A claim, not a fact.
- **partition-final** — a checkpoint with author signature and
  at least a threshold of distinct witness countersignatures.
  Final *within the witnessing partition*, honestly not global:
  another partition may hold conflicting entries neither side
  has seen.
- **anchored** — partition-final, and the checkpoint joins two
  or more previously separate heads: the partitions have seen
  each other and the merged root is what witnesses signed.
  Conflicts found at merge remain visible under the anchored
  root until governance resolves them by correction entries.

This is a finality *reporting* prototype. It is not a consensus
protocol, claims no Byzantine fault tolerance, and does not
choose between validator sets, proof-of-stake, proof-of-work,
federated quorum, or anything else. That choice — with its
capture and Sybil consequences (section 8) — is open question 3
for the owner, and any real choice needs independent review.
What the prototype proves is the plumbing: partitions can
diverge, merge deterministically, surface conflicts, and report
exactly how final anything is, at interplanetary latency,
without a shared clock.

## 7. Commodity and utility metering hooks

A metering entry is a signed meter reading as a ledger input:
meter commitment (household not exposed), monotonic counter,
quantity (integer), and unit (for example `kWh-testnet`,
`litre-testnet`, `kg-propellant-testnet`), under an agency
(utility) and program (service). Locally the counter must
strictly increase per meter commitment; reuse or regression is
refused, and counter reuse across a partition merge is flagged
as a conflict. Auditors can total signed quantities per program
and reconcile them against disbursements or allocations in the
same flow — the hook by which social services, commodities, and
utilities share one audit trail. A meter signature proves the
meter *said* it; whether the meter told the truth is the oracle
problem, treated honestly in section 8, not solved by hashing.

## 8. Threat model (honest)

- **Capture of the ledger operators.** If the agencies writing
  entries collude, they can write false entries that verify
  perfectly. The ledger makes falsehood *attributable and
  permanent* (signed, hash-chained, checkpointed), not
  impossible. Mitigation is plural witnesses, public roots
  anchored in many places, and governance outside the ledger.
  A single-operator deployment is a signed press release.
- **Sybil.** Nothing here creates identities or weights them.
  Witness thresholds mean nothing if one actor mints the
  witnesses. Identity issuance and witness selection are
  governance/consensus questions (open question 3); the
  prototype counts distinct fingerprints and says so.
- **Coercion.** A citizen can be forced to reveal a commitment
  opening; a caseworker can be forced to issue a second
  entitlement secret. Commitments do not resist coercion of the
  holder. Design responses are procedural (openings held by
  the citizen, disclosure to chosen auditors only, no public
  registry mapping people to commitments) and limited; this
  residual must be stated to any real user, not hidden.
- **Privacy leakage.** Amount, program, agency, and logical
  timing are public and correlate. A unique amount in a small
  program can identify a recipient despite the commitment.
  Section 5.4 names the mitigations and the ZK slot; until
  then, small-program deployments leak more than large ones.
- **Oracle fraud.** Metering entries, eligibility decisions,
  and appropriation facts enter from the physical/legal world.
  Signatures attribute claims; they do not make claims true.
  Cross-checks (totals vs. allocations, duplicate counters,
  conservation) catch inconsistency, not coordinated lying by
  the oracle and the agency together.
- **Governance capture.** Whoever controls appropriation
  authoring, witness sets, correction authority, and the
  checkpoint threshold controls what "final" means. Corrections
  are public and permanent, which raises the cost of abuse, but
  a captured governance can still ratify theft in the open.
  The ledger's promise is that it happens *in the open, signed,
  forever* — accountability infrastructure, not incorruptibility.
- **Partition attacks.** An adversary who partitions nodes can
  induce double disbursements and overspends that only surface
  at merge. Finality levels exist so nobody mistakes
  partition-final for global truth; disbursement policy under
  partition (spend limits per partition, epoch caps) is a
  deployment decision the prototype exposes but does not make.
- **Cryptographic aging.** SHA-256 and Ed25519 are today's
  primitives; the .hum algorithm-agility layer (v1.5, v2.3) is
  where post-quantum migration would be negotiated. A ledger
  meant to audit governments for decades must plan re-anchoring
  under new primitives before the old ones fall; hash-chaining
  makes re-anchoring a checkpoint operation, not a rewrite.

## 9. Prototype map (`hum_infras.py`)

- Commitments/nullifiers: `make_recipient_commitment`,
  `make_meter_commitment`, `verify_commitment_opening`,
  `make_nullifier`.
- Entries: `validate_entry`, `verify_entry`, `entry_hash_of`,
  `signing_bytes`; strict kind/field discipline, unknown fields
  and non-testnet entries refused.
- Merkle: `merkle_root`, `inclusion_proof`,
  `verify_inclusion_proof` (standalone), `canonical_order`.
- Whole-set audit: `verify_entries`, `detect_conflicts`,
  `ledger_heads`.
- Checkpoints/finality: `InfrasLedger.make_checkpoint`,
  `verify_checkpoint`.
- DTN: `export_segment` / `import_segment`,
  `segment_to_bundle` / `bundle_to_segment`,
  `export_bundle` / `import_bundle`.
- Ledger: `InfrasLedger` with `append_appropriation`,
  `append_allocation`, `append_disbursement`,
  `append_metering`, `append_correction`, `append_merge`,
  `trace_flow`, `flow_totals`, `metering_totals`, `proof_for`,
  `conflicts`, `verify`.
- Spine gating: every append/import requires an owner approver
  (absent = refused) and, when a policy decision point is
  configured, a capability token for `infras.append` /
  `infras.import` as a `.san` write; decisions are audited by
  hash in `audit_log`. Drafts are shape-validated before the
  gate so an invalid write consumes neither approval nor a
  capability use.

Verification is by `test_hum_v27.py`: tamper detection,
independent-verifier proof checks (proofs re-derived by test
code that does not call the module's verifier), recipient
privacy (identifier absent from public entries, opening
selectively verifiable, wrong opening rejected), partition /
merge with conflict detection, double-disbursement refusal and
merge-time flagging, flow overspend, metering monotonicity,
capability/approval gating, DTN bundle round-trip, and finality
classification.

## 10. Open questions for the owner (not settled facts)

1. **Logos relationship.** Accept the section 1 proposal
   (Logos substrate/governance, INFRAS application layer), or
   rule otherwise? The Bible's naming stands until amended by
   its author.
2. **Privacy mechanism slot.** Public amounts with commitment
   privacy (current prototype), or commission real ZK amount /
   eligibility proofs as a reviewed dependency? Which programs
   may accept correlation risk?
3. **Consensus choice.** Validator/federation/quorum design,
   witness selection, Sybil resistance, and partition spending
   policy. The prototype reports finality; it does not choose
   who may finalize.
4. **Governance of corrections and checkpoints.** Who may
   author correction entries, set witness thresholds, and
   resolve merge conflicts — and how are they themselves
   audited and removed?
5. **Unit and monetary design.** Entirely out of scope here by
   the hard limit in section 0; any future discussion is a
   separate legal/economic design, not a code change.
