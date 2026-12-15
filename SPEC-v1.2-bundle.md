# .hum Bundle Layer Specification v1.2 (delay-tolerant networking)

Status: v1.2.0. This document specifies the store-carry-forward
bundle layer in `hum_bundle.py`: transport for .hum envelopes across
minutes-to-hours latency, network partitions, and nodes with **no
shared wall clock**. It composes with SPEC-v0.8.md — the payload is
an ordinary envelope (possibly signed/sealed/session-sealed), opaque
to this layer except for size. Conformance: the `bundle` section of
`conformance/vectors.json`, run by `hum conformance`.

## 1. Principles

- **No wall-clock authority.** Ordering, expiry, and duplicate
  suppression use logical clocks (Lamport + vector) and hop/age
  budgets. A bundle may carry `wall_hint` (a number, for humans);
  no decision in this layer reads it. Arbitrarily skewed, jumping,
  or absent wall clocks cannot break ordering or expiry.
- **Fail closed.** Tampered content, unknown version/field/kind,
  corrupt store entries, and corrupt fragments are refused or
  quarantined — never silently delivered.
- **Payloads are data.** The bundle layer never executes, parses
  for meaning, or approves a payload. Delivery hands the envelope
  to the destination owner, whose harness (approval, sentinel,
  audit) decides, exactly as with direct envelopes.
- **No hand-rolled crypto.** Integrity is SHA-256 over the same
  canonical JSON as envelope signing (sorted keys, no insignificant
  whitespace, UTF-8, strict value rules). Optional signing reuses
  `hum_identity.MachineIdentity` (Ed25519 via OpenSSL, or HMAC).

## 2. Bundle format

A bundle is a JSON object. `hum_bundle` is the format version
(`"1"`). Unknown fields and unknown versions are rejected.

Immutable core (covered by `bundle_id` and by `sig` when present):

| field | meaning |
|---|---|
| `hum_bundle` | `"1"` |
| `kind` | `"data"`, `"fragment"`, or `"custody-ack"` |
| `source`, `destination` | node names (non-empty, ≤128 chars) |
| `created` | logical stamp `{node, lamport, vector}` |
| `lifetime` | `{max_hops, max_age}` — hop budget and logical-age budget (`max_age` may be `null` = no age expiry) |
| `priority` | `"bulk"` < `"normal"` < `"expedited"` |
| `custody` | boolean: custody transfer requested |
| `payload` | the .hum envelope object; `null` for fragments |
| `payload_size` | canonical byte size of `payload` (0 for fragments) |
| `fragment` | fragment record (§6); `null` otherwise |

Mutable relay fields (outside the core, range-checked on receipt):

| field | meaning |
|---|---|
| `hops_remaining` | decremented per forward; must satisfy `0 ≤ hops_remaining ≤ lifetime.max_hops` |
| `age` | logical ticks accumulated in stores; `≥ 0` |
| `custodian` | current responsible node name, or `null` |
| `wall_hint` | untrusted number or `null`; never read for decisions |

Plus `bundle_id` (SHA-256 hex of the canonical core — the content
address) and optional `sig` (`{signer, backend, fingerprint,
public_key, signature}` over the canonical core, so it survives
relaying like an origin signature).

Caps (hostile input must not allocate unboundedly): payload
≤ 1,000,000 canonical bytes (aligns with the transport cap), whole
bundle ≤ 1,100,000, `max_hops` ≤ 10,000, vector clock ≤ 1,024
nodes, fragment count ≤ 100,000.

Error codes (stable strings): `bad_bundle`, `bad_bundle_version`,
`bundle_tampered`, `bundle_too_large`, `bad_fragment`,
`fragment_missing`, `bad_clock`, `bad_signature`,
`signature_error`, `store_full`, `quota_exceeded`,
`custody_refused`, `bundle_expired`, `hop_limit`, `unknown_bundle`,
`store_corrupt`.

## 3. Logical clocks

- **Lamport**: tick on local event; on receipt, `max(local,
  remote) + 1`. Total order by `(lamport, node)` is consistent with
  causality and deterministic under ties.
- **Vector**: per-node counters; merge is component-wise max plus
  own tick. Comparison yields `before` / `after` / `equal` /
  `concurrent` — concurrency is detectable, which Lamport alone
  cannot do.
- Every store merges a received bundle's `created` stamp into its
  clocks, so anything the node does after receipt orders causally
  after the bundle's creation, whatever any wall clock says.

## 4. Store

`BundleStore(node, path=None, max_bundles, max_bytes,
per_source_quota, seen_capacity, identity, require_signature,
peer_secret)`.

- **Persistence**: with `path`, every mutation rewrites state
  atomically (temp file in the same directory, fsync, rename,
  directory fsync). A crash recovers the old or the new complete
  state, never a torn one. Reopening recovers exactly the
  unexpired, undelivered bundles plus clocks, seen/delivered sets,
  and quarantine. Per-entry corruption is quarantined (counted,
  audited, never delivered); a wholly unparseable state file raises
  `store_corrupt` rather than silently starting empty and dropping
  custody responsibilities.
- **Bounds**: `max_bundles`, `max_bytes` (canonical bytes),
  `per_source_quota` (bundles per source). Duplicate suppression
  uses a bounded LRU seen-set; the delivered set is likewise
  bounded. Exactly-once delivery holds within those bounds — the
  bound is the owner's explicit choice, not a hidden leak.
- **Eviction policy**, in order: (1) expired bundles; (2) lowest
  priority, then greatest logical age, then oldest creation stamp.
  Never evicted: bundles this node holds custody of (custody is a
  responsibility, not a cache entry) and bundles of higher priority
  than the incoming one. Per-source quota room is made only from
  that source's own bundles. If nothing is evictable, the incoming
  bundle is refused (`store_full` / `quota_exceeded`) and the
  sender retains it. Every admission, eviction, refusal, expiry,
  custody event, delivery, and quarantine is audited (bounded
  in-memory log with logical stamps).
- **Ageing**: age advances only when the owner calls `tick(steps)`
  — each stored bundle ages, bundles past `max_age` expire. Wall
  time passing does nothing by itself; the owner decides what a
  logical tick means on their substrate (a second, an orbit, a
  contact window).

## 5. Forwarding, custody, anti-entropy

State machine per bundle at a node:
`received → stored → (forwarded | delivered | expired | evicted)`,
with `duplicate` and `refused` as receipt outcomes that change no
state. Delivery at the destination is exactly-once within the
delivered-set bound, despite duplicates and reordering.

- **Forwarding** (`forward_to`): highest priority first (then
  oldest stamp). Each forward to a non-destination decrements
  `hops_remaining`; a bundle with none left and a non-destination
  peer expires (`hop_limit`). Zero hops remaining still delivers
  at the destination.
- **Custody**: a custody bundle's holder is responsible for it.
  Accepting custody (explicit `receive(accept_custody=True)` or
  `forward_to`) makes the receiver custodian and returns a
  `custody-ack` bundle addressed to the previous custodian; on
  applying the ack the previous holder releases its copy. Refusal
  (policy or no room) stores nothing and the sender retains
  responsibility — refusal is explicit, never a silent drop. A
  duplicate offer of a bundle whose custody we already hold
  re-issues the ack, so a lost ack does not strand the sender.
  Custody-ack bundles are ordinary bundles: storable, forwardable,
  fragmentable.
- **Anti-entropy** (`summary` / `sync_with`): peers exchange
  summaries (held ids, delivered ids, logical clocks) and transfer
  only bundles the peer lacks and has not delivered. Custody is
  *not* transferred by sync — synced copies are best-effort and the
  custodian of record keeps responsibility until an explicit
  custody ack. `sync_with` returns measured byte counts
  (`bytes_summary`, `bytes_bundles`, `bytes_naive`) so efficiency
  is a number, not a claim.

## 6. Fragmentation

`fragment_bundle(bundle, max_fragment_bytes)` splits the payload's
canonical bytes into fragment bundles inheriting source,
destination, priority, custody, and lifetime. Each fragment record
carries `{of, index, count, offset, total_size, payload_hash,
fragment_hash, data (base64), original}` where `of` is the original
`bundle_id`, hashes are SHA-256, and `original` is the original
core minus payload — enough to rebuild and re-verify the original.

`reassemble(fragments)` accepts any order, tolerates exact
duplicates, and refuses partial delivery: missing
(`fragment_missing`), conflicting, non-tiling, or hash-mismatching
fragments all raise; the rebuilt bundle must hash back to `of`.
`BundleStore.reassemble_local()` delivers each complete set held
for this node exactly once and leaves incomplete sets stored.

## 7. Integrity and signing

- `bundle_id` mismatch on receipt ⇒ `bundle_tampered`, refused.
  This covers payload, routing, lifetime, priority, custody, and
  fragment data.
- Optional `sig` reuses machine identity: Ed25519 signatures verify
  against the embedded public record; HMAC-backend records need the
  pairwise secret, exactly as envelope identity verification.
  `require_signature=True` stores refuse unsigned/badly signed
  bundles (`signature_error`). Verifying a signature proves the
  key-holder signed; pinning the fingerprint to a trusted name
  remains the owner's job (TrustRegistry), as with envelopes.
- Hash-only bundles are tamper-evident but not authentic: anyone
  can mint a fresh valid bundle. Authenticity/confidentiality of
  the payload itself comes from the envelope inside (origin
  signature, sealing), which this layer carries unchanged.

## 8. Measured numbers (this machine, 2026-12-14)

`benchmarks/bundle_overhead.py`, bundle of 1,022 canonical bytes
(625-byte payload): encode ≈ 41,000 ops/s, decode ≈ 124,000 ops/s,
validate incl. SHA-256 id check ≈ 15,000 ops/s. Anti-entropy
summary ≈ 67 bytes per held bundle (one 64-hex id plus framing),
independent of payload size; against naive full transfer of small
(~450-byte) bundles that is ≈ 6.8× smaller at 10,000 bundles, and
the ratio grows with payload size (summary cost does not).
Simulation tests: `test_hum_v12_bundle.py` (Mars-latency partition
and heal, clock skew, custody chain with relay death and recovery,
tiny-MTU fragmentation, bounds/eviction, crash recovery, tamper
rejection) — deterministic, no sleeping, no network.

## 9. Honest limits

- **Mutable fields are relay-trusted within budget.** A relay can
  reset `hops_remaining`/`age` up to the original budget or rewrite
  `custodian`/`wall_hint`; it cannot widen the budget, redirect, or
  alter content without breaking the id/signature. Hop-by-hop
  signed custody records would close this; not in v1.2.
- **No routing.** Forwarding is owner-directed (`forward_to`,
  `next_forward`) and anti-entropy is epidemic between two stores.
  There is no contact-graph routing, no peer discovery, and no
  transport binding (no sockets are opened by this layer; moving
  bundle bytes between machines is the owner's transport, as with
  envelopes over HTTP).
- **Bounded memory ⇒ bounded exactly-once.** Seen/delivered sets
  are LRU-bounded; an id evicted under pressure can be accepted or
  delivered again. Vector clocks grow with distinct node names
  (capped at 1,024 entries, fail-closed beyond).
- **Age is logical, not physical.** If the owner never ticks, age
  budgets never expire bundles; if they tick fast, bundles die
  young. Mapping ticks to mission time is deployment policy.
- **Metadata is visible.** Source, destination, priority, size,
  and timing of custody acks are readable by every relay, as with
  envelope metadata. Sealed payloads hide content, not existence.
- **Store file is whole-state rewrite.** Atomic and simple;
  write cost is O(store size) per mutation. Fine at the default
  bounds (10,000 bundles / 64 MB); a log-structured store is future
  work if bundles get large or numerous.
- **No delivery guarantee beyond custody.** Non-custody bundles are
  best-effort epidemic copies; custody gives responsibility
  transfer, not proof of eventual delivery. A custodian that dies
  permanently with the only copy loses the bundle — replication
  policy is the owner's.
