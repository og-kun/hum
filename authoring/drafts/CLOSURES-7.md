# Closures round 7 — execution-boundary authenticity (DRAFT)

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.

Round 6 left one theme: the written law of the gate was strong, but
passages could evade it — caller-asserted state versions, unknown
verbs compiling as reads, opt-in transport/rate/audit defaults, and
adapters lagging the Python semantics. Round 7 concentrates on the
execution boundary. Binary v2 remains DRAFT. No production sign-off
is claimed.

## State snapshots: store-issued, content-bound, CAS

- Python: `SnapshotStore` issues frozen `Snapshot` capabilities;
  HMAC binds (store_id, version, state_hash, observed_ns). `cas()`
  atomically consumes a version **once per domain** (the store),
  across all tools/gates sharing it. Caller-minted integers and
  relabelled old state cannot verify. Legacy asserted versions only
  via explicit `allow_asserted_state_version=True`.
- Ruby: `Hum::Snapshot`/`Hum::SnapshotStore` mirror Python
  (frozen deep-copied state, mutable-key/subclass/NaN refusal at
  issue, domain-wide CAS, rate refunded on CAS loss).
- Solidity: consumption keyed by version alone (domain = contract);
  plain `gate()` refuses state-dependent tools `stale_snapshot`;
  versioned reads verify without consuming. Approvals bind
  (tool, caller, argsHash, stateVersion) — a state update kills
  approvals bound to the old snapshot, stateless tools included;
  `approveAtStateVersion` binds a named version.
- State-dependent = non-read effect OR `.san` OR approval binding,
  unless the policy declares `[stateless]` (recorded in policy,
  committed into translation + policy hashes; stateless + state
  guard/age refuses at compile/registration).
- `simulate_call` requires `state` + exact `state_version` for
  state-dependent tools (`stale_snapshot` before guards/caps/
  approval; grant unspent on stale refusal). Simulation versions
  remain harness-asserted; execution authenticity is the gate's
  store-issued snapshot.

## Verbs and registers: unknown is not read

- Unlisted lead verbs refuse at compile unless an effect is declared
  on the record (`effect_override` recorded with inferred/lead verb).
  Known write-verb downgrades require gated `.san` authoring.
- `.san` is approval-gated for **any** declared effect, read and
  channel included — in the compiler, the gate, root `hum.py`
  (approval derived from register/effect, not caller layers), Ruby,
  and Solidity. Root `infer_effect`: strongest stated effect wins;
  unknown/ambiguous-only verbiage is write, never ungated read.
- Approval ranking: `exact-args single-use == each-time >
  exact-args`, consistently in compiler, gate, and diff.

## Defaults fail closed

- `LocalAssertedTransport` must be named explicitly; omission no
  longer implies asserted identity. CLI: `--approve-as` requires
  `--transport local-asserted`; calls-capped tools require
  `--rate ephemeral`; every `call` requires `--audit ephemeral` or
  `--audit-key-env VAR` (key from env, never argv).
- Calls-cap policies require an explicit rate counter at gate
  construction. `DurableRateCounter` anchoring: generation/head
  chaining, deletion/rollback detection, bare-refund refusal.
- Audit logs HMAC-keyed with log IDs; unanchored external
  verification refuses. Grant subclass/property spoofing hardened
  (exact types, snapshot-once claims); presenter re-verification at
  commit for non-local transport.
- Solidity rate budgets are **per-caller** (rings keyed by
  tool/cap/`msg.sender`) — a deliberate divergence from the global
  Python/Ruby counters, which have no caller identity. Documented
  in the contract header and adapters README.
- Policy translation commits `stateless` + `effect_override`;
  Solidity header carries `stateless` inside `policyHash`;
  `verify_solidity` must be invoked by the registrar before
  `registerTool` (the contract checks internal consistency, not
  fidelity to the authenticated source).

## Verified

- Authoring + drafts: 268 tests (91 authoring, 177 drafts incl.
  7 new round-7 tests); TOCTOU/concurrency vectors 19/19;
  L3 decision vectors 33/33.
- Ruby: 28/28 conformance + round-3..7 sections under Ruby 3.3
  WASM (thread test sequentialized in the runner only).
- Solidity: 154/154 local-EVM checks, solc 0.8.26 viaIR.
- SBOM regenerated; preflight re-run (see commit).

## Open limits (honest)

- Ruby/Python snapshot consumption and rate counters are in-memory:
  restart or a second process resurrects spent snapshots unless the
  harness persists consumption or rotates the store key. Native
  Ruby CI still owed (WASM only, no real concurrency).
- Solidity is local-EVM only, undeployed, no external audit.
  Per-caller budgets are per-address (Sybil addresses get fresh
  budgets at their own gas cost); rate storage grows per caller.
- Ruby CAS race loser has already consumed its single-use grant
  (the snapshot is the spend guard).
- Authenticated transport for grant identity remains a deployment
  obligation; `LocalAssertedTransport` is named, not authenticated.
- Binary v2 remains DRAFT; extension registry, streaming, and
  negotiation are still open. Cross-runtime conformance beyond
  L3 + adapter suites is not yet independently certified.
