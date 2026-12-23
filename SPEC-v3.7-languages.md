# SPEC-v3.7 — language expansion tier batch 3 (CosmWasm)

Status: normative for the v3.7.0 language surface
(`hum_codegen.generate_cosmwasm` and the `cosmwasm`
conformance-runner accounting). Guide: `docs/LANGUAGES.md`
(tier table + per-language verification levels).

`SPEC_VERSION` stays "3.0" and every pre-3.7 wire format is
byte-unchanged. This profile is additive beside the frozen
SPEC-v3.0.md, SPEC-v3.5-languages.md, and
SPEC-v3.6-languages.md: it specifies one new codegen target
following the Solidity spine-adapter pattern. No new error
codes are registered, no new schemas ship, and no token
launch, sale, mainnet deployment, or value promise is added.
INFRAS remains design/spec/testnet only.

## 1. Verification level (normative honesty)

The build host for v3.7.0 has no CosmWasm toolchain/deps
(cargo with cosmwasm-std/cw-storage-plus) and none was
installed. Therefore the CosmWasm target is
**golden/structure tested only**: deterministic generation,
golden hashes, wire exactness, fail-closed spine structure,
hostile-manifest negatives, and no-value-surface assertions.
No compile claim and no deployment claim is made. The
conformance runner lists `cosmwasm` unavailable-with-reason,
with every vector skipped-with-reason and never counted as
pass; there is no executable CosmWasm binary codec in the
tree. First-deployment verification (cargo check/test with
the CosmWasm deps, gate tests, testnet deployment) is an
operator step, recorded as a residual gap in
CHECKLIST-AUDIT-v3.7.md.

## 2. The spine contract

Structurally, in CosmWasm's idiom:

- **Entry points.** `instantiate` (owner validated, funds
  rejected), `execute` (`ExecuteMsg`: one variant per tool
  plus spine variants), `query` (`QueryMsg`: getters only —
  owner, pending owner, write request, subscription). Reads
  run through execute, not query, so they can be
  capability-checked and audit-logged; a query cannot emit
  events or mutate state.
- **No value surface.** `instantiate` and `execute` reject
  attached funds outright (`FundsNotAccepted`); no function
  accepts or moves tokens or value, and no bank/send message
  is generated. The adapter is a harness skeleton, not a
  token or a deployment.
- **Owner-approved write gate.** A write tool (`.san` or
  effect `write`) variant never executes the write. It checks
  capability, emits an audit event, records a pending write
  request (requester, tool id, args hash), emits a
  write-requested event, and returns the request id in
  response data. `ApproveWrite`/`RejectWrite` are owner-only
  and record approval/rejection. `ExecuteWrite` errors unless
  the request exists, is approved, is not rejected or already
  executed, and the caller passes the capability check; it
  marks the request executed before calling the
  operator-implemented `execute_approved_write` hook, and
  emits a write-executed event. There is no other path to the
  hook: **cannot bypass fail-closed owner approval**, and
  capability never substitutes for it. A channel tool that is
  also a write goes through the write gate, not subscription.
- **Capability hook.** `check_capability` defaults to `false`
  (fail-closed); reads, write requests, subscriptions, and
  execution all require it. A skeleton whose operator does
  not implement the hook can call nothing.
- **Audit events.** An `audit_call` event on every tool call
  (caller, tool id, exact wire tool name, exact register,
  args hash — SHA-256 via the `sha2` crate, a platform
  library, not hand-rolled crypto); write-requested/
  approved/rejected/executed, channel-subscribed/cancelled,
  and ownership events on every spine transition.
- **Ownership.** Set at instantiation (address validated),
  transferred two-step (`ProposeOwner` + `AcceptOwnership`).
  Approval authority moves only on acceptance.
- **Reads and channels.** Read tools are capability-checked
  and audit-logged, then run through an operator-implemented
  per-tool hook that fails closed (`NotImplemented`) until
  implemented; the result travels in response data. Channel
  tools record a subscription and return its id; streaming
  itself is off-chain. Cancellation is subscriber-or-owner.
- **Type degradation is honest.** `string` is `String`,
  `integer` is `i64`, `address` is `Addr`, `bytes`/`bytes32`
  are `Binary`, `uint256` degrades to `Uint128` (cosmwasm-std
  has no 256-bit integer), arrays of native types are
  `Vec<T>`, and floats/objects/unions/unknown verbiage
  degrade to `String` carrying JSON text with a doc note.
  Generated-skeleton dependencies: cosmwasm-std,
  cw-storage-plus, serde, serde_json, sha2.
