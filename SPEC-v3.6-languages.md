# SPEC-v3.6 — language expansion tier batch 2 (Move, Vyper, Cairo)

Status: normative for the v3.6.0 language surfaces
(`hum_codegen.generate_move`, `hum_codegen.generate_vyper`,
`hum_codegen.generate_cairo`, and the `move`/`vyper`/`cairo`
conformance-runner accounting). Guide: `docs/LANGUAGES.md`
(tier table + per-language verification levels).

`SPEC_VERSION` stays "3.0" and every pre-3.6 wire format is
byte-unchanged. This profile is additive beside the frozen
SPEC-v3.0.md and SPEC-v3.5-languages.md: it specifies three new
codegen targets following the Solidity spine-adapter pattern.
No new error codes are registered, no new schemas ship, and
no token launch, sale, mainnet deployment, or value promise
is added. INFRAS remains design/spec/testnet only.

## 1. Verification levels (normative honesty)

The build host for v3.6.0 has no Move toolchain (aptos/sui
CLI), no Vyper compiler, and no Cairo toolchain (scarb), and
none was installed. Therefore:

- The Move, Vyper, and Cairo targets are **golden/structure
  tested only**: deterministic generation, golden hashes, wire
  exactness, fail-closed spine structure, hostile-manifest
  negatives, and no-value-surface assertions. No compile claim
  and no deployment claim is made for any of them.
- The conformance runner lists `move`, `vyper`, and `cairo`
  unavailable-with-reason, with every vector
  skipped-with-reason and never counted as pass. None of the
  three has an executable binary codec in the tree, so each
  remains unavailable-with-reason even where its toolchain
  exists; toolchain presence/absence is named in the reason.
- First-deployment verification (Move package build + gate
  tests; Vyper compile + gate tests; Cairo `scarb build` +
  gate tests; testnet deployment) is an operator step,
  recorded as residual gaps in CHECKLIST-AUDIT-v3.6.md.

## 2. The spine contract (all three targets)

Structurally, in each language's idiom:

- **Owner-approved write gate.** A write tool (`.san` or effect
  `write`) function never executes the write. It checks
  capability, emits an audit event, records a pending write
  request (requester, tool id, args hash), emits a
  write-requested event, and returns the request id.
  `approve_write(request_id)` is owner-only and records
  approval; `reject_write` records rejection.
  `execute_write(request_id)` aborts/reverts/panics unless the
  request exists, is approved, is not rejected or already
  executed, and the caller passes the capability check; it
  marks the request executed before calling the
  operator-implemented execution hook, and emits a
  write-executed event after. There is no other path to the
  hook: **cannot bypass fail-closed owner approval**
  (the generated surface), and capability never substitutes for it. A
  channel tool that is also a write goes through the write
  gate, not subscription.
- **Capability hooks.** The capability check defaults to
  `false` (fail-closed); reads, write requests, subscriptions,
  and execution all require it. A skeleton whose operator does
  not implement the hook can call nothing.
- **Audit events.** An audit event on every tool call (caller,
  tool id, exact wire tool name, exact register, args hash);
  write-requested/approved/rejected/executed,
  channel-subscribed/cancelled, and ownership events on every
  spine transition.
- **Ownership.** Set at initialization/construction (zero
  address refused), transferred two-step (propose + accept).
  Approval authority moves only on acceptance.
- **Reads and channels.** Read tools are capability-checked
  and audit-logged, then run through an operator-implemented
  per-tool hook that fails closed until implemented. Channel
  tools record a subscription and return its id; streaming
  itself is off-chain. Cancellation is subscriber-or-owner.
- **No value surface.** No function accepts or moves coins,
  Ether, tokens, or value; no transfer/send/raw-call surface
  is generated. Each adapter is a harness skeleton, not a
  token or a deployment.
- **Wire exactness and collisions.** Wire tool names and
  registers are exact in audit events and doc comments;
  identifier collisions after snake_case conversion (including
  spine-name collisions, which are suffixed) are emitter
  errors. Manifest strings are escaped so they cannot break
  out of literals or comments.

## 3. Move target (Aptos-style)

`generate_move(tools, client_name)` returns Aptos-style Move
source: one module `hum::<client>_spine` holding a `Spine`
resource (owner, pending owner, write-request and subscription
tables, id nonces) at the named address `hum`, `#[event]`
audit/spine events, and one public function per tool.

- Entry functions cannot return values in Move, so tool
  functions are public functions returning the request/
  subscription id (also in the audit event), callable from
  scripts and other modules; `initialize`, ownership,
  approve/reject/execute, and cancel are entry functions.
- Args hashing uses the standard library only
  (`std::bcs::to_bytes` per field, `std::hash::sha3_256`); no
  cryptography is implemented in the generated module.
- Type mapping: `string`→`String`, `integer`→`u64` (Move
  integers are unsigned; negative values travel as JSON bytes),
  `uint256`→`u256`, `boolean`→`bool`, `address`→`address`,
  `bytes`/`bytes32`→`vector<u8>`, arrays of native types are
  `vector<T>`; floats, objects, unions, and unknown types
  degrade to `vector<u8>` JSON text bytes with a doc note.
  Optional fields pass explicit values (empty/zero/false
  absent convention, receiving machine decides).
- **Sui honesty:** Sui's object model differs from Aptos
  resources/tables/events. This target is Aptos-style Move; a
  Sui port must re-derive storage, events, and entry points.
  No Sui compile claim is made.

## 4. Vyper target

`generate_vyper(tools, client_name)` returns Vyper ~0.4
source: one contract with spine state (`owner`,
`pending_owner`, write-request/subscription hash maps,
nonces), events, and one external function per tool. Vyper has
no inheritance, so the capability and execution hooks are
internal functions in the generated contract that fail closed
until the operator implements them in place, inside the gate.

- Args hashing is `keccak256(abi_encode(...))` (language
  built-ins; no cryptography is implemented).
- Type mapping: `string`→bounded `String[1024]`,
  `integer`→`int256`, `uint256`/`address`/`bytes32`/`bool`
  native, `bytes`→`Bytes[1024]`, arrays of native scalars are
  bounded `DynArray[T, 64]`; floats, objects, unions, nested
  arrays, and unknown types degrade to `String[4096]` JSON
  text with a doc note. The bound is part of the type, never
  invented silently. Optional fields pass explicit values.

## 5. Cairo target (Starknet)

`generate_cairo(tools, client_name)` returns Starknet Cairo
2.x source: an `I<Client>` interface trait (spine functions
plus one function per tool) and a `<client>_spine` contract
module (storage maps for write requests/subscriptions, events,
constructor-set owner, internal capability/execution hooks
that fail closed until implemented).

- Tool ids are deterministic `felt252` values derived by the
  generator from the wire name; the exact wire name and
  register travel in the audit event. Args hashing is Poseidon
  via the core library (`PoseidonTrait`); no cryptography is
  implemented in the generated contract.
- Type mapping: `string`→`ByteArray`, `integer`→`i128`,
  `uint256`→`u256`, `boolean`→`bool`,
  `address`→`ContractAddress`, `bytes`→`Array<u8>`,
  `bytes32`→`felt252`, arrays of native types are `Array<T>`;
  floats, objects, unions, and unknown types degrade to
  `ByteArray` JSON text with a doc note. Optional fields pass
  explicit values.

## 6. Runner accounting

`tools/conformance_runner.py` gains `move`, `vyper`, and
`cairo`, each unavailable-with-reason (no executable binary
codec; toolchain presence/absence named in the reason).
Skipped vectors are listed per section with reasons and never
counted as pass; `--strict` fails on any skip, as before.

## 7. What this profile does not do

- No Move, Vyper, or Cairo compile/execution verification on
  the v3.6.0 build host (section 1), and no Sui claim.
- No contract/module deployment, token, sale, mainnet, or
  value promise; INFRAS is untouched.
- No change to any pre-3.6 wire format, registry, schema, or
  negotiation surface; a 3.5 peer and a 3.6 peer negotiate spec
  3.0 with identical wire versions.
- Planned Tier 3 languages that remain (`docs/LANGUAGES.md`:
  Tact, Anchor, CosmWasm) are a plan, not implemented
  surfaces, and claim nothing.
