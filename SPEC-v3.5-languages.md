# SPEC-v3.5 — language expansion tier (Ruby, Solidity/EVM)

Status: normative for the v3.5.0 language surfaces
(`hum_codegen.generate_ruby`, `sdk/ruby/hum_binary.rb`,
`hum_codegen.generate_solidity`,
`hum_codegen.generate_solidity_abi`, and the `ruby`/`solidity`
conformance-runner accounting). Guide: `docs/LANGUAGES.md`
(tier table + per-language verification levels).

`SPEC_VERSION` stays "3.0" and every pre-3.5 wire format is
byte-unchanged. This profile is additive beside the frozen
SPEC-v3.0.md: it specifies two new codegen targets and one new
binary-codec implementation. No new error codes are registered
(the Ruby codec reuses the binary layer's codes exactly), no new
schemas ship, and no token launch, sale, mainnet deployment, or
value promise is added. INFRAS remains design/spec/testnet only.

## 1. Verification levels (normative honesty)

The build host for v3.5.0 has no Ruby interpreter and no solc,
and none was installed. Therefore:

- The Ruby target and codec are **golden/structure tested
  only**: deterministic generation, golden hashes, wire
  exactness, fail-closed structure, and codec
  constants/error-code mirroring. No execution claim is made.
- The Solidity target is **golden/structure tested only**: no
  compile claim and no deployment claim is made.
- The conformance runner lists `ruby` and `solidity`
  unavailable-with-reason on such a host, with every vector
  skipped-with-reason and never counted as pass. When a Ruby
  interpreter is present, the runner executes
  `sdk/ruby/hum_binary.rb` against the 61 binary vectors
  byte-for-byte; Solidity has no executable binary codec, so it
  remains unavailable-with-reason even where solc exists.
- First-deployment verification (Ruby 3 run; solc ^0.8.24
  compile + gate tests + testnet) is an operator step, recorded
  as a residual gap in CHECKLIST-AUDIT-v3.5.md.

## 2. Ruby target

`generate_ruby(tools, client_name)` consumes the codegen IR
(`hum-ir/1`) like every other emitter and returns Ruby 3 source:

- One client class; Args classes nested inside it, one per tool,
  with keyword initializers and per-field type checks that raise
  (`TypeError`/`ArgumentError`) before anything is sent.
  Optional fields default to `nil`; `nil` means absent and is
  omitted from the payload.
- Type mapping: `string`→`String`, `integer`→`Integer`,
  `number`→finite `Integer`/`Float`, `boolean`→`true`/`false`,
  `array<T>`→`Array` checked element-wise, `object`→`Hash` with
  String keys, unions checked member-wise, unknown/domain types
  any JSON-safe value. Degradation is noted in comments, never
  an invented shape.
- Transport is caller-supplied callables `(tool, register,
  args_json) -> result_json`; channel tools are `stream_*`
  methods taking a block, with a fourth item callable passed to
  the stream transport. Wire tool names and registers are
  emitted exactly as declared; identifier collisions after
  snake_case/PascalCase conversion are emitter errors; Ruby
  keywords and Object/Kernel method names are suffixed, never
  shadowed. Manifest strings are escaped so they cannot break
  out of literals or comments (including `#{}` interpolation).
- Serialisation fails closed: recursive JSON-safety validation
  (symbols and other non-JSON values refused, never coerced),
  then `JSON.generate` under a 1 MiB args cap; non-finite
  numbers and invalid UTF-8 raise before anything is sent.
  Writes (`.san`) are approved by the receiving machine; the
  client grants no authority by itself.

## 3. Ruby binary codec

`sdk/ruby/hum_binary.rb` implements canonical binary format 1
(SPEC-v1.6-binary.md) with Python-identical bytes, semantics,
caps, and error codes:

- Value model: `nil`, `true`/`false`, `Integer` (signed
  128-bit enforced), finite `Float` (`-0.0` normalised),
  UTF-8 `String` (string), BINARY `String` (bytes), `Array`,
  `Hash` with String keys sorted by UTF-8 bytes. Symbols and
  other objects are refused (`binary_type`).
- Strict decoder: overlong/non-minimal varints, duplicate or
  unsorted keys, trailing bytes, invalid UTF-8, reserved tags,
  NaN/infinity/`-0.0` patterns, and over-cap inputs raise
  `HumBinary::Error` with the same stable `code` the Python
  reference raises. Caps may be lowered per call, never raised.
- Framing (`HUMB` magic), domain-separated `signing_bytes`,
  `hash_value` (SHA-256), and HMAC sign/verify use only the
  Ruby standard library (`digest`, `openssl`). No cryptography
  is implemented in the codec.

## 4. Solidity / EVM target

`generate_solidity(tools, client_name)` returns Solidity
^0.8.24 source: an interface `I<Client>` with one external
function per tool, and an abstract `<Client>SpineAdapter`
implementing the constitutional spine around them.
`generate_solidity_abi` returns the adapter's ABI JSON
(deterministic entry order: constructor, events, errors, spine
functions, tool functions in declaration order).

The spine contract, structurally:

- **Owner-approved write gate.** A write tool (`.san` or effect
  `write`) function never executes the write. It checks
  capability, emits `AuditCall`, records a pending
  `WriteRequest` (requester, tool id, args hash), emits
  `WriteRequested`, and returns the request id.
  `approveWrite(requestId)` is `onlyOwner` and records approval;
  `rejectWrite` records rejection. `executeWrite(requestId)`
  reverts unless the request exists, is approved, is not
  rejected or already executed, and the caller passes the
  capability check; it marks the request executed before
  calling the derived `_executeApprovedWrite` hook
  (checks-effects-interactions) and emits `WriteExecuted`.
  There is no other path to the hook: **the contract surface
  cannot bypass fail-closed owner approval**, and capability
  never substitutes for it. A channel tool that is also a write
  goes through the write gate, not subscription.
- **Capability hooks.** `_checkCapability(caller, toolId,
  argsHash)` is virtual with a `false` default (fail-closed);
  reads, write requests, subscriptions, and execution all
  require it. A derived contract that does not override it can
  call nothing.
- **Audit events.** `AuditCall` on every tool call;
  `WriteRequested`/`WriteApproved`/`WriteRejected`/
  `WriteExecuted`, `ChannelSubscribed`/`ChannelCancelled`, and
  ownership events on every spine transition.
- **Ownership.** Set in the constructor (zero address refused),
  transferred two-step (`proposeOwner` + `acceptOwnership`).
- **Reads and channels.** Read tools are capability-checked and
  audit-logged, then run through an abstract per-tool hook.
  Channel tools record a subscription and return its id;
  streaming itself is off-chain. `cancelSubscription` is
  subscriber-or-owner.
- **No value surface.** No function is payable, accepts or
  moves Ether or tokens, or uses delegatecall/selfdestruct/
  tx.origin. The adapter is a harness skeleton, not a token or
  a deployment.
- **Type mapping.** `integer`→`int256`, `uint256`/`address`/
  `bytes32`/`bytes`/`bool`/`string` native, arrays of native
  types are Solidity arrays; floats, objects, unions, and
  unknown types degrade to `string` JSON text with a NatSpec
  note. Optional fields pass explicit values (empty/zero/false
  absent convention, receiving machine decides). Wire names and
  registers are exact in audit events and NatSpec; identifier
  collisions after camelCase conversion (including spine-name
  collisions) are emitter errors.

## 5. Runner accounting

`tools/conformance_runner.py` gains `ruby` (binary SDK;
executed when Ruby is present, unavailable-with-reason when
not) and `solidity` (always unavailable-with-reason: no
executable binary codec; solc presence/absence named in the
reason). Skipped vectors are listed per section with reasons
and never counted as pass; `--strict` fails on any skip, as
before.

## 6. What this profile does not do

- No Ruby or Solidity execution/compile verification on the
  v3.5.0 build host (section 1).
- No contract deployment, token, sale, mainnet, or value
  promise; INFRAS is untouched.
- No change to any pre-3.5 wire format, registry, schema, or
  negotiation surface; a 3.4 peer and a 3.5 peer negotiate spec
  3.0 with identical wire versions.
- Planned Tier 3/4 languages (`docs/LANGUAGES.md`) are a plan,
  not implemented surfaces, and claim nothing.
