# Language tiers and verification levels

.hum is poly-verbiage: one manifest/IR, many language surfaces.
This document is the tier table — what exists, what shape it has,
and exactly how far its verification goes. The rule that governs
every row: **claim exactly what was measured.** A target whose
toolchain cannot run on the build host is golden/structure
tested only and says so; it is promoted to executed verification
only when its toolchain actually runs the conformance vectors.
No language row is a deployment, launch, or value claim.

Pipeline for every codegen target (see `CODEGEN-IR.md`):
manifest → `ToolDef` list → codegen IR (`hum_ir.py`, `hum-ir/1`)
→ per-language emitter (`hum_codegen.py`). The constitutional
spine is preserved in every binding: manifests are data, only
registered tools run, writes (`.san`) require owner approval on
the receiving machine (or, on-chain, recorded owner approval
before execution), every call is audited, and everything fails
closed. Codegen never widens approval semantics.

## Tier table

| Tier | Languages | Meaning |
| --- | --- | --- |
| 0 — reference | Python | The reference implementation; every surface, all 173 conformance vectors. |
| 1 — executed | TypeScript, Go, Rust, C, C++ | Client/codec compiled or run on the build host; binary codec executes the 61 binary vectors byte-for-byte in the conformance runner. |
| 2 — golden/structure | PHP, Ruby, Solidity, Move, Vyper, Cairo, CosmWasm; HTML (declarative); WASM (readiness) | Deterministic generation, golden hashes, wire exactness, structural/spine assertions. Toolchain absent on the build host (no PHP/Ruby interpreter, no solc, no Move/Vyper/Cairo/CosmWasm toolchain, no wasm32 target), so no execution or compile claim is made. Runner lists each unavailable-with-reason. |
| 3 — planned, blockchain-imperative | Tact, Anchor (Solana Rust) | Not implemented. Solidity (v3.5) was the first blockchain-imperative target; Move, Vyper, and Cairo landed in v3.6 and CosmWasm in v3.7 at Tier 2 (golden/structure) following the same spine-adapter pattern (below). The rest follow as toolchains and demand allow. |
| 4 — planned, general | Java/Kotlin, Swift, Dart, Lua, Elixir, Zig, OCaml, C# | Not implemented. Toolchains for these are absent on the current build host; adding one starts at Tier 2 (golden) unless its toolchain can execute vectors. |

Ruby came first in the v3.5 expansion (owner direction,
2026-12-16), then the blockchain-imperative tier starting with
Solidity/EVM; v3.6 adds Move, Vyper, and Cairo and v3.7 adds CosmWasm
(golden/structure at Tier 2).

## Per-language verification

| Language | Target shape | Binary codec | Verification level | Runner |
| --- | --- | --- | --- | --- |
| Python | Reference implementation (`hum*.py`) | `hum_binary.py` | Full suite; conformance 173/173; hum-core profile 110/110 | `python` 173/173 |
| TypeScript | Typed client over `sdk/typescript/hum.ts` | `sdk/typescript/hum-binary.ts` | `tsc --strict`, Node execution | `typescript` 61/61 binary |
| Go | Skeleton over caller `Transport` interface; compiled native client | `sdk/go/humbinary.go` | `go vet`/`build` + smoke, E2E vs live machine | `go` 61/61 binary |
| Rust | Skeleton over caller `HumTransport` trait; compiled native client | `sdk/rust/hum_binary.rs` | cargo check/build + smoke, E2E vs live machine | `rust` 61/61 binary |
| C | Header-only C11 skeleton over transport function pointers | `sdk/c/hum_binary.h` | gcc/clang `-Wall -Wextra -Werror` + runtime smoke | `c` 61/61 binary |
| C++ | Header-only C++17 skeleton over transport `std::function`s | `sdk/cpp/hum_binary.hpp` | g++ `-std=c++17 -Wall -Wextra -Werror` + runtime smoke | `cpp` 61/61 binary |
| PHP | PHP 8 skeleton over transport callables | — | **Golden-output only** (no PHP interpreter) | `php` unavailable-with-reason |
| Ruby | Ruby 3 skeleton over transport callables; typed nested Args classes | `sdk/ruby/hum_binary.rb` | **Golden/structure only** (no Ruby interpreter); codec constants/error codes mirror Python | `ruby` unavailable-with-reason here; executes 61/61 binary when Ruby is present |
| Solidity | Contract interface + abstract spine-adapter contract + ABI JSON | — | **Golden/structure only** (no solc; no compile or deployment claim) | `solidity` unavailable-with-reason |
| Move | Aptos-style module + spine resource/adapter (Sui port must re-derive storage/events/entry; no Sui claim) | — | **Golden/structure only** (no Move toolchain; no compile or deployment claim) | `move` unavailable-with-reason |
| Vyper | Contract + spine adapter (internal hooks fail closed; no inheritance) | — | **Golden/structure only** (no Vyper compiler; no compile or deployment claim) | `vyper` unavailable-with-reason |
| Cairo | Starknet interface trait + contract module spine adapter | — | **Golden/structure only** (no Cairo toolchain; no compile or deployment claim) | `cairo` unavailable-with-reason |
| CosmWasm | Rust instantiate/execute/query entry points + spine adapter (ExecuteMsg per tool, QueryMsg getters) | — | **Golden/structure only** (no CosmWasm toolchain/deps; no compile or deployment claim) | `cosmwasm` unavailable-with-reason |
| HTML | Declarative custom elements + static docs page; not a client | — | Escaping/drift/golden tests; no runtime | `html` unavailable-with-reason |
| WASM | Rust crate wrapping the binary codec (`sdk/wasm/`) | via Rust codec | Readiness: crate native-tested, no `.wasm` artifact until the wasm32 target is installed | — |

Runner counts are measured per release in the checklist audit
(`CHECKLIST-AUDIT-v3.7.md` for the current tier); skipped vectors
are always listed with reasons and never counted as pass.

## Ruby target (v3.5)

`python3 -m hum_codegen tools.hum --lang ruby` emits a Ruby 3
skeleton client (standard library only): typed Args classes
nested in the client class with keyword initializers and
per-field checks, transport callables supplied by the caller,
channel tools as `stream_*` methods taking a block, and
fail-closed JSON serialisation (type errors, non-JSON-safe
values — symbols are refused, never coerced — non-finite
numbers, invalid UTF-8, and args-cap overflow all raise before
anything is sent). `sdk/ruby/hum_binary.rb` is the canonical
binary codec mirroring the Python semantics and error codes
(UTF-8 strings are `.hum` strings; BINARY strings are `.hum`
bytes). See `examples/ruby/`.

First-deployment verification: run the generated client and the
codec under Ruby 3 (syntax + smoke against a stub transport,
then the conformance runner, which executes the codec against
the binary vectors when Ruby is present).

## Solidity / EVM target (v3.5)

`python3 -m hum_codegen tools.hum --lang solidity` emits a
contract interface plus an abstract spine-adapter contract;
`--lang solidity-abi` emits its ABI JSON. The spine is
structural on-chain:

- A `.san` write function never executes the write. It checks
  capability, emits an audit event, records a pending write
  request (tool id + args hash), and returns the request id.
- `approveWrite` records owner approval (`onlyOwner` — capability
  never substitutes); `executeWrite` requires that recorded
  approval plus a fresh capability check before calling the
  derived contract's execution hook. No function bypasses the
  gate, and a channel tool that is also a write stays behind it.
- The capability hook defaults to `false` (fail-closed); every
  call and spine transition emits an audit event; ownership
  transfer is two-step.
- No value-transfer surface is generated: no function accepts or
  moves Ether or tokens. This is a harness adapter skeleton,
  not a token, sale, or mainnet deployment — INFRAS remains
  design/spec/testnet only.
- Type degradation is honest: floats, objects, and unions travel
  as `string` JSON text with a NatSpec note (the EVM cannot
  spell them); `integer` is `int256`, `address`/`bytes32`/
  `uint256` pass through.

See `examples/solidity/`. First-deployment verification:
compile with solc ^0.8.24, unit-test the gate transitions, and
deploy to a testnet — all operator steps; this project deploys
nothing.


## Move target (v3.6)

`python3 -m hum_codegen tools.hum --lang move` emits an
Aptos-style Move module (`hum::<client>_spine`) with a `Spine`
resource at the named address `hum`: a `.san` write function
never executes the write — it checks capability, emits an audit
event, records a pending request, and returns its id;
`approve_write` records owner approval (owner-only; capability
never substitutes) and `execute_write` requires that approval
plus a capability check before the operator hook runs. The
capability hook defaults to `false`; every call emits an audit
event; ownership transfer is two-step; no function accepts or
moves coins or tokens. `integer` is `u64` (Move integers are
unsigned; negatives travel as JSON bytes), floats/objects/
unions degrade to `vector<u8>` JSON text bytes with a doc note.
Sui's object model differs — a Sui port must re-derive storage,
events, and entry points; no Sui claim is made. See
`examples/move/`. First-deployment verification: build the
package with the Aptos Move toolchain, unit-test the gate
transitions, and deploy to a testnet — operator steps; this
project deploys nothing.

## Vyper target (v3.6)

`python3 -m hum_codegen tools.hum --lang vyper` emits a Vyper
~0.4 contract with the same spine: write functions record
pending requests only, `approve_write` is owner-only,
`execute_write` requires recorded approval plus a capability
check, the capability hook defaults to `False`, every call logs
an audit event, ownership transfer is two-step, and no function
accepts or moves Ether or tokens. Vyper has no inheritance, so
the internal execution hooks fail closed until the operator
implements them in place, inside the gate. Bounded types are
honest: `string` is `String[1024]`, degraded JSON text is
`String[4096]`, arrays are `DynArray[T, 64]`. See
`examples/vyper/`. First-deployment verification: compile with
Vyper ~0.4, unit-test the gate transitions, deploy to a
testnet — operator steps.

## Cairo target (v3.6)

`python3 -m hum_codegen tools.hum --lang cairo` emits Starknet
Cairo 2.x: an `I<Client>` interface trait plus a contract module
with storage-map spine state. Same gate: writes record pending
requests only, `approve_write` is owner-only, `execute_write`
requires recorded approval plus a capability check, the
capability hook defaults to `false`, every call emits an audit
event, ownership transfer is two-step, and no function accepts
or moves tokens or value. `string` is `ByteArray`, `integer` is
`i128`, `address` is `ContractAddress`, degraded JSON text is
`ByteArray` with a doc note. See `examples/cairo/`.
First-deployment verification: `scarb build`, unit-test the
gate transitions, deploy to a testnet — operator steps.

## CosmWasm target (v3.7)

`python3 -m hum_codegen tools.hum --lang cosmwasm` emits Rust
CosmWasm entry points (`instantiate`/`execute`/`query`) with
the same spine: `ExecuteMsg` carries one variant per tool plus
the spine variants, `QueryMsg` is getters only, execute
rejects attached funds outright, write variants record pending
requests only, `ApproveWrite` is owner-only, `ExecuteWrite`
requires recorded approval plus a capability check, the
capability hook defaults to `false`, every execute emits an
audit event, ownership transfer is two-step, and no function
accepts or moves tokens or value. Reads run through execute
(not query) so they are capability-checked and audit-logged.
`integer` is `i64`, `address` is `Addr`, `bytes32` is
`Binary`, `uint256` degrades to `Uint128` (no 256-bit int in
cosmwasm-std), floats/objects/unions degrade to `String` JSON
text with a doc note. Dependencies of the generated skeleton:
cosmwasm-std, cw-storage-plus, serde, serde_json, sha2. See
`examples/cosmwasm/`. First-deployment verification: cargo
check/test with the CosmWasm deps, gate-transition tests,
deploy to a testnet — operator steps.

## Blockchain-imperative tier: the pattern for what follows

Each planned Tier 3 language gets the same treatment Solidity
got, adapted to its execution model:

1. An IR emitter (one type mapping + one template; no manifest
   re-parsing), with honest type degradation notes.
2. A spine adapter in that language's idiom: writes become
   pending requests, owner approval is a recorded state
   transition only the owner can make, execution requires the
   approval plus a capability check, audit events/logs on every
   transition, capability default-deny. Where the platform has
   no owner-approval primitive, the adapter constructs it from
   state — it never drops it.
3. Golden/structure tests first; executed verification only
   when the toolchain runs here (compiler + vector or gate
   tests). Runner accounting from day one:
   unavailable-with-reason until executed.
4. No token launch, sale, mainnet deployment, or value promise
   is part of adding a language. INFRAS stays design/spec/
   testnet only until the owner's separate explicit decision.

Move, Vyper, and Cairo landed in v3.6 and CosmWasm in v3.7
(golden/structure, Tier 2) following this pattern. Remaining
candidates: Tact (TON) and Anchor (Solana Rust). The order is
a plan, not a promise; each lands only with its verification
level stated.

## Adding or promoting a language

1. Map `IRType` nodes to the language's types (scalar table +
   array/union rules + catch-all degradation note).
2. Emit one method/function per `IRTool`, streaming iff
   `tool.channel` (except where the write gate must win, as
   on-chain), wire name/register exact, collisions after
   identifier conversion raised as errors.
3. Wire `--lang` in `hum_codegen.main`, add golden + structural
   tests, an `examples/<lang>/` drift-checked surface, runner
   accounting, and a row in this table.
4. Promotion from Tier 2 to Tier 1 requires the toolchain to
   execute here: compile/run checks plus the binary vectors
   (for a codec) or gate-transition tests (for a contract
   adapter), with counts recorded in the checklist audit.
