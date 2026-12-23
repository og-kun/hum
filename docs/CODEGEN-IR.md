# Codegen IR and language targets

Pipeline:

```
manifest text ──parse_manifest──▶ ToolDef list ──build_ir──▶ IR
                                                              │
              ┌──────────────┬───────────────────┬─────────────┤
              ▼              ▼                   ▼             ▼
         TypeScript   Rust/Go/C/C++/PHP/Ruby   Solidity      HTML
         (runtime)        (skeletons)       (spine adapter) (declarative)
```

`hum_ir.py` is the explicit, language-agnostic intermediate
representation every codegen target consumes (checklist §8). Before
it, targets shared `ToolDef` as a de facto IR and each emitter
re-parsed type strings (`string|integer`, `array<T>`, `T[]`,
parenthesised types) with its own string surgery. Now the type
grammar is parsed exactly once into an `IRType` tree; an emitter
only maps tree nodes to its language's types. Adding a target means
writing one tree-mapping plus one source template — no manifest or
type-string parsing.

## IR shape (`hum-ir/1`)

JSON-serialisable (`ir_dumps` / `ir_loads`, deterministic: sorted
keys, no timestamps). `python3 -m hum_ir tools.hum` prints it.

- **IRClient** — `name`, `tools`.
- **IRTool** — `name` (wire name, exact), `register`
  (`.san`/`.kun`/`.chan`/`.hum`), `effect`
  (`read`/`write`/`channel`), `channel` (derived once: effect is
  channel or register is `.chan`; emitters must not re-derive it),
  `params`, `returns`, `doc`, `language`.
- **IRParam** — `name` (wire name, exact), `type`, `required`,
  `default`.
- **IRType** — a tree: `scalar` (`name` = lower-cased verbiage,
  known scalar or domain word), `array` (`element`), `union`
  (`members`, order preserved). `raw` always carries the exact
  declared type text so emitters can document degradation honestly.

`build_ir` enforces the codegen bounds (`hum_limits`) and duplicate
tool/parameter rejection once, before any emitter runs. Emitters
accept a ToolDef list or a ready `IRClient` interchangeably and
generate byte-identical output either way.

## Emitter contract

- Wire tool names, parameter names, and registers are emitted
  exactly as declared. Identifier conversion is an emitter concern;
  collisions after conversion are emitter errors, never silent
  shadowing.
- `channel` tools are streaming methods; every other tool is a
  plain call. Write tools stay `.san` — codegen never widens
  approval semantics.
- Unknown/domain scalar types and unions degrade to the target's
  catch-all (`unknown` / `serde_json::Value` / `any` / JSON text in
  C and C++ / `mixed` in PHP / any JSON-safe value in Ruby /
  `string` JSON text in Solidity) with a doc note, never to an
  invented shape. HTML renders the declared type text, escaped.
- Generation is deterministic: same IR, byte-identical output.
  Pre-IR TypeScript/Rust/Go output is golden-hash pinned in
  `test_hum_ir_codegen.py`; the one deliberate change is TypeScript
  nested-union precision (`(string|integer)[]` →
  `Array<string | number>`, previously degraded by string splitting).

## Targets

| Target | Command | Shape | Verified |
| --- | --- | --- | --- |
| TypeScript | `python3 -m hum_codegen tools.hum` | Typed client over `sdk/typescript/hum.ts` runtime | `tsc --strict`, Node execution |
| Rust | `--lang rust` | Skeleton over caller `HumTransport` trait; serde/serde_json only | cargo check/build + smoke |
| Go | `--lang go` | Skeleton over caller `Transport` interface; stdlib only | go vet/build + smoke |
| C | `--lang c` | Header-only C11 skeleton over transport function pointers; stdlib only | gcc/clang `-Wall -Wextra -Werror` + runtime smoke |
| C++ | `--lang cpp` | Header-only C++17 skeleton over transport `std::function`s; stdlib only; canonical binary codec in `sdk/cpp/hum_binary.hpp` | g++ `-std=c++17 -Wall -Wextra -Werror` + runtime smoke; codec 61/61 binary vectors byte-for-byte in the conformance runner |
| PHP | `--lang php` | PHP 8 skeleton over transport callables; no dependencies | **Golden-output only** — no PHP interpreter on the build host; no execution claim (see below) |
| Ruby | `--lang ruby` | Ruby 3 skeleton over transport callables; typed nested Args classes; binary codec in `sdk/ruby/hum_binary.rb` | **Golden/structure only** — no Ruby interpreter on the build host; runner executes the codec 61/61 binary when Ruby is present (see below) |
| Solidity | `--lang solidity` / `solidity-abi` | Contract interface + abstract spine-adapter contract (owner-approved write gate, fail-closed capability hook, audit events) + ABI JSON | **Golden/structure only** — no solc on the build host; no compile/deployment claim (see below) |
| Move | `--lang move` | Aptos-style module + spine resource/adapter (owner-approved write gate, fail-closed capability hook, audit events); Sui port must re-derive storage/events/entry | **Golden/structure only** — no Move toolchain on the build host; no compile/deployment/Sui claim (see below) |
| Vyper | `--lang vyper` | Vyper contract + spine adapter (internal hooks fail closed; no inheritance) | **Golden/structure only** — no Vyper compiler on the build host; no compile/deployment claim (see below) |
| Cairo | `--lang cairo` | Starknet interface trait + contract module spine adapter | **Golden/structure only** — no Cairo toolchain on the build host; no compile/deployment claim (see below) |
| CosmWasm | `--lang cosmwasm` | Rust instantiate/execute/query entry points + spine adapter (ExecuteMsg per tool, QueryMsg getters, funds rejected) | **Golden/structure only** — no CosmWasm toolchain/deps on the build host; no compile/deployment claim (see below) |
| HTML | `--lang html` / `html-fragment` | Declarative custom elements + static docs page; not a client, no runtime | Escaping/drift/golden tests incl. hostile-manifest negatives; see `HTML.md` |

### Why C is the fourth target

C is the only candidate whose toolchain already exists in the
workspace (gcc/clang; no Zig), it reaches every machine class the
checklist cares about (embedded, firmware, future/unknown systems
with nothing but a C compiler), and a header-only client has zero
dependencies. Adding a target whose compiler cannot run here would
be an unverified claim; C compile-verifies today.

C shape: generated methods serialise typed args structs to JSON
(escaping included, bounded stack buffer) and hand tool + register
+ args JSON to the caller's transport, which writes result JSON
into a caller buffer. Results stay JSON text — C has no standard
JSON value type, and inventing one would be a bigger, dishonest
surface. Array/object/union/unknown fields are `const char *`
holding JSON text (NULL = null); optional scalars are pointers
(NULL = absent). Serialisation fails closed (negative status,
nothing sent) on buffer overflow, NULL required strings, and
non-finite numbers. Channel tools take an item callback invoked
once per streamed item. See `examples/c/`.

### C++ shape (v2.6)

Mirrors the C target with C++ types: typed args structs
(`std::string`/`std::int64_t`/`double`/`bool`, `std::vector<T>`
for `array<T>`, `std::optional<T>` for optional, `JsonText` for
object/union/unknown) serialise to JSON in the generated header,
bounded by a 1 MiB args cap, failing closed (negative status,
nothing sent) on overflow and non-finite numbers. Channel tools
take an item callback. The canonical binary codec
(`sdk/cpp/hum_binary.hpp`) is a separate header-only SDK with the
full signed-128-bit integer range in portable C++17 (limb
arithmetic, no `__int128`) and a strict decoder whose error codes
match the Python reference; the conformance runner executes it
against all 61 binary vectors.

### PHP verification level (v2.6) — golden only

The PHP target generates typed args classes (promoted properties)
and a client over transport callables, serialising with
`json_encode` + `JSON_THROW_ON_ERROR` under a 1 MiB cap
(fail-closed structure: non-finite numbers, invalid UTF-8, and
overflow throw before anything is sent). **It has not been
executed**: the build host has no PHP interpreter and none was
installed for the release. Verification is deterministic
generation, golden hashes, wire exactness, and structural
assertions in `test_hum_v26.py`; the conformance runner lists
`php` unavailable-with-reason. Running it under PHP 8 is the
first-deployment verification step, exactly like the non-Linux
sandbox invocation paths.

### Ruby shape (v3.5) — golden/structure only

The Ruby target generates typed Args classes nested in the client
class (keyword initializer, per-field checks) and a client over
transport callables, serialising with `JSON.generate` under a
1 MiB cap after recursive JSON-safety validation (symbols refused,
never coerced; non-finite numbers and invalid UTF-8 fail closed).
Channel tools are `stream_*` methods taking a block.
`sdk/ruby/hum_binary.rb` mirrors the Python binary codec's
semantics and error codes. **Neither has been executed**: the
build host has no Ruby interpreter and none was installed.
Verification is deterministic generation, golden hashes, wire
exactness, and structural assertions in `test_hum_v35.py`; the
conformance runner lists `ruby` unavailable-with-reason here and
executes the codec against the binary vectors when Ruby is
present. Tier table: `LANGUAGES.md`.

### Solidity shape (v3.5) — golden/structure only

The Solidity target generates a contract interface plus an
abstract spine-adapter contract. A `.san` write function never
executes the write: it records a pending request, owner approval
is recorded on-chain (`approveWrite`, `onlyOwner`; capability
never substitutes), and `executeWrite` requires that approval
plus a capability check before the derived hook runs. The
capability hook defaults to `false`; every call emits an audit
event; no function accepts or moves Ether or tokens. Floats,
objects, and unions degrade to `string` JSON text with NatSpec
notes. **It has not been compiled**: the build host has no solc
and none was installed; no compile or deployment claim is made.
Verification is golden hashes, ABI/source cross-consistency, and
structural spine assertions in `test_hum_v35.py`; the runner
lists `solidity` unavailable-with-reason.

### Move / Vyper / Cairo shapes (v3.6) — golden/structure only

Batch 2 of the blockchain-imperative tier, same spine-adapter
pattern as Solidity: a `.san` write function never executes the
write — it records a pending request, owner approval is recorded
in state (`approve_write`, owner-only; capability never
substitutes), and `execute_write` requires that approval plus a
capability check before the operator hook runs. The capability
hook defaults to false; every call emits an audit event; no
function accepts or moves coins, Ether, tokens, or value. Move
is Aptos-style (module + `Spine` resource at the named address
`hum`; Sui's object model differs and no Sui claim is made),
Vyper is one contract whose internal hooks fail closed until
implemented in place (no inheritance), and Cairo is a Starknet
interface trait plus contract module with storage-map state.
Type degradation is honest per language (Move `vector<u8>` JSON
bytes, Vyper bounded `String[4096]`, Cairo `ByteArray`).
**None has been compiled**: the build host has no Move, Vyper,
or Cairo toolchain and none was installed. Verification is
golden hashes and structural spine assertions in
`test_hum_v36.py`; the runner lists `move`/`vyper`/`cairo`
unavailable-with-reason. Tier table: `LANGUAGES.md`; profile:
`SPEC-v3.6-languages.md`.

### CosmWasm shape (v3.7) — golden/structure only

Batch 3 of the blockchain-imperative tier, same spine-adapter
pattern: `ExecuteMsg` carries one variant per tool plus the
spine variants, `QueryMsg` is getters only, execute rejects
attached funds outright, a `.san` write variant never executes
the write — it records a pending request, owner approval is
recorded in state (`ApproveWrite`, owner-only; capability
never substitutes), and `ExecuteWrite` requires that approval
plus a capability check before the operator hook runs. The
capability hook defaults to false; every execute emits an
audit event; reads run through execute so they are
capability-checked and audit-logged; no function accepts or
moves tokens or value. Type degradation is honest (`String`
JSON text, `uint256` to `Uint128`). **It has not been
compiled**: the build host has no CosmWasm toolchain/deps and
none was installed. Verification is golden hashes and
structural spine assertions in `test_hum_v37.py`; the runner
lists `cosmwasm` unavailable-with-reason. Tier table:
`LANGUAGES.md`; profile: `SPEC-v3.7-languages.md`.

### HTML shape (v2.6)

`--lang html-fragment` emits declarative
`<hum-machine>`/`<hum-tool>`/`<hum-param>` markup; `--lang html`
wraps it in a static, self-contained documentation page with a
fixed element-definition script (no manifest data in the script,
no `innerHTML`). Every manifest string is escaped for its
attribute/text context. It calls no tools and grants no
authority. Full contract: `HTML.md`.

## Adding another target

1. Map `IRType` nodes to your language's types (scalar table +
   array/union rules + catch-all degradation note).
2. Emit one method per `IRTool`, streaming iff `tool.channel`,
   wire name/register exact, collisions after identifier
   conversion raised as errors.
3. Wire `--lang` in `hum_codegen.main`, add golden + compile-verify
   tests (skip honestly when the toolchain is absent), an
   `examples/<lang>/` drift-checked client, and a row above.
