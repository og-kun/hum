# .hum interop specification v3.1 — MCP server, lossless adapters, WASM codec

Status: normative for the v3.1.0 interop surfaces below. This is an
additive profile beside SPEC-v3.0.md, which remains the frozen
consolidated specification: `SPEC_VERSION` stays `"3.0"`, every wire
format, registry id, schema, grammar rule, and error code is
unchanged (no new codes), and a 3.0 peer and a 3.1 peer negotiate
spec 3.0 and exchange identical bytes. The constitutional spine is
unchanged: manifests are data, registered tools only, owner-approved
writes, audited, fail-closed, defensive only, identity outside self.
INFRAS remains design plus a workspace testnet prototype: no token
launch, no sale, no mainnet, no value promise.

Honest limits first:

- MCP is a host protocol, not a .hum wire format. Serving a machine
  over MCP exposes exactly its registered tools to whoever can spawn
  or reach the server process; transport access control is the
  host's job, approval/audit/capability enforcement is the spine's.
- The lossless adapter extension is opt-in on export. A provider or
  client that strips it degrades import to register/effect
  re-inference (section 3); nothing fails open because of it.
- WASM: the codec source is native-tested, but no `.wasm` artifact
  was built or executed for 3.1.0 — the wasm32 target std component
  is absent from the offline build toolchain (section 4). No WASM
  execution or size claim is made.

## 1. MCP server mode (`hum_mcp.py`)

A .hum machine (`hum.Machine`) or bare harness (`hum.Hum`) is served
as a Model Context Protocol server over stdio: newline-delimited
JSON-RPC 2.0 on stdin/stdout, stdout protocol-only. Entry points:
`hum_mcp.McpServer`, `hum_mcp.serve_mcp_stdio`, `hum mcp` (serves a
machine with `web_fetch`; `--approve-writes` is the owner's
pre-approval, never the client's), and `examples/mcp_server.py`.
`examples/mcp_e2e.py` is the scripted client proof.

### 1.1 Lifecycle and methods

Protocol versions `2025-06-18`, `2025-03-26`, `2024-11-05` are
accepted. `initialize` answers with the requested version when
supported, otherwise the newest supported version (the client then
decides whether to proceed, per MCP lifecycle rules), plus
`capabilities: {"tools": {"listChanged": false}}`, `serverInfo`
(name/version), and instructions naming the approval spine. A second
`initialize` is refused. `tools/list` and `tools/call` before
`initialize` are refused (`-32600`). `ping` answers `{}` at any
point. Notifications (no `id`) are accepted and never answered.
Batch arrays are refused (`-32600`; batching was removed from MCP in
2025-06-18). Unknown methods are `-32601`.

Messages are bounded (1 MiB default, the envelope bound): oversized,
non-UTF-8, duplicate-keyed, deeply nested, or unparseable input is a
protocol error (`-32700`/`-32600`), never a crash and never a partial
execution.

### 1.2 tools/list

Registered tools in registration order, cursor-paginated (opaque
offset cursor, page size 100 by default; an invalid cursor is
`-32602`). Each entry is the MCP tool definition of section 3:
`name`, `description`, `inputSchema` (JSON Schema, required flags,
defaults, `additionalProperties: false`), `annotations`
(`readOnlyHint`/`destructiveHint` from the effect class — client
hints, never enforcement), and, unless the owner disabled it,
`_meta: {"og.hum/tool": <extension>}` carrying register/effect/
returns/exact param types. Listing a tool normalises its harness
layers (section 1.3) but executes nothing.

### 1.3 tools/call and the spine

`tools/call` params are `{name, arguments}`; `arguments` must be an
object keyed by parameter name. An unknown tool is a JSON-RPC
protocol error `-32602` with `data: {code: "unknown_tool", hint}`
(the hint names the closest registered tool). Every other refusal
is a tool result with `isError: true`, the structured
`{error, code, hint}` in text content and `structuredContent`, so a
model can self-correct: validation (`missing_arg`, `unknown_arg`,
type coercion refusals), capability denial (the gate's deny code),
approval refusal (`approval_required`/`approval_error`), sentinel
quarantine (`quarantined`; the tool did not run), and tool failure
(`tool_error`).

The call path is the harness path, in spine order: kill switch,
strict binding/coercion, sentinel, capability gate, audit-ledger
preflight, owner approval, execution, audit record. In particular:

- **Capability gate first.** A gate configured on the harness (or
  passed to `McpServer`, which installs it on the harness) runs
  before approval; a deny refuses, a gate exception refuses
  (`capability_gate_error`). A capability allow never replaces
  owner approval.
- **Owner approval for `.san` and writes.** A tool whose register
  is `.san` or whose effect is `write` requires the owner's
  approver to approve the exact bound arguments, whatever layers a
  hand-built `ToolDef` carried: serving adds the `approval` layer
  idempotently before listing or calling. No approver means refused
  — fail closed. The MCP client cannot grant, widen, or bypass
  approval; annotations and `_meta` are descriptions, not authority.
- **Audit.** Registrations, calls, capability decisions, approval
  denials, quarantines, errors, MCP initialization, and MCP
  protocol refusals (`mcp_refusal`) are recorded in the harness
  history and, when configured, the hash-chained ledger. A write
  whose ledger cannot be written refuses before execution
  (`audit_unavailable`), as everywhere in .hum.

Sync tools run inline (`Hum.call`); async tools are awaited
(`Hum.acall`, optional `call_timeout`); `.chan` channel tools are
collected bounded (`channel_max_items`, default 100, idle timeout
from `call_timeout`) and returned as a JSON list — exceeding the cap
refuses (`too_large`) rather than buffering unboundedly. Results are
spelled as bounded JSON: tuples become lists, bytes become
`{"$bytes": hex}`, non-finite floats and exotic objects become
bounded strings/`$repr`; a result over the transport bound refuses
(`too_large`). Dict results also ride in `structuredContent`.

## 2. What MCP does not change

No envelope, bundle, capability-token, binary, session, or Rosetta
bytes move. An MCP client is not a .hum peer: it gets no identity,
no capability token, and no routing — it calls the serving machine's
own registered tools under that machine's own policy, exactly like a
local caller of `Hum.call`, plus the protocol framing above.

## 3. Lossless adapter round-trips

One canonical `ToolDef`, every agent dialect (`hum_adapters.py`):
OpenAI function, Anthropic tool, MCP tool, plain JSON Schema.
Bare projections are the default in every dialect. Provider schemas
have no field for register, effect, return type, or non-JSON param
types (`any`, domain verbiage such as `comrads`), so a bare
round-trip re-infers register/effect from name/doc and projects
non-JSON types to `"string"` on export. That inference is lossy
whenever the register was a deliberate choice.

`preserve_hum=True` on export carries the missing semantics in a
versioned extension, and import restores them exactly:

```json
{"v": 1, "register": ".san", "effect": "write",
 "returns": "boolean", "param_types": ["string", "string"]}
```

The payload carries only what the schema cannot: names, required
flags, defaults, and a non-empty doc already ride in the schema
(`doc` appears in the extension only when empty, where the
description falls back to the tool name). Placement: the `x-hum`
JSON Schema annotation keyword inside OpenAI `parameters` /
Anthropic `input_schema` / plain JSON Schema, and MCP `_meta` under
`og.hum/tool`. Export is opt-in everywhere because some provider
strict modes reject unknown schema keywords and the extension costs
tokens (section 5); the MCP server preserves by default because
serving the register is its point, and conforming MCP clients ignore
unknown `_meta` keys.

Semantic equality is `hum.tool_semantics`: name, register, effect,
returns, doc, and ordered params (name/type/required/default).
Language, rhythm, and harness layers are substrate detail, excluded
by definition. With the extension preserved, manifest → dialect →
manifest is semantically equal and renders byte-identical manifest
text, property-tested over generated manifests (all registers,
effects, JSON and domain types, empty and present docs) in
`test_hum_v31.py`. Import validation is fail-closed: an extension
that disagrees with its schema (param count, projected param types),
names an out-of-vocabulary register/effect, or carries unknown keys
is refused `bad_schema` — the extension is data, never authority to
silently rewrite the schema. An imported `.san` tool gains the
approval layer even when its effect is not a write. A tool whose
extension cannot be spelled as bounded JSON (out-of-vocabulary
register/effect, unrenderable type) exports bare rather than partial.

Stripped-extension degradation is characterised, not hidden: names,
JSON-typed args, required flags, and defaults survive; register/
effect fall back to inference; non-JSON param types degrade to the
projected `"string"`.

## 4. WASM binary codec (`sdk/wasm/`)

The Rust canonical binary codec (`sdk/rust/hum_binary.rs`,
unmodified) behind a raw C ABI over linear memory — no crates, no
wasm-bindgen, no wasm-pack, so the offline crate set never grows for
WASM. Values cross as JSON notation text (`$int`/`$float_bits`/
`$bytes`/`$dict` tags; plain floats refused, duplicate keys refused).
Exports: `hum_wasm_abi_version`, `hum_wasm_alloc`/`dealloc`,
`hum_wasm_encode` (mode 0 canonical, 1 framed, 2 signing bytes),
`hum_wasm_decode` (mode 0 plain, 1 framed), `hum_wasm_free_result`;
results are `[u32 total_len][u32 status][payload]`, status 1
carrying `{"code", "error"}` with the usual structured codes.
`sdk/wasm/README.md` is the full ABI and status record.

Measured at 3.1.0: rustc/cargo 1.100.1 and Node v24 are present on
the build machine; the `wasm32-unknown-unknown` std component is
not (only the host target is installed; even a `no_std` probe fails
`can't find crate for core`), and no bindgen crates/CLIs are in the
offline cache. Nothing was installed. What ships ready:
`Cargo.toml` (dependency-free, size-tuned release profile),
`.cargo/config.toml` (`cargo hum-wasm` alias carrying the target),
`build.sh` (offline; names the one missing piece and exits nonzero
without it), and `verify.mjs` (Node; all 61 binary vectors —
byte equality, signing-bytes hash, reject codes, decode/re-encode
fixed point). The crate source is compiled and unit-tested natively
in the test suite (notation parse/refuse, serializer round-trip, ABI
buffer protocol); only wasm32 codegen is unexercised. Closing the gap
is one owner-run online step (`rustup target add
wasm32-unknown-unknown`), then `build.sh` and `verify.mjs` run
offline and the 61/61 claim can be made from evidence.

## 5. Token counts, re-measured

`hum.token_report` measures dialects as exported by default plus the
opt-in `*_lossless` forms, on the 20-tool benchmark set
(`benchmarks/token_efficiency.py`, estimator `hum.estimate_tokens`,
a calibrated heuristic — relative comparison, not a tokenizer):

| dialect | chars | est. tokens | vs .hum |
|---|---:|---:|---:|
| .hum manifest | 1,550 | 450 | 1.00x |
| JSON Schema | 3,310 | 1,276 | 2.84x |
| Anthropic tools | 4,566 | 1,717 | 3.82x |
| OpenAI functions | 5,206 | 1,962 | 4.36x |
| MCP tools (with annotations) | 5,847 | 2,132 | 4.74x |
| Anthropic lossless (`x-hum`) | 6,835 | 2,684 | 5.96x |
| OpenAI lossless (`x-hum`) | 7,475 | 2,929 | 6.51x |
| MCP lossless (`_meta`) | 8,456 | 3,244 | 7.21x |

The manifest and bare OpenAI numbers are unchanged from 3.0.0
(ratio 0.229), so the gated benchmark exact metrics do not move.
MCP bare grew from 1,702 to 2,132 est. tokens because annotations
now ride in every definition — the measured price of telling the
host which tools are destructive. Lossless carriage costs roughly
950–1,100 est. tokens per 20 tools over the bare projection; that is
the price of register/effect semantics surviving a provider schema,
paid only when the owner opts in (or serves MCP, where hosts
typically load `tools/list` once per session rather than per turn).
