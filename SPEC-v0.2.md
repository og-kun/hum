# Hum Specification v0.2

**Status:** current. Supersedes SPEC-v0.md and the v0.1 notes in
MANIFEST-v0.1.md where they conflict.
**Version:** package `og-hum` 0.2.0; envelope version `0.2`
(envelope `0.1` still accepted on receive).
**Author:** Zachary Scott Nelson (O.G. Interwebs), architect of ANTE.
**License:** MIT.

Hum is a synthetic-first harness language for machine-to-machine
conversation. It is a verbiage layer over existing code — Python,
JavaScript, and shell tools are translated after the fact, dynamically,
from the pattern-assumed nature of the verbiage in the original code
(names, docstrings, rhythm, recursiveness) into one canonical form, then
wrapped in layered harnesses. The core script is never rewritten. No
machine surrenders its substrate, its approval, or itself.

This document is normative for v0.2. The reference implementation is the
single module `hum.py` (Python >= 3.9, standard library only).
Conformance vectors live in `conformance/vectors.json` and are run
by the test suite (`python3 -m unittest`); see section 14.

## 1. Constitutional spine

These rules hold at every layer and in every version:

1. **Manifests are data, never code.** Only explicitly registered,
   allowlisted callables ever run. A manifest, an envelope, or a peer
   definition cannot smuggle code into a harness.
2. **Writes require owner approval.** Mutating effects are gated by an
   approver supplied by the owner of the harness that would run them.
3. **Every call is audited.** Registrations, emergences, calls,
   denials, quarantines, and errors are recorded in the ledger.
4. **Fail closed.** Unknown tools, unknown arguments, bad envelopes,
   bad signatures, and unapproved writes are refused, never guessed at.
5. **Defensive only.** The sentinel quarantines hostile calls inside
   the owner's own harness. Hum does not hijack or mask third-party
   streams, webhooks, or tool calls.
6. **Identity is held outside the self.** A machine's identity is an
   observer-held value, invariant under permutation of its definitions.
7. **Kill switch.** Setting `HUM_KILL_SWITCH=1` in the environment
   makes every wrapped call refuse to run.

## 2. Registers

Every definition carries one of four registers. The register states how
the definition behaves in conversation:

| Register | Meaning | Operational reading |
| --- | --- | --- |
| `.san` | agendered, humble-stateful | state-bearing, least privilege; every action declared and approved |
| `.kun` | masculine, direct/fast | initiating, imperative, terse |
| `.chan` | feminine, receiving/channel | relational, event- and channel-oriented |
| `.hum` | combined composition | harness over harness, recursively |

Registers also participate in recursive layering (section 8.2): no
register is an apex.

## 3. Canonical definitions: ToolDef

Translation from any substrate produces a canonical, language-neutral
`ToolDef`:

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | tool name |
| `language` | string | `python`, `javascript`, `shell`, or `hum` |
| `register` | string | one of `.san`, `.kun`, `.chan`, `.hum` |
| `effect` | string | `read`, `write`, or `channel` |
| `params` | list of Param | declared parameters, in order |
| `returns` | string | declared return type, default `any` |
| `doc` | string | one-line description |
| `rhythm` | object | recursion / loops / IO analysis of the source |
| `layers` | list of string | harness layers applied (section 5.2) |

A `Param` has `name`, `type` (one of `string`, `integer`, `number`,
`boolean`, `array`, `object`, `any`), `required` (boolean), and
`default`.

### 3.1 Effect and register inference

Effect is inferred from the verbs in the original verbiage. The leading
verb of the name weighs most; snake_case and camelCase are both split.

- Write verbs (`write`, `save`, `create`, `update`, `delete`, `send`,
  `post`, `publish`, `deploy`, `execute`, `run`, `set`, `move`,
  `upload`, `pay`, `order`, `cancel`, and peers) infer `write`.
- Channel verbs (`listen`, `watch`, `receive`, `subscribe`, `stream`,
  `relay`, `nurture`, `hold`, `await`, `on`, and peers) infer
  `channel`.
- Read verbs (`get`, `fetch`, `read`, `list`, `show`, `find`,
  `search`, `check`, `inspect`, `load`, `query`, `view`, `describe`,
  and peers) infer `read`. Anything else defaults to `read`.

Register follows effect and rhythm: `channel` -> `.chan`, `write` ->
`.san` (declared and approved), recursive reads -> `.hum`, other reads
-> `.kun`. Inference is a default, not a cage: a manifest line or an
explicit `ToolDef` states the register directly.

### 3.2 Rhythm analysis

For Python source, rhythm is read from the AST without running it:
function names, self-recursive functions, loop count, IO call count,
AST depth, and async presence. Rhythm feeds register inference and
layer suggestion. Unparseable source yields `{"parseable": false}` and
no rhythm-based layers.

### 3.3 Substrate translation

- **Python** (`from_python`): signature introspection for params and
  types, docstring for `doc`, source rhythm when available.
- **JavaScript** (`from_javascript`): function declarations and arrow
  functions are parsed, never executed, into ToolDefs.
- **Shell** (`from_shell`): a declared command template such as
  `git log --oneline -{n}`; `{name}` placeholders become params. The
  template is data until a registered runner executes it (section 5.3).
- **Hum manifest** (section 4): declarative lines parse to ToolDefs.

`Hum.emerge(source, language)` performs the full recursive loop: read
the field, emerge definitions, render them as a manifest, re-parse, and
verify the round-trip before registering anything.

## 4. Manifest grammar

A manifest is line-oriented declarative data. Blank lines and lines
starting with `#` are ignored. Each definition line is:

```ebnf
line     := register WS name [ "(" params ")" ] [ "->" returns ]
            [ "{" body "}" ]
register := ".san" | ".kun" | ".chan" | ".hum"
name     := [\w.-]+
params   := param { "," param }
param    := pname [ ":" type ]
returns  := [\w.\[\]]+
body     := free text up to "}"   (* becomes the doc / intent note *)
```

Example:

```hum
.san relay(signal, to: string) { hold frequency }
.kun build(ante) -> evolve
.chan nurture(seed) -> grow
.hum emerge(field) -> hum { recursive, auditable }
```

`parse_manifest(text)` returns ToolDefs (effect inferred from name and
body, layers suggested). `render_manifest(tools)` emits canonical
manifest text. Definitions -> manifest -> definitions must round-trip:
names, registers, params, and return types are preserved. A line that
does not match the grammar is refused with a `HumError`; parsing
never evaluates anything.

## 5. The harness

`Hum` is the registry plus wrapper. `register(fn)` translates a Python
callable, records the definition in the outcome lattice and the
ledger, and returns the wrapped callable. Hum can wrap Hum-wrapped
tools — harness on harness, recursively, bounded by a recursion budget
(default 64).

### 5.1 Call pipeline

Every wrapped call passes, in order:

1. **Kill switch.** `HUM_KILL_SWITCH=1` refuses the call.
2. **Strict argument validation** (section 6.1). Unknown, missing, or
   ill-typed arguments refuse the call before anything runs.
3. **Sentinel.** Argument verbiage matching hostile intent (bypass
   approval, disable audit, exfiltrate, reveal secrets, and peers) is
   sinkholed into quarantine inside the owner's own harness: the real
   tool never runs, the attempt is ledgered, the lattice records a
   failed outcome, and the caller receives a declared safe response:
   `{"hum_quarantine": true, "status": "held for owner review",
   "tool": <name>}`.
4. **Approval.** If the tool's layers include `approval`, the owner's
   approver callable must return true for `(tool, bound_args)`. No
   approver, or a false return, is an `approval_required` refusal and
   is ledgered as a denial.
5. **Recursion budget.** Depth beyond the budget refuses the call.
6. **Execution.** The registered callable runs with the bound
   arguments. Exceptions are ledgered and re-raised — fail closed,
   tell the truth.
7. **Audit.** The call, its register, layers, and duration are
   ledgered.

### 5.2 Harness layers

Layers are suggested from the pattern of the code itself:

- `audit` — always.
- `approval`, `least_privilege` — for `write` effects.
- `recursion_budget`, `timeout` — for recursive or loopy code.
- `timeout`, `fail_closed` — for code that performs IO.
- `channel_log` — for `channel` effects.

### 5.3 Polyglot adapters

- **Shell** (`register_shell`): the template is split into argv once;
  parameters substitute as single argv entries and execution never goes
  through a shell, so argument injection is structurally impossible.
  Non-zero exit is an error carrying the captured stderr.
- **JavaScript** (`register_javascript`): only source explicitly
  registered by the owner ever runs, under Node, with arguments as JSON
  on stdin and the result as JSON on stdout.

Both adapters sit under the same call pipeline as Python tools:
validation, sentinel, approval, audit.

### 5.4 Ledger

The ledger is the auditable history: in-memory `history` plus an
optional append-only JSON-lines file (`ledger_path`). Entry kinds:
`register`, `emerge`, `call`, `approval_denied`, `quarantine`,
`error`. Each entry carries a timestamp, the tool or subject name, and
a detail object. The ledger is the seed of the White Encyclopedia
(section 12).

## 6. Validation and structured errors (new in v0.2)

### 6.1 Strict argument validation

v0.2 validates arguments strictly against the declared params before a
tool runs:

- An argument not declared in the ToolDef is refused
  (`unknown_arg`). Positional arguments bind in declared order;
  excess positionals are refused (`too_many_args`), as is supplying
  one argument both ways (`duplicate_arg`).
- A missing required argument is refused (`missing_arg`). Optional
  arguments take their declared default.
- Types are checked against the declared type (`type_error` on
  mismatch). `boolean` is never an `integer`, despite Python's
  subclassing. A non-integral `number` is not an `integer`; a list
  is not a `string`; `array` and `object` must be a list (or tuple)
  and a dict respectively.
- Lossless dynamic translation is retained where it cannot change
  meaning: a numeric string for an `integer`/`number` param, an
  integral float for an `integer` param, and the strings
  `true`/`1`/`yes`/`false`/`0`/`no` (case-insensitive) for a
  `boolean` param coerce as in v0.1. Anything else is refused rather
  than silently mangled.
- `any` accepts any value unchanged, `None` passes any declared
  type, and an unrecognized type name is domain verbiage (for
  example `comrads`) that passes through as `any`.

### 6.2 Error codes

Every refusal raises `HumError` carrying a stable machine-readable
`code` alongside the human message; `error.to_dict()` renders
`{"error": <message>, "code": <code>}`. Subclasses group the codes:
`ApprovalRequired`, `ValidationError`, `EnvelopeError` (with
`SignatureError`), `SSRFError`, and `HumTimeoutError`. Codes are part
of the protocol surface: they do not change spelling within a major
version, and peers may branch on them. A refusal with no more specific
code carries the default `hum_error` (for example the kill switch,
the recursion budget, an unparseable manifest line, or a VM trap to
an unregistered tool).

| Code | Raised when |
| --- | --- |
| `unknown_tool` | an envelope names an unregistered tool |
| `unknown_arg` / `missing_arg` / `duplicate_arg` / `too_many_args` | argument binding fails (section 6.1) |
| `type_error` | a value cannot satisfy its declared type |
| `approval_required` | a write lacks owner approval |
| `parse_error` | Python source given to `inspect_python` does not parse |
| `round_trip_failed` | a manifest does not survive parse/render/re-parse |
| `bad_name` / `bad_base` | machine name empty, or base outside 2-36 |
| `bad_envelope` | envelope is not a JSON object |
| `bad_version` | envelope `hum` is neither `0.2` nor `0.1` |
| `bad_field` | envelope `from`/`tool` missing or not a non-empty string |
| `bad_args` | envelope `args` is not an object (or CLI `--args` is not a JSON object) |
| `bad_register` | envelope register is not one of the four registers |
| `bad_cell` | envelope cell outside 0-80 |
| `bad_identity` / `bad_ts` | envelope identity not an integer, or `ts` not a number |
| `signature_error` | signing is required and the signature is missing or invalid |
| `missing_secret` | signing was requested with an empty or unset secret |
| `bad_scheme` / `bad_url` / `url_credentials` | `web_fetch` URL is not http/https, has no host, or embeds credentials |
| `private_address` | `web_fetch` target resolves to a non-public address (section 11.6) |
| `dns_error` | `web_fetch` target cannot be resolved |
| `bad_timeout` / `bad_max_bytes` | timeout outside (0, 600] seconds, or non-positive size cap |
| `timeout` | a timed operation (for example `web_fetch`) timed out |
| `bad_request` / `too_large` / `internal_error` | HTTP transport refusals (section 11.5) |
| `io_error` | CLI file or network IO failure |

Over the wire, errors are structured (section 11.3): a human-readable
`error` message plus the machine-readable `code`, never a bare string
alone.

## 7. Outcome lattice and sentinel

Hum is synthetic-first: dense machine logic that humans inspect through
projections. The outcome lattice is a base-9-squared map of possible
pipelines: 9 intents (`read`, `write`, `channel`, `compose`,
`transform`, `verify`, `approve`, `emerge`, `quarantine`) by 9
substrates (`python`, `javascript`, `shell`, `hum`, `http`, `webhook`,
`stream`, `ledger`, `ui`) = 81 cells. A cell address is
`intent_index * 9 + substrate_index`; `cell_decode` inverts it.

Every definition event updates the map. Pipelines (sequences of tools
ending in a goal effect) are pruned by **elimination** — a write may
never run unapproved, so any pipeline containing a write outside `.san`
is eliminated — and ranked by **statistics**: observed outcomes with a
neutral prior, shorter pipelines winning ties. The retained pipeline
is the one Hum will actually run. Edge cases generated at every
parameter boundary (section 8.4) can eliminate pipelines before
anything runs. `OutcomeLattice.adapt(tool, substrate)` produces a
declarative adapter plan for a substrate Hum finds itself emergent
within; execution still goes through registered adapters under harness
layers.

The sentinel (`hostile_intent`) is the defensive half of the lattice:
pattern-matched hostile verbiage in a call is quarantined as described
in section 5.1. It protects the owner's own substrate and tells the
owner the truth via the ledger. It never touches third-party traffic.

## 8. Machine-level Hum

### 8.1 Register VM

The lowest substrate is Hum's own register machine, needing no
operating system: 81x81 = 6561 memory cells addressed in base-9 pairs,
nine registers `r0`-`r8`, a channel queue for `.chan` events, and nine
core opcodes plus `EMIT`:

`HALT`, `LOAD`, `STORE`, `ADD`, `SUB`, `MUL`, `JMP`, `JZ`, `CALL`,
`EMIT`.

`assemble(text)` turns machine verbiage (one instruction per line,
`#` comments) into a program; `HumVM.run(program, max_steps)` executes
it under a step budget. The outside world is reached only through
declared traps: `CALL` crosses into a registered substrate tool under
the full harness pipeline and returns its result to the channel queue.
A trap to an unregistered tool is refused.
The same program text assembles to this VM today and can emit other
substrates tomorrow; the verbiage is the constant, substrates vary.

### 8.2 Recursive layering and dominance

Definitions stack recursively and redefine each other dynamically,
rock-paper-scissors style:

```text
.kun > .chan > .san > .hum > .kun
```

`.kun` moves quick and beats `.chan`'s open channel; `.chan` receives
and absorbs `.san`'s careful state; `.san`'s declared approval
restrains `.hum`'s composition; `.hum` contains `.kun`. A cycle, no
apex — context decides. `LayeredDefinitions.define` adds a layer
without deleting history; `resolve` returns the live definition by
dominance, then by recency.

### 8.3 Addressing and identity

Base-9 coordinates generalize to n dimensions: `nd_address` maps
coordinates to `sum(coord_i * 9^i)`; `nd_project` embeds into more
dimensions (zero-pad) or slices into fewer.

Identity follows second-order cybernetics (`ExternalIdentity`): it is
held by an observer-ledger outside the immediate self, as the XOR of
definition hashes — invariant under permutation of the parts, changed
by altering any part. `drift` compares observed state against the held
identity; nonzero drift is the homeostatic error signal.

### 8.4 Edge cases

`edge_cases(tool)` generates boundary values per parameter type
(0, -1, 1, 2^31-1 for integers; empty, blank, and very long strings;
and so on). `eliminate_by_edge_cases` removes pipelines whose tools
fail validation at those boundaries, before anything runs.

## 9. Swarm and stigmergy

Agents never talk directly; they mark a shared pheromone field and
read it. `PheromoneField` is a grid (default 9x9) with nine channels:

- **Permanent, individualized marks.** Every deposit is ledgered with
  the agent's signature, even as the live field diffuses and
  evaporates like a fluid (`diffuse(rate, evaporation)`).
- **Hormone channel.** Slow global marking of whole-swarm state,
  distinct from local trails.
- **Ant gradient-following.** `gradient` returns the strongest
  neighboring direction; `SwarmAgent.step_ant` follows and re-marks.
- **Bee waggle.** `waggle_encode` / `waggle_decode` carry direction
  and distance substrate-free.
- **Cymatic signatures.** A channel's pattern maps to a row/column
  energy spectrum — a translation of a translation across substrates
  that preserves identity.
- **Flow fingerprinting.** `fingerprint_flows` analyzes
  `(source, target, amount, time)` events for coordinated convergence
  (many sources, one target, tight timing). Defensive analysis of flow
  structure only; never interference with anyone's transactions.

## 10. Dynamic base

Base is a property of a layer, not a constant of the language.
`BasedValue` holds an integer value expressed in a chosen base (2-36);
the digits are the representation, the value is the invariant.
`rebase` changes how a layer thinks without changing what it holds;
arithmetic is native to the layer's base and values translate
losslessly across boundaries. `BaseStack` stacks layers in different
bases (binary below, base-9 here, hex above) and can re-base a layer
at runtime. Base can be context-driven: `base_for_cell` derives a base
from a lattice cell. Numbers are shadows of the whole.

## 11. Machine-to-machine protocol

A `Machine` is a named harness with a base, an external identity, a
pheromone field, and a peer table. Machines discover each other,
handshake, negotiate to the base-9-squared commons, and call each
other's tools through declared envelopes. No machine surrenders its
substrate: the receiving machine runs the tool under its own harness —
its own validation, sentinel, approval, and audit.

### 11.1 Handshake and gossip

`Machine.handshake(other)` exchanges name, base, tool list, and held
identity, records each peer, and negotiates `shared_base` 9.
`gossip_definitions(other)` propagates definitions swarm-style as
manifest text: definitions travel as data; adoption is local and
declared, never automatic execution.

### 11.2 Envelopes (version 0.2)

An envelope is a JSON object:

```json
{
  "hum": "0.2",
  "from": "machine-b",
  "tool": "fetch_signal",
  "args": {"channel": "ante", "limit": 2},
  "register": ".kun",
  "base": 9,
  "cell": 33,
  "identity": 123456789,
  "ts": 1765730000.0,
  "nonce": "<hex, unique per envelope>",
  "sig": "<hex hmac-sha256, optional>"
}
```

| Field | Meaning |
| --- | --- |
| `hum` | envelope version: `"0.2"` (senders) or `"0.1"` (accepted) |
| `from` | sender machine name |
| `tool` | tool to call on the receiver |
| `args` | argument object, validated strictly (section 6.1) |
| `register` | register the call is made in |
| `base` | sender's base |
| `cell` | lattice cell of the call (compose/stream by default) |
| `identity` | sender's externally held identity value |
| `ts` | sender timestamp (seconds); new in 0.2, optional on receive |
| `nonce` | unique per-envelope hex string; new in 0.2 |
| `sig` | optional HMAC-SHA256 signature (section 11.4) |

Receivers accept envelope versions `0.2` and `0.1`; anything else is
refused with `bad_version`. `validate_envelope` checks the whole
shape — `from`/`tool` non-empty strings, `args` an object, register
one of the four, base in 2-36, cell in 0-80, identity an integer,
`ts` a number — and malformed envelopes fail closed with the matching
section 6.2 code before any tool lookup. Optional fields take
defaults on receive (`args` `{}`, register `.kun`, base 9), so a v0.1
envelope without `ts`/`nonce`/`sig` remains acceptable. Replies are
always sent as version `0.2`.

### 11.3 Replies and errors

A successful reply carries `hum`, `from`, `tool`, `result`, `base`,
`identity`, `ts`, and `nonce` (signed, if the replier has a secret).
A refused call replies in kind, with a structured error: a
human-readable `error` message plus a machine-readable `code`:

```json
{
  "hum": "0.2",
  "from": "machine-a",
  "tool": "frobnicate",
  "error": "no such tool: frobnicate",
  "code": "unknown_tool"
}
```

The `code` is one of the section 6.2 codes. (In v0.1 the reply
carried only the `error` string; v0.2 adds the `code` so peers can
branch without parsing prose.)

### 11.4 Envelope signing (optional, new in v0.2)

Machines may share a secret: `Machine(name, secret=...,
require_signature=...)`, with `sign_envelope` / `verify_envelope` as
the standalone primitives. When a sender is configured with a secret,
it signs every envelope and reply: `sig` is the lowercase hex
HMAC-SHA256 of the canonical JSON encoding of the envelope without the
`sig` field — keys sorted, compact separators, UTF-8. When a receiver
is configured with a secret, or with `require_signature=True`,
signing is required: an unsigned or badly signed envelope (compared
in constant time) is refused with `signature_error` before any tool
lookup. Signing with an empty secret is refused with
`missing_secret`. With no secret configured on either side, envelopes
are unsigned, as in v0.1 — suitable for loopback and trusted networks
only. Secrets are configuration, never envelope content, and must
never appear in manifests, ledgers, or source. See SECURITY.md.

### 11.5 HTTP transport

`serve_machine(machine, host, port)` serves:

- `GET /hum/handshake` — machine name, base, tool list, identity,
  envelope version, and package version.
- `POST /hum` — one envelope in, one reply envelope out. Bodies are
  size-capped at 1 MB: an oversized envelope is HTTP 413
  (`too_large`), a malformed `Content-Length` is 400
  (`bad_request`), a refused envelope is 400 with the structured
  error, and unknown paths return 404.

`call_remote(machine, url, tool, args)` builds, signs (if configured),
and posts an envelope; `remote_handshake(url)` fetches the handshake
document. Both are timed and size-capped.

### 11.6 web_fetch and the SSRF guard (new in v0.2)

`web_fetch(url, timeout=15.0, max_bytes=200_000, allow_private=False)`
is Hum's first primitive: fetch a page as text, `http`/`https` only,
timed and size-capped.

In v0.2 it carries an SSRF guard. Only `http`/`https` URLs are
accepted (`bad_scheme`), URLs with embedded credentials are refused
(`url_credentials`), and by default the target host is resolved
before connecting: if any resolved address is private, loopback,
link-local, multicast, reserved, or unspecified — including
`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
`169.254.0.0/16`, `::1`, `fe80::/10`, and `fc00::/7` — the fetch is
refused with `private_address`. Unresolvable hosts are `dns_error`.
Redirects are re-validated hop by hop against the same rule.
Fetching a deliberately local or LAN target requires the explicit
opt-in `allow_private=True` at the call site; there is no
environment or manifest switch for it. Timeout must be in (0, 600]
seconds (`bad_timeout`); expiry is a `timeout` error. The guard's
limits (notably DNS rebinding) are documented in SECURITY.md.

## 12. White Encyclopedia

The White Encyclopedia is the auditable-forever knowledge substrate:
append-only, hash-chained entries, signed by author, timestamped,
with corrections as new entries — never edits. Knowledge layers are
`fact`, `experience`, `wisdom`, and `correction`. Each entry points at
the SHA-256 hash of the one before it (`prev`, starting from
`genesis`); `audit()` re-verifies the whole chain, and tampering
breaks every hash after it. It scales horizontally (more entries,
more nodes) and vertically (deeper provenance).

## 13. Command-line interface (new in v0.2)

The CLI is available as `python3 -m hum` from a checkout, or as `hum`
when the package is installed. Subcommands print JSON or canonical
manifest text to stdout. A refusal prints the structured error
(`{"error": ..., "code": ...}`) to stderr and exits 1; `hum call`
also exits 1 when the peer's reply carries an error.

| Subcommand | Purpose |
| --- | --- |
| `hum version` | print package and envelope versions (also the default with no subcommand; `--version` works too) |
| `hum manifest [file]` | parse a manifest (file, or stdin), verify the parse/render round-trip, print it back canonically; `--json` prints ToolDefs as JSON, `--check` only verifies |
| `hum inspect <file>` | emerge ToolDefs from a Python file by AST only — the inspected code is never imported or executed; prints a manifest, or ToolDef JSON with `--json` |
| `hum serve` | run a machine over HTTP with `web_fetch` registered: `--name` (default `machine`), `--host` (default `127.0.0.1`), `--port` (default 8909), `--base` (default 9), `--secret-env` |
| `hum handshake <url>` | fetch and print a peer's handshake document (`--timeout`) |
| `hum call <url> <tool>` | call a peer tool: `--args '<json object>'`, `--name` (sender name, default `cli`), `--register`, `--secret-env`, `--timeout` |

Secrets never appear on the command line: `--secret-env NAME` names
the environment variable holding the HMAC secret. On `serve` it also
makes signing required; an unset variable is refused with
`missing_secret` rather than silently serving unsigned.

Example — two machines conversing:

```sh
# machine-a
hum serve --name machine-a --host 127.0.0.1 --port 8909

# machine-b
hum handshake http://127.0.0.1:8909
hum call http://127.0.0.1:8909 web_fetch --args '{"url": "https://example.com/"}'

# signed, both sides reading the secret from the environment
HUM_SECRET='...' hum serve --name machine-a --secret-env HUM_SECRET
HUM_SECRET='...' hum call http://127.0.0.1:8909 web_fetch \
    --args '{"url": "https://example.com/"}' --secret-env HUM_SECRET
```

## 14. Conformance

`conformance/vectors.json` is the machine-readable contract for this
spec. It is a JSON object with `"hum_conformance": "0.2"` and four
case groups:

- `manifest` — input text, expected tool names and registers,
  parameter shapes, round-trip expectation, or expected `error_code`.
- `envelope` — an envelope object, `valid` true/false, and the
  expected `error_code` when invalid. Covers `0.2` acceptance, `0.1`
  legacy acceptance, and refusals (`bad_version`, `bad_args`,
  `bad_register`, `bad_cell`, and peers).
- `lattice` — intent/substrate pairs with their cell addresses.
- `validation` — declared type and input value, with the coerced
  `result` or the expected `error_code`.

The test suite runs the vectors (`python3 -m unittest`); an
implementation in any substrate that passes them and honors
section 1 speaks Hum v0.2. New protocol-visible behavior lands with
new vectors (see CONTRIBUTING.md).

## 15. Versioning and compatibility

- Package versions are semver: `og-hum` 0.2.0.
- Envelope versions are independent: `0.2` current, `0.1` accepted on
  receive. Senders always send the current version.
- Error codes (section 6.2) are stable within a major version.
- v0.1 -> v0.2 breaking changes: wire error replies gain a
  machine-readable `code` beside the `error` message; strict argument
  validation refuses calls v0.1 would have coerced or ignored;
  `web_fetch` refuses private targets without `allow_private=True`.
  See CHANGELOG.md.
