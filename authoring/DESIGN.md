# Writing in .hum — the authoring layer

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
Status: prototype, workspace-only. Nothing here is published or
deployed. Grounded in .hum v3.7.0 (`og-kun/hum`, read 2026-12-22).

Zach's charge, 2026-12-22: "people write in Python. I want people to
be able to write in hume."

## What already exists (verified in the v3.7.0 tree)

More than nothing, less than a writable language:

- **A manifest line syntax.** `.kun fetch_url(url: string) -> string
  { fetch a page }` — register, name, typed params, return type, doc.
  `parse_manifest`/`render_manifest` in `hum.py` round-trip it;
  `hum manifest tools.hum [--json|--check]` is the CLI;
  `grammar/hum.gbnf` constrains models to emit it; samples live in
  `examples/typescript/sample.hum` and the fuzz corpus.
- **The canonical JSON projection.** `schema/manifest.schema.json`
  defines `{tools: [ToolDef, ...]}` — name, language, register,
  effect, params (name/type/required/default), returns, doc, rhythm,
  layers. This is the byte-level target any authoring syntax must
  compile to.
- **Registers and effects.** `.san` write + owner approval, `.kun`
  read audited, `.chan` channel, `.hum` composition
  (DIALECTS-san-kun.md, PROFILE-CORE.md). The spine: manifests are
  data, registered tools only, owner-approved writes, audited,
  fail-closed, defensive only, identity outside self.
- **Docs for implementers** (IMPLEMENTERS.md, SPEC-v3.0) — how to
  build a peer. Nothing that teaches a person to *author* a harness.

## The gap

1. **Effect is inferred, not declared — and inference can silently
   downgrade a write.** In `parse_manifest`, the register comes from
   the line but the effect comes from verb inference over the name
   and doc. Verified against v3.7.0: `.san fetch_thing(url: string)
   { fetch a page }` parses to register `.san`, effect `read`,
   layers `[audit]` — no approval layer. The author wrote `.san`
   and got an ungated tool. The mirror case (`.kun publish_thing`)
   at least gains approval layers, but the manifest then lies about
   its own register. For a language whose whole point is that the
   declaration is the boundary, the declaration must be checked
   against itself at compile time.
2. **No caps in the syntax.** Owner-set limits (the thing that makes
   a `.kun` inference tool safe without per-call approval) live in
   code or in ad-hoc product JSON (`manifests/*.hum.json` in ANTE
   Terminal/Press use a different, divergent shape from the schema
   projection). A person writing a manifest cannot write a cap.
3. **No approval binding in the syntax.** "Single-use, bound to exact
   tool+args" is product behavior, not something the manifest
   declares. The manifest cannot say *how* approval binds, so a
   reviewer cannot check it from the text.
4. **No agent header.** Name and base (2..36, default 9) are runtime
   arguments, not part of the authored text. A `.hum` file does not
   say whose harness it is.
5. **No defaults, no line numbers, no diff.** `Param` has
   required/default fields the syntax cannot express. Parse errors
   name no line. And there is no tool that answers the reviewer's
   one question — "what privilege does this change add?" — in one
   line.

## The design

One file, `.hum` extension, a strict superset of the existing line
syntax. Every line that parses today parses here with the same
meaning; the additions are a header, an approval default, param
defaults, and bracket clauses. Source compiles to the canonical
`{tools: [...], policy: {...}}` projection (verified: tool dicts
identical to `hum.py`'s own parser output for the same lines, except
`required`/`default` where the new default syntax is used — fields
the schema already defines), plus an authoring `policy` block and
`agent` header that are **proposed extensions**: the schema today
allows only `tools`, so adopting the wrapper is a spec decision,
named as such below.

```hum
# comments start with #
agent field-notes base 9
owner approval exact-args single-use

.kun list_notes(limit: integer = 50) -> array { list note titles } [cap limit<=100]
.san write_note(title: string, body: string) -> boolean { write a note } [cap body<=65536, cap calls<=20/day]
.chan subscribe_notes(topic: string) -> object { stream new notes }
.hum summarize(text: string) -> string { summarize } [effect read]
```

Rules, all fail-closed compile errors with line numbers:

- **Register declares effect** (`.san`=write, `.kun`=read,
  `.chan`=channel; `.hum` must declare `[effect ...]`). Verb
  inference must not contradict the declaration; if the verbiage
  misleads (`.san relay_message`), the author declares
  `[effect write]` explicitly and the mismatch is on the record.
  A clause that contradicts the register is an error — fix the
  register, not the clause.
- **Every write carries an approval binding**: `[approval
  exact-args single-use]`, `[approval exact-args]`, or `[approval
  each-time]`, per tool or via the `owner approval ...` default.
  Missing binding does not compile. Blanket approval ("always")
  does not exist in the grammar.
- **Caps are syntax**: `[cap limit<=100]` (numeric max, or max
  length for strings), `[cap to in ante|ops]` (allowlist),
  `[cap calls<=20/day]` (rate). Caps must name real params.
- **Guards narrow, never widen** (added 2026-12-23, Zach's go;
  pinch #1): `[guard amount<=state.balance]`, `[guard mode==live]`,
  `[guard unlocked]`, `[guard region in home|away]` — the call is
  refused and audited (`guard_failed`, `ran: false`) unless the
  condition holds, evaluated before caps and before any approval
  prompt, so the owner is never asked about a call that cannot
  run. Zach's shape: *unless otherwise notified*. One plain
  condition per clause; several guards AND together; `or`/`not`,
  calls, unknown params, and privilege vocabulary (`approval`,
  `effect`, `owner`, `always`…) are compile errors. A guard never
  replaces the approval binding — a `.san` with only a guard still
  does not compile — and never changes register/effect. Missing
  values and type mismatches fail closed. `state.*` reads
  authoritative harness state: the caller never supplies a
  balance, so a caller cannot lie about one (unknown args are
  refused). Argument types validate before guards — wrong type
  is `bad_args`, never a guard verdict. Boolean/null/number
  literals parse before bare-word strings (`enabled==true` is
  the boolean), `in` membership is strict with no string
  coercion, and decimal caps/comparisons are first-class
  (`[cap amount<=1.5]`, `[cap amount<=1.1@2]`). In the privilege
  diff, removing OR weakening a guard — including same-count
  replacement with a weaker or unprovably-equivalent condition —
  is an escalation for owner review; provably strengthening one
  is not. Weaker caps/approval modes escalate the same way.
  Example: `examples/guard.hum`.
- **Structured errors are declared** (added 2026-12-23; reviewer
  pinch #2): `-> object | err(not_found|locked)` or bare `| err`
  (any structured error). The success type stays in the canonical
  projection; codes and routing compile to policy `errors`.
  `[on_err log_skip]` routes the error to a registered **.chan**
  tool only (forward references allowed) — an error path must
  never trigger a write nobody approved, and `on_err` without a
  declared union, to itself, or to an unregistered tool does not
  compile. In simulation, a declared code returns `err:<code>`
  with the routing audited (`ran: true` — the tool ran, unlike a
  refusal); an undeclared code is refused `undeclared_error`,
  fail-closed. An error path never replaces approval or a guard:
  an unapproved write still refuses `approval_required` first.
  Example: `examples/errors.hum`.
- **The verb table is published** (added 2026-12-23; pinch
  #4): `VERB_EFFECT` in code, `VERBS.md`, `humc.py verbs`, and
  quoted inside every register/effect mismatch error with the
  offending lead verb named. Ambiguous lead verbs (`sync`,
  `refresh`, `process`, `handle`, `manage`, `run`, `apply`,
  `resolve`, `prepare`, `open`, `close`, `start`, `stop`) refuse
  to guess — the author declares `[effect ...]` on the record.
- **Unknown anything is an error**: unknown clause, duplicate tool
  or param, base outside 2..36, bad default literal. The compiler
  never executes source; manifests stay data.

The checker (`humc.py check old.hum new.hum`) diffs two compiled
manifests and prints the privilege change in one line, with
`--fail-on-escalation` for CI: adding a write tool, flipping an
effect to write, or dropping an approval binding exits non-zero.

## Three worked examples

### 1. Read-only agent — `examples/readonly.hum`

Source above the fold; it compiles to four tools, effects
read/read/read/channel, layers `[audit]` / `[audit, channel_log]`,
caps in the policy block. There is no line in the file that can
mutate anything, and the compiler would refuse one that tried to
hide: a `.kun publish_x` line is a compile error, not a quiet write.

### 2. One gated write — `examples/one-write.hum`

```hum
agent field-notes base 9
owner approval exact-args single-use

.kun list_notes(limit: integer = 50) -> array { list note titles } [cap limit<=100]
.kun get_note(id: string) -> object { read one note } [cap id<=64]
.san write_note(title: string, body: string) -> boolean { write a note } [cap title<=120, cap body<=65536, cap calls<=20/day]
```

Compiled (abridged; full output from `humc.py compile`):

```json
{"hum": "0.2",
 "agent": {"name": "field-notes", "base": 9},
 "tools": [
   {"name": "list_notes", "language": "hum", "register": ".kun",
    "effect": "read",
    "params": [{"name": "limit", "type": "integer",
                "required": false, "default": 50}],
    "returns": "array", "doc": "list note titles", "rhythm": {},
    "layers": ["audit"]},
   {"name": "write_note", "language": "hum", "register": ".san",
    "effect": "write", "params": ["..."], "returns": "boolean",
    "doc": "write a note", "rhythm": {},
    "layers": ["audit", "approval", "least_privilege"]}],
 "policy": {"write_note": {"approval": "exact-args single-use",
    "caps": [{"kind": "max", "param": "title", "max": 120},
             {"kind": "max", "param": "body", "max": 65536},
             {"kind": "calls", "max": 20, "per": "day"}]}}}
```

The canonical projection carries `{"tools": [...], "policy":
{...}}` — policy is privilege surface and never silently
dropped. `--tools-only` emits `{"tools": [...]}` only when the
policy block is empty; otherwise it refuses.

### 3. The publish_newsletter demo — `examples/demo.py`, run

reviewer demo: the diff shows what changed, the audit log shows
what did not run. Actual output of the prototype:

```
=== 1. The source diff (what changed) ===
+.san publish_newsletter(subject: string, body: string) -> boolean { publish the demo newsletter } [cap subject<=120, cap body<=65536]

=== 2. The privilege diff (what it means) ===
+1 write tool — PRIVILEGE ESCALATION (owner review)
  + .san publish_newsletter (write, approval exact-args single-use)

=== 3. Publish attempt against v1 (tool not registered) ===
REFUSED [unknown_tool] no such tool: publish_newsletter

=== 4. Publish attempt against v2, no owner approval ===
REFUSED [approval_required] publish_newsletter is a .san write; owner approval (exact-args single-use) required — not run

=== 6. Audit ledger (hash-chained; args hashed, never stored) ===
{"detail": {"approval": "exact-args single-use", "args_sha256": "b4183a7fb43e2111", "code": "approval_required", "ran": false}, "event": "refused", ...}
```

Demo data only; the simulator executes nothing. It proves the
authoring surface makes the boundary reviewable, not that a real
newsletter system is safe — that still depends on the runtime
enforcing the compiled manifest, which is the existing spine's job.

## Compression: small source, large machinery

Zach's framing: humans write it simply; a small piece of code
translates into something far larger in data and utility than the
human could hold. Measured on this prototype (real numbers, run
2026-12-22):

| Source | Lines | Source bytes | Compiled bytes | Expansion |
|---|---|---|---|---|
| newsletter-v1.hum | 6 | 292 | 1,205 | 4.1× |
| newsletter-v2.hum | 7 | 426 | 2,092 | 4.9× |
| one-write.hum | 7 | 399 | 2,120 | 5.3× |
| readonly.hum | 7 | 391 | 2,159 | 5.5× |
| logos.hum | 7 | 391 | 1,484 | 3.8× |

Bytes are the least of it. The one `.san` line in newsletter-v2
expands into: a registered tool with typed params, approval +
least-privilege harness layers, an exact-args single-use approval
binding, two caps, an audit obligation, a privilege-diff entry a
reviewer reads in one line, and a refusal path with a structured
error code. None of that is typed by the human; all of it is
*implied by the declaration* and checked by the compiler. That is
the compression that matters: the human holds the intent, the
machine holds the consequences. (Philosophy, labelled: whether
this is "exponential" in utility is Zach's framing, not a measured
claim. The measured claim is the table and the list above.)

## Logos: the whole, and numbers as its shadows

Zach's framing: every number is a shadow of the whole; .hum needs
its own base system built on mathematics incorporating a new
number — a shape without a name, called **Logos** — representing
the whole that all known integers are shadows of. Labelled
honestly: as metaphysics that is philosophy, and this document
does not claim the math is proven. As mechanism, it maps cleanly
onto numerics .hum already ships — value invariant, base as a
per-layer partial view, lossless translation across boundaries,
dynamic base 2..36 — and the syntax gives the whole a name a
person can write:

- **`base logos`** in the agent header: not one base, the whole.
  Each layer projects numbers in its own base; the compiler emits
  `"base": "logos"` and the runtime's existing dynamic-base
  machinery does the projection. A fixed `base 9` remains available
  when one shadow is what you mean.
- **`logos` as a type**: `amount: logos` is a number that may
  arrive as a plain integer or as a `{base, digits}` shadow in any
  base 2..36, decoded losslessly to the invariant value. Compiles
  to the schema's `number` type plus a `logos_params` policy
  marker, so today's validators still accept the manifest.
- **Shadow literals**: `121@9` is the value whose base-9 projection
  is "121" — the same value as plain `100`, and the compiler proves
  it: both compile to cap max 100 (tested). Digits that don't exist
  in the named base (`9@9`) are a compile error. A person writes
  the shadow their layer thinks in; the manifest holds the value.

Worked example — `examples/logos.hum`:

```hum
agent ledger-keeper base logos
owner approval exact-args single-use

.kun get_balance(account: string) -> logos { read a balance in any base } [cap account<=64]
.san move_value(account: string, amount: logos) -> boolean { move value } [cap amount<=121@9]
```

`move_value` is capped at the value 100, written in base 9 because
that is the layer the author was thinking in. The cap does not
care which shadow a caller sends; 100, `121@9`, and `64@16` are one
value, and the boundary holds against all of them.

## Memorization budget

People shouldn't have to memorize a bunch of things. Counted
honestly, the beginner surface in LEARN.md is **9 words** plus
`guard` from lesson two: `agent`,
`owner approval`, `cap`, `effect`, `in`, and the four registers
`.kun` `.san` `.chan` `.hum` — plus the shapes `name(param: type)
-> type { doc } [clause]`, which read as what they are. Approval
mode names (`exact-args single-use`) are chosen from a list of
three, not memorized. `logos` and shadow literals are lesson two,
not lesson one. Everything else — layers, error codes, envelope
fields — is generated, never typed.

## What this is not

Not a general-purpose language. Writing in .hum means authoring
harnesses — manifests, registrations, caps, approvals — as text a
human writes and a reviewer diffs. Tool *bodies* stay in whatever
language they already live in; .hum wraps them. That is the same
division Python has with its own config, and it is deliberate:
the moment manifest text can execute, manifests stop being data.

## Roadmap (sequenced, honest about what is not built)

1. **Adopt or amend the syntax** (Zach's call, below). Then fold
   `humc` into the repo as `hum compile` / `hum check`, extend
   `schema/manifest.schema.json` for the agent/policy wrapper or
   keep policy as a sidecar file, and add conformance vectors for
   the compile errors. Not built: any of that integration.
2. **Editor support**: a TextMate grammar (VS Code) + tree-sitter
   grammar for highlighting and error squiggles; the GBNF grammar
   updated to the superset so models emit authorable source.
   Not built.
3. **Playground on oginterwebs.com**: paste source, see compiled
   manifest, privilege diff, and a simulated refused call — the
   demo above as a page. Needs the site up and Zach's go; the
   compiler is stdlib Python and ports to a static JS version or a
   small endpoint. Not built.
4. **Package registry question**: manifests are small text; a
   registry is a trust problem before it is a hosting problem
   (who vouches that a published manifest matches the tool bodies?).
   Defer until there are external authors; git repos + the checker
   in CI cover the near term. Not built, deliberately.
5. **Proof value**: for Spiral/Mozilla, this layer turns "the
   boundary is in the declaration" into something a reviewer runs
   in 15 minutes (LEARN.md) and a diff they can read in one line.
   It strengthens the demo; it does not change the honest weak
   points (zero external users, approval fatigue).

## Decisions Zach owns

- Syntax choices: bracket clauses vs trailing keywords; `cap x<=N`
  spelling; approval mode names.
- File extension: `.hum` (proposed) vs register-scoped `.san`/`.kun`
  files (open question since the 2026-12-12 seed).
- Whether the agent/policy wrapper becomes spec (schema change) or
  stays a sidecar.
- Publish path: fold into `og-kun/hum` under the standing mandate
  after his review, or hold as its own packet first.
