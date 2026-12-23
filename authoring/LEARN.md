# Write your first .hum in 15 minutes

DRAFT for Zach's rewording. © 2026 Zachary Scott Nelson
(O.G. Interwebs) / ANTE. MIT License.

.hum (pronounced "hume") is how you write down what an AI agent is
allowed to do — before it does anything. You write a short file.
The file is the boundary. If a tool isn't in the file, the agent
can't call it. If a tool can change something, the file says the
owner approves first, every time, for that exact call.

You need to learn 9 words. That's the whole budget for this lesson.

## Minute 0–3: a read-only agent

Make a file called `notes.hum`:

```hum
agent field-notes base 9

.kun list_notes(limit: integer = 50) -> array { list note titles }
.kun get_note(id: string) -> object { read one note }
```

Line by line:

- `agent field-notes base 9` — whose harness this is, and the base
  its numbers are written in. Base 9 is .hum's home base; any base
  2–36 works.
- `.kun` means *read*: fast, direct, changes nothing. Every `.kun`
  call is still written to an audit log.
- `list_notes(limit: integer = 50)` — the tool's name and its
  inputs. `= 50` is a default; the caller may leave it out.
- `-> array` — what comes back.
- `{ list note titles }` — a plain-words description. Write it like
  you'd say it.

Compile it:

```sh
python3 humc.py compile notes.hum
```

You get the full manifest JSON — every tool, type, and harness
layer spelled out. You wrote 4 lines; the machine holds the rest.
That trade is the point of the language.

## Minute 3–7: add a limit (a cap)

Reads can still be abused by volume. Cap them:

```hum
.kun list_notes(limit: integer = 50) -> array { list note titles } [cap limit<=100]
```

`[cap limit<=100]` — the word is `cap`, the shape is `name<=max`.
For text, the max is a length: `[cap id<=64]`. A cap naming a
parameter that doesn't exist is a compile error, not a shrug.

## Minute 7–11: one write, gated

Now let the agent write — exactly one way, with your approval:

```hum
agent field-notes base 9
owner approval exact-args single-use

.kun list_notes(limit: integer = 50) -> array { list note titles } [cap limit<=100]
.san write_note(title: string, body: string) -> boolean { write a note } [cap body<=65536]
```

- `.san` means *write*: careful, state-changing. Sends, deletes,
  publishes, payments — anything that changes the world is `.san`.
- `owner approval exact-args single-use` — the rule for every
  `.san` tool in the file: the owner approves the exact arguments,
  once, and that approval can't be reused for a different call.
  There is no "approve everything forever" setting. It doesn't
  exist in the language.

Try removing the `owner approval` line and compiling. It refuses:

```
compile error: line 4: .san tool write_note has no approval binding; ...
```

That's fail-closed: a write with no approval rule doesn't compile,
so it can't quietly ship.

Try lying to it: change `.san write_note` to `.kun write_note`.
Also refused — the name says write, the register says read, and
the compiler makes you pick the true one. The declaration is the
boundary, so the declaration has to agree with itself.

## Minute 11–15: see what a change adds

Save the read-only version as `notes-v1.hum` and the write version
as `notes-v2.hum`, then:

```sh
python3 humc.py check notes-v1.hum notes-v2.hum
```

```
+1 write tool — PRIVILEGE ESCALATION (owner review)
  + .san write_note (write, approval exact-args single-use)
```

One line tells a reviewer exactly what new power the change grants.
And simulate a call nobody approved:

```sh
python3 humc.py call notes-v2.hum write_note --args '{"title":"t","body":"b"}' --audit ephemeral --state '{}' --state-version 1
```

```
REFUSED [approval_required] write_note is a .san write; owner approval (exact-args single-use) required — not run
audit: {"detail": {"approval": "exact-args single-use", "args_sha256": "...", "code": "approval_required", "ran": false}, "event": "refused", ...}
```

The audit log records what did *not* run, with the arguments hashed
— never stored. That's the whole demo: the diff shows what changed,
the log shows what didn't happen.

## The other two registers (30 seconds)

- `.chan` — a channel: subscriptions, feeds, streams. Receiving is
  not mutating; a channel that writes is `.san`, always.
  `.chan subscribe_notes(topic: string) -> object { stream new notes }`
- `.hum` — composition: a tool made of other tools. Declare what it
  does to the world: `[effect read]` or `[effect write]`. A composed
  write is gated like any write.

## Lesson two: guards — "unless otherwise notified"

Sometimes a tool should only run when a condition holds:

```hum
.san move_value(account: string, amount: integer) -> boolean { move value } [guard amount<=state.balance]
```

Read it as: *refused, unless amount is at most the balance.*
`state.balance` is authoritative state the harness resolves —
the caller never supplies a balance, so nobody can lie about
one. The
guard is checked before you're ever asked to approve — a call
that fails its guard never reaches you, and the refusal is
written to the audit log. Other shapes: `[guard unlocked]` (a
true/false input), `[guard mode==live]`, `[guard region in
home|away]`. Several guards on one tool must all hold.

A guard can only make a tool *stricter*. It never replaces
approval, never turns a read into a write, and removing or
weakening one shows up in `humc.py check` as a privilege
escalation. If the
condition can't be proven — missing value, wrong type — the
call is refused. Fail-closed, like everything else here.

## Lesson two: errors, declared

Tools fail. In .hum the failure is part of the declaration:

```hum
.chan log_skip(reason: string) -> object { stream skipped work }
.kun get_note(id: string) -> object | err(not_found|locked) { read one note } [on_err log_skip]
```

Read it as: *an object comes back, or a structured error —
`not_found` or `locked` — and the error is routed to `log_skip`.*
Bare `| err` means any structured error. Rules, fail-closed:
`on_err` may only name a registered `.chan` channel tool (an
error must never trigger a write nobody approved), an error code
you didn't declare is refused, and declaring errors never
replaces approval — a `.san` write still needs the owner first.

One more honesty rule: some verbs don't say what they do.
`sync_state` and `refresh_cache` could read or write, so the
compiler won't guess — declare it: `[effect read]` or
`[effect write]`. The full verb table is in `VERBS.md`
(`python3 humc.py verbs`), and mismatch errors quote it.

## Lesson two, when you're ready: Logos

Every number in .hum is a shadow of a whole. The value is the
thing; the base is just the view. `100`, `121@9` (base 9), and
`64@16` (hex) are one value wearing three shadows, and .hum
translates between them without loss. Write `base logos` in the
header to say "no single base — each layer uses its own," and type
a parameter `amount: logos` to accept a number in any base. The
cap still holds against every shadow. See `examples/logos.hum`.

## What you now know

9 words: `agent`, `owner approval`, `cap`, `effect`, `in`, `.kun`,
`.san`, `.chan`, `.hum`. Everything else is generated. Manifests
are data, never code — your file declares the boundary, and the
harness enforces it: registered tools only, owner-approved writes,
audited, fail-closed.
