# Hum registers — .san, .kun, .chan, .hum

> Filename kept from the original 2026-12-12 seed sketch
> (`DIALECTS-san-kun.md`) so existing links don't break; the
> subject is all four registers. For the short version see
> [docs/REGISTERS.md](docs/REGISTERS.md).

Hum has four registers. A register is not decoration: it is the
operational posture of a tool — how it may act, what approval it
needs, and how it layers against other definitions of the same
name. Every tool definition carries exactly one register
(`REGISTERS = (".san", ".kun", ".chan", ".hum")` in `hum.py`),
declared in the manifest or inferred from the verbiage of the
original code (`infer_register`).

| Register | Posture | Effect it carries | Approval |
|---|---|---|---|
| `.san` | agendered, humble-stateful | `write` | owner approval, fail-closed |
| `.kun` | masculine, direct/fast | `read` | none (audited) |
| `.chan` | feminine, receiving/channel | `channel` | none for receiving; a write channel stays `.san` |
| `.hum` | combined composition | recursive/composed | by effect: a composed write is `.san`-gated |

Same core verbs and semantics in every register; the register is
strictness and relationship, not a different language. A `.kun`
read can be promoted to `.san` by declaring it a write and
expanding approvals; a `.chan` channel that mutates state is
never promoted *into* `.chan` — it stays `.san` (below).

## .san — humble-stateful

"San speaks carefully." State-bearing, least privilege, every
action declared and approved. `.san` is the register of
consequence: writes, sends, deletes, payments — anything that
changes the world. Inference: write verbs (`write`, `save`,
`create`, `delete`, `send`, `publish`, `deploy`, `execute`, …)
map to effect `write` and register `.san`. A `.san` tool carries
the `approval` and `least_privilege` harness layers; with no
approver configured, the call is refused — writes fail closed by
default. Every `.san` call is audit-logged like every other call.

## .kun — direct/fast

"Kun moves quick." Initiating, imperative, terse: reads,
fetches, queries — action without mutation. Inference: read
verbs (`get`, `fetch`, `read`, `list`, `search`, `inspect`, …),
and anything not otherwise classified, map to effect `read` and
register `.kun`. No approval gate, because nothing changes; the
audit layer still records every call.

## .chan — receiving/channel

"Chan receives." The feminine register: relational, open,
listening — tools whose result is not one value but a flow over
time. Subscriptions, feeds, event streams, relays, anything
that holds a channel open and yields as the world arrives.

Inference: channel verbs (`listen`, `watch`, `receive`,
`subscribe`, `stream`, `relay`, `nurture`, `hold`, `await`,
`on`) map to effect `channel` and register `.chan` — the
leading verb of the name weighs most, so `subscribe_feed` and
`listen_ticks` are `.chan` by their own verbiage. In a manifest
it is declared the same way as every register:

```hum
.chan subscribe_feed(topic: string) -> object { subscribe to a topic feed }
.chan nurture(seed) -> grow
```

What `.chan` means in the running machine:

- **Streaming transport.** A `.chan` tool is registered with
  `register_channel` (async-generator or sync-generator) and
  consumed with `astream()` locally, or over HTTP via
  `POST /hum/stream`, which returns chunked NDJSON
  `item` / `error` / `end` reply envelopes. Compiled Go, Rust,
  and TypeScript clients stream `.chan` tools the same way
  (`--stream`).
- **Backpressure, not buffering.** A bounded queue (default 64)
  sits between producer and consumer; a fast producer blocks
  when the consumer falls behind instead of buffering without
  limit. An idle timeout raises `HumTimeoutError`; breaking out
  of the loop or disconnecting cancels the producer and closes
  the generator cleanly. A hard item cap cancels runaway
  channels (`stream_too_large`).
- **Same spine.** Kill switch, strict argument binding,
  sentinel quarantine, capability checks, and audit apply to a
  stream exactly as to a call. `.chan` tools carry the
  `channel_log` harness layer; stream open/item counts and
  duration land in metrics and the audit ledger.
- **Sealed flow.** When a stream request envelope is sealed,
  `.chan` item/error/end payloads seal back to the origin as
  `sealed_item` replies; `stream_remote(..., encrypt=True)`
  decrypts incrementally over real HTTP, so a relay sees
  ciphertext per item, not plaintext. Padding buckets apply to
  streams as to envelopes.
- **Receiving is not mutating.** A channel that writes is not
  `.chan`: `register_channel` keeps a write tool in `.san`, and
  the approval spine applies before the first item flows. The
  open channel never becomes a side door around owner approval.
- **In the register VM**, `.chan` is the channel queue: events
  arrive, queue (bounded), and are consumed by traps into
  registered tools.

## .hum — combined composition

The composition of the above: harness over harness, recursively.
Inference: recursive code (a tool whose rhythm is recursive)
maps to `.hum` — recursion composes with itself. `.hum` is also
the default register of a bare `ToolDef` before inference, and
the name of the language itself: the combined voice the other
three compose into.

## How the registers layer: no apex

Definitions are not fixed; layers stack recursively and redefine
each other, rock-paper-scissors style:

```
.kun > .chan > .san > .hum > .kun
```

Kun moves quick and beats chan's open channel; chan receives
and absorbs san's careful state; san's declared approval
restrains hum's composition; hum contains kun. A cycle, no
apex — context decides which definition of a name is live
(`dominance()` + layer depth in `LayeredDefinitions`), and
adding a layer can flip the winner without deleting anything:
history stays auditable. No register is the "real" one and
none is a lesser dialect of another; each beats one, yields to
another, and is necessary.

## Open questions (from the 2026-12-12 seed, still open)

- File extensions literally `.san` / `.kun` / `.chan` / `.hum`
  for register-scoped source files?
- Per-register verb lists beyond the inference sets?
- Approval defaults per dialect beyond the `.san` write gate?
