# The four registers

Hum has four registers — `.san`, `.kun`, `.chan`, `.hum` — and
none of them is a lesser dialect of another. A register is a
tool's operational posture: how it may act, what approval it
needs, and how it layers against other definitions of the same
name. Every tool carries exactly one, declared in the manifest
or inferred from the verbiage of the original code. Full
treatment: [DIALECTS-san-kun.md](../DIALECTS-san-kun.md).

## .san — humble-stateful

Agendered. "San speaks carefully." The register of consequence:
writes, sends, deletes — anything that changes the world.
Declared, owner-approved, fail-closed: with no approver
configured, a `.san` call is refused. Audit-logged, always.

## .kun — direct/fast

Masculine. "Kun moves quick." Initiating reads, fetches, and
queries — action without mutation. No approval gate, because
nothing changes; the audit layer still records every call.

## .chan — receiving/channel

Feminine. "Chan receives." Relational flows over time:
subscriptions, feeds, relays, event streams — tools whose
result is not one value but a channel held open, yielding as
the world arrives. Channel verbs (`listen`, `watch`, `receive`,
`subscribe`, `stream`, `relay`, `nurture`, `hold`, `await`)
infer `.chan` from a tool's own name.

```hum
.chan subscribe_feed(topic: string) -> object { subscribe to a topic feed }
```

- Streams locally (`astream()`) or over HTTP
  (`POST /hum/stream`, chunked NDJSON `item`/`error`/`end`);
  compiled Go/Rust/TypeScript clients stream with `--stream`.
- Bounded-queue backpressure (default 64), idle timeouts, clean
  disconnect cancellation, and a hard item cap — a fast
  producer blocks, never buffers without limit.
- Same spine as every call: kill switch, strict binding,
  sentinel quarantine, capability checks, audit (`channel_log`
  layer; stream counts in metrics and the ledger).
- Sealed when the request is sealed: item/error/end payloads
  seal back to the origin as `sealed_item`, decrypted
  incrementally by `stream_remote(..., encrypt=True)`.
- Receiving is not mutating: a channel that writes stays
  `.san`, approval before the first item flows. The open
  channel is never a side door around owner approval.

## .hum — combined composition

Harness over harness, recursively — the combined voice the
other three compose into, and the name of the language itself.
Recursive tools infer `.hum`: recursion composes with itself.

## No apex

Layers redefine each other rock-paper-scissors style —
`.kun > .chan > .san > .hum > .kun`. Kun beats chan's open
channel; chan receives and absorbs san's careful state; san's
declared approval restrains hum's composition; hum contains
kun. Context decides which definition is live; history is
never deleted.
