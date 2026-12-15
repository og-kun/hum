# Federation: many machines, one verbiage

Federation is how `.hum` machines find each other, learn what tools
exist where, and route a call to the machine that owns the tool —
without any machine surrendering its substrate. A definition can
travel; execution cannot. The owning machine always runs its own
registered callable under its own harness: strict argument
validation, sentinel, approval for writes, audit. Routing changes
*where a call is delivered*, never *who decides whether it runs*.

This document describes the v0.5 federation layer
(`register_peer` / `directory` / `route_call`, gossip with drift,
envelope hop limits, state persistence, metrics, `hum doctor`) on top
of the v0.4 core (`Machine`, `handshake`, `call_peer`,
`serve_machine`, `call_remote`). The examples probe for the v0.5
surface with `getattr`, so they run on either version:

- `examples/two_machines.py` — gossip, handshake, direct call, HTTP
  transport, directory, routed call, hop budget.
- `examples/agent_tool_loop.py` — a model-shaped loop over a manifest,
  with structured errors feeding the next turn.
- `examples/approval_flow.py` — approver policy, signed envelopes,
  tamper rejection, audit chain.

## The pieces

| Piece | What it is |
|---|---|
| Machine | A named owner of registered tools, with a base, an identity, an approver policy, and (optionally) a signing secret. |
| Manifest | The declarative `.hum` description of a machine's tools. Data, never code. |
| Envelope | One call (or reply) as JSON: version, sender, tool, args, register, base, cell, identity, `hops`/`max_hops`/`path`, timestamp, nonce, optional HMAC `sig`. |
| Directory | A machine's local records of peers it knows about. Plain data; no live objects. |
| Known definitions | Tool definitions learned by gossip. Enough to plan and route; **not** runnable locally. |
| WhiteEncyclopedia | Append-only, hash-chained decision/knowledge ledger, optionally persisted as JSONL. |

There is no central registry, no broadcast discovery, and no
consensus. Each machine's directory is its own local view, built from
peers its owner (or its code) explicitly registered, plus definitions
gossiped transitively through those peers. Two machines can
legitimately hold different views of the federation.

## Directory: who is out there

```python
from hum import Machine

machine_b = Machine("machine-b")
machine_b.register_peer(machine_a)                 # a live Machine
machine_b.register_peer("http://127.0.0.1:8909")   # or a base URL
machine_b.register_peer(record_dict)               # or a handshake dict
machine_b.handshake(machine_a)                     # mutual registration

for entry in machine_b.directory():
    print(entry["machine"], entry["tools"], entry["drift"])
```

A directory record carries the peer's name, base, tool and channel
names, identity, envelope/package versions, its full manifest, the
manifest's hash, its `max_hops`, a `drift` flag, and when the record
was last refreshed. Registering by URL fetches `GET /hum/handshake`
from that peer; registering a `Machine` also lets the peer record
you. `refresh_peer(name)` re-handshakes a known peer explicitly —
stale records are how routing goes wrong, so refresh is cheap and
deliberate rather than background magic. `find_tool(tool)` lists the
peer names whose records advertise a tool, including tools reachable
transitively through them (`reachable_tools`).

A record is a *claim*, not a proof. The manifest hash is verified
against the manifest that arrived with it, which catches corruption
and mismatched claims, but it does not establish that the sender is
who the record says it is. That is what signing and deployment
choices are for (below).

## Gossip and drift

```python
learned = machine_b.gossip_definitions(machine_a)  # new manifest lines
learned = machine_b.gossip_definitions()           # all live peers
```

Gossip adopts a peer's tool definitions as data into
`known_definitions`, refreshes both sides' directory records, and
returns the manifest lines that were newly learned. Definitions a
peer itself learned from *its* peers propagate transitively, marked
reachable via that peer. This is how a machine can plan a call to a
tool two relays away without ever having met its owner.

**Drift** is the change signal. Every directory record stores the
hash of the peer's manifest as last seen. When a peer is
re-registered or refreshed and the hash differs, the new record's
`drift` flag is `True`. Drift is not an accusation — a peer that
upgraded, added a tool, or changed a parameter *should* drift — but
it is the moment to re-check assumptions: argument shapes, effects,
and approval expectations may have changed with the definitions. If
a record's claimed hash does not match the manifest it arrived with,
registration is refused with code `manifest_drift` and nothing is
adopted.

Two limits to keep straight:

- Known definitions are **not callables**. Gossip can never make a
  peer's code run on your machine, and a gossiped definition does not
  make the tool callable locally. It makes it *routable*.
- Gossip is pull-based and explicit. Nothing propagates until
  someone calls `gossip_definitions`, `register_peer`, `handshake`,
  or `refresh_peer`. A peer that changes silently stays stale in your
  directory until then (`route_call` refreshes once, below).

## Routing: call the tool, not the machine

```python
reply = machine_b.route_call("fetch_signal",
                             {"channel": "ante", "limit": 2})
```

`route_call(tool, args, register=".kun", max_hops=None)` resolves in
this order:

1. **Local first.** If the tool is registered here, it runs here,
   under this machine's harness, and the reply envelope says so.
2. **First advertising peer.** Otherwise the directory is searched
   (`find_tool`); the first candidate (sorted by peer name, so the
   choice is deterministic) receives the envelope. If that peer does
   not own the tool either, its `receive` relays onward to a peer
   *it* knows — this is the federation hop.
3. **Refresh once, then refuse.** If no peer advertises the tool,
   known peers are refreshed once in case definitions drifted in,
   and only then does the call fail with `unknown_tool` and a hint
   listing what is available.

Direct calls still exist and are still the right tool when you know
the owner: `call_peer(other, tool, args)` in-process,
`call_remote(machine, url, tool, args)` over HTTP. Routing is for
when the caller knows the *tool* and the federation knows the rest.

What routing is not: there is no load balancing, health-based
failover, or retry across candidates. The first advertising peer is
chosen; if it is unreachable the reply says `remote_unreachable`.
There is no exactly-once guarantee — if a caller retries a write
after a timeout, the write may run twice, and the owner's approver
will be asked each time. Plan idempotency into write tools that
matter.

## Hop limits and loop prevention

Every envelope carries `hops` (relays so far), `max_hops` (the
budget; machine default 8, valid range 0–64), and `path` (the names
of machines the envelope has passed through, starting with the
originator). Each relay increments `hops` and appends its name.

Three independent guards stop a call from circulating forever:

- **Validation:** an envelope with `hops > max_hops` is rejected
  with code `hop_limit`; `hops`/`max_hops` outside 0–64 or of the
  wrong type are `bad_hops`.
- **Path uniqueness:** a `path` that names any machine twice is
  rejected with `loop_detected`, and a relay never forwards to a
  peer already in the path.
- **Relay refusal:** a machine that does not own the tool forwards
  only while `hops < max_hops`; at the budget it answers
  `unknown_tool` instead of relaying further.

So `route_call(..., max_hops=0)` means "local or nothing": any
forwarding would exceed the budget and is refused before it starts.
Keep budgets small — the right number is your federation's diameter
plus a little, not 64. Note that `max_hops` travels in the envelope:
without signing, a sender can claim any budget up to the validation
ceiling of 64. The path guard is what makes loops terminate
regardless; the hop budget bounds how *long* a chain can get.

## Signing and the approval spine

Two separate questions, two separate mechanisms. Do not conflate
them:

**"Did this envelope arrive intact, from a holder of our secret?"**
— HMAC-SHA256. Machines constructed with `secret=...` sign every
envelope they emit, over the canonical JSON of every field except
`sig` itself. A receiver with a secret, or with
`require_signature=True`, refuses unsigned or badly signed envelopes
with `signature_error` before any tool runs; comparison is
constant-time. A relay strips the incoming signature and re-signs
with its own secret, so each hop is authenticated to the next — but
that also means origin authentication does **not** survive relaying
end-to-end: the owner sees the last relay as `from`, with earlier
names only as claims in `path`.

**"May this write happen?"** — the owning machine's approver. A
tool whose effect is `write` carries the `approval` layer; the
owner's `approver(tool, args) -> bool` callback sees the exact bound
arguments and must affirm each call. No approver means writes fail
closed with `approval_required`. The caller's approver, the relay's
approver, and any approval claimed inside the envelope count for
nothing. Routing, gossip, and signing never bypass this: a perfectly
signed, correctly routed write is still refused if the owner's
policy says no, and the denial is audit-logged on the owner.

Honest limits of the signing layer:

- It is a **shared symmetric secret**, not per-machine identity.
  Anyone holding the secret can sign as any `from` name. There are
  no key pairs, certificates, revocation, or per-peer credentials.
- It provides **no confidentiality**. The reference transport is
  plain HTTP (`serve_machine`); envelopes, arguments, and results
  are readable on the wire. For anything beyond loopback, put the
  transport behind TLS termination or a private network you trust.
- `ts` and `nonce` are carried on every envelope but are **not**
  currently enforced as a replay window: a captured signed envelope
  can be replayed and will verify. Treat the secret and the network
  path accordingly, and make replay-sensitive writes idempotent or
  approval-gated (they already are, if they are writes).
- The sentinel (hostile-verbiage quarantine) and strict argument
  validation run on the owner regardless of signing. They are
  tripwires, not proofs.

Deployment baseline: bind loopback unless you mean otherwise; if a
machine is reachable by anyone you do not fully trust, give it a
secret (from the environment or a secret store, never committed),
set `require_signature=True`, write a narrow approver, and keep
`max_hops` small. See `SECURITY.md` for the full threat model.

## Persistence

Federation state survives restarts as data, in three layers:

**WhiteEncyclopedia JSONL.** `WhiteEncyclopedia(path=...)` appends
each entry as one JSON line, hash-chained to its predecessor
(`prev` + author/layer/title/body/timestamp). Opening an existing
file verifies the whole chain; a tampered, reordered, or corrupt
line fails closed with `encyclopedia_tampered`. `audit()` re-checks
the chain in memory. Corrections are new entries, never edits. The
chain detects edits relative to a trusted copy or head hash; it is
not a signature — the `author` field is a claim, and someone with
write access to the file can recompute an entirely new chain. Anchor
the head hash somewhere they cannot rewrite if that matters.

**Machine state directory.** `Machine(name, state_dir=...)` keeps a
hash-chained `ledger.jsonl` (every registration, call, denial,
quarantine) and `encyclopedia.jsonl` in that folder, verifying both
on open. `machine.save_state(directory)` additionally writes
`state.json` (name, base, `max_hops`, identity and its observations,
manifest + hash, directory records, a metrics snapshot) and a plain
`manifest.hum`. `Machine.load_state(directory, approver=...,
secret=...)` rebuilds the machine from that folder: identity,
directory records (stale ones are skipped, never blocking startup),
and manifest definitions restored as *known* definitions.

**What load does not restore — by design:**

- **Callables.** Code is never serialized. After `load_state`, the
  owner re-registers its live tools and channels; until then the
  machine knows definitions it cannot execute, exactly like a
  gossiped peer. This is the manifests-are-data rule applied to
  persistence.
- **Approver and secret.** Policy and credentials are supplied fresh
  by the owner at load; they are never written to state files.
- **Live peers and counters.** Directory records and URLs return,
  live `Machine` objects do not; metrics counters restart from zero
  (the saved snapshot in `state.json` is a record, not a resume).

State files contain manifests, peer records, and audit history.
Protect the directory like you would a log archive; it does not
contain the signing secret.

## Observability

`Hum.metrics()` and `Machine.metrics()` return a snapshot dict:
call and error counts, errors by code, approval denials,
quarantines, stream counts, a latency histogram, cache stats — and,
on a machine, peer count, known-definition count, routed-call count,
and encyclopedia size. Counters are in-memory and per-process.

`hum doctor` is the CLI health check for a checkout/install: run it
when a machine will not start, a peer will not handshake, or after
upgrading, before debugging envelopes by hand.

## Failure codes worth branching on

| Code | Meaning | Caller move |
|---|---|---|
| `unknown_tool` | Nobody reachable advertises it (hint lists what exists). | Fix the name or register/gossip the owner. |
| `approval_required` | Owner's policy refused, or no approver. | Do not retry; get a human decision. |
| `signature_error` | Unsigned or tampered envelope. | Check secret configuration on both ends. |
| `hop_limit` / `loop_detected` | Routing budget spent or path revisits a machine. | Call the owner directly; shrink the chain. |
| `manifest_drift` | Claimed manifest hash ≠ manifest received. | Re-handshake; inspect what changed. |
| `remote_unreachable` | Peer record exists, peer does not answer. | Refresh the peer; check the URL/process. |
| `encyclopedia_tampered` / `ledger_tampered` | Hash chain broken on load. | Restore from a trusted copy; investigate. |
| `state_corrupt` / `state_unreadable` | `state.json` missing or malformed. | Re-save from a live machine or start fresh. |

Errors are data all the way down: a refused call returns
`{error, code, hint}` in the reply envelope rather than raising
across the wire, so an agent loop can repair, reroute, or report —
see `examples/agent_tool_loop.py`.

## What federation is not

- Not discovery: no broadcast, mDNS, or NAT traversal. Peers are
  registered explicitly, by object, record, or URL.
- Not consensus: directories are local views; drift is detected,
  never voted on.
- Not a sandbox: registering a callable is trusting that code. Hum
  governs *calls*, not what registered code does once running.
- Not identity: names are claims, HMAC proves secret-holding, and
  approval is the owner's local policy. Anything stronger belongs
  to the deployment around Hum, stated plainly rather than implied.
