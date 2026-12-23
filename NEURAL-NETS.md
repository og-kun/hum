# Why neural nets benefit from .hum

Agent tool-calling today has known bottlenecks. This document maps
each one to what .hum does about it, with measured numbers
(`benchmarks/token_efficiency.py`, reproducible).

## 1. Tool definitions tax every turn — .hum is ~4.4x cheaper

Every tool definition rides in the context window on **every** turn.
For a realistic 20-tool agent set (files, web, mail, calendar, data):

| dialect | chars | est. tokens | vs .hum |
|---|---:|---:|---:|
| **.hum manifest** | 1,550 | **450** | 1.00x |
| JSON Schema | 3,310 | 1,276 | 2.84x |
| MCP tools (with annotations) | 5,847 | 2,132 | 4.74x |
| Anthropic lossless (`x-hum`, v3.1) | 6,835 | 2,684 | 5.96x |
| OpenAI lossless (`x-hum`, v3.1) | 7,475 | 2,929 | 6.51x |
| MCP lossless (`_meta`, v3.1) | 8,456 | 3,244 | 7.21x |
| Anthropic tools | 4,566 | 1,717 | 3.82x |
| OpenAI functions | 5,206 | 1,962 | 4.36x |

That is **~1,512 fewer estimated tokens per turn** — ~151,200/day at
100 turns/day — not spent re-describing tools, and that much more
context left for the actual task. Token counts are a calibrated
heuristic (`hum.estimate_tokens`), honest for relative comparison;
run the benchmark and substitute your own tokenizer.

Why so compact: one line per tool carries name, typed params, return,
register (effect class), and doc. JSON schemas spend most of their
tokens on structural punctuation (`"type": "object", "properties":`
...) that carries no information the model can use.

## 2. Constrained grammar beats free-form JSON

A manifest line has one shape:

```
.kun fetch_url(url: string, timeout: number) -> string { fetch a page }
```

Small, regular grammars are easier for a model to emit correctly and
easier to constrain with grammar-guided decoding than nested JSON.
The register prefix (`.kun` read/direct, `.san` write/approved,
`.chan` channel, `.hum` composed) tells the model the *effect class*
before it even reads the name — a planning signal JSON schemas do
not carry.

## 3. Errors that teach: structured code + hint

The classic agent failure loop is: bad call -> opaque error -> model
guesses -> bad call. .hum errors carry a stable `code` **and** a
`hint` written for the model:

```json
{"error": "no such tool: fetch_signl", "code": "unknown_tool",
 "hint": "Did you mean 'fetch_signal'? Available tools: fetch_signal."}
{"error": "fetch_signal: missing 'channel'", "code": "missing_arg",
 "hint": "Add required argument 'channel' (string) to the call."}
```

Closest-match suggestions (difflib) cover hallucinated tool and
argument names — the two most common tool-calling mistakes — turning
a wasted turn into a one-step self-correction.

## 4. Capability negotiation before planning

`Machine.negotiate(peer_manifest)` returns shared tools, what's
missing on each side, shared registers, and the negotiated base
*before* the model plans. Planning only with tools that exist
removes a whole class of hallucinated-call turns when agents meet
unfamiliar peers.

## 5. The approval spine models cannot talk their way past

Write tools (`.san`) require owner approval with exact bound
arguments; no approver means refused (fail closed). Manifests are
data, never code; only registered callables run; hostile argument
verbiage is quarantined inside the owner's harness. A prompt
injection that convinces the model still cannot execute an
unregistered or unapproved action. Every call, denial, and
quarantine is audit-logged.

## 6. Cross-language, cross-vendor: define once

v0.3 adapters translate the canonical ToolDef to and from OpenAI
function-calling, Anthropic tool, MCP tool, and plain JSON Schema
formats (`to_openai_tools`, `from_mcp_tool`, ...). Since v3.1 the
round-trip can be lossless: `preserve_hum=True` carries the
register/effect/return semantics provider schemas have no field for
(`x-hum` keyword, MCP `_meta`), property-tested manifest ->
dialect -> manifest. And a .hum machine now serves as an MCP
server itself (`hum_mcp`, `hum mcp`): any MCP host can list and
call its registered tools, through the same approval spine — a
write the owner did not approve does not run, whoever asks.
Tools emerge from
Python, JavaScript, and shell definitions after the fact. One
definition serves every model; any model's tool list can be wrapped
in .hum's validation/approval/audit spine.

## 7. Throughput bottlenecks fixed in v0.3

Measured on loopback, before -> after:

- **Remote calls:** fresh TCP connection per envelope (90.8 ms per
  50 calls) -> keep-alive `RemoteClient` with pooled `call_remote`
  (40.8 ms per 50). Over a real network / TLS the gap widens.
- **Sequential tool latency:** `acall_many` runs async tools
  concurrently — 10 x 50 ms tools finish in ~51 ms, not ~500 ms.
  `call_many` batches sync calls with per-call results; one failure
  never kills the batch (partial success is preserved for the model).
- **Repeated identical reads:** opt-in TTL cache for read tools
  (`Hum(cache_ttl=60)`) — 100 identical calls run the tool once.
  Writes are never cached.
- **Unbounded audit history:** in-memory history is now a bounded
  ring (default 10,000 entries); the optional ledger file keeps the
  permanent record.
- **Manifest parsing** was profiled and is not a bottleneck:
  ~187 us for 20 tools. No change needed; measured, not guessed.

## 8. Constrained decoding: the grammar makes bad calls unrepresentable (v0.4)

Hints help a model *recover* from a bad call; a grammar stops it
emitting one. `grammar/hum.gbnf` is a GBNF grammar for llama.cpp
(`llama-cli --grammar-file grammar/hum.gbnf`) covering manifest
lines and envelope JSON calls. Better, `hum_grammar.generate_gbnf(tools)`
builds a grammar from your actual tool set: the `tool` field can
only be a real tool name, required arguments must be present, and
each argument value must match its declared JSON type. Hallucinated
tools, missing arguments, and wrong-typed values become
*unrepresentable* at decode time instead of errors to recover from —
at zero extra context cost, since the constraint lives in the
sampler, not the prompt.

Honest limit: a grammar guarantees shape, not semantics. It cannot
know the *right* URL or whether a write should happen — that is
what validation, the approval spine, and audit are for, server-side,
unchanged. See `docs/GBNF.md`.

## 9. Streaming channels and typed clients (v0.4)

`.chan` tools stream items over chunked NDJSON with backpressure,
so a model consuming a feed, a log, or partial results does not
wait for a whole response to start reasoning — and a slow consumer
slows the producer instead of buffering unboundedly. The TypeScript
SDK (`sdk/typescript/hum.ts` + generated typed clients from
`hum_codegen`) gives JS/TS agents the same envelope, error codes,
and streaming shape with compile-time argument checking.

## What .hum does not claim

It does not make a model smarter, replace a tokenizer-accurate cost
model, or sandbox untrusted code you chose to register. It makes the
interface between a neural net and its tools smaller, more regular,
self-correcting, negotiated, and governed — which is where agent
systems actually lose tokens, turns, and trust today.
