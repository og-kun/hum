# .hum v2.5 — OTLP observability exporter + transcript-bound session keys

Status: package 2.5.0. Spec frozen at 1.8; no existing wire
format changes. This document specifies the two additive
mechanisms v2.5 adds: an OpenTelemetry-shaped exporter for the
v2.0 observability shapes (checklist §12 residual), and
session-v2 key derivation bound to the algorithm-negotiation
transcript (SPEC-v1.5 §4, checklist §4 residual).

## 1. OTLP/JSON exporter (`hum_observability.py`)

### 1.1 Mapping (deterministic)

Three pure mapping functions turn existing shapes into
OpenTelemetry Protocol JSON payloads. Same input, byte-identical
output: attributes sorted by key, int64 timestamps as strings
(the OTLP/JSON mapping), resource attributes `service.name`,
`service.version` (when given), `telemetry.sdk.name=hum`,
`telemetry.sdk.language=python`, scope `hum` /
`hum-otlp-exporter/1`.

- `audit_to_otlp(entry)` → `resourceLogs`. One `hum-audit/1`
  entry (implicit-v0 ledger entries are wrapped by
  `export_audit_entry` first; the stored entry is not mutated and
  the ledger hash chain does not change) becomes one log record:
  `timeUnixNano`/`observedTimeUnixNano` from `t`, severity from
  `kind` (`error` ERROR/17, `quarantine`/`approval_denied`/
  denied `capability_decision` WARN/13, else INFO/9), body =
  kind, attributes `hum.audit.kind`, `hum.audit.name`,
  `hum.audit.schema`, `hum.audit.detail` (canonical-JSON string,
  truncated at 16,384 chars with `hum.audit.detail_truncated`
  and `hum.audit.detail_chars` recorded — never silently),
  `hum.audit.prev`/`hum.audit.hash` when the chain fields are
  present, and `traceId`/`spanId` when the entry carries trace
  context.
- `metrics_to_otlp(metrics, t=...)` → `resourceMetrics`. A
  `Hum.metrics()` / `Machine.metrics()` snapshot becomes
  cumulative monotonic sums (`hum.calls`, `hum.errors`,
  `hum.quarantines`, `hum.approval_denied`,
  `hum.capability_denied`, `hum.streams`, `hum.stream_items`),
  gauges (`hum.tools`, `hum.channels`, `hum.history`,
  `hum.peers`), per-code `hum.errors_by_code` datapoints
  (attribute `hum.error.code`, sorted), and `hum.call_latency`
  as a histogram over the harness latency buckets. Unknown
  fields are ignored; known fields with invalid values are
  refused fail-closed.
- `span_to_otlp(trace, name, start_t=..., end_t=...,
  attributes=..., status=...)` → `resourceSpans`. Internal span
  (kind 1) with the v2.0 trace context ids, optional parent,
  bounded attributes, status unset/ok/error. Trace ids remain
  correlation only; exporting one grants nothing.

Attribute values are typed OTLP values (string/int/bool/double);
anything else is canonical-JSON stringified. Strings are kept
verbatim in the object and escaped by the JSON encoder, so
embedded newlines, carriage returns, ANSI escapes, and NULs in
hostile names/details can never forge a second record in the
file form or a header on the wire (log-injection-safe, tested).

### 1.2 Bounded queue, drop accounting, failure isolation

`OtlpFileExporter` and `OtlpHttpExporter` share a bounded queue
(`max_queue` items, default 1,024; `max_queue_bytes`, default
8 MiB). `offer_audit` / `offer_metrics` / `offer_span` map,
encode, and enqueue **without blocking and without raising**:
a full queue or an unmappable record increments the per-signal
drop counters and returns `False`. `flush()` exports and
returns the count; on failure the items are retained (the queue
bound then makes later offers drop-and-count), `export_errors`
increments, and `flush` still does not raise. `health()`
(`hum-otlp-exporter/1`) reports queued/capacity/bytes, offered,
exported, dropped total and per signal, export errors, and
last error type — loss is counted and surfaced, never silent.
`health_probe(..., exporter=...)` folds that in: any drop or
export error makes the probe `degraded` with
`checks.exporter_ok=false` and the counts in the metrics
summary.

Wiring: `Hum(observability_exporter=...)` (and `Machine(...,
observability_exporter=...)`) offers every audit entry
best-effort after the ledger write. Exporter failure — including
a foreign exporter raising — never breaks or blocks a tool
call; the hash-chained ledger remains the fail-closed record,
export is observability. Default `None` = no export, prior
behaviour exactly. Measured overhead on the build machine
(`benchmarks/observability_overhead.py`, median of 5×3,000):
tool call 9.16 µs/op without exporter → 52.57 µs/op with the
offer attached (+43.41 µs/op, mapping + encoding at offer time
so payloads are bounded and drops are counted immediately);
audit mapping alone ≈20.8 µs/op. Flush is operator-paced and
never on the tool path.

### 1.3 File exporter (default; no network)

`OtlpFileExporter(path)` appends one OTLP/JSON payload per
physical line (JSONL, ASCII-escaped), file created `0600`,
parent directories created like the audit ledger's, optional
`fsync`. This is the default shape: no network unless the owner
explicitly configures the HTTP exporter.

### 1.4 HTTP exporter (explicit owner endpoint, SSRF-guarded)

`OtlpHttpExporter(endpoint, ...)` POSTs grouped-by-signal
OTLP/JSON to `<endpoint>/v1/logs|metrics|traces` (a base
already ending in `/v1` is respected). Construction is
fail-closed with the same SSRF rules as `web.fetch`:
http/https only, no embedded credentials, no query/fragment,
bounded length/path, and every resolved address public —
unless the owner explicitly passes `allow_private=True`, e.g.
for a collector they run on localhost. The endpoint is
re-validated before every flush (DNS may have changed),
redirects are refused, timeout is bounded (≤30 s), the response
read is bounded, and only 2xx counts as exported. Optional
owner headers are injection-checked (no CR/LF/NUL) and never
surfaced in health. Residual: as with `web.fetch`, a hostile
resolver could rebind between validation and connect (TOCTOU);
pinning the collector address or `allow_private` on a trusted
network is the operator's call.

### 1.5 Health/readiness stays authenticated-by-design

`health_probe` remains a shape, not an endpoint: the reference
HTTP transport deliberately grows no unauthenticated route.
An operator serves the probe behind their own auth; the
exporter changes nothing about that posture.

## 2. Transcript-bound session keys (session-v2)

### 2.1 Derivation

When peers have negotiated algorithms (SPEC-v1.5), the
negotiation transcript binds the session keys. The caller
passes the binding to the endpoint —
`SessionEndpoint(..., negotiation=result)` where `result` is a
`NegotiationResult`, its `transcript_hash` hex, or
`hum_algorithms.negotiation_context(result)` bytes (malformed
bindings are refused fail-closed, never degraded to
unnegotiated) — and derivation becomes session-v2:

```
salt_v1 = SHA256("hum-session-v1\0" || session_id || epoch
                 || initiator_public || responder_public)
salt    = SHA256(salt_v1 || negotiation_context)
negotiation_context = "hum-alg-negotiation-v1\0" || transcript_hash
```

Directional HKDF info strings, the encrypt-then-MAC
construction, sequence/replay rules, padding, and rekey are
unchanged; the same transcript binding persists across epochs.
No primitive is invented: SHA-256 + HKDF-SHA256 composition
only. `Machine.establish_session(peer,
negotiate_algorithms=True)` runs negotiation over both
machines' offers and binds both sides;
`establish_session(peer, negotiation=...)`,
`start_session_hello(..., negotiation=...)`, and
`accept_session_hello(..., negotiation=...)` carry an
externally computed binding. The `POST /hum/alg-hello`
negotiation reply shape is unchanged; its `transcript_hash`
is what a client feeds into session establishment.

### 2.2 Hello/reply carriage and downgrade refusal

A transcript-bound hello/reply advertises capabilities
`["session-v1", "session-v2", "padding"]` and carries
`transcript_hash`; both fields are inside the identity
signature when the hello is signed, so tampering breaks the
signature before derivation. `negotiate_session` returns
`session-v2` only when both sides advertise it.

Downgrade refusal is enforced in both directions at
establishment, before any key derivation:

- A negotiated endpoint requires the peer hello/reply to
  advertise `session-v2` and carry exactly its transcript
  hash. A stripped binding refuses with `downgrade_stripped`;
  a different hash (MITM transcript swap) refuses with
  `transcript_mismatch`.
- An unnegotiated endpoint refuses a transcript-bound peer
  (`transcript_mismatch`) rather than deriving unbound keys
  against a peer deriving bound ones.
- `Machine.establish_session` with a negotiation against a
  peer advertising only `session-v1` (or no sessions) refuses
  with `downgrade_stripped` instead of falling back.

Even a hypothetical validation bypass would derive different
keys on the two sides and fail the first MAC
(`decrypt_failed`); the tests prove derivation inequality
directly (bound ≠ unnegotiated ≠ different-transcript, same
transcript reproduces).

### 2.3 Backward compatibility, explicitly labelled

Unnegotiated sessions are byte-for-byte the v1 derivation and
hello shape. The distinction is never ambiguous:
`endpoint.key_derivation` is `session-v2-transcript-bound` or
`session-v1-unnegotiated`, `endpoint.transcript_bound` /
`endpoint.transcript_hash` expose the state, and
`Machine.capabilities` now advertises `session-v2` (capability
to bind when negotiated; the per-session hello remains
authoritative). Compiled Go/Rust clients do not derive session
keys in-binary yet, so session-v2 is Python-side for now; the
negotiation they already verify produces the same transcript
hash they would bind.

## Honest limits

- The exporter is OTLP/JSON only (no protobuf/gRPC), and
  mapping+encoding happens at offer time (~43 µs/tool call on
  the build machine) so queue payloads are bounded and drops
  counted immediately; operators who cannot pay that on the
  hot path should export from the ledger out-of-band instead.
- HTTP export shares `web.fetch`'s DNS TOCTOU residual (§1.4).
- Session-v2 binds keys to the transcript the caller supplies;
  it does not itself authenticate the offers — that remains
  the signed confirmation / identity-signed hello layer
  (SPEC-v1.5 §5, v0.10 session identity). A caller who passes
  a transcript they did not verify gets binding to that
  transcript, nothing more.
- PQ backend presence (§4) and non-Linux sandbox invocation
  (§10) remain the checklist partials; see
  CHECKLIST-AUDIT-v2.5.md.
