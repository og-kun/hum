# .hum Binary v2 — DRAFT (2026-12-23)

> **DRAFT — not a spec, not merged.** Tag bytes must be reconciled
> against SPEC-v1.6; framing/versioning, extension policy, time
> semantics, error taxonomy, and TOCTOU re-check are still open.
> Do not implement against this as a stable wire format.

Goal: close the audit gaps so binary alone carries meaning: decimal,
time, schema binding, error-as-value, and negotiated extension — the
prerequisites for polylinguistic dynamic folding. V1 tags 0x00–0x08
unchanged; v2 adds 0x09–0x0E. One value, one byte string; strict
decoder; decode ⇒ re-encode byte-identical; unknown critical refused.

| Tag | Type | Encoding | Canonical rules |
|---|---|---|---|
| 0x09 | decimal | zigzag scale, zigzag coeff; value = coeff·10^-scale | scale −30..30; no trailing zero coeff; zero is (0,0). Exact money / 8-decimal prices, no float. |
| 0x0A | time | zigzag unix-nanos, zigzag offset-minutes | offset −840..840, display only; instant is the nanos. |
| 0x0B | duration | zigzag nanos | signed. |
| 0x0C | schema-bound | 32B sha256(canonical manifest), tool name, version varint, payload value | peer MUST refuse unknown manifest hash / tool / version mismatch; register/effect/guard/cap/error policy resolve from the hashed manifest, never from caller claims. |
| 0x0D | error | code `[a-z][a-z0-9_]*`, detail value | code must be declared in the tool's error union (schema-bound) or refused `undeclared_error`. |
| 0x0E | extension | registry id varint, critical byte, opaque payload | unknown + critical=1 ⇒ refuse; unknown + critical=0 ⇒ preserve opaque, never interpret. Registry + negotiation handshake required before ids are assigned publicly. |

## Rules
- Signing domain separates v2 frames from v1/JSON (new domain string).
- Schema-bound is mandatory at the v2 execution boundary for tool
  calls/results. `decode_for_execution(data, schema, expect_schema=...)`
  requires the exact expected `(manifest_hash, tool, version)` and
  a matching top-level schema-bound value before validating the payload.
  Both schema and expectation must come from the same authenticated
  manifest in the trusted harness, not from the peer. Missing identity,
  bare values, or a registry-only expectation refuse `schema_mismatch`.
  Generic `decode()` can still decode bare data; that is not execution
  validation. Successful execution decoding is not owner approval.
- Decimal replaces float for money/shadows; float stays for
  measurement only. Base-logos shadows map to decimal scale.
- Extension ids are allocated in a public registry file in-repo;
  private/experimental ids ≥ 0x8000, never critical in public peers.

## Still open (not in this draft)
Streaming/chunked frames, multiplexing/request-ids, variant/record
schema ids beyond manifest hash, sets/non-string keys, bigint > i128,
negotiation handshake bytes. Each needs its own vectors before claim.

Reference codec: `hum_binary_v2.py` (draft; bool/core tag bytes to be
reconciled against SPEC-v1.6 before any merge).
