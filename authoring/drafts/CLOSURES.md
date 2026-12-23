# .hum next closures — DRAFT (not a spec, not merged)

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE, MIT.
Answers the top review closures and adapter blockers. Nothing here is
deployed or claimed as spec; Binary v2 stays DRAFT.

## 1. TOCTOU + concurrency (`hum_toctou.py`, `vectors/toctou-concurrency.json`, `run_vectors.py`)
Two-phase gate: `prepare` checks guards/caps vs state S1 and binds a
single-use approval token to (tool, args-hash, manifest-hash,
monotonic expiry). `commit` re-validates against fresh state S2 at
execution — guard passed-then-drained refuses `guard_failed_commit`,
body never runs, approval consumed on any commit attempt (no replay
probing). Exact-args/manifest mismatch, monotonic expiry, wall-clock
jumps (both directions) covered. Locks: first-opener exclusivity,
subordinates cannot kick, owner-close cascade, monotonic stale TTL,
heartbeat. 19/19 vectors + threaded single-commit / single-owner tests.

## 2. Binary framing (`hum_frame.py`)
`MAGIC "HUM\0" | version:varint | flags:varint | len:varint | payload`.
All integers LEB128 varint (signed zigzag in payload); no fixed-width
endian fields except magic/hash bytes. Reserved critical flag bits
refuse; noncritical preserved. Signing domain `hum-frame-v2\0`.
V1 compat: no magic = v1 bare value, labeled version 1; v2-only tags
in a v1 buffer refuse `schema_mismatch`, never silently upgraded.
Truncated / trailing / oversize (1 MiB cap) / bad version / unknown
critical extension all fail closed with registry codes.

## 3. Decimal source rule (`hum_decimal.py`)
No implicit rounding, ever. Bare literal is exact; `1.005d2` without
a mode is a compile refusal; rounding only as written
(`1.005d2:half_even|half_up|down|floor|ceil`). Float input refused.
Add/sub exact, mul exact ≤ scale 30, div requires scale + mode.

## 4. Monotonic time + error registry (`hum_errors.py`)
Stable numeric ids, severity, retryability, phase for every code;
unknown codes refused strict. Deadlines/TTLs monotonic-ns only; wall
time is audit-display only and can neither expire nor extend.

## 5. Adapter blockers (`adapters/`, patched)
Solidity: argsHash derived on-chain binding caller; state trusted-only
via owner-designated `stateProvider` storage; rate caps enforced,
unknown cap kinds revert; `policyHash` computed on-chain from stored
structs, mismatch reverts; `!=` type-incompatible fails closed; exact
`K_DECIMAL` coeff+scale guards/caps, no float; audit fields/order
equivalent to Python/Ruby, SHA-256 packed encoding, semantic (not
byte-identical) equivalence stated. Ruby: canonical hashing
distinguishes false/nil/missing; `decimal` type exact, Float refused.
Solidity verified 29/29 on local EVM (solc 0.8.26). Ruby not re-run
(no Ruby on box) — syntax/conformance re-run still owed in CI/WASM.

Run (from `authoring/drafts/`): `python3 run_vectors.py && python3 -m unittest discover -s tests`
Solidity: `npm i && node contracts/test_humgate.mjs` (in `adapters/`)

Open: SPEC-v1.6 tag reconciliation, streaming/multiplexing,
negotiation handshake bytes, Python/Ruby rate-cap counting, Ruby
native re-run, cross-runtime audit byte equality (not claimed).
