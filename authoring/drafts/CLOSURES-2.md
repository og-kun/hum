# .hum closures round 2 — DRAFT

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.

## Verified / fixed
- **Authoring error union exists** (was already published):
  `-> T | err(code|code)`, bare `| err`, `[on_err chan]`,
  declared → `err:<code>`, undeclared → `undeclared_error`,
  approval checked before error path. Re-verified in tests.
- **Rate caps counted** Python + Ruby: sliding window, monotonic,
  independent counter per (tool, window), atomic reserve at cap
  stage, refund on approval refusal, error outcomes keep slot,
  exact boundary (2/hour: ok, ok, cap_exceeded), window expiry,
  concurrent last-slot exact. Python: calls cap with no counter
  supplied refuses fail-closed (never silently unenforced).
  In-memory only — restart persistence is harness duty, stated.
- **Monotonic real**: `MonotonicClock.real()` was a frozen
  snapshot; now reads `time.monotonic_ns()` every call.
- **Owner approval at prepare**: write prepare requires owner
  identity or harness `approve` callback; else
  `approval_required`, no token minted.
- **Atomic TOCTOU commit**: revalidation + execute under one
  lock; fresh state may be a callable resolved inside the lock.
  Exact replay: token single-use, mismatch consumes, concurrent
  commit exactly one winner.
- **Decimal**: exact rational `div` rounding (guard-digit tie bug
  fixed), `normalize` any scale sign (`100@-1` → `1@-3`).
- **Binary reconciled**: see SPEC-TAG-RECONCILIATION-DRAFT.md.
  Core tags = v1 exactly (golden bytes), v2 tags `0x09–0x0E`
  refused recursively by v1 decode, size/depth/node caps,
  HUMB framing version byte.
- **`!=` compatibility**: incompatible types satisfy neither
  `==` nor `!=`, Python + Ruby.
- **Policy translation proof**: `policy_translation.py`
  deterministically derives adapter structs from compiled doc;
  `verify()` exact-equality + hash; weakened/dropped caps and
  unknown cap kinds detected/refused.
- **Ruby WASM rerun**: Ruby 3.3 WASM, adapter conformance
  vectors + block/audit + new rate/`!=` tests pass.
  (Ruby 3.4 WASM lacks bigdecimal default gem — noted, not hidden.)

## Tests
`python3 -m unittest discover -s tests` — 20/20.
Ruby: `ruby ruby/test_hum.rb` (vectors beside it) or WASM harness.

## Open
Native Ruby CI, Solidity translation wiring to policy_translation
hash, extension registry, schema-bound decode verification,
streaming/negotiation, rate-counter persistence, ratification.
