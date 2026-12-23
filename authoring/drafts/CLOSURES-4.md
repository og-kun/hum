# .hum round-4 closures — DRAFT

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT (see LICENSE).
Binary v2 remains DRAFT. Nothing here is deployed or spec.

## Verified counts
- Draft tests: 103 (43 restored + 16 legacy closures + 20 round-3 + 24 round-4)
- Authoring tests: 61/61
- TOCTOU vectors 19/19, L3 33/33, conformance 173/173
- Solidity local EVM: 110/110 (solc 0.8.26, viaIR)
- Ruby: not executed (no Ruby on this box); syntax/logic reviewed, CI/WASM owed
- Unrestricted `python3 -m unittest discover` now reaches authoring+draft
  suites (1235 tests at audit): draft `hum_errors` renamed to
  `hum_error_registry` (shim re-exports root names) so it no longer
  shadows root `hum_errors`. Remaining failures are pre-existing:
  fuzz corpus .bin files vs text-only test, ci.yml go 1.23 vs test
  expecting 1.27 (workflows permission), SPEC symlink check.

## P0 fixed
- Approver-string/boolean fallback removed when authority configured;
  approval binding on any register/effect requires a grant.
- Type-tagged exact-args canon (Python+Ruby): int-key vs string-key,
  tuple vs list, Fraction/Rational vs $rational hash, symbol vs string.
- Unknown/duplicate tool/effect/register refuse; no write downgrade.
- Same-snapshot: commit non-reentrant, version reserved before execute,
  execute exceptions audited, version spent.
- Ruby decimal numeric end-to-end (guard/cap/allowlist); strict strings.
- Solidity _strictEq identity kinds (hash+length); integer integrality;
  stale version exact-current + single-use; never-set state age refuses.

## P1 fixed
Duplicate clauses compile-error; defaults validated + absent capped
param fails; privilege diff widening (owner/type/errors/logos);
thread-safe audit chains; strict policy translation (Refuse, never
reinterpret; Solidity header+registerKind); binary version/schema
type-strict; decimal i128 bounds; malformed inputs structured refusals;
rate clock monotonic/high-water, duplicate caps independent; single-use
guard-fail does not consume in any gate; delegate grants; CLI strict;
Ruby malformed policy fail-closed, block-exception audit, validated
defaults, direct-issue manifest consistency; Solidity canonical values,
error code in audit/return, O(1) rate ring, .san non-write approval.

## Open limits (honest)
Ruby unexecuted; Solidity local-EVM only, undeployed, hash+length
metadata trust boundary; grant identity needs authenticated transport;
rate counters in-memory (Python/Ruby); Binary v2 DRAFT; ci.yml Go
version edit needs repo owner (workflows permission); cross-runtime
audit byte equality not claimed.
