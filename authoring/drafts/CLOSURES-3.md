# .hum round-3 closures — DRAFT

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT (see LICENSE).
Binary v2 remains DRAFT. Nothing here is deployed or spec.

## Restored counts (item 1)

The 43 draft tests had regressed to 37 and the 19 TOCTOU vectors to
9/19 in migration (tests lacking owner approval, imports from the
superseded renumbered codec, a dropped suite). All restored, adapted
to the round-3 APIs, counts unchanged:

| suite | count | result |
|---|---|---|
| `tests/test_closures2.py` (prior closures) | 20 | pass |
| `tests/test_next_closures.py` | 16 | pass |
| `tests/test_gap_close.py` (L3 + binary) | 7 | pass |
| **restored subtotal** | **43** | **43/43** |
| `vectors/toctou-concurrency.json` via `python/run_vectors.py` | 19 | 19/19 |
| `vectors/l3-decisions.json` via `python/run_l3.py` | 33 | 33/33 |
| `tests/test_round3.py` (new) | 20 | pass |
| Solidity `contracts/test_humgate.mjs` (local EVM, solc 0.8.26) | 39 checks | 39/39 |
| Ruby `ruby/test_hum.rb` (28 conformance cases + block/audit/rate/round-3) | — | **not run: no Ruby on this box** |

Run: `python3 -m unittest discover -s authoring/drafts/tests && python3 authoring/drafts/run_vectors.py && python3 authoring/drafts/run_l3.py`
Solidity: `cd adapters/contracts && npm i && node test_humgate.mjs`
Ruby: `ruby adapters/ruby/test_hum.rb` (needs Ruby ≥ 3.0 with bigdecimal/openssl)

## What changed, by item

1. **Restore 43+19** — above. Suites renamed to unique filenames so a
   merge cannot silently overwrite one `test_closures.py` with another.
2. **Auth from policy** — no caller booleans, no caller `effect=`.
   `humc.OwnerAuthority` mints HMAC grants bound to (tool, exact
   normalized args, policy approval mode, approver = policy owner,
   manifest hash, monotonic expiry, single-use nonce);
   `simulate_call(..., approval=grant, authority=...)` derives the
   requirement from register/effect + policy binding and refuses
   `True`/forged/replayed/expired/manifest-mismatched grants.
   `TwoPhaseGate` is constructed with the authenticated manifest
   (compiled doc); effect/approval/manifest-hash derive from it.
   Ruby mirrors this (`Hum::OwnerAuthority`, `Gate#issue_approval`).
   Solidity: write tools must register `approvalMode` from policy or
   registration reverts; approvals bind caller + derived argsHash and
   expire by block number.
3. **Stale snapshot / expiry** — prepare binds state version +
   monotonic observed time; stale-at-prepare, version regression,
   missing version, snapshot older than max age at commit, and a
   second commit against an already-committed snapshot version all
   refuse `stale_snapshot` (two ops on one snapshot cannot both pass).
   Token expiry is rechecked after fresh-state resolution, immediately
   before execution, monotonic only; the clock refuses negative/NaN
   advances. Expired lock owners cannot heartbeat/kick. Solidity:
   `gateWithStateVersion`, `maxStateAgeBlocks`, block-number expiry.
4. **Policy defaults complete + Solidity** — compiled docs carry
   `owner`, `default_approval`, per-tool policy entries with every
   field explicit, params with `has_default` + `default`.
   `policy_translation.translate()` emits complete structs (defaults,
   returns, layers, numerical semantics, guard/cap fields with explicit
   nulls); a default change (1 → 100) changes the hash.
   `translate_solidity()` emits the HumGate registration shape
   (pure-Python keccak-256, test-vector checked); the contract stores
   `translationHash` and binds it into `policyHash`. Solidity structs
   require canonical complete defaults (unused fields zero, den=1,
   required+hasDefault reverts, all indices/lengths bounds-checked).
5. **NaN** — refused everywhere: args (deep scan), authoritative state
   (satisfies no guard, not even `!=`), caps (size or bound), rate
   clocks, decimal fields/literals, binary float encode/decode,
   policy literals, time values. Solidity has no float; den=0 /
   out-of-range scale is refused as the non-finite analogue.
6. **Exact Logos** — shadows are exact rationals: `0.1@3 == 1/3`,
   `1.1@2 == 3/2`, plain decimals exact (`1.005 == 201/200`). No float
   in parse/guard/cap/default paths; JSON form `{"$rational":[num,den]}`;
   float input for a logos param is `bad_args`. Ruby `Rational`,
   Solidity `K_RATIONAL` (num/den) with exact cross-kind comparison.
7. **Binary bounds/signing/schema** — one frame format (HUMB) and one
   signing domain (`.hum/binary-canonical/v{version}\0 || frame`);
   version validated before signing, v2 tags cannot sign under v1.
   Symmetric encode/decode bounds (i128 coeff/duration/time, ext id,
   schema version, size/depth/nodes, overlong varints). Schema-bound
   values require a matching expected/known (manifest_hash, tool,
   version) at decode, recursively — unknown manifests refuse.

Solidity rate caps now match Python/Ruby semantics: sliding window,
independent counter per cap, refunded on approval refusal.

## Open limits (honest)

- Ruby not executed here (no Ruby runtime); syntax/logic reviewed,
  CI/WASM run still owed before any claim.
- Solidity verified on local EVM only; not deployed, no audit.
- Grant identity: approver must come from an authenticated transport
  or the authority `verify` callback; in-process APIs cannot prove
  who typed a string. CLI `--approve-as` is a simulation assertion.
- TwoPhaseGate snapshot-version monotonicity only binds when callers
  supply `state_version`; without versions, freshness rests on the
  commit-time recheck against the callable fresh state + max age.
- Rate counters are in-memory (Python/Ruby); restart persistence is
  harness duty. Solidity hits arrays are bounded by rate max ≤ 10000.
- Binary v2 DRAFT: extension registry, streaming/negotiation, and
  cross-runtime audit byte equality remain open, not claimed.
