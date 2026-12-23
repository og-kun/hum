# .hum round-5 closures — DRAFT

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT (see LICENSE).
Binary v2 remains DRAFT. Nothing here is deployed or spec.
Parent: round-4 head plus the owner's ci.yml Go 1.27.x bump
(Go vet/build/cross-compile and e2e verified green by the owner;
SBOM regenerated here for the workflow hash drift that bump
caused, which was failing the Python preflight jobs).

## Verified counts
- Draft tests: 151 (103 round-4 + 30 round-5 gate + 18 round-5 binary)
- Authoring tests: 91 (61 + 30 round-5 compiler)
- TOCTOU vectors 19/19, L3 33/33
- Solidity local EVM: 132/132 (110 + 22 round-5)
- Ruby: still not executed (no Ruby on this box); ~30 new checks
  added, static review only, CI/WASM owed

## P0 fixed
- Compiler: compound/morphological/synonym write verbs no longer
  compile as read (strongest stated effect wins); guard RHS param
  hijack and reserved param names refuse; explicit approval weaker
  than the owner default is a compile error; normalized-name
  shadowing (case/separator variants) refuses; `cap calls` param
  reinterpretation refuses; canonical projection refuses dropped
  privilege; audit canon refuses type-confusable keys/tuples/markers;
  CLI strict JSON (duplicate keys, NaN/Infinity refuse); hand-built
  policy bypasses in simulate/issue refuse.
- Gate: slow guard check can no longer outlive token expiry;
  policy mutation after construction cannot downgrade a write;
  unknown-field typos and conflicting register/effect refuse;
  audit chain HMAC-bound with head/length anchoring (truncation and
  history rewrite no longer verify); check() cannot mutate
  approved args.
- Binary: legacy hum_binary_v2 was a second incompatible wire
  format silently transplanting values — now a shim over the one
  reconciled codec; encode caps cannot be bypassed via private
  parameters and oversize refuses before materializing.
- Adapters: Ruby approval binding honored on read/channel tools;
  Ruby register downgrade/mismatch refuses; absent capped param
  refuses caps in Ruby and Solidity (omission is not satisfaction);
  Ruby grant-mutation replay closed by field snapshotting.

## P1 fixed
Compiler literal/source/allowlist bounds (structured errors, no
crashes), empty segments, unknown return types, surrogate source,
diff escalation gaps, dead guards/caps. Gate malformed-input
budgets (huge ints, DAG expansion, deep state), translation
type-lookalike refusal, Solidity emission refuses unregistrable
values and computes policyHash/translationHash in canonical form.
Binary exact-type canonical values, schema tool-name grammar,
private extensions never critical, ASCII-only decimal literals,
error registry completed (append-only ids 31-41) and frozen,
bare/framed defect codes aligned. Ruby direct-issue binding,
delegate grants, normalized-args aliasing, malformed-policy shapes.
Solidity canonical registration reverts, cross-kind defaults,
state-age underflow as structured stale_snapshot. VERBS.md
regenerated; authoring demo repaired to mint a real grant.

## Open limits addressed
- Rate-counter persistence: DurableRateCounter (HMAC-bound store,
  atomic rename, flock, wall-clock high-water, corruption fails
  closed). Harness opts in via rate_state; not auto-wired.
- Authenticated grant transport: optional transport_verify binding
  (stolen bearer grant alone insufficient when configured).

## Open limits (honest)
Ruby unexecuted; Solidity local-EVM only, undeployed, hash+length
metadata trust boundary, argsHash binds raw form, plain gate()
does not consume prepared state version; .san read/channel
decision codes diverge across runtimes (fail-closed everywhere,
ruling owed); transport binding opt-in; durable rate counter
trusts wall clock, no key rotation; Binary v2 DRAFT; cross-runtime
audit byte equality not claimed; `-> logos` return marker owed.
