# .hum round-6 closures — DRAFT

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT (see LICENSE).
Binary v2 remains DRAFT. Nothing here is deployed or spec.
Parent: round-5 head 00bcf19. This round closes the four blockers
from the round-5 production review, plus findings from a fresh
adversarial audit of the gate, binary/schema, and adapters.

## Verified counts
- Draft tests: 170 (151 round-5 + 19 round-6)
- Authoring tests: 91
- TOCTOU vectors 19/19, L3 33/33
- Solidity local EVM: 133/133 (132 + unversioned-state-write check)
- Ruby: executed under Ruby 3.3 WASM (conformance vectors, block/
  audit/rate, round-5 and round-6 checks; the thread test was
  sequentialized in the WASM runner only — native Ruby CI still owed)

## P0 fixed — the round-5 blockers
- State-dependent writes require an authoritative state version,
  everywhere: Python TwoPhaseGate prepare/commit refuse
  stale_snapshot unversioned; Solidity plain gate()/gateWithErrorCode()
  refuse stale_snapshot for state-dependent writes (versioned entry
  points keep exact-current + single-use); Ruby Gate#call takes
  state_version: and consumes each version at most once. Two
  deductions of 60 from 100 can no longer both execute in any of
  the three runtimes.
- Authorization dies with the original grant: the prepared token's
  TTL is capped at the grant's authenticated expiry; a grant
  without a verifiable expiry fails closed. Grant TTL 10 / token
  TTL 100 / commit at 11 now refuses approval_expired.
- Authenticated policy translation: Solidity translationHash now
  commits to the struct, the exact used state layout (unused
  state_index entries refuse), and max_state_age_blocks (explicit
  parameter, no silent 0). verify_solidity() recomputes the exact
  emitted registration artifact and type-tagged-compares the whole
  structure; registrar pipelines must call it before registerTool —
  on-chain registration alone checks only internal consistency.
- Semantic binary schema validation: header identity is not payload
  validation, and now says so. decode(..., schema=...) and
  decode_for_execution() validate params (exact set, required,
  exact types — bool is not integer, float is not logos/decimal),
  return type, and the declared error union (undeclared errors
  refuse); nested schema-bound/extension values do not ride inside
  a validated payload; producer-side frame()/signing_bytes()/
  hash_value() accept the same expectation + schema and refuse
  before signing. Plain decode() without schema= is identity-only
  and documented as not execution-safe.

## P0/P1 fixed — fresh adversarial audit
- policy_translation subclass spoofing: exact types throughout
  (an int subclass with lying __str__/__mod__ previously produced
  identical translation+policy hashes for a 20,000x weaker cap).
- Owner default_approval is a floor in translation, matching the
  compiler; weaker explicit approval refuses, missing binding is
  filled from the default.
- Name grammars are ASCII fullmatch with length caps (trailing
  newline / Unicode \w / 5,000-char names refused); decimal
  literals likewise.
- Keccak-256 pad10*1 fixed at length 135 mod 136 (ethers-verified
  vectors); 135-byte names previously hashed to a wrong identity.
- Declared error codes colliding with reserved gate codes refuse;
  cap max must be >= 0 and length caps exact integers; free-form
  rhythm cannot carry policy semantics; doc strings bounded.
- Deadline requires an exact MonotonicClock (a duck-typed clock
  rewinding past an unobserved expiry resurrected deadlines),
  TTL bounded, broken clocks fail closed.

Also fixed from that audit: version-namespace poisoning by
unauthenticated reads (only state-dependent writes claim versions);
execute() receives the gate's validated args copy; owner-default
floor in the Python gate for hand-built docs; Ruby per-tool version
keys, negative versions refused, stripped policy entry/param type
refuses at construction, normalized_for returns copies;
state-dependent non-read/.san/aged tools require the versioned path
in Ruby and Solidity; Solidity register/effect consistency
(.kun=read, .chan=channel) and canonical errors header; Ruby
example/README corrected (grant, not boolean approval; 133 checks;
Ruby 3.3 WASM).

## Open limits (honest)
- Snapshot authenticity: state_version is still caller/harness-
  asserted in Python and Ruby (no store-issued CAS binding version
  to state content; per-gate-instance in Python). Mandatory +
  single-use closes the reproduced double-spend for honest
  harnesses; a hostile caller who can mint versions is the next
  blocker. Solidity versions are contract-issued via the state
  provider, but consumption/rate budgets are global per tool
  (griefing surface) and approval is not bound to state version.
- Compiler effect classification is still verb-table based: an
  unlisted write verb can compile as read, and [effect read]
  overrides are not yet recorded in the manifest. Shared semantic
  validator across compiler/gate/canonical/diff/simulate, approval
  mode rank semantics (each-time vs exact-args), DurableRateCounter
  store-deletion/rollback anchoring, and humc AuditLog keying are
  named next-round work, not closed here.
- Ruby native execution/CI still owed (WASM 3.3 only; thread test
  sequentialized in the runner). Solidity local-EVM only, undeployed,
  no external audit. Binary v2 DRAFT; plain decode() identity-only
  by design — execution paths must use schema validation.
- Transport binding and durable rate counters remain opt-in on real
  harnesses. .san read/channel cross-runtime ruling, argsHash raw
  form, -> logos marker, tags/releases still open.
- CI: Go 1.27.x bump landed; round-5 run was still in progress at
  last check (4/8 successful, none failed). Pre-existing failures
  (fuzz corpus .bin, cpp/c in ci.yml, SPEC symlink) may still show
  until the workflow/tree issues are addressed by the owner.
