# Checklist audit — .hum 3.2.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.2.0, superseding
CHECKLIST-AUDIT-v3.1.md (12 pass / 2 partial / 0 fail at 919
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, Node v24 present, no PHP
interpreter, no wasm32 Rust target): full suite **955 tests, OK
(skipped=2)** — both skips are the SLH-DSA real-backend tests
(`TestSlhDsaRealBackend`), host OpenSSL 3.0.13 < 3.5, wiring
proven against a fake-CLI harness; conformance **173/173**,
hum-core profile **110/110**, standalone multi-language runner
python 173/173 + go/typescript/rust/cpp/c 61/61 binary each +
php/html unavailable-with-reason (478 passed, 0 failed, 906
skipped-with-reason), preflight `--full` all-pass including the
reproducible-build proof. Theme: rogue-agent harness
orchestration layer — identity-bound agent registry, task
delegation with capability attenuation, deterministic task
graph, signed result attestation, decaying stigmergy signal
board with DTN-bundle partition merge, m-of-n quorum voting
with equivocation detection; pre-3.2 wire formats unchanged,
`SPEC_VERSION` stays 3.0, 21 new harness error codes (registry
300 -> 321), five new schemas; 36 new tests in
test_hum_v32.py.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs;
harness budgets are abstract accounting units. No hand-rolled cryptography was
added. The harness takes no autonomous external action: it
coordinates registered agents/tools only, and execution runs
solely through the owner's executor under the owner's spine.

Summary: **12 pass, 2 partial, 0 fail.** §3, §5, §9, and §14
are strengthened (attenuated delegation, partition-tolerant
signal merge, harness E2E scenario tests, harness spec/guide).
§4 and §10 are unchanged partials.

## §1 Formal spec + grammar, frozen per version — pass
SPEC-v3.0.md remains the single frozen consolidated
specification; SPEC-v3.2-harness.md is the normative additive
profile for the v3.2 harness surfaces and states the
no-pre-3.2-wire-change contract up front. Registry tables
remain drift-tested (test_hum_v18_spec.py, test_hum_v30.py):
the 21 new harness codes are registered in `hum_errors` and
mirrored into SPEC-v1.8 §14, SPEC-v3.0 §18, the Rosetta
essentials registry section, and `schema/error.schema.json`;
the five new harness schemas are generated from code constants
and listed in SPEC-v3.0 §20. `SPEC_VERSION` stays 3.0 because
no pre-3.2 wire format changed; harness record formats are
versioned `hum-harness-*/1` and must-reject unknown fields.

## §2 Canonical deterministic encoding — pass
Unchanged from v3.1. All 61 binary conformance vectors execute
byte-for-byte on five non-Python surfaces plus Python. Harness
records hash and sign over the same strict canonical JSON
(`hum_capability.canonical_bytes`), domain-separated per record
kind; signal decay is integer milliunit arithmetic over logical
ticks, so every peer computes identical strengths. No encoding
bytes moved in 3.2. Residuals as v3.1.

## §3 Capability security — pass
Strengthened at the orchestration layer: delegated tasks carry
a capability token narrowed by `hum_capability.delegate` —
scope, effects, registers, expiry, use budget, and depth only
shrink — with budget deducted from the parent's remaining
budget and child expiry never outliving the parent. Widening
scope/effect, budget, and expiry refusals are proven by test
(`widening_*`, `budget_exhausted`, `bad_delegation`), the whole
chain re-verifies by attenuation (and against trusted roots
when configured), and a capability never replaces owner
approval: every harness write and every write-task execution
still requires the approver, fail-closed. Residual: revocation
freshness across processes and partitioned budget accounting
remain operator/shared-state responsibilities (SPEC-v3.2 §10).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v3.1. **Gaps:** (a) a PQ backend must still
exist somewhere — Python needs the Go helper/toolchain or
OpenSSL >= 3.5 for SLH-DSA, and building the Go binary requires
a Go toolchain carrying `crypto/mlkem`/`crypto/mldsa` (verified
1.27.5; older toolchains fail the build, never silently
downgrade); (b) the Rust binary has no ML-KEM/ML-DSA backend in
its offline crate set — classical offer only, PQ operations
refuse `pq_unavailable` precisely; (c) ML-DSA exchange keys are
ephemeral per exchange (no stored PQ identity; TOFU unless
pinned or confirmation-bound); (d) `--session-derive` is not a
full compiled session endpoint (no hello/rekey/replay state).
Fail-closed throughout; no hand-rolled crypto. Harness records
sign with the same identity machinery (Ed25519, HMAC pairwise
labelled unverifiable without the secret).

## §5 Delay-tolerant, clock-independent, offline-first — pass
Strengthened: the stigmergy signal board is partition-tolerant
by construction — signed, content-addressed signals merge by
verified set union (commutative, idempotent, fail-closed on any
unverifiable signal), decay is logical-tick linear with no wall
clock, and boards cross partitions inside DTN bundles
(`export_bundle` / `import_bundle` over `hum_bundle`), proven
by a two-board partition-heal E2E test converging to identical
snapshots. Task expiry, quorum deadlines, and capability expiry
are likewise logical. Residual as v3.1 (finality reporting is
not consensus; quorum is attributable agreement, not Byzantine
consensus).

## §6 Rosetta / archival bootstrap — pass
Essentials gain a harness section (§13) and the regenerated
321-code registry section; archive format still 1, 64 KiB-
payload archive now 166,812 bytes (2.545349x), measured and
recorded in SPEC-v3.0 and the benchmark baselines. The three
create-verify archive hashes in the conformance vectors were
regenerated for `HUM_VERSION` 3.2.0 and the grown essentials.
Residuals as v3.1 (hashes detect rot, they do not authenticate).

## §7 Version negotiation + migration — pass
Strengthened by staying put, proven by test: handshakes still
advertise supported spec versions ["1.8", "3.0"], current
"3.0"; a 3.1 peer and a 3.2 peer negotiate spec 3.0 with
identical wire versions on every pre-3.2 format. The conformance
vectors are byte-identical to 3.1.0 except the three Rosetta
create-verify archive hashes. Nothing is re-issued; no signature
is invalidated. Harness record formats are new in 3.2 and refuse
unknown versions/fields fail-closed.

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged from v3.1 (MCP server mode, lossless adapters, WASM
codec ready to build with the wasm32 target absence named
precisely; runner 478 passed, 0 failed, 906
skipped-with-reason). The harness layer is Python-only in 3.2,
specified in SPEC-v3.2-harness.md with schemas so a second
implementation can re-derive it; named, not claimed as
poly-verbiage. PHP remains golden-output only, HTML declarative.

## §9 Fuzz + property + chaos testing — pass
Strengthened with harness E2E scenario tests (36 new): multi-
agent delegation chain with attenuation, widening/budget/expiry
refusal, deterministic scheduling, cycle refusal, failure
propagation with independent tasks still running, budget-
exhaustion and expiry refusal before execution, write-approval
gate, execution through the real `Hum` spine, result
attestation tamper/unsigned refusal, signal decay determinism,
partition merge via DTN bundles with convergence/idempotence,
tampered-merge whole-refusal, merge commutativity, quorum
decision/equivocation/duplicate/deadline, and schema
acceptance. Residual: line-edge coverage granularity; long
soaks remain owner-run beyond the bounded in-suite budget.

## §10 Resource bounds + sandboxing — partial
Unchanged from v3.1. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
Harness surfaces are bounded like the envelope surface (agent/
task/signal/vote caps, 64 KiB canonical payloads, bounded
budgets and logical ticks) and add no execution path around the
sandbox: tasks execute only through the owner's executor, so
subprocess tools run under the same harness sandbox policy as
everywhere else.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v3.1, SBOM regenerated for 3.2.0 (new module, spec, guide,
checklist, and five schemas inventoried), dist rebuilt with
exact counts, preflight `--full` all-pass (byte-identical
rebuilds + signing dry-run; clean-tree scan). Release manifest
records spec_version 3.0. Residual: reproducibility scoped to
recorded toolchain.

## §12 Observability — pass
Unchanged from v3.1 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). Harness decisions
join the audit record (`approval_granted`/`approval_denied`,
`agent_registered`, `task_delegated`, `task_blocked`,
`signals_merged`, `vote_cast`, `equivocation_detected`, …)
with payloads identified by hash, never raw argument values.
Residuals as v3.1 (JSON exporter, not protobuf/gRPC).

## §13 Efficiency — pass
No hot path changed in 3.2; the harness layer is coordination
code off the envelope/binary paths, and gated exact benchmark
metrics do not move except the Rosetta archive-size metric,
re-measured at 166,812 bytes for the grown essentials and
recorded in the baselines. Timed baselines are the 2.9.0
recording, as in 3.1.

## §14 Docs a stranger can implement from — pass
Strengthened: SPEC-v3.2-harness.md specifies the agent
registry, attenuated delegation, task graph, result
attestation, signal board, and quorum voting with error codes
and honest limits; docs/HARNESS.md is the guide with a runnable
example (executed against the tree); both are linked from
README, mkdocs, and the docs index, with `hum_harness.py` in
the README module index (27 modules), all drift-tested
(test_hum_v32.py joins the v3.0 completeness tests).
`docs/DRAFT-harness2-story.md` remains the one deliberate
exclusion (draft, excluded from sdist and nav by name).

## Remaining gaps, ranked
1. **PQ backend presence** (§4) — a helper binary, Go
   toolchain (also to build the Go compiled client), or
   OpenSSL >= 3.5 must exist on the host; fail-closed
   elsewhere. Medium, rising with quantum timelines.
2. **Sandbox invocation verification on macOS/Windows**
   (§10) — mechanisms landed and capability-detected, pure
   parts unit-tested, but not run on their own OSes; Windows
   additionally lacks filesystem/network confinement.
   Medium for non-Linux hostile-tool deployments; first
   deployment there is a verification step.
3. **WASM target absence** (§8) — the crate, ABI, build
   script, and Node verifier ship ready and native-tested,
   but no `.wasm` artifact exists until the owner installs
   the wasm32 std component (one online step) and runs
   build + verify. Until then WASM is readiness, not reach.
   Low-medium: the gap is a toolchain component, not code.
4. **INFRAS open design questions** — Logos relationship
   (proposal awaiting the owner's ruling), privacy mechanism
   slot (commitment privacy today; real ZK amount/eligibility
   proofs would be a reviewed dependency, never hand-rolled),
   and consensus choice (finality reporting is not consensus;
   witness selection and Sybil resistance are undecided).
   These gate any real deployment, which additionally needs
   independent security/legal/economic review. No deployment
   is claimed or implied by this release.
5. **Harness partitioned accounting** (§3/§5) — budgets and
   capability use-counts are only as strong as the shared
   state; partitioned harnesses can each spend budget the
   other spent, detected at merge rather than prevented
   across the partition. Quorum is attributable m-of-n
   agreement with equivocation detection, not Byzantine
   consensus; Sybil resistance is registry admission policy.
   Low-medium: named in SPEC-v3.2 §10, fail-closed locally.
6. **Rust PQ backend absence** (§4) — the Rust compiled client
   offers classical ids only and refuses PQ operations
   `pq_unavailable`; closing it means adding reviewed
   ML-KEM/ML-DSA crates to its offline set (widening the
   first-build network surface) or a helper path. Low-medium:
   the Go binary covers the PQ surface today.
7. **PHP execution verification** (§8) — golden-output only;
   first run under PHP 8 (syntax + smoke against a stub
   transport) is a verification step, and a PHP binary codec
   would be needed before the runner can execute vectors for
   it. Low-medium: the generated structure is conservative
   PHP 8, but unexecuted code is unexecuted.
8. **Non-binary conformance surfaces in non-Python
   implementations** (§8) — the runner reports the gap per
   section; closing it means growing the SDKs. INFRAS and the
   harness layer are likewise Python-only until a second
   implementation re-derives them from the specs. Low.
9. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v3.2.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the wasm32
target install, the INFRAS open questions above, and the
publish decision.
