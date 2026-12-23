# Checklist audit — .hum 3.3.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.3.0, superseding
CHECKLIST-AUDIT-v3.2.md (12 pass / 2 partial / 0 fail at 955
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, Node v24 present, no PHP
interpreter, no wasm32 Rust target): full suite **983
tests, OK (skipped=2)** — both skips are the SLH-DSA
real-backend tests (`TestSlhDsaRealBackend`), host OpenSSL
3.0.13 < 3.5, wiring proven against a fake-CLI harness;
conformance **173/173**, hum-core profile **110/110**, standalone
multi-language runner python 173/173 + go/typescript/rust/cpp/c
61/61 binary each + php/html unavailable-with-reason (478
passed, 0 failed, 906 skipped-with-reason),
preflight `--full` all-pass including the reproducible-build
proof. Theme: recursive self-improvement inside the spine — the
harness improving the harness safely: proposal/probe/approve/
apply/rollback over component data, sandbox probing before
approval, atomic apply with hash-chained history, byte-identical
rollback, capability-attenuated proposers, self-description
generated from the registries; pre-3.3 wire formats unchanged,
`SPEC_VERSION` stays 3.0, 15 new evolve error codes (registry
321 -> 336), four new schemas; 28 new tests in
test_hum_v33.py.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs;
evolve budgets are abstract accounting units. No hand-rolled cryptography was
added. Owner approval is never bypassed by evolution: apply and
rollback are `.san` writes requiring the owner approver,
proposals are data and are never executed, and evolution takes
no autonomous external action.

Summary: **12 pass, 2 partial, 0 fail.** §3, §5, §9, and §14
are strengthened (attenuated proposers with harness-delegated
budget/expiry, hash-chained version history with byte-identical
rollback, evolve E2E scenario tests, evolve spec/guide and
self-description). §4 and §10 are unchanged partials.

## §1 Formal spec + grammar, frozen per version — pass
SPEC-v3.0.md remains the single frozen consolidated
specification; SPEC-v3.3-evolve.md is the normative additive
profile for the v3.3 evolve surfaces and states the
no-pre-3.3-wire-change contract up front. Registry tables
remain drift-tested (test_hum_v18_spec.py, test_hum_v30.py):
the 15 new evolve codes are registered in `hum_errors` and
mirrored into SPEC-v1.8 §14, SPEC-v3.0 §18, the Rosetta
essentials registry section, and `schema/error.schema.json`;
the four new evolve schemas are generated from code constants
and listed in SPEC-v3.0 §20. `SPEC_VERSION` stays 3.0 because
no pre-3.3 wire format changed; evolve record formats are
versioned `hum-evolve-*/1` / `hum-self-description/1` and
must-reject unknown fields.

## §2 Canonical deterministic encoding — pass
Unchanged from v3.2. All 61 binary conformance vectors execute
byte-for-byte on five non-Python surfaces plus Python. Evolve
records hash and sign over the same strict canonical JSON
(`hum_capability.canonical_bytes`), domain-separated per record
kind; probe scoring is integer milliunit arithmetic, so every
peer computes identical scores. No encoding bytes moved in 3.3.
Residuals as v3.2.

## §3 Capability security — pass
Strengthened at the self-improvement layer: proposer tokens are
capability-attenuated (scope `evolve.propose` only, write
effect, `.san` register, expiry and use budget covering the
proposal), attenuation is re-verified link by link at admission,
and harness-bound proposing delegates through `hum_harness` —
child token narrowed by `hum_capability.delegate`, budget
deducted from the parent task's remaining budget, expiry never
outliving the parent. Widening scope at mint and at admission,
budget, and expiry refusals are proven by test (`widening_*`,
`scope_denied`/`effect_denied`/`register_denied`,
`budget_exhausted`, `bad_delegation`), and a capability never
replaces owner approval: apply and rollback still require the
approver, fail-closed, and the reserved `evolve.*` surface
cannot be redefined by a component. Residual: revocation
freshness across processes and partitioned budget accounting
remain operator/shared-state responsibilities (SPEC-v3.3 §10).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v3.2. **Gaps:** (a) a PQ backend must still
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
Fail-closed throughout; no hand-rolled crypto. Proposal records
sign with the same identity machinery (Ed25519, HMAC pairwise
labelled unverifiable without the secret).

## §5 Delay-tolerant, clock-independent, offline-first — pass
Strengthened: version history is a hash-chained, append-only
record of full component states — exportable, reloadable with
full re-verification, rollback to any prior version restoring
byte-identical state without truncating history, tampering
detected (`history_tampered`) before any further write. Proposal
expiry, probe ticks, and capability expiry are logical; no
decision reads the wall clock. Residual as v3.2 (partitioned
accounting is detected at merge, not prevented across the
partition; finality reporting is not consensus).

## §6 Rosetta / archival bootstrap — pass
Essentials gain an evolve section (§14) and the regenerated
336-code registry section; archive format still 1, 64 KiB-
payload archive now 170,234 bytes (2.597565x), measured and
recorded in SPEC-v3.0 and the benchmark baselines. The three
create-verify archive hashes in the conformance vectors were
regenerated for `HUM_VERSION` 3.3.0 and the grown essentials.
Residuals as v3.2 (hashes detect rot, they do not authenticate).

## §7 Version negotiation + migration — pass
Strengthened by staying put, proven by test: handshakes still
advertise supported spec versions ["1.8", "3.0"], current
"3.0"; a 3.2 peer and a 3.3 peer negotiate spec 3.0 with
identical wire versions on every pre-3.3 format. The conformance
vectors are byte-identical to 3.2.0 except the three Rosetta
create-verify archive hashes. Nothing is re-issued; no signature
is invalidated. Evolve record formats are new in 3.3 and refuse
unknown versions/fields fail-closed. Self-description drift is
refused by name (`self_description_drift`) rather than silently
accepted across builds.

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged from v3.2 (MCP server mode, lossless adapters, WASM
codec ready to build with the wasm32 target absence named
precisely; runner 478 passed, 0 failed,
906 skipped-with-reason). The evolve layer is
Python-only in 3.3, specified in SPEC-v3.3-evolve.md with
schemas so a second implementation can re-derive it; named, not
claimed as poly-verbiage. PHP remains golden-output only, HTML
declarative.

## §9 Fuzz + property + chaos testing — pass
Strengthened with evolve E2E scenario tests (28 new):
improvement-cycle happy path across all component kinds,
sandbox isolation, probe-failure rejection before approval,
apply without a stored probe, approval refusal leaving state
byte-identical, no/raising approver fail-closed, rollback
byte-identical to any prior version, tampered-history detection
(exported, reloaded, in-memory), stale/expired/budget refusals,
delete flow, proposer widening refusal at mint and admission,
reserved-surface and inert-policy guards, harness-delegation
budget/expiry/attenuation, self-description drift, self-
handshake enumeration, installed-tool double gating, and schema
acceptance. Residual: line-edge coverage granularity; long
soaks remain owner-run beyond the bounded in-suite budget.

## §10 Resource bounds + sandboxing — partial
Unchanged from v3.2. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
Evolve surfaces are bounded like the envelope surface
(component/proposal/version/suite caps, 256 KiB component
content, bounded budgets and logical ticks) and add no
execution path around the sandbox: proposals are data, probing
is declarative scoring over a deep copy, and nothing in the
cycle executes proposal content.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v3.2, SBOM regenerated for 3.3.0 (new module, spec, guide,
checklist, and four schemas inventoried), dist rebuilt with
exact counts, preflight `--full` all-pass (byte-identical
rebuilds + signing dry-run; clean-tree scan). Release manifest
records spec_version 3.0. Residual: reproducibility scoped to
recorded toolchain.

## §12 Observability — pass
Unchanged from v3.2 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). Evolve decisions join
the audit record (`proposal_admitted`, `proposal_probed`,
`approval_granted`/`approval_denied`, `proposal_applied`,
`rolled_back`, `apply_refused`, …) with payloads identified by
hash, never raw content. Residuals as v3.2 (JSON exporter, not
protobuf/gRPC).

## §13 Efficiency — pass
No hot path changed in 3.3; the evolve layer is coordination
code off the envelope/binary paths, and gated exact benchmark
metrics do not move except the Rosetta archive-size metric,
re-measured at 170,234 bytes for the grown essentials and
recorded in the baselines. Timed baselines are the 2.9.0
recording, as in 3.2.

## §14 Docs a stranger can implement from — pass
Strengthened: SPEC-v3.3-evolve.md specifies components,
proposals and proposer attenuation, sandbox probing, atomic
apply, rollback and history integrity, and self-description/
self-handshake with error codes and honest limits;
docs/EVOLVE.md is the guide with a runnable example (executed
against the tree); both are linked from README, mkdocs, and the
docs index, with `hum_evolve.py` in the README module index
(28 modules), all drift-tested (test_hum_v33.py joins the v3.0
completeness tests). Self-description itself is generated from
the registries and drift-tested, so the machine-readable surface
cannot silently diverge from the docs. `docs/DRAFT-harness2-
story.md` remains the one deliberate exclusion (draft, excluded
from sdist and nav by name).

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
5. **Evolve/harness partitioned accounting** (§3/§5) — budgets
   and capability use-counts are only as strong as the shared
   state; partitioned evolvers can each spend budget the other
   spent, detected at merge rather than prevented across the
   partition. Probe suites prove declared checks, not wisdom;
   approval remains the owner's judgement gate. Low-medium:
   named in SPEC-v3.3 §10, fail-closed locally.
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
   section; closing it means growing the SDKs. INFRAS, the
   harness layer, and the evolve layer are likewise Python-only
   until a second implementation re-derives them from the specs.
   Low.
9. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v3.3.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the wasm32
target install, the INFRAS open questions above, and the
publish decision.
