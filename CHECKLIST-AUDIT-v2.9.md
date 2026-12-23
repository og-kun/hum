# Checklist audit — .hum 2.9.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.9.0, superseding
CHECKLIST-AUDIT-v2.8.md (12 pass / 2 partial / 0 fail at 865
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, no PHP interpreter): full
suite **879 tests, OK (skipped=2)** — both skips are the
SLH-DSA real-backend tests (`TestSlhDsaRealBackend`), host
OpenSSL 3.0.13 < 3.5, wiring proven against a fake-CLI harness;
conformance **173/173**, hum-core profile **110/110**,
standalone multi-language runner python 173/173 +
go/typescript/rust/cpp/c 61/61 binary each + php/html
unavailable-with-reason (478 passed, 0 failed, 906
skipped-with-reason), preflight `--full` all-pass including
the reproducible-build proof, benchmark regression gate
`--check --strict` all-within-tolerance. Spec frozen at 1.8;
wire formats unchanged; no new error codes. Theme: efficiency
+ deeper verification — benchmark-guided behaviour-identical
optimisation, seeded property/state-machine verification,
long-soak operation with retained corpus growth
(SPEC-v2.9-efficiency-verification.md), 14 new tests in
test_hum_v29.py.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs.
No hand-rolled
cryptography was added; the optimisations touch encoding,
parsing, validation bookkeeping, and selection only.

Summary: **12 pass, 2 partial, 0 fail.** §9 and §13 are
strengthened (property/state-machine batteries, long-soak
crash artifacts + retained corpus, measured hot-path gains
with equivalence tests). §4 and §10 are unchanged partials.

## §1 Formal spec + grammar, frozen per version — pass
Unchanged, plus SPEC-v2.9-efficiency-verification.md for the
additive 2.9 surfaces (benchmark methodology, optimisation
inventory with equivalence argument, property/state-machine
invariants, long-soak operation; honest limits stated before
mechanisms). SPEC-v1.8 frozen; error registry unchanged (no
new codes); 9 JSON Schemas, drift tests.

## §2 Canonical deterministic encoding — pass
Strengthened by equivalence evidence: canonical JSON and
canonical binary outputs are pinned byte-identical to
reference derivations on randomised inputs
(test_hum_v29.py), on top of the 61 binary conformance vectors
executing byte-for-byte on five surfaces (Python, Go,
TypeScript, Rust, C++, C). The encoder/decoder optimisations
change no bytes and no refusal codes. Residuals as v2.8
(domain-hash vector pins signing bytes where the stdlib lacks
SHA-256).

## §3 Capability security — pass
Strengthened: seeded property tests prove randomised
narrowing delegations never widen (scope, effects, registers,
expiry, uses, every arg-caveat kind) and randomised widening
attempts in every dimension are refused; chain verification
runs on the narrowed chains. The validation-path optimisation
(no deepcopy of caveats in `validate_token`) is read-only and
cannot mutate the presented token. Residual: revocation
freshness across processes remains an operator responsibility
(RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v2.8. **Gaps:** (a) a PQ backend must still
exist somewhere — Python needs the Go helper/toolchain or
OpenSSL >= 3.5 for SLH-DSA, and building the Go binary
requires a Go toolchain carrying `crypto/mlkem`/`crypto/mldsa`
(verified 1.27.5; older toolchains fail the build, never
silently downgrade); (b) the Rust binary has no ML-KEM/ML-DSA
backend in its offline crate set — classical offer only, PQ
operations refuse `pq_unavailable` precisely; (c) ML-DSA
exchange keys are ephemeral per exchange (no stored PQ
identity; TOFU unless pinned or confirmation-bound);
(d) `--session-derive` is not a full compiled session endpoint
(no hello/rekey/replay state). Fail-closed throughout; no
hand-rolled crypto.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Strengthened: randomised bundle-custody state-machine tests
(create/forward/sync/duplicate/partition across three stores,
invariants after every step) prove no loss and no duplicate
delivery, with a final drain delivering each bundle exactly
once. Residual as v2.8 (finality reporting is not consensus).

## §6 Rosetta / archival bootstrap — pass
Archive hashes regenerated for HUM_VERSION 2.9.0 (conformance
vectors updated, format unchanged; benchmark archive size
unchanged at 153,634 bytes — version string same length, no
new error codes). Residuals as v2.8.

## §7 Version negotiation + migration — pass
Unchanged from v2.8. No wire format moved in 2.9; a 2.8 peer
and a 2.9 peer exchange identical bytes on every surface.

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged from v2.8. Runner at audit time: 478 passed,
0 failed, 906 skipped-with-reason (python 173/173;
go/typescript/rust/cpp/c 61/61 binary each; php/html
unavailable-with-reason). PHP remains golden-output only,
HTML declarative; INFRAS remains Python-only. Named, not
claimed. The optimisations are Python-reference only; other
surfaces are byte-identical by the conformance vectors.

## §9 Fuzz + property + chaos testing — pass
Strengthened: (a) seeded property/state-machine batteries for
capability attenuation, bundle custody, and INFRAS ledger
conservation (test_hum_v29.py); (b) long-soak operation
documented with per-round corpus checkpointing and
`--crash-dir` crash artifacts, a bounded 2s in-suite soak
(all surfaces, corpus UTF-8-checked, no crash artifact on
success) and an injected-failure crash-artifact test;
(c) a 30s seed-2900 soak (26,472 executions, no failures)
found new line edges on every surface; checked-in seeds must
themselves parse, so a greedy subset of 7 accepted small
UTF-8 inputs was retained into `fuzz_corpus/`, raising
seed-corpus edge coverage on envelope (130 -> 132), manifest
(56 -> 62), sealed (31 -> 32), and binary (186 -> 198).
Surfaces whose discoveries were all refused inputs, or
accepted only at archive scale (rosetta), gained no retained
seed this round.
Residual: line-edge coverage granularity, as v2.8; long soaks
remain owner-run beyond the bounded in-suite budget.

## §10 Resource bounds + sandboxing — partial
Unchanged from v2.8. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
The optimisations preserve every cap and its enforcement
point (binary size cap checked after each value/header/key
exactly as before; `check_json` traversal and error precedence
identical), pinned by refusal-code tests.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.8, SBOM regenerated for 2.9.0, dist rebuilt with exact
counts, preflight `--full` all-pass (byte-identical rebuilds +
signing dry-run; clean-tree scan). Residual: reproducibility
scoped to recorded toolchain.

## §12 Observability — pass
Unchanged from v2.8 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). Audit entry hashes
are byte-identical after the encoder optimisation, so
existing ledgers still verify. Residuals as v2.8.

## §13 Efficiency — pass
Strengthened with measured evidence. Benchmark baselines
re-recorded for 2.9.0 (16 metrics); exact metrics unchanged
(Rosetta archive 153,634 bytes; envelope sizes and token
counts unchanged); strict regression gate all-within-
tolerance. Hot-path profiler (median of 5 rounds, build
machine, before = 2.8.0 tree, after = 2.9.0 tree): manifest
parse +29%, canonical JSON +27%, binary encode +87%, binary
decode +35%, bundle validate +10%, capability verify +21%,
audit entry hash +22%; envelope validate, routing selection,
and in-memory audit append flat as measured (dominated by
validation/isolation work that must not be skipped). Full
table and methodology in SPEC-v2.9-efficiency-verification.md;
timed numbers are advisory with a few percent noise, never a
conformance requirement.

## §14 Docs a stranger can implement from — pass
As v2.8, plus SPEC-v2.9-efficiency-verification.md (benchmark
methodology, optimisation inventory, property invariants,
long-soak operation), docs/FUZZING.md long-soak procedure,
README / docs-index / mkdocs links to this audit and the v2.9
spec. The spec states its limits before its mechanisms.

## Remaining gaps, ranked
1. **PQ backend presence** (§4) — a helper binary, Go
   toolchain (now also to build the Go compiled client), or
   OpenSSL >= 3.5 must exist on the host; fail-closed
   elsewhere. Medium, rising with quantum timelines.
2. **Sandbox invocation verification on macOS/Windows**
   (§10) — mechanisms landed and capability-detected, pure
   parts unit-tested, but not run on their own OSes; Windows
   additionally lacks filesystem/network confinement.
   Medium for non-Linux hostile-tool deployments; first
   deployment there is a verification step.
3. **INFRAS open design questions** — Logos relationship
   (proposal awaiting the owner's ruling), privacy mechanism
   slot (commitment privacy today; real ZK amount/eligibility
   proofs would be a reviewed dependency, never hand-rolled),
   and consensus choice (finality reporting is not consensus;
   witness selection and Sybil resistance are undecided).
   These gate any real deployment, which additionally needs
   independent security/legal/economic review. No deployment
   is claimed or implied by this release.
4. **Rust PQ backend absence** (§4) — the Rust compiled client
   offers classical ids only and refuses PQ operations
   `pq_unavailable`; closing it means adding reviewed
   ML-KEM/ML-DSA crates to its offline set (widening the
   first-build network surface) or a helper path. Low-medium:
   the Go binary covers the PQ surface today.
5. **PHP execution verification** (§8) — golden-output only;
   first run under PHP 8 (syntax + smoke against a stub
   transport) is a verification step, and a PHP binary codec
   would be needed before the runner can execute vectors for
   it. Low-medium: the generated structure is conservative
   PHP 8, but unexecuted code is unexecuted.
6. **Non-binary conformance surfaces in non-Python
   implementations** (§8) — the runner reports the gap per
   section; closing it means growing the SDKs. INFRAS is
   likewise Python-only until a second implementation
   re-derives it from the spec. Low.
7. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v2.9.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the INFRAS
open questions above, and the publish decision.
