# Checklist audit — .hum 3.0.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.0.0, superseding
CHECKLIST-AUDIT-v2.9.md (12 pass / 2 partial / 0 fail at 879
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, no PHP interpreter): full
suite **894 tests, OK (skipped=2)** — both skips are the
SLH-DSA real-backend tests (`TestSlhDsaRealBackend`), host
OpenSSL 3.0.13 < 3.5, wiring proven against a fake-CLI harness;
conformance **173/173**, hum-core profile **110/110**,
standalone multi-language runner python 173/173 +
go/typescript/rust/cpp/c 61/61 binary each + php/html
unavailable-with-reason (478 passed, 0 failed, 906 skipped-with-reason), preflight `--full` all-pass
including the reproducible-build proof, benchmark regression
gate `--check --strict` all-within-tolerance (exact metrics
updated for the grown Rosetta archive; timed baselines kept from
the 2.9.0 recording). Theme: consolidation milestone —
SPEC-v3.0.md is the single frozen consolidated spec, superseding
SPEC-v1.8.md and the per-feature specs as the current spec;
wire formats unchanged; no new error codes; 15 new tests in
test_hum_v30.py.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs.
No hand-rolled
cryptography was added; the only code changes are version/
spec-version constants and the Rosetta embedded essentials text.

Summary: **12 pass, 2 partial, 0 fail.** §1, §6, §7, and §14
are strengthened (consolidated drift-tested spec, Rosetta v3.0
essentials + hum-core primer, proven v2.x migration, docs
completeness audit). §4 and §10 are unchanged partials.

## §1 Formal spec + grammar, frozen per version — pass
Strengthened: SPEC-v3.0.md (68,565 bytes) is the single frozen
consolidated specification of all current surfaces
(envelope/session/bundle/capability/algorithms/binary/routing/
sandbox/observability/INFRAS-testnet/Rosetta), superseding
SPEC-v1.8.md and SPEC-v1.2–v2.9 as the current spec; historical
specs remain, normative only where SPEC-v3.0 incorporates them
by reference, with Appendix B listing every SPEC file. The
error registry table (300 codes), algorithm registry table
(19 ids), schema registry (9 files), and grammar registry
(37 GBNF rules) in SPEC-v3.0 are drift-tested against the code
registries (test_hum_v30.py); the v1.8 freeze tests still pass
against the historical spec. Schema set version stays 1.8
because no wire format changed, stated in SPEC-v3.0 §20.

## §2 Canonical deterministic encoding — pass
Unchanged from v2.9. Canonical JSON and canonical binary are
specified in SPEC-v3.0 §6; all 61 binary conformance vectors
execute byte-for-byte on five non-Python surfaces plus Python.
No encoding bytes moved in 3.0. Residuals as v2.9.

## §3 Capability security — pass
Unchanged from v2.9 (seeded property tests: randomised
narrowing never widens, widening in every dimension refused).
Specified in SPEC-v3.0 §9. Residual: revocation freshness
across processes remains an operator responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v2.9. **Gaps:** (a) a PQ backend must still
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
Fail-closed throughout; no hand-rolled crypto. Registry
specified and drift-tested in SPEC-v3.0 §10/§19.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v2.9 (randomised bundle-custody state-machine
tests prove no loss, no duplicate delivery). Bundles, routing,
and custody specified in SPEC-v3.0 §11. Residual as v2.9
(finality reporting is not consensus).

## §6 Rosetta / archival bootstrap — pass
Strengthened: the embedded spec essentials now carry the
SPEC-v3.0 consolidation/migration statement and a hum-core/1
stranger primer (build order for reimplementing the minimal
core from the archive alone); essentials measure 23,403 bytes,
primer 7,750 bytes, examples 2,135 bytes. A 64 KiB-payload
archive measures 162,826 bytes (2.484528x), up from 153,634 at
2.9.0 because the essentials grew and are mirrored — measured,
recorded in SPEC-v3.0 §16 and the benchmark baselines, and
pinned by test. Archive hashes regenerated for HUM_VERSION
3.0.0 and the grown essentials (format still 1). The
stranger-decoder test now also extracts the v3.0 essentials by
framing rules only and checks the manifest version. Residuals
as v2.9 (hashes detect rot, they do not authenticate).

## §7 Version negotiation + migration — pass
Strengthened with the v2.x -> v3.0 migration, specified in
SPEC-v3.0 §22 and proven by test: handshakes advertise
supported spec versions ["1.8", "3.0"], current "3.0"; a 2.x
peer and a 3.0 peer negotiate spec 1.8 with identical wire
versions on every format, two 3.0 peers negotiate 3.0. The
conformance vectors are byte-identical to 2.9.0 except the
three Rosetta create-verify archive hashes (regenerated for
the version string and grown essentials, format unchanged) —
verified by direct diff against the 2.9.0 vectors file during
the build. Nothing is re-issued; no signature is invalidated.

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged from v2.9. Runner at audit time: 478 passed, 0 failed, 906 skipped-with-reason (python
173/173; go/typescript/rust/cpp/c 61/61 binary each; php/html
unavailable-with-reason). PHP remains golden-output only, HTML
declarative; INFRAS remains Python-only. Named, not claimed.
Minimal-core measurement added (SPEC-v3.0 §23, PROFILE-CORE.md):
binary codec LOC per language — Rust 459, TypeScript 465,
Go 528, Python 827, C++ 955, C 1,434 total lines with
non-blank/byte counts — vector counts 110 core of 173, and
tiny-machine guidance from those numbers, drift-tested against
the tree. No compiled-size claim is made from line counts.

## §9 Fuzz + property + chaos testing — pass
Unchanged from v2.9 (seeded property/state-machine batteries,
long-soak crash artifacts, retained corpus). No new fuzz
surface was added in 3.0; the consolidation changed no parser.
Residual: line-edge coverage granularity; long soaks remain
owner-run beyond the bounded in-suite budget.

## §10 Resource bounds + sandboxing — partial
Unchanged from v2.9. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
Bounds and the sandbox matrix are specified in SPEC-v3.0
§12/§17.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.9, SBOM regenerated for 3.0.0, dist rebuilt with exact
counts, preflight `--full` all-pass (byte-identical rebuilds +
signing dry-run; clean-tree scan). Release manifest records
spec_version 3.0. Residual: reproducibility scoped to recorded
toolchain.

## §12 Observability — pass
Unchanged from v2.9 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design), specified in
SPEC-v3.0 §13. Residuals as v2.9 (JSON exporter, not
protobuf/gRPC).

## §13 Efficiency — pass
Unchanged from v2.9 except the one exact metric that
legitimately moved: Rosetta archive 153,634 -> 162,826 bytes
at 64 KiB payload (essentials growth, mirrored), overhead
ratio 2.344269 -> 2.484528, recorded in baselines with the
reason in the changelog. Envelope sizes and token counts
unchanged; strict regression gate all-within-tolerance. Timed
baselines are the 2.9.0 recording; no hot path changed in 3.0.

## §14 Docs a stranger can implement from — pass
Strengthened by a completeness audit, now drift-tested
(test_hum_v30.py): every public module (25 `hum*.py`) has a
module docstring and is named in the new README module index;
every SPEC-*.md is linked from README and mkdocs, listed in
SPEC-v3.0 Appendix B, and symlinked under docs/; every example
(Python files and language subdirectories) appears in
examples/index.md. Gaps found and fixed: README missing the
SPEC-v0.md link and four modules unnamed (hum_adapters,
hum_conformance, hum_crypto, hum_identity); docs index missing
SPEC-v2.2-routing.md and CHECKLIST-AUDIT-v2.4.md; examples
index missing algorithm_negotiation.py and binary_envelope.py;
MANIFEST.in missing SPEC-v0.md. IMPLEMENTERS.md and
PROFILE-CORE.md now point at SPEC-v3.0 sections; the Rosetta
archive embeds the v3.0 essentials and hum-core primer for a
stranger with no tree at all. `docs/DRAFT-harness2-story.md`
remains the one deliberate exclusion (draft, excluded from
sdist and nav by name).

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
   re-derives it from SPEC-v3.0. Low.
7. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v3.0.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the INFRAS
open questions above, and the publish decision.
