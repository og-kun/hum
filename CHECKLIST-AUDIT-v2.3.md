# Checklist audit — .hum 2.3.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.3.0, superseding
CHECKLIST-AUDIT-v2.2.md (12 pass / 2 partial / 0 fail at 689
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript toolchains on PATH): full suite **711 tests, OK
(skipped=2)** — both skips are the SLH-DSA real-backend tests
(`TestSlhDsaRealBackend`), host OpenSSL 3.0.13 < 3.5, wiring
proven against a fake-CLI harness; conformance **173/173**,
hum-core profile **110/110**, preflight all-pass including
the reproducible-build proof. Spec frozen at 1.8; wire formats
unchanged. Theme: PQ backend independence, session
negotiation in compiled binaries, text-complete repo
(SPEC-v2.3-pq-negotiation.md).

Summary: **12 pass, 2 partial, 0 fail.** Both partials are the
same honest substrate limits as v2.2, narrowed but not
eliminated; §4's two v2.2 sub-gaps (backend dependence shape,
adapter-level compiled negotiation) are addressed below with
exactly what remains.

## §1 Formal spec + grammar, frozen per version — pass
Unchanged, plus SPEC-v2.3-pq-negotiation.md for the additive
2.3 mechanisms. SPEC-v1.8 frozen, GBNF grammar, error
registry, 9 JSON Schemas, drift tests.

## §2 Canonical deterministic encoding — pass
Unchanged: canonical JSON + binary, cross-language byte
equality. Residual: canonical JSON float spelling
host-dependent; binary pins floats.

## §3 Capability security — pass
Unchanged. Residual: revocation freshness across processes
is an operator responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
- **Backend independence landed.** ML-KEM/ML-DSA discovery is
  an ordered, self-test-verified chain (`$HUM_PQ_HELPER` →
  adjacent/bundled prebuilt helper → build-on-demand via Go
  toolchain); each candidate must pass probe + ML-KEM round
  trip + ML-DSA sign/verify before serving, a probe-only liar
  is rejected in tests, and no candidate passing fails closed
  `pq_unavailable`. `pq_status()` reports `active` and every
  backend tried. Helper builds are reproducible
  (`-trimpath -buildvcs=false`, `CGO_ENABLED=0`; two builds
  byte-identical in tests) with a hash manifest
  (`tools/build_pq_helper.py`, build + `--verify`). A
  deployment can now ship a prebuilt helper and needs no Go
  toolchain at runtime; no binary is vendored, no primitive
  hand-rolled. SLH-DSA via OpenSSL >= 3.5 unchanged.
- **Session negotiation in compiled binaries landed.**
  `POST /hum/alg-hello` + `Machine.algorithm_hello`; Go and
  Rust compiled clients carry their offer in the session
  hello (`--alg-negotiate`) and verify selection, transcript
  hash, and Ed25519 signed confirmation in-binary.
  Downgraded selection (`downgrade_stripped`), forged
  transcript (`transcript_mismatch`), and below-floor
  (`below_policy_floor`, incl. `--alg-require-pq`) refusals
  are E2E-tested against a live Python machine with a
  tampering proxy. Identity-signed hellos are accepted at
  `require_identity` machines; unsigned/tampered hellos
  refused.
- **Gap (why still partial):** a PQ backend must still exist
  somewhere — a shipped helper binary, a Go toolchain, or
  OpenSSL >= 3.5 for SLH-DSA; on a host with none, PQ ids
  refuse rather than run (fail-closed by design, but still a
  deployment-substrate dependence). The compiled clients
  offer classical ids only (they cannot perform PQ
  operations), so PQ negotiation from a compiled binary
  refuses instead of settling, and the negotiation transcript
  is not yet mixed into session key derivation
  (`negotiation_context` remains the session-v2 step).

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v2.2 (routing + HTTP binding, custody on
signed acks, retain-never-drop). Residuals as v2.2.

## §6 Rosetta / archival bootstrap — pass
Archive hashes regenerated for HUM_VERSION 2.3.0 (conformance
vectors updated, format unchanged, exact benchmark archive
size unchanged at 152,022 bytes). Residuals as v2.2.

## §7 Version negotiation + migration — pass
Unchanged, plus algorithm negotiation now verified at hello
time by Python and both compiled clients (§4).

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged (IR + TypeScript/Rust/Go/C), plus the compiled
Go/Rust clients' in-binary negotiation with a registry
strength table drift-tested against `hum_algorithms.REGISTRY`.
Residual: non-Python implementations prove conformance via
vectors in the suite, not a standalone multi-language runner.

## §9 Fuzz + property + chaos testing — pass
Unchanged engines, plus the corpus is text-encoded: binary
and Rosetta seeds stored as `.b64`, decoded byte-identical
(hash-pinned to the v2.2.0 seeds), raw `.bin` still loads,
malformed `.b64` fails closed, saved corpora are text. The
publish tree is 100% UTF-8. Residual: line-edge coverage,
short CI soak, as v2.2.

## §10 Resource bounds + sandboxing — partial
Unchanged from v2.2. **Gap:** Landlock/seccomp are Linux
substrates; other OSes get the subprocess/rlimit layer or
fail closed under `required`. In-process callables remain
trusted-by-registration by design.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.2, plus reproducible PQ helper builds with manifest
verification (§4), SBOM regenerated for 2.3.0, dist rebuilt
with exact counts, preflight `--full` all-pass (byte-
identical rebuilds + signing dry-run). Residual:
reproducibility scoped to recorded toolchain.

## §12 Observability — pass
As v2.2. Residual: no OpenTelemetry exporter or
unauthenticated health endpoint in-tree, by design.

## §13 Efficiency — pass
Benchmark baselines re-recorded for 2.3.0; every exact
metric unchanged. PQ path measured before/after (build
machine, 2026-12-16): cold discovery build-on-demand
1.24s → ~0.41s (warm Go build cache; first build with the
new reproducible flags rebuilds the std cache), prebuilt
env-helper discovery ~0.10s cold, cached `pq_status()`
~0.001ms, ML-KEM-768 keygen median 3.49ms → 3.15ms,
ML-DSA-65 keygen median 3.81ms → 4.32ms (subprocess-bound;
within run-to-run noise). The self-test adds six helper
invocations once per process at discovery, not per operation.

## §14 Docs a stranger can implement from — pass
As v2.2, plus SPEC-v2.3-pq-negotiation.md, docs/FUZZING.md
corpus-encoding section, README/docs-index/mkdocs links to
this audit and the v2.3 spec, SECURITY.md limits updated.

## Remaining gaps, ranked
1. **PQ backend presence** (§4) — a helper binary, Go
   toolchain, or OpenSSL >= 3.5 must exist on the host;
   fail-closed elsewhere. Narrowed in 2.3 (ship a verified
   prebuilt helper; no runtime toolchain needed), not
   eliminated. Medium, rising with quantum timelines.
2. **Sandbox substrate portability** (§10) — Linux Landlock/
   seccomp; macOS/Windows isolation is operator layer.
   Medium for non-Linux hostile-tool deployments.
3. **PQ operations in compiled binaries + transcript-bound
   session keys** (§4) — compiled clients negotiate and
   verify but offer classical ids only; session-v2 key
   derivation mixing `negotiation_context` is the next step.
   Low.
4. **Standalone multi-language conformance runner** (§8). Low.
5. **Observability exporters** (§12) — operator layer by
   design. Low.

## Ready-to-publish assessment
**Ready to publish v2.3.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, and the
publish decision.
