# Checklist audit — .hum 2.4.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.4.0, superseding
CHECKLIST-AUDIT-v2.3.md (12 pass / 2 partial / 0 fail at 711
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript toolchains on PATH): full suite **735 tests, OK
(skipped=2)** — both skips are the SLH-DSA real-backend tests
(`TestSlhDsaRealBackend`), host OpenSSL 3.0.13 < 3.5, wiring
proven against a fake-CLI harness; conformance **173/173**,
hum-core profile **110/110**, standalone multi-language runner
python 173/173 + go/typescript/rust 61/61 binary each + c
skipped-with-reason (356 passed, 0 failed, 509
skipped-with-reason), preflight all-pass including the
reproducible-build proof. Spec frozen at 1.8; wire formats
unchanged. Theme: sandbox portability + standalone
multi-language conformance runner
(SPEC-v2.4-sandbox-conformance.md).

Summary: **12 pass, 2 partial, 0 fail.** §8's last residual
(standalone runner) is closed. §10 is narrowed — macOS and
Windows now have real, capability-detected mechanisms with
unit-tested pure parts — but remains partial because those
invocation paths were not exercised on macOS/Windows hosts
and Windows has no filesystem/network confinement. §4 is
unchanged.

## §1 Formal spec + grammar, frozen per version — pass
Unchanged, plus SPEC-v2.4-sandbox-conformance.md for the
additive 2.4 mechanisms. SPEC-v1.8 frozen, GBNF grammar, error
registry, 9 JSON Schemas, drift tests.

## §2 Canonical deterministic encoding — pass
Unchanged: canonical JSON + binary, cross-language byte
equality, now also proven by the standalone runner (§8).
Residual: canonical JSON float spelling host-dependent;
binary pins floats.

## §3 Capability security — pass
Unchanged. Residual: revocation freshness across processes
is an operator responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v2.3. **Gap:** a PQ backend must still exist
somewhere — a shipped helper binary, a Go toolchain, or
OpenSSL >= 3.5 for SLH-DSA; on a host with none, PQ ids
refuse rather than run (fail-closed by design, but still a
deployment-substrate dependence). The compiled clients offer
classical ids only, and the negotiation transcript is not yet
mixed into session key derivation (`negotiation_context`
remains the session-v2 step).

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v2.3 (routing + HTTP binding, custody on
signed acks, retain-never-drop). Residuals as v2.3.

## §6 Rosetta / archival bootstrap — pass
Archive hashes regenerated for HUM_VERSION 2.4.0 (conformance
vectors updated, format unchanged, exact benchmark archive
size unchanged at 152,022 bytes). Residuals as v2.3.

## §7 Version negotiation + migration — pass
Unchanged from v2.3.

## §8 Poly-verbiage: implementations + codegen — pass
**Standalone multi-language conformance runner landed**
(`tools/conformance_runner.py`, the v2.3 residual): one
command runs the vectors against the Python reference
(173/173) and each available SDK implementation —
go/typescript/rust execute the 61 binary vectors with
byte-equality and exact reject codes; every section an
implementation cannot execute is skipped-with-reason, never
counted as pass; C is reported unavailable-with-reason (no C
binary codec in-tree). Missing toolchains skip-with-reason;
compile failure/timeout/missing results fail that
implementation's covered vectors without aborting others;
`--strict` fails on any skip. Accounting unit-tested with a
fake implementation plus a real bounded python+typescript
run in-suite; CI e2e runs python/go/rust. Measured totals
356 passed, 0 failed, 509 skipped-with-reason. Residual:
non-binary surfaces still have no non-Python implementation
to run against — the runner makes that visible per section
instead of hiding it.

## §9 Fuzz + property + chaos testing — pass
Unchanged from v2.3. Residual: line-edge coverage, short CI
soak, as v2.3.

## §10 Resource bounds + sandboxing — partial
- **Capability matrix landed.** `sandbox_capabilities()`
  reports mechanism × platform-family with
  available/reason per cell (`null` = exists there, not
  probed here); default required sets are
  platform-appropriate; `required` never silently downgrades
  (missing mechanisms named with reasons, refused before
  execution); `auto` reports exactly applied vs
  skipped-with-reason for every mechanism.
- **macOS Seatbelt landed (pure parts verified).**
  Deny-by-default SBPL profile generation from the policy —
  filesystem allowlist, explicit network denial, process
  restrictions — with golden-profile tests, hostile-path
  escaping negatives (injection payloads stay inside their
  string literal), and control-character/relative-path
  refusal. Invocation via `sandbox-exec -p` is
  capability-detected (darwin + binary present) and the wrap
  decision is unit-tested with simulated darwin capabilities;
  fail-closed behaviour on simulated darwin without
  `sandbox-exec` is tested. **Not exercised on a macOS host.**
- **Windows Job Object landed (pure parts verified).**
  Limit-struct construction (process/memory/CPU-time caps,
  kill-on-job-close, layout) unit-tested on any host;
  ctypes `kernel32` application is win32-only and
  capability-detected, assignment failure kills and fails
  closed; simulated-win32 required mode without the mechanism
  refuses before execution in tests. **Not exercised on a
  Windows host.**
- **Gap (why still partial):** the macOS/Windows invocation
  paths are untested on their own OSes; Windows Job Objects
  bound resources/processes only — no filesystem or network
  confinement — with a brief post-spawn assignment window;
  `sandbox-exec` is Apple-deprecated (detection fails closed
  if removed). In-process callables remain
  trusted-by-registration by design. Sandbox spawn overhead
  unchanged within noise (median of 15: auto 81.3ms →
  78.6ms, required 81.7ms → 82.0ms).

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.3, SBOM regenerated for 2.4.0, dist rebuilt with exact
counts, preflight `--full` all-pass (byte-identical rebuilds
+ signing dry-run). Residual: reproducibility scoped to
recorded toolchain.

## §12 Observability — pass
As v2.3. Residual: no OpenTelemetry exporter or
unauthenticated health endpoint in-tree, by design.

## §13 Efficiency — pass
Benchmark baselines re-recorded for 2.4.0; every exact metric
unchanged (Rosetta archive 152,022 bytes); regression gate
all-within-tolerance. Sandbox spawn overhead before/after in
§10 above.

## §14 Docs a stranger can implement from — pass
As v2.3, plus SPEC-v2.4-sandbox-conformance.md, rewritten
docs/SANDBOX.md (matrix, per-platform layers, honest
limits), README/docs-index/mkdocs links to this audit and
the v2.4 spec, SECURITY.md limits updated.

## Remaining gaps, ranked
1. **PQ backend presence** (§4) — a helper binary, Go
   toolchain, or OpenSSL >= 3.5 must exist on the host;
   fail-closed elsewhere. Medium, rising with quantum
   timelines.
2. **Sandbox invocation verification on macOS/Windows**
   (§10) — mechanisms landed and capability-detected, pure
   parts unit-tested, but not run on their own OSes; Windows
   additionally lacks filesystem/network confinement.
   Medium for non-Linux hostile-tool deployments; first
   deployment there is a verification step.
3. **PQ operations in compiled binaries + transcript-bound
   session keys** (§4) — compiled clients negotiate and
   verify but offer classical ids only; session-v2 key
   derivation mixing `negotiation_context` is the next step.
   Low.
4. **Non-binary conformance surfaces in non-Python
   implementations** (§8) — the runner now reports the gap
   per section; closing it means growing the SDKs. Low.
5. **Observability exporters** (§12) — operator layer by
   design. Low.

## Ready-to-publish assessment
**Ready to publish v2.4.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, and the
publish decision.
