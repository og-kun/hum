# Checklist audit — .hum 2.5.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.5.0, superseding
CHECKLIST-AUDIT-v2.4.md (12 pass / 2 partial / 0 fail at 735
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript toolchains on PATH): full suite **774 tests, OK
(skipped=2)** — both skips are the SLH-DSA real-backend tests
(`TestSlhDsaRealBackend`), host OpenSSL 3.0.13 < 3.5, wiring
proven against a fake-CLI harness; conformance **173/173**,
hum-core profile **110/110**, standalone multi-language runner
python 173/173 + go/typescript/rust 61/61 binary each + c
skipped-with-reason (356 passed, 0 failed, 509
skipped-with-reason), preflight `--full` all-pass including
the reproducible-build proof. Spec frozen at 1.8; wire formats
unchanged. Theme: OTLP observability exporter +
transcript-bound session keys
(SPEC-v2.5-observability-session.md), 39 new tests in
test_hum_v25.py.

Summary: **12 pass, 2 partial, 0 fail.** §12's last residual
(no OpenTelemetry exporter) is closed. §4 is narrowed —
transcript-bound session keys landed — but remains partial
because a PQ backend must still exist on the host. §10 is
unchanged.

## §1 Formal spec + grammar, frozen per version — pass
Unchanged, plus SPEC-v2.5-observability-session.md for the
additive 2.5 mechanisms. SPEC-v1.8 frozen, GBNF grammar, error
registry, 9 JSON Schemas, drift tests.

## §2 Canonical deterministic encoding — pass
Unchanged: canonical JSON + binary, cross-language byte
equality. Residual: canonical JSON float spelling
host-dependent; binary pins floats.

## §3 Capability security — pass
Unchanged. Residual: revocation freshness across processes
is an operator responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
- **Transcript-bound session keys landed (session-v2).**
  `SessionEndpoint(negotiation=...)` mixes
  `negotiation_context` into the HKDF salt
  (`salt = SHA256(session-v1 salt || negotiation_context)`);
  bound hellos/replies advertise `session-v2` and carry
  `transcript_hash` inside the identity signature when
  signed. Downgrade refusal both directions, before key
  derivation: stripped binding `downgrade_stripped`, MITM
  transcript swap `transcript_mismatch`,
  unnegotiated-vs-bound refused, negotiated
  `Machine.establish_session` against a v1-only peer refuses
  instead of falling back. Unnegotiated sessions are
  unchanged v1 derivation, explicitly labelled
  `session-v1-unnegotiated` vs
  `session-v2-transcript-bound`. Derivation inequality
  proven directly (bound ≠ unnegotiated ≠
  different-transcript; same transcript reproduces); rekey
  keeps the binding across epochs.
- **Gap (why still partial):** a PQ backend must still exist
  somewhere — a shipped helper binary, a Go toolchain, or
  OpenSSL >= 3.5 for SLH-DSA; on a host with none, PQ ids
  refuse rather than run (fail-closed by design, but still a
  deployment-substrate dependence). The compiled clients
  offer classical ids only and do not derive session keys
  in-binary yet, so session-v2 is Python-side; the
  negotiation they verify produces the same transcript hash.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v2.4 (routing + HTTP binding, custody on
signed acks, retain-never-drop). Residuals as v2.4.

## §6 Rosetta / archival bootstrap — pass
Archive hashes regenerated for HUM_VERSION 2.5.0 (conformance
vectors updated, format unchanged; exact benchmark archive
size 152,022 -> 152,108 bytes, the three new error-registry
codes in the primer). Residuals as v2.4.

## §7 Version negotiation + migration — pass
Unchanged from v2.4, plus `negotiate_session` now returns
`session-v2` when both sides advertise it (§4 above).

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged from v2.4: standalone runner measured 356 passed,
0 failed, 509 skipped-with-reason. Residual: non-binary
surfaces still have no non-Python implementation to run
against — the runner reports the gap per section.

## §9 Fuzz + property + chaos testing — pass
Unchanged from v2.4. Residual: line-edge coverage, short CI
soak, as v2.4.

## §10 Resource bounds + sandboxing — partial
Unchanged from v2.4. Capability matrix, macOS Seatbelt and
Windows Job Object layers landed with unit-tested pure
parts; **gap:** the macOS/Windows invocation paths were not
exercised on macOS/Windows hosts, Windows Job Objects bound
resources/processes only (no filesystem/network confinement,
brief post-spawn assignment window), `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by
design.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.4, SBOM regenerated for 2.5.0, dist rebuilt with exact
counts, preflight `--full` all-pass (byte-identical rebuilds
+ signing dry-run). Residual: reproducibility scoped to
recorded toolchain.

## §12 Observability — pass
- **OTLP/JSON exporter landed** (`hum_observability.py`,
  SPEC-v2.5 §1): deterministic mapping from hum-audit/1 +
  metrics + trace context to resourceLogs/resourceMetrics/
  resourceSpans (golden-tested, sorted attributes, int64
  timestamps as strings, detail truncation recorded,
  log-injection negatives: hostile names/details cannot
  forge a second JSONL record). `OtlpFileExporter` is the
  default (one payload per line, 0600, no network);
  `OtlpHttpExporter` exists only for an explicit
  owner-configured endpoint, SSRF-guarded like web.fetch
  (http/https, no credentials/query/fragment, public
  addresses unless explicit `allow_private`, re-validated
  per flush, redirects refused, header injection refused) —
  endpoint negatives unit-tested with fake resolvers.
- **Bounded queue, no silent loss:** item+byte bounds,
  offers never block or raise into tool execution (proven
  with full queue, unwritable path, and a raising foreign
  exporter), drops/export errors counted per signal and
  surfaced in exporter health and
  `health_probe(..., exporter=...)` (degraded on any loss).
  Flush failures retain items.
- Health/readiness remains authenticated-by-design: a shape
  served behind the operator's auth, no unauthenticated
  endpoint added.
- Residual: OTLP/JSON only (no protobuf/gRPC); mapping at
  offer time costs ~43 µs/tool call on the build machine
  (§13); HTTP export shares web.fetch's DNS TOCTOU residual.

## §13 Efficiency — pass
Benchmark baselines re-recorded for 2.5.0 (16 metrics, new
`otlp_audit_map_ops_s` ≈49,405 ops/s); exact metrics
unchanged except Rosetta archive 152,022 -> 152,108 bytes
(new error codes in the primer, §6); regression gate
all-within-tolerance. Exporter overhead before/after
(`benchmarks/observability_overhead.py`, median of 5×3,000,
build machine): tool call 9.16 µs/op without exporter →
52.57 µs/op with offer attached (+43.41 µs/op); audit
mapping alone ≈20.8 µs/op; queue-full drop offer
≈27.9 µs/op. Opt-in only; default path unchanged.

## §14 Docs a stranger can implement from — pass
As v2.4, plus SPEC-v2.5-observability-session.md,
README/docs-index/mkdocs links to this audit and the v2.5
spec, SECURITY.md and RUNBOOK.md exporter/session-v2
sections.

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
3. **PQ operations + session derivation in compiled
   binaries** (§4) — compiled clients negotiate and verify
   but offer classical ids only and do not derive session
   keys in-binary. Low.
4. **Non-binary conformance surfaces in non-Python
   implementations** (§8) — the runner reports the gap per
   section; closing it means growing the SDKs. Low.
5. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v2.5.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, and the
publish decision.
