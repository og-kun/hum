# Checklist audit — .hum 2.6.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.6.0, superseding
CHECKLIST-AUDIT-v2.5.md (12 pass / 2 partial / 0 fail at 774
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C++ toolchains on PATH, no PHP interpreter): full
suite **800 tests, OK (skipped=2)** — both skips are the
SLH-DSA real-backend tests (`TestSlhDsaRealBackend`), host
OpenSSL 3.0.13 < 3.5, wiring proven against a fake-CLI harness;
conformance **173/173**, hum-core profile **110/110**,
standalone multi-language runner python 173/173 +
go/typescript/rust/cpp 61/61 binary each + c/php/html
unavailable-with-reason (417 passed, 0 failed, 967
skipped-with-reason), preflight `--full` all-pass including
the reproducible-build proof. Spec frozen at 1.8; wire formats
unchanged. Theme: poly-verbiage expansion — C++, PHP, HTML
(SPEC-v2.6-poly-verbiage.md), 26 new tests in
test_hum_v26.py.

Summary: **12 pass, 2 partial, 0 fail.** §8 is strengthened
(three new surfaces, one new byte-exact binary SDK). §4 and
§10 are unchanged. One new named residual joins the ranked
list without changing any section status: PHP execution is
unverified (golden-output only, no interpreter on the build
host).

## §1 Formal spec + grammar, frozen per version — pass
Unchanged, plus SPEC-v2.6-poly-verbiage.md for the additive
2.6 surfaces and docs/HTML.md for the HTML contract.
SPEC-v1.8 frozen, GBNF grammar, error registry, 9 JSON
Schemas, drift tests.

## §2 Canonical deterministic encoding — pass
Strengthened: a fourth byte-exact binary implementation
(C++, `sdk/cpp/hum_binary.hpp`) joins Python/Go/TypeScript/
Rust — 61/61 binary vectors each in the standalone runner,
including full signed-128-bit integers in portable C++17 and
exact reject codes. Residual: canonical JSON float spelling
host-dependent; binary pins floats. Rust/C++ pin signing
bytes rather than the SHA-256 digest (no stdlib SHA-256; no
crypto hand-rolled).

## §3 Capability security — pass
Unchanged. Residual: revocation freshness across processes
is an operator responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v2.5. **Gap:** a PQ backend must still exist
somewhere — a shipped helper binary, a Go toolchain, or
OpenSSL >= 3.5 for SLH-DSA; on a host with none, PQ ids
refuse rather than run (fail-closed by design, but still a
deployment-substrate dependence). The compiled clients offer
classical ids only and do not derive session keys in-binary
yet, so session-v2 is Python-side. No new surface implements
cryptography.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v2.5. Residuals as v2.5.

## §6 Rosetta / archival bootstrap — pass
Archive hashes regenerated for HUM_VERSION 2.6.0 (conformance
vectors updated, format unchanged; exact benchmark archive
size unchanged at 152,108 bytes). Residuals as v2.5.

## §7 Version negotiation + migration — pass
Unchanged from v2.5.

## §8 Poly-verbiage: implementations + codegen — pass
- **C++ (compile- + execution-verified).** Header-only C++17
  skeleton client via the IR (`generate_cpp`), mirroring C
  semantics: transport `std::function`s, typed args
  (`std::vector<T>`, `std::optional<T>`, `JsonText`
  catch-all), escaped JSON under a 1 MiB cap, fail-closed on
  overflow/non-finite, channel item callbacks.
  `examples/cpp/` drift-checked; g++ `-std=c++17 -Wall
  -Wextra -Werror` compile + runtime smoke (wire exactness,
  escaping, optional omission, `vector<bool>`, cap/missing-
  transport fail-closed), skip-with-reason without a compiler.
  Canonical binary codec `sdk/cpp/hum_binary.hpp` executes
  61/61 binary vectors byte-for-byte in the runner.
- **PHP (golden-output only — named residual).** PHP 8
  skeleton via the IR (`generate_php`): typed args classes,
  transport callables, `json_encode` + `JSON_THROW_ON_ERROR`
  under a 1 MiB cap, fail-closed structure, case-insensitive
  collision checks. `examples/php/` drift-checked, golden
  hashes pinned. **No PHP interpreter exists on the build
  host and none was installed; execution/syntax verification
  is not claimed.** The runner lists `php`
  unavailable-with-reason (no PHP binary codec in-tree).
- **HTML (escaping/drift/golden-verified).** Declarative
  `<hum-machine>`/`<hum-tool>`/`<hum-param>` rendering plus a
  static docs page (`generate_html*`, docs/HTML.md): every
  manifest string escaped for its context, static
  manifest-independent element script, hostile-manifest
  negative tests (payloads only escaped, exactly one script
  element, parser-verified attribute round-trip).
  `examples/html/` drift-checked. No runtime, no authority;
  runner lists `html` unavailable-with-reason.
- Runner measured 417 passed, 0 failed, 967
  skipped-with-reason across eight accounted implementations.
  Residual: non-binary surfaces still have no non-Python
  implementation to run against — the runner reports the gap
  per section; PHP additionally awaits a first run under a
  real interpreter.

## §9 Fuzz + property + chaos testing — pass
Unchanged from v2.5. Residual: line-edge coverage, short CI
soak, as v2.5.

## §10 Resource bounds + sandboxing — partial
Unchanged from v2.5. Capability matrix, macOS Seatbelt and
Windows Job Object layers landed with unit-tested pure
parts; **gap:** the macOS/Windows invocation paths were not
exercised on macOS/Windows hosts, Windows Job Objects bound
resources/processes only (no filesystem/network confinement,
brief post-spawn assignment window), `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by
design. New surfaces carry their own bounds (1 MiB args caps
in C++/PHP, binary codec caps identical to the other SDKs).

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.5, SBOM regenerated for 2.6.0, dist rebuilt with exact
counts, preflight `--full` all-pass (byte-identical rebuilds
+ signing dry-run; clean-tree scan now also covers
`.h`/`.hpp`/`.php`/`.html`). Residual: reproducibility scoped
to recorded toolchain.

## §12 Observability — pass
Unchanged from v2.5 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). Residuals as v2.5.

## §13 Efficiency — pass
Benchmark baselines re-recorded for 2.6.0 (16 metrics);
exact metrics unchanged (Rosetta archive 152,108 bytes,
envelope sizes, token counts); regression gate
all-within-tolerance. Codegen is build-time only; no hot
path changed.

## §14 Docs a stranger can implement from — pass
As v2.5, plus SPEC-v2.6-poly-verbiage.md, docs/HTML.md,
examples/cpp|php|html READMEs (PHP README states the
golden-only limit first), CODEGEN-IR target table extended
with per-language verification levels, README/docs-index/
mkdocs links to this audit and the v2.6 spec.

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
3. **PHP execution verification** (§8) — golden-output only;
   first run under PHP 8 (syntax + smoke against a stub
   transport) is a verification step, and a PHP binary codec
   would be needed before the runner can execute vectors for
   it. Low-medium: the generated structure is conservative
   PHP 8, but unexecuted code is unexecuted.
4. **PQ operations + session derivation in compiled
   binaries** (§4) — compiled clients negotiate and verify
   but offer classical ids only and do not derive session
   keys in-binary. Low.
5. **Non-binary conformance surfaces in non-Python
   implementations** (§8) — the runner reports the gap per
   section; closing it means growing the SDKs. Low.
6. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v2.6.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, and the
publish decision.
