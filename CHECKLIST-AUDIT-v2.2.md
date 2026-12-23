# Checklist audit — .hum 2.2.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.2.0, superseding
CHECKLIST-AUDIT-v2.0.md (9 pass / 5 partial / 0 fail at 604
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time: full suite **689 tests** (see release
verification), conformance **173/173**, hum-core profile
**110/110**. Spec frozen at 1.8; wire formats unchanged from
1.9. All five v2.0 partials have landed work since; two remain
partial for honest substrate reasons stated below.

Summary: **12 pass, 2 partial, 0 fail.**

## §1 Formal spec + grammar, frozen per version — pass
Unchanged from v2.0 audit: SPEC-v1.8 frozen, GBNF grammar,
236-code error registry generated into spec, 9 JSON Schemas,
drift tests. Routing addition specified in SPEC-v2.2-routing.md.

## §2 Canonical deterministic encoding — pass
Unchanged: canonical JSON + binary, 61 binary vectors,
cross-language byte equality (Python/Go/TypeScript/Rust, plus
C skeleton codegen). Residual: canonical JSON float spelling
host-dependent; binary pins floats.

## §3 Capability security — pass
Unchanged: attenuable tokens, deny-by-default PDP, gate order
proven, negative tests. Residual: revocation freshness across
processes is an operator responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
- SLH-DSA-SHA2-128s (FIPS 205) graduated from reserved to
  implemented behind optional OpenSSL >= 3.5 CLI backend,
  capability-detected, hybrid ed25519+SLH-DSA; ML-KEM/ML-DSA
  via Go stdlib helper; negotiation offers each PQ id only
  where its backend works, fail-closed `pq_unavailable`
  elsewhere. No hand-rolled primitives.
- **Gap:** PQ still depends on host backends (Go toolchain /
  OpenSSL >= 3.5); on hosts without them PQ ids refuse rather
  than run. Session-internal algorithm negotiation in compiled
  binaries remains adapter-level. This is a deployment-substrate
  partial, not a design gap.

## §5 Delay-tolerant, clock-independent, offline-first — pass
- Bundle layer as v2.0, plus `hum_routing.py`: contact-graph
  RouteTable with explainable Dijkstra decisions and static
  overrides, BundleNode forwarding over a real HTTP binding
  (POST /hum/bundle, summary + anti-entropy sync), opportunistic
  DTN handoff, custody transfer over the wire gated on signed
  acks; no route / peer down = bundle retained, never dropped.
  9 routing tests incl. 3-node routed delivery over loopback.
- Residual: exactly-once bounded by seen-set caps; relay-mutable
  fields outside signed core by design; non-HTTP transports
  (radio, sneakernet) remain operator adapters over the same
  bundle format.

## §6 Rosetta / archival bootstrap — pass
Unchanged; archive hashes regenerated for HUM_VERSION 2.2.0,
format unchanged. Residual: hashes are not authenticity; one
parity block repairs one block.

## §7 Version negotiation + migration — pass
Unchanged: per-format negotiation, downgrade refusal, migration
translators with golden tests, deprecation policy explicit.

## §8 Poly-verbiage: implementations + codegen — pass
- Explicit codegen IR (`hum_ir.py`, hum-ir/1, docs/CODEGEN-IR.md):
  manifest → ToolDef → IR → TypeScript/Rust/Go/C emitters,
  type grammar parsed once, pre-IR output golden-pinned.
- Fourth language C: header-only C11 skeleton, gcc/clang
  compile-verified `-Wall -Wextra -Werror` + runtime smoke,
  examples/c drift-checked.
- Residual: non-Python implementations prove conformance via
  vectors in the suite, not a standalone multi-language runner.

## §9 Fuzz + property + chaos testing — pass
- Coverage-guided engine (line-edge via sys.settrace, AFL-style
  energy-scheduled corpus pool, crossover), wall-clock soak
  runner with crash artifacts, greedy corpus minimization;
  CI guided short mode; docs/FUZZING.md; test_hum_fuzz_guided.py.
- Property + chaos suites as v2.0. Residual: coverage is
  line-edge, not branch; soak duration in CI is short by design.

## §10 Resource bounds + sandboxing — partial
- Bounds everywhere with hostile-input tests, as v2.0.
- OS-level sandbox landed (`hum_sandbox.py`, docs/SANDBOX.md):
  subprocess isolation, scrubbed env, output cap, timeout kill,
  POSIX rlimits, PR_SET_NO_NEW_PRIVS, Landlock filesystem
  confinement (+ TCP denial ABI >= 4), seccomp-BPF denylist;
  default `required` fails closed `sandbox_unavailable`, never
  silent downgrade; 17 tests.
- **Gap:** Landlock/seccomp are Linux substrates; other OSes get
  the subprocess/rlimit layer or fail closed under `required`.
  In-process callables remain trusted-by-registration by design.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.0, plus: sdist name canonicalized across setuptools
versions, SBOM regeneration environment-independent (byte-
identical on Python 3.9–3.13, tomllib-less fallback pinned by
test), CI installs build tooling and runs the suite on
3.9/3.11/3.12/3.13 + Go/Rust/TypeScript/compiled E2E.
Residual: reproducibility scoped to recorded toolchain.

## §12 Observability — pass
As v2.0: metrics, hum-audit/1, trace propagation, hum-health/1,
log-injection-safe encoding. Residual: no OpenTelemetry exporter
or unauthenticated health endpoint in-tree, by design.

## §13 Efficiency — pass
As v2.0: benchmark suite + baselines + advisory regression gate,
token budget 450 vs 1,962 est. tokens (ratio 0.229), binary vs
text measured honestly.

## §14 Docs a stranger can implement from — pass
As v2.0, plus docs/REGISTERS.md (.chan equal billing),
docs/SANDBOX.md, docs/FUZZING.md, docs/CODEGEN-IR.md,
SPEC-v2.2-routing.md, this audit. Repo URLs point at the
canonical og-kun/hum.

## Remaining gaps, ranked
1. **PQ backend dependence** (§4) — needs Go or OpenSSL >= 3.5
   on host; fail-closed elsewhere. Medium, rising with quantum
   timelines; vendoring decision is the owner's.
2. **Sandbox substrate portability** (§10) — Linux Landlock/
   seccomp; macOS/Windows isolation is operator layer. Medium
   for non-Linux hostile-tool deployments.
3. **Session-internal algorithm negotiation in compiled
   binaries** (§4) — adapter-level. Low.
4. **Standalone multi-language conformance runner** (§8). Low.
5. **Observability exporters** (§12) — operator layer by design.
   Low.

## Ready-to-publish assessment
**Ready to publish v2.2.0, pending the owner's explicit word.**
Publish bundle prepared locally (tree tarball, paths, dist
artifacts, release notes); nothing pushed or uploaded by this
audit. Procedural items remain the owner's: signing fingerprint
publication, PyPI/Sponsors accounts, and the publish decision.
