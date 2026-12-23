# Checklist audit — .hum 2.7.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.7.0, superseding
CHECKLIST-AUDIT-v2.6.md (12 pass / 2 partial / 0 fail at 800
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C++ toolchains on PATH, no PHP interpreter): full
suite **845 tests, OK (skipped=2)** — both skips are the
SLH-DSA real-backend tests (`TestSlhDsaRealBackend`), host
OpenSSL 3.0.13 < 3.5, wiring proven against a fake-CLI harness;
conformance **173/173**, hum-core profile **110/110**,
standalone multi-language runner python 173/173 +
go/typescript/rust/cpp 61/61 binary each + c/php/html
unavailable-with-reason (417 passed, 0 failed, 967
skipped-with-reason), preflight `--full` all-pass including
the reproducible-build proof. Spec frozen at 1.8; wire formats
unchanged. Theme: INFRAS design layer — auditable
infrastructure-currency design plus workspace testnet
prototype (SPEC-v2.7-infras.md, docs/INFRAS.md,
`hum_infras.py`), 45 new tests in test_hum_v27.py.

**Hard limit, audited as part of this release:** INFRAS here is
design + testnet only. No token launch, no sale, no mainnet,
no value promise or offering of any kind appears in code or
docs; amounts are integer testnet accounting units and every
prototype entry is labelled `testnet: true` (non-testnet
entries are refused, test-pinned). The closed ANTE trading
engine is untouched.

Summary: **12 pass, 2 partial, 0 fail.** §3 and §5 are
strengthened (capability-gated ledger writes; DTN segment
merge with partition-tolerant finality reporting). §4 and §10
are unchanged. Named residuals from v2.6 remain (PHP execution
golden-only). New INFRAS residuals join the ranked list without
changing any section status: commitment privacy is not ZK
privacy, finality reporting is not a consensus protocol, and
the Logos relationship / privacy mechanism / consensus choice
are open questions for the owner, not settled facts.

## §1 Formal spec + grammar, frozen per version — pass
Unchanged, plus SPEC-v2.7-infras.md for the additive 2.7
design layer and docs/INFRAS.md as the plain-language guide.
SPEC-v1.8 frozen, GBNF grammar, error registry (45 INFRAS
codes added, layer `infras`, SPEC-v1.8 §14 table and
envelope/error schemas regenerated in lockstep), 9 JSON
Schemas, drift tests. The INFRAS spec marks its own open
questions (§10) instead of presenting proposals as decisions.

## §2 Canonical deterministic encoding — pass
Unchanged. INFRAS entries hash and sign over the existing
canonical JSON (`hum_capability.canonical_bytes`) with domain
separation; canonical order `(height, entry_hash)` and the
Merkle construction are specified exactly enough that the test
suite re-derives roots, proofs, and entry hashes from the spec
text without calling the module's verifier. Residuals as v2.6.

## §3 Capability security — pass
Strengthened: INFRAS writes go through the spine —
`infras.append` / `infras.import` as `.san` writes requiring
owner approval always and an attenuable capability token when
a policy decision point is configured; invalid drafts are
shape-validated before the gate so they consume neither
approval nor a capability use; every decision is audited by
hash. Test-pinned: no approver = refused, denial audited,
scope denial refused, missing chain refused. Residual:
revocation freshness across processes remains an operator
responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v2.6. **Gap:** a PQ backend must still exist
somewhere — a shipped helper binary, a Go toolchain, or
OpenSSL >= 3.5 for SLH-DSA; on a host with none, PQ ids refuse
rather than run (fail-closed by design, but still a
deployment-substrate dependence). INFRAS adds no cryptography:
SHA-256, canonical JSON, and `MachineIdentity` signatures
only; HMAC-signed entries are reported `unverifiable` without
the pairwise secret, never pretend-verified. The spec names
re-anchoring under new primitives as the ledger's migration
path. No hand-rolled crypto, no invented ZK.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Strengthened: INFRAS ledger segments export/import over the
v1.2 DTN bundle layer (logical-clock stamps, custody, lifetime
budgets; oversize segments fail closed at the bundle payload
cap). Partition merge is set union + deterministic canonical
order + conflict detection (double disbursement, flow
overspend, meter counter reuse) with explicit merge entries —
history is never rewritten. Finality is reported in levels
(provisional / partition-final / anchored) from signed,
witness-countersigned checkpoints. No wall clock participates
in ordering, expiry, or finality. Residual: this reports
finality; it is not a consensus protocol (see ranked gaps).

## §6 Rosetta / archival bootstrap — pass
Archive hashes regenerated for HUM_VERSION 2.7.0 (conformance
vectors updated, format unchanged; benchmark archive size
152,108 -> 153,634 bytes because the essentials embed the
error-code registry, which gained 45 INFRAS codes).
Residuals as v2.6.

## §7 Version negotiation + migration — pass
Unchanged from v2.6. INFRAS entries carry `hum_infras: "1"`
and unknown versions fail closed.

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged from v2.6 (C++ compile/execution-verified, PHP
golden-output only, HTML escaping/drift/golden-verified;
runner 417 passed, 0 failed, 967 skipped-with-reason). The
INFRAS prototype is Python-only in this release; its Merkle
and hashing constructions are specified for independent
re-implementation and the tests prove that path in Python, but
no non-Python INFRAS implementation exists yet — named here,
not claimed.

## §9 Fuzz + property + chaos testing — pass
Unchanged from v2.6, plus the INFRAS negative battery: tamper
(amount/agency/commitment edits, rehashed-forgery signature
failure), structural refusals (unknown fields, non-testnet,
bool amounts), proof forgery (sibling/root/index), unverified
or parentless imports refused wholesale, tampered bundles
refused. Residual: line-edge coverage, short CI soak, as v2.6.

## §10 Resource bounds + sandboxing — partial
Unchanged from v2.6. Capability matrix, macOS Seatbelt and
Windows Job Object layers landed with unit-tested pure parts;
**gap:** the macOS/Windows invocation paths were not exercised
on macOS/Windows hosts, Windows Job Objects bound
resources/processes only (no filesystem/network confinement,
brief post-spawn assignment window), `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
INFRAS carries its own bounds (entry/segment/ledger caps,
amount and memo caps, bundle payload cap on export).

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.6, SBOM regenerated for 2.7.0, dist rebuilt with exact
counts, preflight `--full` all-pass (byte-identical rebuilds +
signing dry-run; clean-tree scan). Residual: reproducibility
scoped to recorded toolchain.

## §12 Observability — pass
Unchanged from v2.6 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). INFRAS gate
decisions audit by hash in the same shape discipline.
Residuals as v2.6.

## §13 Efficiency — pass
Benchmark baselines re-recorded for 2.7.0 (16 metrics); exact
metrics unchanged except Rosetta archive bytes
(152,108 -> 153,634, error-registry growth in the essentials;
envelope sizes and token counts unchanged); regression gate
all-within-tolerance.
INFRAS is not on any hot path; no gated metric moved.

## §14 Docs a stranger can implement from — pass
As v2.6, plus SPEC-v2.7-infras.md (entry format, Merkle
construction, commitment/nullifier domains, finality levels,
threat model, open questions) and docs/INFRAS.md (plain-language
trace and non-expert verification walkthrough), README /
docs-index / mkdocs links to this audit and the v2.7 spec. The
spec states its hard limit and its honest gaps before its
mechanisms.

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
3. **INFRAS open design questions** — Logos relationship
   (proposal awaiting the owner's ruling), privacy mechanism
   slot (commitment privacy today; real ZK amount/eligibility
   proofs would be a reviewed dependency, never hand-rolled),
   and consensus choice (finality reporting is not consensus;
   witness selection and Sybil resistance are undecided).
   These gate any real deployment, which additionally needs
   independent security/legal/economic review. No deployment
   is claimed or implied by this release.
4. **PHP execution verification** (§8) — golden-output only;
   first run under PHP 8 (syntax + smoke against a stub
   transport) is a verification step, and a PHP binary codec
   would be needed before the runner can execute vectors for
   it. Low-medium: the generated structure is conservative
   PHP 8, but unexecuted code is unexecuted.
5. **PQ operations + session derivation in compiled
   binaries** (§4) — compiled clients negotiate and verify
   but offer classical ids only and do not derive session
   keys in-binary. Low.
6. **Non-binary conformance surfaces in non-Python
   implementations** (§8) — the runner reports the gap per
   section; closing it means growing the SDKs. INFRAS is
   likewise Python-only until a second implementation
   re-derives it from the spec. Low.
7. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v2.7.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the INFRAS
open questions above, and the publish decision.
