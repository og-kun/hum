# Checklist audit — .hum 2.8.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 2.8.0, superseding
CHECKLIST-AUDIT-v2.7.md (12 pass / 2 partial / 0 fail at 845
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, no PHP interpreter): full
suite **865 tests, OK (skipped=2)** — both skips are the
SLH-DSA real-backend tests (`TestSlhDsaRealBackend`), host
OpenSSL 3.0.13 < 3.5, wiring proven against a fake-CLI harness;
conformance **173/173**, hum-core profile **110/110**,
standalone multi-language runner python 173/173 +
go/typescript/rust/cpp/c 61/61 binary each + php/html
unavailable-with-reason (478 passed, 0 failed, 906
skipped-with-reason), preflight `--full` all-pass including
the reproducible-build proof. Spec frozen at 1.8; wire formats
unchanged; no new error codes. Theme: compiled-binary
completeness — Go in-binary hybrid PQ operations, session-v2
derivation in Go + Rust binaries, header-only C11 binary codec
(SPEC-v2.8-compiled-binary.md), 20 new tests in
test_hum_v28.py. This closes the v2.7 audit's ranked residual
#5 (PQ operations + session derivation in compiled binaries).

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs.
No hand-rolled
cryptography: Go `crypto/mlkem`/`crypto/mldsa`, Rust dalek/aes/
ctr/hmac/sha2 crates already in the offline set, OpenSSL for
the Python reference.

Summary: **12 pass, 2 partial, 0 fail.** §4 is strengthened
(the Go binary now performs hybrid PQ in-binary and both
binaries derive transcript-bound session keys) but stays
partial: a PQ backend must still exist somewhere. §8 is
strengthened (C executes 61/61; five binary-codec surfaces now
run the vectors). §10 is unchanged.

## §1 Formal spec + grammar, frozen per version — pass
Unchanged, plus SPEC-v2.8-compiled-binary.md for the additive
2.8 surfaces (PQ exchange protocol and proof construction,
session-derive contract and refusal codes, C codec API and
ownership, honest limits stated before mechanisms). SPEC-v1.8
frozen; error registry unchanged (no new codes — the exchange
reuses `below_policy_floor`, `transcript_mismatch`,
`bad_confirmation_signature`, `malformed_share`,
`bad_hybrid_secret`, `pq_unavailable`); 9 JSON Schemas, drift
tests.

## §2 Canonical deterministic encoding — pass
Strengthened: a fifth executable binary-codec surface.
`sdk/c/hum_binary.h` (header-only C11, portable signed-128
integers without `__int128`, strict decoder, Python-identical
error codes) executes the 61 binary vectors byte-for-byte in
the conformance runner alongside Go/TypeScript/Rust/C++.
Residuals as v2.7 (domain-hash vector pins signing bytes where
the stdlib lacks SHA-256, now including C).

## §3 Capability security — pass
Unchanged from v2.7. The PQ exchange does not widen authority:
it is a key-establishment proof round gated by the same
identity rules (TOFU pinning, `require_identity` refuses
ephemeral identities, changed fingerprints refused); it grants
no tool access and encrypts no application traffic. Residual:
revocation freshness across processes remains an operator
responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
Strengthened, still partial. The Go compiled client implements
ML-KEM-768 + ML-DSA-65 in-binary (`crypto/mlkem` +
`crypto/mldsa`), offers the hybrid ids it can perform, meets a
PQ floor in `--alg-negotiate`, and performs hybrid share
generation/verification end to end in `--pq-exchange` against a
live Python machine (`POST /hum/pq-exchange`, capability
`pq-exchange-v1`), with tamper/downgrade negatives refused
in-binary and `--pq-selftest` proving the same offline. Both
compiled binaries derive session-v2 transcript-bound keys
byte-identical to Python (`--session-derive`, golden vectors;
unnegotiated labelled session-v1; stripped/tampered transcript
refused). **Gaps:** (a) a PQ backend must still exist somewhere
— Python needs the Go helper/toolchain or OpenSSL >= 3.5 for
SLH-DSA, and building the Go binary now requires a Go toolchain
carrying `crypto/mlkem`/`crypto/mldsa` (verified 1.27.5; older
toolchains fail the build, never silently downgrade);
(b) the Rust binary has no ML-KEM/ML-DSA backend in its offline
crate set — classical offer only, PQ operations refuse
`pq_unavailable` precisely; (c) ML-DSA exchange keys are
ephemeral per exchange (no stored PQ identity; TOFU unless
pinned or confirmation-bound); (d) `--session-derive` is not a
full compiled session endpoint (no hello/rekey/replay state).
Fail-closed throughout; no hand-rolled crypto.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v2.7. `--pq-selftest` and `--session-derive`
are offline surfaces; the exchange itself is one request/reply
round with no clock dependence. Residual as v2.7 (finality
reporting is not consensus).

## §6 Rosetta / archival bootstrap — pass
Archive hashes regenerated for HUM_VERSION 2.8.0 (conformance
vectors updated, format unchanged; benchmark archive size
unchanged at 153,634 bytes — version string same length, no
new error codes). Residuals as v2.7.

## §7 Version negotiation + migration — pass
Unchanged from v2.7. The PQ exchange carries `v: 1` and exact
field sets; unknown versions/shapes fail closed
(`malformed_share`). The `pq-exchange-v1` capability is
advertised in the handshake; peers that do not offer it are
never sent an exchange by the compiled client (negotiation
floor refuses first).

## §8 Poly-verbiage: implementations + codegen — pass
Strengthened: the C surface executes. Runner at audit time:
478 passed, 0 failed, 906 skipped-with-reason (python 173/173;
go/typescript/rust/cpp/c 61/61 binary each; php/html
unavailable-with-reason). C compiles under
`-std=c11 -Wall -Wextra -Werror` in the runner and skips with
the exact reason when no C compiler is present. PHP remains
golden-output only, HTML declarative; INFRAS remains
Python-only. Named, not claimed.

## §9 Fuzz + property + chaos testing — pass
Unchanged from v2.7, plus the v2.8 negative batteries: PQ
exchange tamper/downgrade (weakened selection, forged
transcript, stripped signature component, flipped ciphertext,
ciphertext-form share, bad proof) in Python and through a
tampering proxy against the Go binary; session-derive refusals
(tampered/stripped/peer-mismatched transcript, peer without
session-v2) in both binaries; C codec reject vectors with exact
error codes. Residual: line-edge coverage, short CI soak, as
v2.7.

## §10 Resource bounds + sandboxing — partial
Unchanged from v2.7. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
New surfaces carry their own bounds (exact share/signature
sizes and canonical base64 in the exchange; session-derive
input caps mirror `hum_limits`; C codec caps identical to
Python, counts checked before allocation).

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v2.7, SBOM regenerated for 2.8.0, dist rebuilt with exact
counts, preflight `--full` all-pass (byte-identical rebuilds +
signing dry-run; clean-tree scan). CI Go bumped to 1.27 (the
compiled Go client needs `crypto/mlkem`/`crypto/mldsa`), C
header syntax-checked in CI, runner `--only` list gains `c`.
Residual: reproducibility scoped to recorded toolchain.

## §12 Observability — pass
Unchanged from v2.7 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). Residuals as v2.7.

## §13 Efficiency — pass
Benchmark baselines re-recorded for 2.8.0 (16 metrics); exact
metrics unchanged (Rosetta archive 153,634 bytes; envelope
sizes and token counts unchanged); regression gate
all-within-tolerance. The PQ exchange and session derivation
are not on gated hot paths; no gated metric moved.

## §14 Docs a stranger can implement from — pass
As v2.7, plus SPEC-v2.8-compiled-binary.md (exchange wire
shapes, proof construction, session-derive contract, C API/
ownership/error codes, honest limits), README / docs-index /
mkdocs links to this audit and the v2.8 spec, SECURITY.md and
IMPLEMENTERS.md corrected where they stated compiled clients
offer classical ids only / session keys do not mix the
negotiation context. The spec states its limits before its
mechanisms.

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
**Ready to publish v2.8.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the INFRAS
open questions above, and the publish decision.
