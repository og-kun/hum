# Checklist audit — .hum 3.4.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.4.0, superseding
CHECKLIST-AUDIT-v3.3.md (12 pass / 2 partial / 0 fail at 983
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, Node v24 present, no PHP
interpreter, no wasm32 Rust target): full suite **1009
tests, OK (skipped=2)** — both skips are the SLH-DSA
real-backend tests (`TestSlhDsaRealBackend`), host OpenSSL
3.0.13 < 3.5, wiring proven against a fake-CLI harness;
conformance **173/173**, hum-core profile **110/110**, standalone
multi-language runner python 173/173 + go/typescript/rust/cpp/c
61/61 binary each + php/html unavailable-with-reason (478
passed, 0 failed, 906 skipped-with-reason),
preflight `--full` all-pass including the reproducible-build
proof. Theme: deployment + disaster-recovery maturity —
generated/validated deployment templates (Dockerfile, systemd,
launchd), signed hash-chained backup/restore with private
identity excluded by design, v2.1-era upgrade through the real
migration translators, downgrade refusal where unsafe, and a
measured chaos drill suite; pre-3.4 wire formats unchanged,
`SPEC_VERSION` stays 3.0, 7 new deploy error codes (registry
336 -> 343), one new schema; 23 new tests in
test_hum_v34.py. Nothing was deployed anywhere.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs.
No hand-rolled
cryptography was added. No secrets in backup artifacts:
private identity files are excluded by design and named in
every archive. Owner approval is never bypassed by restore:
it is an approved write, fail-closed, and rendering a deploy
template deploys nothing.

Summary: **12 pass, 2 partial, 0 fail.** §5, §7, §9, §11, and
§14 are strengthened (signed backup/restore drill, upgrade/
downgrade path, chaos drills with runbook entries, deploy
templates in the release inventory, deploy spec/guide). §4 and
§10 are unchanged partials.

## §1 Formal spec + grammar, frozen per version — pass
SPEC-v3.0.md remains the single frozen consolidated
specification; SPEC-v3.4-deploy.md is the normative additive
profile for the v3.4 deploy surfaces and states the
no-pre-3.4-wire-change contract up front. Registry tables
remain drift-tested (test_hum_v18_spec.py, test_hum_v30.py):
the 7 new deploy codes are registered in `hum_errors` and
mirrored into SPEC-v1.8 §14, SPEC-v3.0 §18, the Rosetta
essentials registry section, and `schema/error.schema.json`;
the new backup schema is generated from code constants and
listed in SPEC-v3.0 §20. `SPEC_VERSION` stays 3.0 because no
pre-3.4 wire format changed; the backup format is versioned
`hum-backup/1` and must-reject unknown fields.

## §2 Canonical deterministic encoding — pass
Unchanged from v3.3. All 61 binary conformance vectors execute
byte-for-byte on five non-Python surfaces plus Python. Backup
entries hash and sign over the same strict canonical JSON
(`hum_capability.canonical_bytes`), domain-separated per
record kind; archive bytes are canonical JSON, so the same
state at the same tick under the same identity produces the
same archive. No encoding bytes moved in 3.4. Residuals as
v3.3.

## §3 Capability security — pass
Unchanged mechanism, one new write surface held to the spine:
restore requires owner approval (API approver or CLI `--yes`),
fails closed without it, and a capability never substitutes.
Backup signing uses the persisted identity; an unsigned
archive requires explicit owner acceptance, and HMAC-signed
archives are labelled unverifiable without the pairwise
secret rather than silently trusted. Residuals as v3.3
(revocation freshness, partitioned accounting).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v3.3. **Gaps:** (a) a PQ backend must still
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
hand-rolled crypto. Backup records sign with the same identity
machinery (Ed25519, HMAC pairwise labelled unverifiable
without the secret).

## §5 Delay-tolerant, clock-independent, offline-first — pass
Strengthened: machine state now has a signed, hash-chained
backup format with a proven restore drill (backup -> wipe ->
restore -> byte-identical state + audit-ledger chain
continuity, tampered archive refused before any byte lands).
Backup freshness is a logical-tick decision; the clock-jump
drill measures identical decisions under ±10-year wall
offsets. Partition heal merges disjoint state by hash-chain
union and names divergent same-file conflicts instead of
silent overwrite. Residual as v3.3 (partitioned accounting is
detected at merge, not prevented across the partition;
finality reporting is not consensus).

## §6 Rosetta / archival bootstrap — pass
Essentials gain a deploy section (§15) and the regenerated
343-code registry section; archive format still 1, 64 KiB-
payload archive now 173,420 bytes (2.646179x), measured and
recorded in SPEC-v3.0 and the benchmark baselines. The three
create-verify archive hashes in the conformance vectors were
regenerated for `HUM_VERSION` 3.4.0 and the grown essentials.
Residuals as v3.3 (hashes detect rot, they do not
authenticate).

## §7 Version negotiation + migration — pass
Strengthened with an exercised upgrade path: a v2.1-era
artifact set (envelope 0.1, `@`-register manifest, 0.1
handshake, `hum_state` 0.7) upgrades end to end through the
real `hum_migrate` translators with lossy steps reported,
never silent; unknown source versions refuse (`bad_upgrade`).
Downgrade that would silently drop harness/evolve/deploy/
backup state refuses (`downgrade_unsafe`). Handshakes still
advertise supported spec versions ["1.8", "3.0"], current
"3.0"; a 3.3 peer and a 3.4 peer negotiate spec 3.0 with
identical wire versions on every pre-3.4 format. The
conformance vectors are byte-identical to 3.3.0 except the
three Rosetta create-verify archive hashes.

## §8 Poly-verbiage: implementations + codegen — pass
Unchanged from v3.3 (MCP server mode, lossless adapters, WASM
codec ready to build with the wasm32 target absence named
precisely; runner 478 passed, 0 failed,
906 skipped-with-reason). The deploy layer is
Python-only in 3.4, specified in SPEC-v3.4-deploy.md with a
schema so a second implementation can re-derive it; named,
not claimed as poly-verbiage. PHP remains golden-output only,
HTML declarative.

## §9 Fuzz + property + chaos testing — pass
Strengthened with the chaos drill suite (`hum drills`, 4
drills measured against the real code paths) and 23 new
deploy/backup/upgrade tests: kill-mid-write old-or-new
completeness, disk-full audit refusal before execution
(measured 0 tool executions), clock-jump decision invariance,
partition-heal union with named conflicts, restore drill,
tamper refusal writing nothing, approval/force gates, secret
exclusion, template root/fetch/personal-path refusal.
RUNBOOK.md §12 carries the operator entries with the measured
outcomes. Pre-publish fix: the soak runner guarantees a
minimum iteration floor per surface
(`SOAK_MIN_ITERATIONS_PER_SURFACE`), so a short soak under load
can no longer starve later surfaces to zero executions;
regression tests simulate a slow first surface consuming the
whole budget, crash propagation in the floor phase, and the
floor bounds. Residual: line-edge coverage granularity; long
soaks remain owner-run beyond the bounded in-suite budget.

## §10 Resource bounds + sandboxing — partial
Unchanged from v3.3. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
Deploy surfaces are bounded (64 MiB backup cap, entry caps,
template size caps) and add no execution path: templates are
data, validators are structural, and nothing in the deploy
layer executes template content. Deployment templates
themselves are validated for shape only — a template passing
validation does not prove a given host is configured safely,
and no template has been deployed by the project.

## §11 Reproducible builds, SBOM, signed artifacts — pass
Strengthened: SBOM regenerated for 3.4.0 (new module, spec,
guide, checklist, schema, and `deploy/` templates
inventoried), dist rebuilt with exact counts, preflight
`--full` all-pass (byte-identical rebuilds + signing dry-run;
clean-tree scan). Wheel data-files and MANIFEST.in carry the
deploy templates, SPEC-v3.4-deploy.md, docs/DEPLOY.md, and
this checklist. Release manifest records spec_version 3.0.
Residual: reproducibility scoped to recorded toolchain.

## §12 Observability — pass
Unchanged from v3.3 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). Backup/restore and
drill outcomes are structured JSON reports with hashes, never
raw secret content; the Dockerfile healthcheck uses
`hum doctor`. Residuals as v3.3 (JSON exporter, not
protobuf/gRPC).

## §13 Efficiency — pass
No hot path changed in 3.4; the deploy layer is operator
tooling off the envelope/binary paths, and gated exact
benchmark metrics do not move except the Rosetta archive-size
metric, re-measured at 173,420 bytes for the grown essentials
and recorded in the baselines. Timed baselines are the 2.9.0
recording, as in 3.3.

## §14 Docs a stranger can implement from — pass
Strengthened: SPEC-v3.4-deploy.md specifies the templates,
backup format, restore contract, upgrade/downgrade rules, and
chaos drills with error codes and honest limits (including
what backup confidentiality and identity escrow are *not*);
docs/DEPLOY.md is the operator guide; both are linked from
README, mkdocs, and the docs index, with `hum_deploy.py` in
the README module index (29 modules), all drift-tested
(test_hum_v34.py joins the v3.0 completeness tests).
`docs/DRAFT-harness2-story.md` remains the one deliberate
exclusion (draft, excluded from sdist and nav by name).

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
3. **Backup confidentiality + identity escrow** (§5) —
   archives are integrity-protected, not encrypted, and
   private identity files are excluded by design with no
   escrow; operators encrypt at rest and vault identity
   separately. Deliberate, documented, and the safe default;
   an encrypted-to-owner escrow would need a reviewed
   construction, never hand-rolled. Low-medium.
4. **Deployment templates unexercised on real hosts** (§10)
   — generated and structurally validated, drift-tested, but
   no image was built and no unit/plist was loaded by this
   project; first real deployment is a verification step on
   the operator's host. Low-medium: the gap is host
   verification, not template shape.
5. **WASM target absence** (§8) — the crate, ABI, build
   script, and Node verifier ship ready and native-tested,
   but no `.wasm` artifact exists until the owner installs
   the wasm32 std component (one online step) and runs
   build + verify. Until then WASM is readiness, not reach.
   Low-medium: the gap is a toolchain component, not code.
6. **INFRAS open design questions** — Logos relationship
   (proposal awaiting the owner's ruling), privacy mechanism
   slot (commitment privacy today; real ZK amount/eligibility
   proofs would be a reviewed dependency, never hand-rolled),
   and consensus choice (finality reporting is not consensus;
   witness selection and Sybil resistance are undecided).
   These gate any real deployment, which additionally needs
   independent security/legal/economic review. No deployment
   is claimed or implied by this release.
7. **Evolve/harness partitioned accounting** (§3/§5) —
   budgets and capability use-counts are only as strong as
   the shared state; partitioned evolvers can each spend
   budget the other spent, detected at merge rather than
   prevented across the partition. Low-medium: named in
   SPEC-v3.3 §10, fail-closed locally.
8. **Rust PQ backend absence** (§4) — the Rust compiled
   client offers classical ids only and refuses PQ operations
   `pq_unavailable`; closing it means adding reviewed
   ML-KEM/ML-DSA crates to its offline set (widening the
   first-build network surface) or a helper path. Low-medium:
   the Go binary covers the PQ surface today.
9. **PHP execution verification** (§8) — golden-output only;
   first run under PHP 8 (syntax + smoke against a stub
   transport) is a verification step. Low-medium: the
   generated structure is conservative PHP 8, but unexecuted
   code is unexecuted.
10. **Non-binary conformance surfaces in non-Python
    implementations** (§8) — the runner reports the gap per
    section; closing it means growing the SDKs. INFRAS, the
    harness layer, the evolve layer, and now the deploy layer
    are likewise Python-only until a second implementation
    re-derives them from the specs. Low.
11. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
    JSON exporter landed; operators needing lower hot-path
    cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v3.4.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed, uploaded, or
deployed by this audit. Procedural items remain the owner's:
signing fingerprint publication, PyPI/Sponsors accounts, the
wasm32 target install, the INFRAS open questions above, and
the publish decision.
