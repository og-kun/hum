# Checklist audit — .hum 3.6.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.6.0, superseding
CHECKLIST-AUDIT-v3.5.md (12 pass / 2 partial / 0 fail at 1036
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, Node v24 present, no PHP
interpreter, no Ruby interpreter, no solc, no Move toolchain,
no Vyper compiler, no Cairo toolchain, no wasm32 Rust
target): full suite **1053 tests, OK (skipped=2)** — both skips
are the SLH-DSA real-backend tests (`TestSlhDsaRealBackend`),
host OpenSSL 3.0.13 < 3.5, wiring proven against a fake-CLI
harness; conformance **173/173**, hum-core profile **110/110**,
standalone multi-language runner python 173/173 +
go/typescript/rust/cpp/c 61/61 binary each +
ruby/php/solidity/move/vyper/cairo/html
unavailable-with-reason (478 passed, 0 failed, 1771
skipped-with-reason), preflight `--full` all-pass including the
reproducible-build proof. Theme: language-expansion batch 2 —
Move (Aptos-style module + spine resource; no Sui claim),
Vyper (contract, internal hooks fail closed), and Cairo
(Starknet interface + contract module) spine adapters
(owner-approved write gate, fail-closed capability hook,
audit events, no value-transfer surface), following the v3.5
Solidity pattern, with the tier table (`docs/LANGUAGES.md`)
updated (Move/Vyper/Cairo Tier 3 planned → Tier 2
golden/structure); pre-3.6 wire formats unchanged,
`SPEC_VERSION` stays 3.0, no new error codes (registry stays
343), no new schemas; 17 new tests in test_hum_v36.py. Nothing
was deployed anywhere; no Move, Vyper, or Cairo code was
compiled or deployed on this host.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs,
including the Move/Vyper/Cairo surfaces (no value-transfer
function is generated in any of them). No hand-rolled cryptography was added
(generated hashing is each platform's standard/core library:
Move `std::hash`/`std::bcs`, Vyper `keccak256`/`abi_encode`,
Cairo core Poseidon; generator-side tool-id derivation is
stdlib `hashlib`). None of the three generated surfaces can
bypass fail-closed owner approval: a write function only
records a pending request, execution requires recorded
owner-only approval plus a capability check, and the
capability hook defaults to deny.

Summary: **12 pass, 2 partial, 0 fail.** §1, §3, §6, §7, §8,
§9, §11, §12, and §14 are strengthened (three new spine-adapter
targets, tier-table promotion, runner accounting for
move/vyper/cairo, golden/structure spine tests). §4 and §10
are unchanged partials. The new targets' compile verification
is a named residual gap under §8, exactly as Solidity's is —
it does not change the §8 status, which has always counted
golden-only targets honestly rather than claiming execution.

## §1 Formal spec + grammar, frozen per version — pass
SPEC-v3.0.md remains the single frozen consolidated
specification; SPEC-v3.6-languages.md is the normative additive
profile for the v3.6 language surfaces and states the
no-pre-3.6-wire-change contract and the golden/structure
verification levels up front. Registry tables remain
drift-tested (test_hum_v18_spec.py, test_hum_v30.py): no new
error codes or schemas were added, so the registry (343) and
schema tables are unchanged; SPEC-v3.6-languages.md is listed
in SPEC-v3.0 Appendix B and linked from README, mkdocs, and the
docs index (drift-tested). `SPEC_VERSION` stays 3.0 because no
pre-3.6 wire format changed.

## §2 Canonical deterministic encoding — pass
Unchanged mechanism and bytes. No new binary codec ships in
3.6 (Move/Vyper/Cairo are spine-adapter skeletons, not codecs,
and the runner says so). The five executed non-Python surfaces
plus Python still run all 61 binary vectors byte-for-byte;
Ruby's codec remains golden/structure here and executes when
Ruby is present. Residuals as v3.5.

## §3 Capability security — pass
Unchanged mechanism, three new surfaces held to the spine.
Move, Vyper, and Cairo each: write functions record pending
requests only, `approve_write` is owner-only (capability never
substitutes for owner approval), `execute_write` requires
recorded approval plus a fresh capability check and marks
executed before the operator hook runs, the capability hook
defaults to false, every transition emits an audit event,
ownership transfer is two-step, and a write channel stays
behind the gate. These properties are asserted structurally
in test_hum_v36.py (single execution-hook call site per
language, default-deny hook, no value surface). Residuals as
v3.5, plus Move/Vyper/Cairo compile/gate-transition execution
(gaps 9–11).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v3.5. **Gaps:** (a) a PQ backend must still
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
hand-rolled crypto. Generated Move/Vyper/Cairo hashing uses
each platform's standard/core library only.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v3.5. The new surfaces add no clock, network,
or state dependency: Move/Vyper/Cairo generation are
deterministic functions of the IR, and the generated adapters
record logical request/subscription ids from nonces, not wall
time. Residual as v3.5.

## §6 Rosetta / archival bootstrap — pass
Essentials gain a language-expansion batch-2 section (§17);
archive format still 1, 64 KiB-payload archive now 178,974
bytes (2.730927x), measured and recorded in SPEC-v3.0 and the
benchmark baselines. The three create-verify archive hashes in
the conformance vectors were regenerated for `HUM_VERSION`
3.6.0 and the grown essentials. Residuals as v3.5 (hashes
detect rot, they do not authenticate).

## §7 Version negotiation + migration — pass
Unchanged negotiation: handshakes advertise supported spec
versions ["1.8", "3.0"], current "3.0"; a 3.5 peer and a 3.6
peer negotiate spec 3.0 with identical wire versions on every
pre-3.6 format. The upgrade path knows 3.6.0
(`KNOWN_PACKAGE_VERSIONS`, default upgrade target 3.6.0);
downgrade refusal is unchanged. The conformance vectors are
byte-identical to 3.5.0 except the three Rosetta create-verify
archive hashes.

## §8 Poly-verbiage: implementations + codegen — pass
Strengthened: three new IR emitters (Move, Vyper, Cairo)
consume the same `hum-ir/1` contract with no manifest/type
re-parsing, deterministic output, golden hashes for
sample/compound/empty inputs, hostile-manifest negatives, and
drift-checked examples (`examples/move/`, `examples/vyper/`,
`examples/cairo/`). `docs/LANGUAGES.md` moves Move/Vyper/Cairo
from Tier 3 planned to Tier 2 golden/structure (Tact, Anchor,
CosmWasm remain planned). Runner accounting covers
move/vyper/cairo (478 passed, 0 failed, 1771
skipped-with-reason). Honest limits, unchanged in kind: Move,
Vyper, and Cairo are golden/structure only on this host (no
toolchains — gaps 9–11; Move is Aptos-style with no Sui
claim), as Ruby/Solidity/PHP remain, HTML declarative, WASM
readiness. The deploy/harness/evolve/INFRAS layers remain
Python-only until a second implementation re-derives them
from the specs.

## §9 Fuzz + property + chaos testing — pass
Strengthened with 17 new tests: golden/determinism/IR
equivalence for all three emitters, type mapping, wire
exactness, hostile-manifest injection negatives (literal/
comment containment per language), collision and client-name
refusal, write-gate structure (single execution-hook call
site, approval-before-execution checks, default-deny
capability, audit events, no value surface, write-channel
gate, spine-name collision renaming), CLI and example drift,
and runner accounting for move/vyper/cairo. Chaos drills
unchanged. Residual: line-edge coverage granularity; long
soaks remain owner-run beyond the bounded in-suite budget;
Move/Vyper/Cairo execution-path testing awaits their
toolchains (gaps 9–11).

## §10 Resource bounds + sandboxing — partial
Unchanged from v3.5. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows additionally
lacks filesystem/network confinement. In-process callables
remain trusted-by-registration by design. New surfaces are
bounded: generation is bounded by the IR caps; Vyper types
carry explicit bounds (`String[1024]`/`String[4096]`,
`DynArray[T, 64]`); the generated adapters' state growth is
one record per write request/subscription (operator-visible,
audit-evented), with no unbounded loops generated.

## §11 Reproducible builds, SBOM, signed artifacts — pass
Strengthened: SBOM regenerated for 3.6.0 (new spec, checklist,
and Move/Vyper/Cairo examples inventoried), dist rebuilt with
exact counts, preflight `--full` all-pass (byte-identical
rebuilds + signing dry-run; clean-tree scan now covering
`.move`/`.vy`/`.cairo`). Wheel data-files and MANIFEST.in
carry SPEC-v3.6-languages.md and CHECKLIST-AUDIT-v3.6.md; the
sdist carries the new examples. Release manifest records
spec_version 3.0. Residual: reproducibility scoped to recorded
toolchain.

## §12 Observability — pass
Unchanged from v3.5. The three adapters' audit events are
their observability surface (every call and spine transition
evented with caller, tool id, exact wire name/register, and
args hash).

## §13 Efficiency — pass
No hot path changed in 3.6; the new emitters are codegen
surfaces off the envelope/binary hot paths, and gated exact
benchmark metrics do not move except the Rosetta archive-size
metric, re-measured at 178,974 bytes for the grown essentials
and recorded in the baselines. Timed baselines are the 2.9.0
recording, as in 3.5.

## §14 Docs a stranger can implement from — pass
Strengthened: SPEC-v3.6-languages.md specifies the Move,
Vyper, and Cairo targets, the shared spine contract, runner
accounting, and honest verification levels (including the
Aptos-style/no-Sui-claim boundary); docs/LANGUAGES.md and
docs/CODEGEN-IR.md carry the updated tier/target tables; all
are linked from README, mkdocs, and the docs index, with
drift-checked examples and READMEs stating the
golden/structure limits first. `docs/DRAFT-harness2-story.md`
remains the one deliberate exclusion (draft, excluded from
sdist and nav by name).

## Remaining gaps, ranked
1. **PQ backend presence** (§4) — a helper binary, Go
   toolchain (also to build the Go compiled client), or
   OpenSSL >= 3.5 must exist on the host; fail-closed
   elsewhere. Medium, rising with quantum timelines.
2. **Sandbox invocation verification on macOS/Windows** (§10)
   — mechanisms landed and capability-detected, pure parts
   unit-tested, but not run on their own OSes; Windows
   additionally lacks filesystem/network confinement. Medium
   for non-Linux hostile-tool deployments; first deployment
   there is a verification step.
3. **Backup confidentiality + identity escrow** (§5) — archives
   are integrity-protected, not encrypted, and private identity
   files are excluded by design with no escrow; operators
   encrypt at rest and vault identity separately. Deliberate,
   documented, and the safe default; an encrypted-to-owner
   escrow would need a reviewed construction, never
   hand-rolled. Low-medium.
4. **Deployment templates unexercised on real hosts** (§10) —
   generated and structurally validated, drift-tested, but no
   image was built and no unit/plist was loaded by this
   project; first real deployment is a verification step on
   the operator's host. Low-medium: the gap is host
   verification, not template shape.
5. **WASM target absence** (§8) — the crate, ABI, build script,
   and Node verifier ship ready and native-tested, but no
   `.wasm` artifact exists until the owner installs the wasm32
   std component (one online step) and runs build + verify.
   Until then WASM is readiness, not reach. Low-medium: the
   gap is a toolchain component, not code.
6. **INFRAS open design questions** — Logos relationship
   (proposal awaiting the owner's ruling), privacy mechanism
   slot (commitment privacy today; real ZK amount/eligibility
   proofs would be a reviewed dependency, never hand-rolled),
   and consensus choice (finality reporting is not consensus;
   witness selection and Sybil resistance are undecided).
   These gate any real deployment, which additionally needs
   independent security/legal/economic review. No deployment
   is claimed or implied by this release.
7. **Evolve/harness partitioned accounting** (§3/§5) — budgets
   and capability use-counts are only as strong as the shared
   state; partitioned evolvers can each spend budget the other
   spent, detected at merge rather than prevented across the
   partition. Low-medium: named in SPEC-v3.3 §10, fail-closed
   locally.
8. **Rust PQ backend absence** (§4) — the Rust compiled client
   offers classical ids only and refuses PQ operations
   `pq_unavailable`; closing it means adding reviewed
   ML-KEM/ML-DSA crates to its offline set (widening the
   first-build network surface) or a helper path. Low-medium:
   the Go binary covers the PQ surface today.
9. **Move compile + gate-transition verification** (§8) —
   golden/structure only; first Aptos Move package build, unit
   tests of the write-gate transitions, and testnet deployment
   are verification steps, and a Sui port must re-derive
   storage/events/entry points. Low-medium: the spine
   properties are structurally asserted, but uncompiled module
   code is uncompiled, and no deployment is claimed.
10. **Vyper compile + gate-transition verification** (§8) —
    golden/structure only; first Vyper ~0.4 compile, gate unit
    tests, and testnet deployment are verification steps.
    Low-medium, same reasoning as gap 9.
11. **Cairo compile + gate-transition verification** (§8) —
    golden/structure only; first `scarb build`, gate unit
    tests, and testnet deployment are verification steps.
    Low-medium, same reasoning as gap 9.
12. **Ruby/Solidity/PHP execution verification** (§8) —
    golden/structure or golden-output only, as in v3.5; first
    run/compile under Ruby 3 / solc ^0.8.24 / PHP 8 is a
    verification step. Low-medium.
13. **Non-binary conformance surfaces in non-Python
    implementations** (§8) — the runner reports the gap per
    section; closing it means growing the SDKs. INFRAS, the
    harness layer, the evolve layer, and the deploy layer are
    likewise Python-only until a second implementation
    re-derives them from the specs. Low.
14. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
    JSON exporter landed; operators needing lower hot-path
    cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v3.6.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed, uploaded, or
deployed by this audit. Procedural items remain the owner's:
signing fingerprint publication, PyPI/Sponsors accounts, the
wasm32 target install, Move/Vyper/Cairo first-compile
verification, the INFRAS open questions above, and the publish
decision.
