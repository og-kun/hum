# Checklist audit — .hum 3.5.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.5.0, superseding
CHECKLIST-AUDIT-v3.4.md (12 pass / 2 partial / 0 fail at 1009
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, Node v24 present, no PHP
interpreter, no Ruby interpreter, no solc, no wasm32 Rust
target): full suite **1036 tests, OK (skipped=2)** — both skips
are the SLH-DSA real-backend tests (`TestSlhDsaRealBackend`),
host OpenSSL 3.0.13 < 3.5, wiring proven against a fake-CLI
harness; conformance **173/173**, hum-core profile **110/110**,
standalone multi-language runner python 173/173 +
go/typescript/rust/cpp/c 61/61 binary each + ruby/php/solidity/
html unavailable-with-reason (478 passed, 0 failed, 1252
skipped-with-reason), preflight `--full` all-pass including the
reproducible-build proof. Theme: language-expansion tier start
(owner direction: Ruby first, then blockchain-imperative
languages) — Ruby typed skeleton client + canonical binary
codec, Solidity/EVM contract interface + abstract spine-adapter
contract (owner-approved write gate, fail-closed capability
hook, audit events, ABI JSON, no value-transfer surface), and
the tier table (`docs/LANGUAGES.md`) with per-language
verification levels; pre-3.5 wire formats unchanged,
`SPEC_VERSION` stays 3.0, no new error codes (registry stays
343), no new schemas; 27 new tests in test_hum_v35.py. Nothing
was deployed anywhere; no contract was compiled or deployed,
and no Ruby code was executed on this host.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs,
including the Solidity surface (no payable/value-transfer
function is generated). No hand-rolled cryptography was added (Ruby hashing/
HMAC are stdlib `digest`/`openssl`). The Solidity contract
surface cannot bypass fail-closed owner approval: a write
function only records a pending request, execution requires
recorded `onlyOwner` approval plus a capability check, and the
capability hook defaults to deny. Ruby serialisation fails
closed before anything is sent.

Summary: **12 pass, 2 partial, 0 fail.** §2, §6, §7, §8, §9,
§11, and §14 are strengthened (seventh binary codec, language
tier table, runner accounting for ruby/solidity, golden/
structure spine tests). §4 and §10 are unchanged partials. The
new targets' execution verification is a named residual gap
under §8, exactly as PHP's is — it does not change the §8
status, which has always counted golden-only targets honestly
rather than claiming execution.

## §1 Formal spec + grammar, frozen per version — pass
SPEC-v3.0.md remains the single frozen consolidated
specification; SPEC-v3.5-languages.md is the normative additive
profile for the v3.5 language surfaces and states the
no-pre-3.5-wire-change contract and the golden/structure
verification levels up front. Registry tables remain
drift-tested (test_hum_v18_spec.py, test_hum_v30.py): no new
error codes or schemas were added, so the registry (343) and
schema tables are unchanged; SPEC-v3.5-languages.md is listed
in SPEC-v3.0 Appendix B and linked from README, mkdocs, and the
docs index (drift-tested). `SPEC_VERSION` stays 3.0 because no
pre-3.5 wire format changed.

## §2 Canonical deterministic encoding — pass
Strengthened: a seventh binary-codec implementation,
`sdk/ruby/hum_binary.rb`, mirrors the Python semantics, caps,
and error codes exactly (constants/tags/caps/error codes
drift-asserted against `hum_binary.py` in test_hum_v35.py;
UTF-8 strings are .hum strings, BINARY strings are .hum
bytes; strict decoder; framing; domain-separated signing
bytes). It is golden/structure verified only on this host (no
Ruby interpreter); the runner executes it against all 61 binary
vectors byte-for-byte when Ruby is present, and lists ruby
unavailable-with-reason otherwise. The five executed
non-Python surfaces plus Python still run all 61 vectors
byte-for-byte. No encoding bytes moved in 3.5. Residuals as
v3.4, plus Ruby execution verification (gap 9).

## §3 Capability security — pass
Unchanged mechanism, two new surfaces held to the spine. Ruby:
writes stay `.san` and are approved by the receiving machine;
the client grants no authority, validates args fail-closed, and
refuses non-JSON-safe values rather than coercing them.
Solidity: the spine is structural on-chain — write functions
record pending requests only, `approveWrite` is `onlyOwner`
(capability never substitutes for owner approval),
`executeWrite` requires recorded approval plus a fresh
capability check and marks executed before the derived hook
runs, the capability hook defaults to false, every transition
emits an audit event, ownership transfer is two-step, and a
write channel stays behind the gate. These properties are
asserted structurally in test_hum_v35.py (single call site for
the execution hook, default-deny hook, no value surface).
Residuals as v3.4 (revocation freshness, partitioned
accounting), plus Solidity compile/gate-transition execution
(gap 10).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v3.4. **Gaps:** (a) a PQ backend must still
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
hand-rolled crypto. Ruby hashing/HMAC use stdlib
`digest`/`openssl` only.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v3.4 (signed hash-chained backup/restore drill,
logical-tick freshness, partition-heal union with named
conflicts). The language surfaces add no clock, network, or
state dependency: Ruby generation and Solidity generation are
deterministic functions of the IR, and the generated contract
records logical request/subscription ids from nonces, not wall
time. Residual as v3.4.

## §6 Rosetta / archival bootstrap — pass
Essentials gain a language-expansion section (§16); archive
format still 1, 64 KiB-payload archive now 176,494 bytes
(2.693085x), measured and recorded in SPEC-v3.0 and the
benchmark baselines. The three create-verify archive hashes in
the conformance vectors were regenerated for `HUM_VERSION`
3.5.0 and the grown essentials. Residuals as v3.4 (hashes
detect rot, they do not authenticate).

## §7 Version negotiation + migration — pass
Unchanged negotiation: handshakes advertise supported spec
versions ["1.8", "3.0"], current "3.0"; a 3.4 peer and a 3.5
peer negotiate spec 3.0 with identical wire versions on every
pre-3.5 format. The upgrade path knows 3.5.0
(`KNOWN_PACKAGE_VERSIONS`, default upgrade target 3.5.0);
downgrade refusal is unchanged. The conformance vectors are
byte-identical to 3.4.0 except the three Rosetta create-verify
archive hashes.

## §8 Poly-verbiage: implementations + codegen — pass
Strengthened: two new IR emitters (Ruby, Solidity + ABI JSON)
consume the same `hum-ir/1` contract with no manifest/type
re-parsing, deterministic output, golden hashes for
sample/compound/empty inputs, hostile-manifest negatives, and
drift-checked examples (`examples/ruby/`, `examples/solidity/`).
`docs/LANGUAGES.md` is the tier table with per-language
verification levels (Tier 1 executed, Tier 2 golden/structure,
Tier 3 planned blockchain-imperative following the
spine-adapter pattern, Tier 4 planned general). Runner
accounting covers ruby and solidity (478 passed, 0 failed,
1252 skipped-with-reason). Honest limits, unchanged in kind:
Ruby and Solidity are golden/structure only on this host (no
Ruby interpreter, no solc — gaps 9–10), PHP remains
golden-output only, HTML declarative, WASM readiness. The
deploy/harness/evolve/INFRAS layers remain Python-only until a
second implementation re-derives them from the specs.

## §9 Fuzz + property + chaos testing — pass
Strengthened with 27 new tests: golden/determinism/IR
equivalence for both emitters, type mapping, wire exactness,
fail-closed structure, hostile-manifest injection negatives
(Ruby interpolation escaping, Solidity literal/comment
containment), collision and client-name refusal, Ruby codec
constant/error-code mirroring, Solidity write-gate structure
(single execution-hook call site, approval-before-execution
checks, default-deny capability, audit events, no value
surface, write-channel gate, spine-name collision renaming),
ABI/source cross-consistency, CLI and example drift, and
runner accounting for ruby/solidity. Chaos drills unchanged.
Residual: line-edge coverage granularity; long soaks remain
owner-run beyond the bounded in-suite budget; Ruby/Solidity
execution-path testing awaits their toolchains (gaps 9–10).

## §10 Resource bounds + sandboxing — partial
Unchanged from v3.4. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
New surfaces are bounded: Ruby args cap 1 MiB with recursive
JSON-safety depth cap, Ruby codec caps identical to Python,
Solidity generation bounded by the IR caps; the generated
contract's state growth is one record per write request/
subscription (operator-visible, audit-evented), with no
unbounded loops generated.

## §11 Reproducible builds, SBOM, signed artifacts — pass
Strengthened: SBOM regenerated for 3.5.0 (new spec, tier doc,
checklist, Ruby codec, and Ruby/Solidity examples inventoried),
dist rebuilt with exact counts, preflight `--full` all-pass
(byte-identical rebuilds + signing dry-run; clean-tree scan
now covering `.rb`/`.sol`). Wheel data-files and MANIFEST.in
carry SPEC-v3.5-languages.md, docs/LANGUAGES.md,
CHECKLIST-AUDIT-v3.5.md, `sdk/ruby/hum_binary.rb`, and the new
examples. Release manifest records spec_version 3.0. Residual:
reproducibility scoped to recorded toolchain.

## §12 Observability — pass
Unchanged from v3.4 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). The Solidity
adapter's audit events are its observability surface (every
call and spine transition evented with caller, tool id, and
args hash); the Ruby client surfaces refusals as exceptions
with the tool named, sending nothing. Residuals as v3.4 (JSON
exporter, not protobuf/gRPC).

## §13 Efficiency — pass
No hot path changed in 3.5; the new emitters and codec are
codegen/SDK surfaces off the envelope/binary hot paths, and
gated exact benchmark metrics do not move except the Rosetta
archive-size metric, re-measured at 176,494 bytes for the grown
essentials and recorded in the baselines. Timed baselines are
the 2.9.0 recording, as in 3.4.

## §14 Docs a stranger can implement from — pass
Strengthened: SPEC-v3.5-languages.md specifies the Ruby target,
Ruby codec, Solidity spine adapter, ABI generation, runner
accounting, and honest verification levels; docs/LANGUAGES.md
is the tier table with per-language verification and the
promotion rules; both are linked from README, mkdocs, and the
docs index, with drift-checked examples and READMEs stating
the golden/structure limits first. `docs/DRAFT-harness2-story.md`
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
9. **Ruby execution verification** (§8) — golden/structure
   only; first run under Ruby 3 (syntax + smoke against a stub
   transport, then the runner executing `sdk/ruby/hum_binary.rb`
   against the 61 binary vectors) is a verification step.
   Low-medium: the generated structure is conservative Ruby 3
   and the codec mirrors Python constants/codes by drift test,
   but unexecuted code is unexecuted.
10. **Solidity compile + gate-transition verification** (§8) —
    golden/structure only; first solc ^0.8.24 compile, unit
    tests of the write-gate transitions (request/approve/
    reject/execute, capability denial, ownership transfer), and
    testnet deployment are verification steps. Low-medium: the
    spine properties are structurally asserted, but uncompiled
    contract code is uncompiled, and no deployment is claimed.
11. **PHP execution verification** (§8) — golden-output only;
    first run under PHP 8 (syntax + smoke against a stub
    transport) is a verification step. Low-medium: the
    generated structure is conservative PHP 8, but unexecuted
    code is unexecuted.
12. **Non-binary conformance surfaces in non-Python
    implementations** (§8) — the runner reports the gap per
    section; closing it means growing the SDKs. INFRAS, the
    harness layer, the evolve layer, and now the deploy layer
    are likewise Python-only until a second implementation
    re-derives them from the specs. Low.
13. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
    JSON exporter landed; operators needing lower hot-path
    cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v3.5.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed, uploaded, or
deployed by this audit. Procedural items remain the owner's:
signing fingerprint publication, PyPI/Sponsors accounts, the
wasm32 target install, Ruby/solc first-execution verification,
the INFRAS open questions above, and the publish decision.
