# Checklist audit — .hum 3.7.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.7.0, superseding
CHECKLIST-AUDIT-v3.6.md (12 pass / 2 partial / 0 fail).
Every status carries evidence; nothing is marked pass on
assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-21, build machine): full
suite **1071 tests, OK (skipped=59)**, conformance **173/173** (python),
standalone multi-language runner 356 passed / 0 failed /
2066 skipped-with-reason on this host (python 173/173;
typescript/cpp/c 61/61 binary each; go/rust toolchains
absent here and skipped-with-reason;
ruby/php/solidity/move/vyper/cairo/cosmwasm/html
unavailable-with-reason). Theme:
language-expansion batch 3 — CosmWasm (Rust
instantiate/execute/query entry points + spine adapter,
funds rejected, owner-approved write gate, fail-closed
capability hook, audit events, no value-transfer surface),
following the v3.5/v3.6 pattern, with the tier table
(`docs/LANGUAGES.md`) updated (CosmWasm Tier 3 planned →
Tier 2 golden/structure); pre-3.7 wire formats unchanged,
`SPEC_VERSION` stays 3.0, no new error codes (registry stays
343), no new schemas; 15 new tests in test_hum_v37.py.
Nothing was deployed anywhere; no CosmWasm code was compiled
or deployed on this host.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs,
including the CosmWasm surface (attached funds are rejected;
no value-transfer function is generated). No hand-rolled cryptography was
added (generated hashing is the `sha2` crate; generator-side
tool-id derivation is stdlib `hashlib`). The generated
surface cannot bypass fail-closed owner approval: a write
variant only records a pending request, execution requires
recorded owner-only approval plus a capability check, and
the capability hook defaults to deny.

Summary: **12 pass, 2 partial, 0 fail.** §1, §3, §6, §7, §8,
§9, §11, and §14 are strengthened (new spine-adapter target,
tier-table promotion, runner accounting for cosmwasm,
golden/structure spine tests). §4 and §10 are unchanged
partials. The new target's compile verification is a named
residual gap under §8, exactly as Solidity/Move/Vyper/
Cairo's are.

## §1 Formal spec + grammar, frozen per version — pass
SPEC-v3.0.md remains the single frozen consolidated
specification; SPEC-v3.7-languages.md is the normative
additive profile for the v3.7 language surface and states
the no-pre-3.7-wire-change contract and the
golden/structure verification level up front. No new error
codes or schemas were added, so the registry (343) and
schema tables are unchanged; SPEC-v3.7-languages.md is
listed in SPEC-v3.0 Appendix B and linked from README,
mkdocs, and the docs index (drift-tested). `SPEC_VERSION`
stays 3.0 because no pre-3.7 wire format changed.

## §2 Canonical deterministic encoding — pass
Unchanged mechanism and bytes. No new binary codec ships in
3.7 (CosmWasm is a spine-adapter skeleton, not a codec, and
the runner says so). Residuals as v3.6.

## §3 Capability security — pass
Unchanged mechanism, one new surface held to the spine.
CosmWasm: write variants record pending requests only,
`ApproveWrite` is owner-only (capability never substitutes
for owner approval), `ExecuteWrite` requires recorded
approval plus a fresh capability check and marks executed
before the operator hook runs, the capability hook defaults
to false, every transition emits an audit event, ownership
transfer is two-step, a write channel stays behind the
gate, and attached funds are rejected outright. Asserted
structurally in test_hum_v37.py. Residuals as v3.6, plus
CosmWasm compile/gate-transition execution (gap 12).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v3.6, gaps (a)–(d) as recorded there.
Fail-closed throughout; no hand-rolled crypto. Generated
CosmWasm hashing uses the `sha2` crate only.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v3.6. CosmWasm generation is a deterministic
function of the IR; generated adapters record logical
request/subscription ids from counters, not wall time.

## §6 Rosetta / archival bootstrap — pass
Essentials gain a language-expansion batch-3 section (§18);
archive format still 1, 64 KiB-payload archive now 181,296
bytes (2.766357x), measured and recorded in SPEC-v3.0 and
the benchmark baselines. The three create-verify archive
hashes in the conformance vectors were regenerated for
`HUM_VERSION` 3.7.0 and the grown essentials.

## §7 Version negotiation + migration — pass
Unchanged negotiation; a 3.6 peer and a 3.7 peer negotiate
spec 3.0 with identical wire versions on every pre-3.7
format. The upgrade path knows 3.7.0
(`KNOWN_PACKAGE_VERSIONS`, default upgrade target 3.7.0);
downgrade refusal is unchanged. The conformance vectors are
byte-identical to 3.6.0 except the three Rosetta
create-verify archive hashes.

## §8 Poly-verbiage: implementations + codegen — pass
Strengthened: one new IR emitter (CosmWasm) consumes the
same `hum-ir/1` contract with no manifest/type re-parsing,
deterministic output, golden hashes for
sample/compound/empty inputs, hostile-manifest negatives,
and a drift-checked example (`examples/cosmwasm/`).
`docs/LANGUAGES.md` moves CosmWasm from Tier 3 planned to
Tier 2 golden/structure (Tact and Anchor remain planned).
Runner accounting covers cosmwasm (356 passed, 0 failed,
2066 skipped-with-reason on this host). Honest
limits, unchanged in kind: CosmWasm is golden/structure
only on this host (no toolchain/deps — gap 12), as
Move/Vyper/Cairo/Ruby/Solidity/PHP remain, HTML declarative,
WASM readiness.

## §9 Fuzz + property + chaos testing — pass
Strengthened with 15 new tests: golden/determinism/IR
equivalence, type mapping, entry-point/variant structure,
write-gate structure (executed-marked-before-hook,
default-deny capability, audit events, funds rejection, no
value surface, two-step ownership, fail-closed read hooks),
hostile-manifest doc containment, client-name refusal, CLI
and example drift, and runner/Rosetta accounting. Chaos
drills unchanged. Residuals as v3.6.

## §10 Resource bounds + sandboxing — partial
Unchanged from v3.6 (macOS/Windows sandbox invocation
paths not exercised on their own OSes). New surface is
bounded: generation is bounded by the IR caps; the
generated adapter's state growth is one record per write
request/subscription (operator-visible, audit-evented),
with no unbounded loops generated.

## §11 Reproducible builds, SBOM, signed artifacts — pass
Strengthened: SBOM regenerated for 3.7.0 (new spec,
checklist, and CosmWasm example inventoried), preflight
all-pass including the reproducible-build proof. Wheel
data-files and MANIFEST.in carry SPEC-v3.7-languages.md and
CHECKLIST-AUDIT-v3.7.md; the sdist carries the new example.
Release manifest records spec_version 3.0. Residual:
reproducibility scoped to recorded toolchain.

## §12 Observability — pass
Unchanged from v3.6. The CosmWasm adapter's audit events
are its observability surface (every call and spine
transition evented with caller, tool id, exact wire
name/register, and args hash).

## §13 Efficiency — pass
No hot path changed in 3.7; the new emitter is a codegen
surface off the envelope/binary hot paths, and gated exact
benchmark metrics do not move except the Rosetta
archive-size metric, re-measured at 181,296 bytes and
recorded in the baselines.

## §14 Docs a stranger can implement from — pass
Strengthened: SPEC-v3.7-languages.md specifies the CosmWasm
target, the spine contract, runner accounting, and honest
verification levels; docs/LANGUAGES.md and
docs/CODEGEN-IR.md carry the updated tier/target tables;
all are linked from README, mkdocs, and the docs index,
with a drift-checked example and README stating the
golden/structure limits first.

## Remaining gaps, ranked
1–11. As CHECKLIST-AUDIT-v3.6.md gaps 1–11 (PQ backend
presence; sandbox invocation verification on macOS/Windows;
backup confidentiality + identity escrow; deployment
templates unexercised on real hosts; WASM target absence;
INFRAS open design questions; evolve/harness partitioned
accounting; Rust PQ backend absence; Move, Vyper, and Cairo
compile + gate-transition verification).
12. **CosmWasm compile + gate-transition verification**
    (§8) — golden/structure only; first cargo check/test
    with cosmwasm-std/cw-storage-plus deps, gate unit tests,
    and testnet deployment are verification steps.
    Low-medium, same reasoning as gaps 9–11.
13. **Ruby/Solidity/PHP execution verification** (§8) — as
    v3.6 gap 12.
14. **Non-binary conformance surfaces in non-Python
    implementations** (§8) — as v3.6 gap 13.
15. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
    as v3.6 gap 14.

## Ready-to-publish assessment
**Ready to publish v3.7.0, pending the owner's explicit
word.** Publish packet prepared locally (see
PUBLISH-PACKET-v3.7.md); nothing pushed, uploaded, or
deployed by this audit — GitHub push remains blocked
(403), so the packet is the deliverable until access is
restored. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the wasm32
target install, Move/Vyper/Cairo/CosmWasm first-compile
verification, the INFRAS open questions, and the publish
decision.
