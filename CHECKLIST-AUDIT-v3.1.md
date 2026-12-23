# Checklist audit — .hum 3.1.0

Full re-audit of the production-readiness checklist (§1–14)
against the actual tree at 3.1.0, superseding
CHECKLIST-AUDIT-v3.0.md (12 pass / 2 partial / 0 fail at 894
tests). Every status carries evidence; nothing is marked pass
on assertion. Status key: **pass** = verified present with
evidence · **partial** = present with a named, honest gap ·
**fail** = absent.

Measured at audit time (2026-12-16, build machine, Go/Rust/
TypeScript/C/C++ toolchains on PATH, Node v24 present, no PHP
interpreter, no wasm32 Rust target): full suite **919 tests, OK
(skipped=2)** — both skips are the SLH-DSA real-backend tests
(`TestSlhDsaRealBackend`), host OpenSSL 3.0.13 < 3.5, wiring
proven against a fake-CLI harness; conformance **173/173**,
hum-core profile **110/110**, standalone multi-language runner
python 173/173 + go/typescript/rust/cpp/c 61/61 binary each +
php/html unavailable-with-reason (478 passed, 0 failed, 906
skipped-with-reason), preflight `--full` all-pass including the
reproducible-build proof, benchmark regression gate
`--check --strict` all-within-tolerance (exact metrics unchanged;
token counts re-measured in docs/INTEROP.md section 5). Theme:
interop depth + reach — MCP server mode through the full spine,
lossless adapter round-trips property-tested, WASM codec ready
to build with the missing target named precisely; wire formats
unchanged, `SPEC_VERSION` stays 3.0, no new error codes; 25 new
tests in test_hum_v31.py.

**Hard limits, audited as part of this release:** INFRAS
remains design + workspace testnet only — no token launch, no
sale, no mainnet, no value promise anywhere in code or docs.
No hand-rolled
cryptography was added. Nothing was installed for WASM; the
missing wasm32 std component is documented, not worked around.

Summary: **12 pass, 2 partial, 0 fail.** §8 and §14 are
strengthened (MCP reach, lossless adapters, WASM readiness,
interop spec). §4 and §10 are unchanged partials.

## §1 Formal spec + grammar, frozen per version — pass
SPEC-v3.0.md remains the single frozen consolidated
specification, byte-unchanged in 3.1; docs/INTEROP.md is the
normative additive profile for the v3.1 surfaces (MCP server,
lossless adapters, WASM codec, token counts) and states the
no-wire-change contract up front. Registry tables remain
drift-tested (test_hum_v30.py); the v3.1 surfaces add no error
codes, schemas, or grammar rules. Schema set version stays 1.8
and `SPEC_VERSION` stays 3.0 because no wire format changed.

## §2 Canonical deterministic encoding — pass
Unchanged from v3.0. All 61 binary conformance vectors execute
byte-for-byte on five non-Python surfaces plus Python. The WASM
crate wraps the identical Rust codec source
(`sdk/rust/hum_binary.rs` included by path, unmodified) behind a
raw C ABI; its JSON-notation bridge is strict like
`from_json_notation` (plain floats refused, duplicate keys
refused, tags exact) and native-tested. No encoding bytes moved
in 3.1. Residuals as v3.0, plus the WASM codegen gap in §8.

## §3 Capability security — pass
Strengthened at the edge: the MCP server runs the capability
gate before owner approval on every `tools/call`, a gate
exception refuses fail-closed (`capability_gate_error`), and a
capability allow never replaces owner approval — all three
proven by test, alongside the v2.9 seeded attenuation property
tests. `.san`/write tools served over MCP gain the approval
layer idempotently even from a hand-built ToolDef. Residual:
revocation freshness across processes remains an operator
responsibility (RUNBOOK §5).

## §4 Algorithm agility incl. post-quantum — partial
Unchanged from v3.0. **Gaps:** (a) a PQ backend must still
exist somewhere — Python needs the Go helper/toolchain or
OpenSSL >= 3.5 for SLH-DSA, and building the Go binary requires
a Go toolchain carrying `crypto/mlkem`/`crypto/mldsa` (verified
1.27.5; older toolchains fail the build, never silently
downgrade); (b) the Rust binary has no ML-KEM/ML-DSA backend in
its offline crate set — classical offer only, PQ operations
refuse `pq_unavailable` precisely; (c) ML-DSA exchange keys are
ephemeral per exchange (no stored PQ identity; TOFU unless
pinned or confirmation-bound); (d) `--session-derive` is not a
full compiled session endpoint (no hello/rekey/replay state).
Fail-closed throughout; no hand-rolled crypto.

## §5 Delay-tolerant, clock-independent, offline-first — pass
Unchanged from v3.0 (randomised bundle-custody state-machine
tests prove no loss, no duplicate delivery). MCP stdio is a
local host transport and adds no clock or network dependency to
the core. Residual as v3.0 (finality reporting is not
consensus).

## §6 Rosetta / archival bootstrap — pass
Unchanged in substance: essentials and primer are the v3.0 text,
archive format still 1, 64 KiB-payload archive still 162,826
bytes (2.484528x). The three create-verify archive hashes in
the conformance vectors were regenerated for `HUM_VERSION`
3.1.0 only. Residuals as v3.0 (hashes detect rot, they do not
authenticate).

## §7 Version negotiation + migration — pass
Strengthened by staying put, proven by test: handshakes still
advertise supported spec versions ["1.8", "3.0"], current
"3.0"; a 3.0 peer and a 3.1 peer negotiate spec 3.0 with
identical wire versions on every format. The conformance
vectors are byte-identical to 3.0.0 except the three Rosetta
create-verify archive hashes (version string only). Nothing is
re-issued; no signature is invalidated. MCP protocol-version
negotiation (2025-06-18 / 2025-03-26 / 2024-11-05, unknown
answered with latest) is specified in docs/INTEROP.md §1.1.

## §8 Poly-verbiage: implementations + codegen — pass
Strengthened: (a) **MCP server mode** — any MCP host can list
and call a machine's registered tools over stdio JSON-RPC
through the full spine, with a scripted E2E client
(`examples/mcp_e2e.py`) proving initialize, listing with
annotations/`_meta`, read execution, `.san` write-approval
refusal, unknown-tool refusal, channel collection, and
owner-approved write execution against a spawned server
process. (b) **Lossless adapters** — `preserve_hum=True`
round-trips manifest semantics (names/args/registers/effects/
returns/docs) through OpenAI/Anthropic/MCP/JSON Schema,
seeded property-tested over generated manifests; bare
projections remain default and stripped-extension degradation
is characterised. (c) **WASM readiness** — dependency-free
crate, target config, offline build script, Node 61-vector
verifier, native-compiled unit tests. **Named gap:** the
wasm32 std component is absent from the offline toolchain, so
no `.wasm` was built or executed and no WASM claim is made;
closing it is one owner-run `rustup target add
wasm32-unknown-unknown`, after which build + verify run
offline. Runner at audit time: 478 passed, 0 failed, 906
skipped-with-reason (python 173/173; go/typescript/rust/cpp/c
61/61 binary each; php/html unavailable-with-reason). PHP
remains golden-output only, HTML declarative; INFRAS remains
Python-only. Named, not claimed.

## §9 Fuzz + property + chaos testing — pass
Strengthened: seeded adapter round-trip property tests (300
generated manifests, >2,000 dialect round-trips asserting
semantic equality and byte-identical manifest rendering) join
the v2.9 capability/custody state-machine batteries. MCP
malformed-input handling (batch arrays, duplicate keys,
oversized/non-UTF-8 lines, bad ids/cursors, pre-initialize
calls) is unit-tested refusal-by-refusal. Residual: line-edge
coverage granularity; long soaks remain owner-run beyond the
bounded in-suite budget.

## §10 Resource bounds + sandboxing — partial
Unchanged from v3.0. **Gap:** macOS/Windows sandbox invocation
paths not exercised on their own OSes; Windows Job Objects
bound resources/processes only; `sandbox-exec` is
Apple-deprecated (detection fails closed if removed).
In-process callables remain trusted-by-registration by design.
The MCP surface is bounded like the envelope surface (1 MiB
messages, paginated listing, bounded channel collection,
bounded results) and adds no new execution path around the
sandbox: subprocess tools served over MCP run under the same
harness sandbox policy as everywhere else.

## §11 Reproducible builds, SBOM, signed artifacts — pass
As v3.0, SBOM regenerated for 3.1.0 (new module, examples,
interop spec, WASM crate payload inventoried; cargo `target/`
output and built `.wasm` artifacts excluded like other build
output), dist rebuilt with exact counts, preflight `--full`
all-pass (byte-identical rebuilds + signing dry-run; clean-tree
scan). Release manifest records spec_version 3.0. Residual:
reproducibility scoped to recorded toolchain.

## §12 Observability — pass
Unchanged from v3.0 (OTLP/JSON exporter, bounded queue,
health/readiness authenticated-by-design). MCP decisions join
the same audit history/ledger (`mcp_initialize`, `mcp_refusal`,
plus the usual call/denial/quarantine records), so they export
through the same mapping. Residuals as v3.0 (JSON exporter,
not protobuf/gRPC).

## §13 Efficiency — pass
Token counts re-measured and recorded with the method
(docs/INTEROP.md §5, `token_report` `*_lossless` rows): the
20-tool manifest is still 450 est. tokens and bare OpenAI
still 1,962 (ratio 0.229), so gated exact benchmark metrics do
not move and the strict regression gate stays
all-within-tolerance. MCP bare grew 1,702 -> 2,132 est. tokens
because annotations now ride in every definition — measured
and stated, not hidden. Lossless carriage costs ~950–1,100
est. tokens per 20 tools over bare, paid only on opt-in (or
MCP serving, where hosts load `tools/list` per session).
Timed baselines are the 2.9.0 recording; no hot path changed
in 3.1.

## §14 Docs a stranger can implement from — pass
Strengthened: docs/INTEROP.md specifies the MCP lifecycle/
methods/error mapping, the lossless extension format and its
fail-closed import rules, the WASM ABI and its precise offline
status, and the re-measured token table — linked from README,
mkdocs, and the docs index, with `hum_mcp.py` in the README
module index (26 modules) and both MCP examples in the
examples index, all drift-tested (test_hum_v31.py joins the
v3.0 completeness tests). `sdk/wasm/README.md` is the ABI +
status record a WASM host implementer needs. NEURAL-NETS.md
carries the new token rows and the MCP/lossless story.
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
3. **WASM target absence** (§8) — the crate, ABI, build
   script, and Node verifier ship ready and native-tested,
   but no `.wasm` artifact exists until the owner installs
   the wasm32 std component (one online step) and runs
   build + verify. Until then WASM is readiness, not reach.
   Low-medium: the gap is a toolchain component, not code.
4. **INFRAS open design questions** — Logos relationship
   (proposal awaiting the owner's ruling), privacy mechanism
   slot (commitment privacy today; real ZK amount/eligibility
   proofs would be a reviewed dependency, never hand-rolled),
   and consensus choice (finality reporting is not consensus;
   witness selection and Sybil resistance are undecided).
   These gate any real deployment, which additionally needs
   independent security/legal/economic review. No deployment
   is claimed or implied by this release.
5. **Rust PQ backend absence** (§4) — the Rust compiled client
   offers classical ids only and refuses PQ operations
   `pq_unavailable`; closing it means adding reviewed
   ML-KEM/ML-DSA crates to its offline set (widening the
   first-build network surface) or a helper path. Low-medium:
   the Go binary covers the PQ surface today.
6. **PHP execution verification** (§8) — golden-output only;
   first run under PHP 8 (syntax + smoke against a stub
   transport) is a verification step, and a PHP binary codec
   would be needed before the runner can execute vectors for
   it. Low-medium: the generated structure is conservative
   PHP 8, but unexecuted code is unexecuted.
7. **Non-binary conformance surfaces in non-Python
   implementations** (§8) — the runner reports the gap per
   section; closing it means growing the SDKs. INFRAS is
   likewise Python-only until a second implementation
   re-derives it from SPEC-v3.0. Low.
8. **OTLP protobuf/gRPC + offer-time mapping cost** (§12) —
   JSON exporter landed; operators needing lower hot-path
   cost can export from the ledger out-of-band. Low.

## Ready-to-publish assessment
**Ready to publish v3.1.0, pending the owner's explicit
word.** Publish bundle prepared locally (tree tarball, paths,
dist artifacts, release notes); nothing pushed or uploaded
by this audit. Procedural items remain the owner's: signing
fingerprint publication, PyPI/Sponsors accounts, the wasm32
target install, the INFRAS open questions above, and the
publish decision.
