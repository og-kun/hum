# Changelog

All notable changes to Hum (`og-hum`) are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the package uses [Semantic Versioning](https://semver.org/). Envelope
versions are tracked separately from package versions; see
SPEC-v0.2.md section 15.

## [Unreleased] — binary v2 draft

### Added

- **hum-vault DRAFT** (`hum_vault.py`, `hum_vault_pq.py`,
  `docs/VAULT.md`): recursive onion + simplex manifest threshold
  encryption governed by .hum — Shamir k-of-n, owner approval
  single-use/manifest-bound, hash-chained audit, fail closed.
  v2 post-quantum hybrid ML-KEM-1024 + X25519 (vetted
  pyca/cryptography mlkem only; absent library fails closed, no
  X25519-only downgrade), v1-to-v2 `reseal_vault()` crypto-agility
  path. No invented cipher, no "safe forever" claim, no production
  sign-off, no independent cryptographic audit yet.

### Fixed

- Draft `decode_for_execution()` now requires a matching top-level
  schema-bound value and an explicit exact manifest/tool/version
  expectation. Bare call/result payloads and registry-only expectations
  refuse `schema_mismatch`. The harness supplies the authenticated
  schema and identity together; generic decoding and wire bytes are
  unchanged. This is not a production authorization or deployment claim.

- Restore MkDocs navigation symlinks and a dedicated C/C++ binary
  conformance CI job that requires every supported binary vector to pass.

## [3.7.0] - 2026-12-21

Language-expansion tier batch 3: CosmWasm joins Solidity,
Move, Vyper, and Cairo in the blockchain-imperative tier,
following the same spine-adapter pattern. `SPEC_VERSION`
stays "3.0" and every pre-3.7 wire format is byte-unchanged;
SPEC-v3.7-languages.md is the normative additive profile
beside the frozen SPEC-v3.0.md (guide: docs/LANGUAGES.md).
No new error codes (registry stays 343) and no new schemas;
the Rosetta essentials gain a batch-3 section (archive
hashes in the conformance vectors regenerated; 64 KiB-payload
archive now 181,296 bytes). Prepared locally, not published
-- publish only on Zach's word. Nothing was deployed
anywhere; no token launch, sale, mainnet, or value promise
is added, and INFRAS remains design/spec/testnet only.

### Added

- **CosmWasm target (`--lang cosmwasm`).** Rust
  instantiate/execute/query entry points plus spine adapter:
  `ExecuteMsg` carries one variant per tool plus the spine
  variants, `QueryMsg` is getters only, and execute rejects
  attached funds outright. A .san write variant never
  executes the write -- it checks capability, emits an audit
  event, records a pending request, and returns its id;
  `ApproveWrite` records owner approval (owner-only,
  capability never substitutes) and `ExecuteWrite` requires
  that approval plus a capability check before the operator
  hook runs, so the generated surface cannot bypass
  fail-closed owner approval. The capability hook defaults
  to false; every execute emits an audit event; ownership
  transfer is two-step; reads run through execute so they
  are capability-checked and audit-logged; no function
  accepts or moves tokens or value. `integer` maps to
  `i64`, `address` to `Addr`, `bytes32` to `Binary`,
  `uint256` degrades to `Uint128`; floats/objects/unions
  degrade to `String` JSON text with doc notes.
  `examples/cosmwasm/` is drift-checked.
- **Language tier table (`docs/LANGUAGES.md`) updated.**
  CosmWasm moves from Tier 3 planned to Tier 2
  golden/structure; Tact and Anchor remain Tier 3 planned
  and claim nothing.
- **Conformance runner accounting.** `cosmwasm` listed
  unavailable-with-reason (no CosmWasm toolchain/deps on the
  build host; golden/structure only, never counted as pass).

## [3.6.0] - 2026-12-16

Language-expansion tier batch 2: Move, Vyper, and Cairo join
Solidity in the blockchain-imperative tier, following the same
spine-adapter pattern. `SPEC_VERSION` stays "3.0" and every
pre-3.6 wire format is byte-unchanged;
SPEC-v3.6-languages.md is the normative additive profile beside
the frozen SPEC-v3.0.md (guide: docs/LANGUAGES.md, the tier
table with per-language verification levels). No new error
codes (registry stays 343) and no new schemas; the Rosetta
essentials gain a batch-2 section (archive hashes in the
conformance vectors regenerated; 64 KiB-payload archive now
178,974 bytes). Prepared locally, not published -- publish only
on Zach's word. Nothing was deployed anywhere; no token launch,
sale, mainnet, or value promise is added, and INFRAS remains
design/spec/testnet only.

### Added

- **Move target (`--lang move`).** Aptos-style Move module plus
  spine resource/adapter: a .san write function never executes
  the write -- it checks capability, emits an audit event, and
  records a pending request; `approve_write` records owner
  approval (owner-only, capability never substitutes) and
  `execute_write` requires that approval plus a capability
  check before the operator hook runs, so the generated surface
  cannot bypass fail-closed owner approval (a write channel
  stays behind the gate). The capability hook defaults to
  false; every call emits an audit event; ownership transfer
  is two-step; no function accepts or moves coins or tokens.
  `integer` maps to `u64` (Move integers are unsigned);
  floats/objects/unions degrade to `vector<u8>` JSON text
  bytes with doc notes. Sui's object model differs -- a Sui
  port must re-derive storage/events/entry points and no Sui
  claim is made. `examples/move/` is drift-checked.
- **Vyper target (`--lang vyper`).** Vyper ~0.4 contract plus
  spine adapter with the same gate; Vyper has no inheritance,
  so the internal capability/execution hooks fail closed until
  the operator implements them in place. Bounded types are
  honest (`String[1024]`, degraded `String[4096]` JSON text,
  `DynArray[T, 64]`). No function accepts or moves Ether or
  tokens. `examples/vyper/` is drift-checked.
- **Cairo target (`--lang cairo`).** Starknet Cairo 2.x
  interface trait plus contract module spine adapter with the
  same gate, storage-map state, Poseidon args hashing via the
  core library, and `ByteArray` JSON-text degradation. No
  function accepts or moves tokens or value.
  `examples/cairo/` is drift-checked.
- **Language tier table (`docs/LANGUAGES.md`) updated.** Move,
  Vyper, and Cairo move from Tier 3 planned to Tier 2
  golden/structure; Tact, Anchor, and CosmWasm remain Tier 3
  planned and claim nothing.
- **Runner accounting.** `move`, `vyper`, and `cairo` are
  unavailable-with-reason (no executable binary codec;
  toolchain presence/absence named). Skips are listed, never
  counted as pass.
- **17 new tests** (`test_hum_v36.py`): golden hashes
  (sample/compound/empty for move/vyper/cairo), determinism
  and IR equivalence, type mapping, wire exactness,
  write-gate/capability/audit/no-value-surface structure per
  language, write-channel gate, spine-name collision renaming,
  hostile-manifest negatives, collision/client-name refusal,
  CLI and example drift, runner accounting, docs and release
  pins.

### Changed

- Version 3.6.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes, SECURITY
  supported versions, benchmark baselines `hum_version` and the
  Rosetta archive-size metric, WASM crate, upgrade-path known
  versions). `MANIFEST.in` and wheel data-files carry
  SPEC-v3.6-languages.md and CHECKLIST-AUDIT-v3.6.md; the
  sdist carries the Move/Vyper/Cairo examples. SBOM
  regenerated.

### Verification level (honest)

The build host has no Move toolchain, no Vyper compiler, and
no Cairo toolchain, and none was installed: all three new
targets are **golden/structure tested only**, with no compile,
execution, or deployment claim (and no Sui claim). First
compile/gate-test/testnet deployment per language are operator
verification steps, ranked in CHECKLIST-AUDIT-v3.6.md.

Full suite: see CHECKLIST-AUDIT-v3.6.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation).

## [3.5.0] - 2026-12-16

Language-expansion tier start: Ruby first, then the
blockchain-imperative languages beginning with Solidity/EVM
(owner direction, 2026-12-16). `SPEC_VERSION` stays "3.0" and
every pre-3.5 wire format is byte-unchanged;
SPEC-v3.5-languages.md is the normative additive profile beside
the frozen SPEC-v3.0.md (guide: docs/LANGUAGES.md, the tier
table with per-language verification levels). No new error
codes (registry stays 343) and no new schemas; the Rosetta
essentials gain a language-expansion section (archive hashes in
the conformance vectors regenerated; 64 KiB-payload archive now
176,494 bytes). Prepared locally, not published -- publish only
on Zach's word. Nothing was deployed anywhere; no token launch,
sale, mainnet, or value promise is added, and INFRAS remains
design/spec/testnet only.

### Added

- **Ruby target (`--lang ruby`).** Ruby 3 skeleton client,
  standard library only: typed Args classes nested in the client
  class (keyword initializer, per-field checks), caller-supplied
  transport callables, channel tools as `stream_*` methods
  taking a block, fail-closed JSON serialisation (recursive
  JSON-safety validation -- symbols refused, never coerced --
  non-finite numbers, invalid UTF-8, and args-cap overflow raise
  before anything is sent). `examples/ruby/` is drift-checked.
- **Ruby canonical binary codec (`sdk/ruby/hum_binary.rb`).**
  Mirrors the Python semantics, caps, and error codes exactly
  (UTF-8 strings are .hum strings, BINARY strings are .hum
  bytes; strict decoder; framing; domain-separated signing
  bytes; SHA-256/HMAC via stdlib `digest`/`openssl`, no
  hand-rolled crypto).
- **Solidity/EVM target (`--lang solidity`, `--lang
  solidity-abi`).** Contract interface plus an abstract
  spine-adapter contract and its ABI JSON. The spine is
  structural on-chain: a .san write function never executes the
  write -- it checks capability, emits an audit event, and
  records a pending request; `approveWrite` records owner
  approval (`onlyOwner`, capability never substitutes) and
  `executeWrite` requires that approval plus a capability check
  before the derived hook runs, so the contract surface cannot
  bypass fail-closed owner approval (a write channel stays
  behind the gate). The capability hook defaults to false;
  every call emits an audit event; ownership transfer is
  two-step; no function accepts or moves Ether or tokens.
  Floats/objects/unions degrade to `string` JSON text with
  NatSpec notes. `examples/solidity/` is drift-checked.
- **Language tier table (`docs/LANGUAGES.md`).** Tier 0 Python
  reference; Tier 1 executed (TypeScript/Go/Rust/C/C++); Tier 2
  golden/structure (PHP/Ruby/Solidity, HTML declarative, WASM
  readiness); Tier 3 planned blockchain-imperative (Move,
  Cairo, Vyper, Tact, Anchor, CosmWasm) following the same
  spine-adapter pattern; Tier 4 planned general languages.
  Promotion to executed requires the toolchain to run the
  vectors here.
- **Runner accounting.** `ruby` executes the 61 binary vectors
  when a Ruby interpreter is present and is
  unavailable-with-reason when none is; `solidity` is
  unavailable-with-reason (no executable binary codec; solc
  presence/absence named). Skips are listed, never counted as
  pass.
- **27 new tests** (`test_hum_v35.py`): golden hashes
  (sample/compound/empty for ruby/solidity/ABI), determinism and
  IR equivalence, type mapping, wire exactness, fail-closed
  structure, hostile-manifest negatives, collision/client-name
  refusal, Ruby codec constant/error-code mirroring, Solidity
  write-gate/capability/audit/no-value-surface structure,
  write-channel gate, ABI/source cross-consistency, CLI and
  example drift, runner accounting, docs and release pins.

### Changed

- Version 3.5.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes, SECURITY
  supported versions, benchmark baselines `hum_version` and the
  Rosetta archive-size metric, WASM crate, upgrade-path known
  versions). `MANIFEST.in` and wheel data-files carry
  SPEC-v3.5-languages.md, docs/LANGUAGES.md,
  CHECKLIST-AUDIT-v3.5.md, `sdk/ruby/hum_binary.rb`, and the
  Ruby/Solidity examples. SBOM regenerated.

### Verification level (honest)

The build host has no Ruby interpreter and no solc, and none was
installed: both new targets are **golden/structure tested
only**, with no execution, compile, or deployment claim. First
run under Ruby 3 and first solc compile/testnet deployment are
operator verification steps, ranked in CHECKLIST-AUDIT-v3.5.md.

Full suite: see CHECKLIST-AUDIT-v3.5.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation).

## [3.4.0] - 2026-12-16

Deployment + disaster-recovery maturity: production-ready for
the world's machines, honestly scoped. `SPEC_VERSION` stays
"3.0" and every pre-3.4 wire format is byte-unchanged;
SPEC-v3.4-deploy.md is the normative additive profile beside the
frozen SPEC-v3.0.md (guide: docs/DEPLOY.md). 7 new deploy error
codes are registered (registry 336 -> 343, mirrored into
SPEC-v1.8 section 14, SPEC-v3.0 section 18, the Rosetta
essentials, and `schema/error.schema.json`), one new JSON Schema
ships (`backup.schema.json`), and the Rosetta essentials gain a
deploy section (archive hashes in the conformance vectors
regenerated; 64 KiB-payload archive now 173,420 bytes). Prepared
locally, not published -- publish only on Zach's word. Nothing
was deployed anywhere.

### Added

- **Deployment artifacts (`hum_deploy.py`, `deploy/`).** A
  minimal Dockerfile (exactly one base image -- the only network
  fetch at build; no install step, numeric non-root user, exec
  entrypoint, state volume), a hardened systemd unit template
  (named non-root user, loopback default, secrets only via an
  owner-managed EnvironmentFile), and a launchd plist template
  (generated via plistlib, re-parseable). Templates are
  generated by the module, checked in under `deploy/`, and
  drift-tested byte-for-byte; validators refuse root execution,
  build-time fetches beyond the base, personal paths, and baked
  secrets (`bad_deploy_artifact`). `hum deploy
  dockerfile|systemd|launchd` renders; rendering deploys
  nothing. `hum serve` gains `--state-dir`.
- **Backup/restore (`hum backup`, `hum restore`).** Signed,
  hash-chained `hum-backup/1` archive of machine state
  (`state.json`, `manifest.hum`, `ledger.jsonl`,
  `encyclopedia.jsonl`; allowlist, never a directory walk).
  Private identity files are **excluded by design** and named in
  the archive -- a backup is never a key-exfiltration format,
  and there is no identity escrow; restoring without the owner
  re-supplying identity from their own vault yields the same
  state under a new identity, labelled in the report. Restore
  is an owner-approved write: tampered archives refuse
  (`backup_tampered`) before any byte lands, non-empty targets
  refuse without explicit force (`restore_conflict`), files land
  atomically, and audit-ledger chain continuity is re-verified.
  The restore drill (backup -> wipe -> restore -> byte-identical
  state + audit continuity) is in the test suite. Archives are
  integrity-protected, not encrypted, and say so.
- **Upgrade path + downgrade refusal.** Simulated upgrade from
  a v2.1-era artifact set (envelope 0.1, `@`-register manifest,
  0.1 handshake, `hum_state` 0.7) through the real `hum_migrate`
  translators end to end, lossy steps reported never silent;
  unknown source versions refuse (`bad_upgrade`). Downgrade
  that would silently drop harness/evolve/deploy/backup state
  refuses (`downgrade_unsafe`).
- **Chaos drill suite (`hum drills`).** Kill-mid-write,
  disk-full audit (write refuses `audit_unavailable` before
  execution, measured 0 executions), clock jump (logical-tick
  decisions identical under +/-10-year wall offsets), and
  partition heal (hash-chain union, divergent same-file named,
  never silent overwrite) -- measured outcomes against the real
  code paths, with RUNBOOK.md section 12 operator entries.
- **23 new tests** (`test_hum_v34.py`): artifact generation/
  validation/root-and-fetch refusal, restore drill, secret
  exclusion, tamper refusal writing nothing, approval/force
  gates, unsigned/HMAC labelling, schema acceptance, v2.1
  upgrade, downgrade refusal, drill outcomes, CLI end to end,
  registry and release pins.

### Changed

- Version 3.4.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes, SECURITY
  supported versions, benchmark baselines `hum_version` and the
  Rosetta archive-size metric, WASM crate). `hum_deploy` joins
  the wheel modules and the evolve self-description module list;
  `MANIFEST.in` and wheel data-files carry SPEC-v3.4-deploy.md,
  docs/DEPLOY.md, CHECKLIST-AUDIT-v3.4.md, and the `deploy/`
  templates. SBOM regenerated.

### Fixed

- **Soak floor (`hum_fuzz.run_soak`).** Under load, early
  surfaces could consume a short soak's whole wall-clock budget
  and later surfaces reported zero executions. Every surface
  now executes at least `SOAK_MIN_ITERATIONS_PER_SURFACE` (10)
  guided iterations plus its seeds regardless of the clock: a
  surface still below the floor when the budget is spent runs
  exactly its remaining floor (capped by
  `MAX_SOAK_MIN_ITERATIONS_PER_SURFACE`, so the overshoot stays
  bounded), and the guided campaign's deadline likewise never
  stops it before its floor. Crash-artifact writing and
  propagation are unchanged, including in the floor phase.
  Regression tests simulate a slow first surface starving the
  budget (`test_hum_fuzz_guided.py`).

Full suite: see CHECKLIST-AUDIT-v3.4.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation). INFRAS
remains design + testnet only: no launch, no sale, no mainnet,
no value promise. No deployment was performed; templates are
generated and validated only.

## [3.3.0] - 2026-12-16

Recursive self-improvement inside the spine: the harness
improving the harness, safely. `SPEC_VERSION` stays "3.0" and
every pre-3.3 wire format is byte-unchanged; SPEC-v3.3-evolve.md
is the normative additive profile beside the frozen SPEC-v3.0.md
(guide: docs/EVOLVE.md). 15 new evolve error codes are registered
(registry 321 -> 336, mirrored into SPEC-v1.8 section 14,
SPEC-v3.0 section 18, the Rosetta essentials, and
`schema/error.schema.json`), four new JSON Schemas ship, and the
Rosetta essentials gain an evolve section (archive hashes in the
conformance vectors regenerated; 64 KiB-payload archive now
170,234 bytes). Prepared locally, not published -- publish only
on Zach's word.

### Added

- **Recursive self-improvement (`hum_evolve.py`).**
  Proposal/probe/approve/apply/rollback cycle over harness
  components (manifests, policies, prompts-as-data, tool
  registrations) held as versioned data. Proposals are signed,
  capability-attenuated data, never code execution; they are
  probed in a sandbox (candidate state is a deep copy, live hash
  verified unchanged) against a scored declarative task suite
  before approval is requested, and only a stored passing probe
  lets apply ask. Apply and rollback are `.san` writes requiring
  owner approval -- evolution never bypasses approval, never
  mints or widens a capability, and cannot redefine the reserved
  `evolve.*` surface; a policy component that says approval is
  off is inert text. Proposer tokens cover `evolve.propose`
  only, with budget/expiry enforced via `hum_harness` delegation
  (attenuated token, deducted budget, narrowed expiry) when bound
  to a harness. Apply is atomic with hash-chained, append-only
  version history; rollback to any prior version restores
  byte-identical component state; tampered history refuses
  (`history_tampered`). Full audit by hash; logical clocks only;
  no hand-rolled crypto.
- **Self-description.** `self_description()` generates the .hum
  manifest describing .hum itself -- evolve tools, registers,
  effects, modules, protocol versions, machine/evolve
  capabilities, error registry, schemas -- from the registries,
  drift-tested against the tree; `verify_self_description`
  refuses drift by name. `self_handshake(machine)` lets a machine
  handshake with itself and enumerate its own surface;
  `install_evolve_tools` registers the callable evolve tools on
  a `Hum`/`Machine` (write tools double-gated by both approvers;
  identity-bearing `evolve.propose` stays API-only, labelled so).
- **Schemas.** `schema/evolve-proposal.schema.json`,
  `evolve-probe`, `evolve-version`, and
  `evolve-self-description` schemas, generated from code
  constants and drift-tested like the existing set. Evolve
  records are must-reject: exact field sets, unknown fields
  refuse.
- **28 new tests** (`test_hum_v33.py`): improvement-cycle E2E
  across all component kinds, sandbox isolation, probe-failure
  rejection before approval, apply without a stored probe,
  approval refusal leaving state byte-identical (and retry),
  no/raising approver fail-closed, rollback byte-identical to
  any prior version, tampered-history detection (exported,
  reloaded, and in-memory), stale/expired/budget refusals,
  delete flow, scope/effect/register denial, proposer widening
  refusal at mint and at admission, reserved-surface and
  inert-policy guards, harness-delegation budget/expiry/
  attenuation with refusal spending nothing, import/tamper,
  probe-suite scoring kinds, self-description registry drift,
  self-handshake enumeration, installed-tool double gating,
  schema acceptance, registry and release pins.

### Changed

- Version 3.3.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes, SECURITY
  supported versions, benchmark baselines `hum_version` and the
  Rosetta archive-size metric, WASM crate). `hum_evolve` joins
  the wheel modules; `MANIFEST.in` and wheel data-files carry
  SPEC-v3.3-evolve.md, docs/EVOLVE.md, and
  CHECKLIST-AUDIT-v3.3.md. SBOM regenerated.

Full suite: see CHECKLIST-AUDIT-v3.3.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation). INFRAS
remains design + testnet only: no launch, no sale, no mainnet,
no value promise. Evolve budgets are abstract accounting units
for the owner's own harness; evolution takes no autonomous
external action and executes no proposal content.

## [3.2.0] - 2026-12-16

Rogue-agent harness orchestration layer: many agents, one spine.
`SPEC_VERSION` stays "3.0" and every pre-3.2 wire format is
byte-unchanged; SPEC-v3.2-harness.md is the normative additive
profile beside the frozen SPEC-v3.0.md (guide: docs/HARNESS.md).
21 new harness error codes are registered (registry 300 -> 321,
mirrored into SPEC-v1.8 section 14, SPEC-v3.0 section 18, the
Rosetta essentials, and `schema/error.schema.json`), five new
JSON Schemas ship, and the Rosetta essentials gain a harness
section (archive hashes in the conformance vectors regenerated;
64 KiB-payload archive now 166,812 bytes). Prepared locally, not
published -- publish only on Zach's word.

### Added

- **Harness orchestration (`hum_harness.py`).** Identity-bound
  agent registry (name pinned to fingerprint, signed proof of
  possession, revoke), task delegation with capability
  attenuation (child tasks carry a token narrowed by
  `hum_capability.delegate`, a budget deducted from the parent's
  remaining budget, and an expiry no later than the parent's),
  deterministic task graph (dependencies, lexicographic Kahn
  scheduling, cycle refusal, failure propagation -- dependents
  of a failed task are blocked and never execute), signed result
  attestation verified against the registered fingerprint pin,
  swarm stigmergy signal board (signed signals, integer milliunit
  strength decaying linearly over logical ticks, verified set-
  union merge, DTN-bundle partition merge via `hum_bundle`), and
  m-of-n quorum voting with equivocation detection (equivocating
  voters excluded, both votes kept as evidence). All through the
  spine: owner approval for every harness write, fail-closed,
  audited by hash, defensive only, logical clocks only, no
  hand-rolled crypto. No autonomous external action: the harness
  coordinates registered agents/tools only and executes solely
  through the owner's executor under the owner's spine.
- **Schemas.** `schema/harness-agent.schema.json`,
  `harness-task`, `harness-result`, `harness-signal`, and
  `harness-vote` schemas, generated from code constants and
  drift-tested like the existing set. Harness records are
  must-reject: exact field sets, unknown fields refuse.
- **36 new tests** (`test_hum_v32.py`): registry pinning and
  approval refusal, multi-agent delegation chain with attenuation
  and widening/budget/expiry refusal, deterministic scheduling,
  cycle refusal, failure propagation, budget-exhaustion and
  expiry refusal before execution, write-approval gate, E2E
  through the real `Hum` spine, result attestation tamper/
  unsigned refusal, signal decay, partition merge via DTN
  bundles with convergence and idempotence, tampered-merge
  refusal, quorum decision/equivocation/duplicate/deadline,
  schema acceptance, registry and release pins.

### Changed

- Version 3.2.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes, SECURITY
  supported versions, benchmark baselines `hum_version` and the
  Rosetta archive-size metric, WASM crate). `hum_harness` joins
  the wheel modules; `MANIFEST.in` and wheel data-files carry
  SPEC-v3.2-harness.md, docs/HARNESS.md, and
  CHECKLIST-AUDIT-v3.2.md. SBOM regenerated.

Full suite: see CHECKLIST-AUDIT-v3.2.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation). INFRAS
remains design + testnet only: no launch, no sale, no mainnet,
no value promise. Harness budgets are abstract accounting units
for the owner's own swarm.

## [3.1.0] - 2026-12-16

Interop depth + reach: a .hum machine serves as an MCP server,
adapter round-trips become lossless, and the binary codec gets a
WASM surface ready to build. `SPEC_VERSION` stays "3.0" and every
wire format, registry, schema, grammar rule, and error code is
unchanged (no new codes); docs/INTEROP.md is the normative v3.1
interop profile beside the frozen SPEC-v3.0.md. Rosetta
`HUM_VERSION` bumped to 3.1.0 with the three archive hashes in the
conformance vectors regenerated (essentials unchanged, format
still 1, archive size unchanged). Prepared locally, not published
-- publish only on Zach's word.

### Added

- **MCP server mode (`hum_mcp.py`, `hum mcp`).** Serve a Machine
  or Hum harness as a Model Context Protocol server over stdio
  JSON-RPC (protocol versions 2025-06-18 / 2025-03-26 /
  2024-11-05): `initialize`, `ping`, `tools/list` (cursor
  paginated, annotations + `_meta` hum extension), `tools/call`
  mapped onto registered tools through the full spine -- strict
  binding, sentinel quarantine, capability gate before approval,
  owner approval for `.san`/write tools (serving normalises the
  approval layer in, idempotently), audit ledger, fail-closed.
  Unknown tools are protocol errors (`-32602`, `unknown_tool`
  with hint); tool-level refusals are `isError` results carrying
  structured `{error, code, hint}`. Async tools are awaited,
  `.chan` channels collected bounded. Scripted E2E client:
  `examples/mcp_e2e.py` against `examples/mcp_server.py`,
  including write-approval refusal and unknown-tool refusal.
- **Lossless adapter round-trips.** `preserve_hum=True` on
  `to_openai_tool` / `to_anthropic_tool` / `to_json_schema`
  carries register/effect/returns/exact param types in the `x-hum`
  schema keyword; `to_mcp_tool(preserve_hum=True)` carries them
  in `_meta` (`og.hum/tool`). Import restores `tool_semantics`
  exactly and refuses extension/schema disagreement
  (`bad_schema`). Bare projections remain the default (provider
  strict modes, token cost); stripped-extension degradation to
  inference is characterised in docs/INTEROP.md section 3.
  Seeded property tests: generated manifests across all
  registers/effects/JSON+domain types round-trip semantically
  and render byte-identical manifest text in every dialect.
- **WASM binary codec, ready to build (`sdk/wasm/`).** The Rust
  codec behind a raw C ABI over linear memory (no crates, no
  wasm-bindgen), JSON-notation values, dependency-free Cargo
  package + target alias + offline `build.sh` + Node
  `verify.mjs` for the 61 binary vectors. Honest status: the
  wasm32 std component is absent from the offline toolchain
  (only the host target installed; even a `no_std` probe fails
  `can't find crate for core`), nothing was installed, and no
  WASM execution claim is made. The crate source is compiled and
  unit-tested natively in the suite; one owner-run
  `rustup target add wasm32-unknown-unknown` closes the gap.
- **Token counts re-measured** (20-tool set): manifest 450,
  JSON Schema 1,276, Anthropic 1,717, OpenAI 1,962 (ratio 0.229,
  unchanged), MCP 2,132 (annotations now ride in every
  definition, up from 1,702), lossless forms 2,684 / 2,929 /
  3,244 est. tokens. `token_report` gained `*_lossless` rows;
  gated benchmark exact metrics do not move.

### Changed

- `to_mcp_tool` definitions now carry `annotations`
  (`readOnlyHint` / `destructiveHint` from the effect class).
- `from_python` honours string annotations (`from __future__
  import annotations`) and captures the return type, so
  `web_fetch` and friends export exact param/return types
  instead of `any`.
- Adapter importers refuse malformed specs with structured
  `bad_schema` instead of `KeyError`.
- Version 3.1.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes, SECURITY
  supported versions, benchmark baselines `hum_version`, WASM
  crate). SBOM regenerated; `MANIFEST.in` and wheel data-files
  carry `docs/INTEROP.md`, `CHECKLIST-AUDIT-v3.1.md`, and the
  `sdk/wasm/` payload. Cargo `target/` output and built `.wasm`
  artifacts are excluded from the SBOM inventory like other
  build output.

Full suite: see CHECKLIST-AUDIT-v3.1.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation), the Rust
PQ backend absence, PHP execution golden-only, and the WASM
target absence above. INFRAS remains design + testnet only: no
launch, no sale, no mainnet, no value promise.

## [3.0.0] - 2026-12-16

Consolidation milestone: SPEC-v3.0.md is the single frozen
consolidated specification of the current surfaces
(envelope/session/bundle/capability/algorithms/binary/routing/
sandbox/observability/INFRAS-testnet), superseding SPEC-v1.8.md
and the per-feature specs v1.2-v2.9 as the current spec
(historical specs remain, normative only where SPEC-v3.0
incorporates them by reference). Wire formats, registry
ids/strengths/statuses, schemas, grammar, and the error-code
registry are unchanged from 2.9.0; migration v2.x -> v3.0 is
upgrade-and-keep-everything, proven by negotiation (a 2.x peer
and a 3.0 peer agree spec 1.8, identical wire versions) and by
the conformance vectors: byte-identical to 2.9.0 except the
three Rosetta create-verify archive hashes, regenerated because
the archive embeds the version and the grown essentials (format
still 1). Prepared locally, not published — publish only on
Zach's word.

### Added

- **SPEC-v3.0.md** (68,565 bytes): spine, data model, manifest
  grammar + GBNF, envelopes, canonical JSON/binary,
  signing/identity/sealing/sessions (incl. session-v2),
  capability tokens, algorithm registry + PQ negotiation,
  bundles + routing/custody, sandbox matrix, observability,
  poly-verbiage/compiled binaries, INFRAS testnet design layer,
  Rosetta, bounds, unknown-field rules, honest limits, surface/
  version map, and historical-spec appendix. The error (300
  codes), algorithm (19 ids), schema (9 files), and grammar
  (37 rules) registry tables are drift-tested against the code
  registries (`test_hum_v30.py`, 15 tests).
- **Rosetta essentials v3.0**: the embedded spec essentials now
  carry the SPEC-v3.0 consolidation/migration statement and a
  hum-core/1 stranger primer (build order for reimplementing the
  minimal core from the archive alone). Essentials grew to
  23,403 bytes; a 64 KiB-payload archive measures 162,826 bytes
  (2.484528x), up from 153,634 at 2.9.0 because the essentials
  are mirrored — measured and recorded in SPEC-v3.0 section 16
  and the benchmark baselines. Stranger-decoder test extended:
  framing-rules-only extraction of the v3.0 essentials.
- **Minimal-core measurement** (SPEC-v3.0 section 23,
  PROFILE-CORE.md): canonical binary codec LOC per language
  (Rust 459, TypeScript 465, Go 528, Python 827, C++ 955,
  C 1,434 total lines, with non-blank and byte counts),
  vector counts (110 core of 173; binary 61 of the 110), and
  tiny-machine guidance with those measured numbers. No
  compiled-size claim is made from line counts.
- **Docs completeness audit, drift-tested**: every public module
  documented and in a new README module index (25 modules);
  every SPEC-*.md linked from README and mkdocs, listed in
  SPEC-v3.0 Appendix B, with docs/ symlinks; every example in
  examples/index.md. Gaps fixed: README missing SPEC-v0.md link
  and four modules (hum_adapters, hum_conformance, hum_crypto,
  hum_identity) unnamed; docs index missing SPEC-v2.2-routing
  and CHECKLIST-AUDIT-v2.4; examples index missing
  algorithm_negotiation.py and binary_envelope.py; MANIFEST.in
  missing SPEC-v0.md. IMPLEMENTERS.md and PROFILE-CORE.md now
  point at SPEC-v3.0 sections.

### Changed

- `SPEC_VERSION` is now "3.0" (`hum.py`, `hum_migrate.py`);
  handshakes advertise supported spec versions ["1.8", "3.0"]
  and current "3.0", so 2.x peers negotiate 1.8 and exchange
  identical bytes. Schema set version stays "1.8" and
  hum-core/1 keeps its id: no wire format changed.
- Version 3.0.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions, benchmark
  baselines exact metrics). SBOM regenerated. `MANIFEST.in` and
  wheel data-files carry SPEC-v3.0.md and
  CHECKLIST-AUDIT-v3.0.md.

Full suite: see CHECKLIST-AUDIT-v3.0.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation), the Rust
PQ backend absence, and PHP execution golden-only. INFRAS
remains design + testnet only: no launch, no sale, no mainnet,
no value promise.

## [2.9.0] - 2026-12-16

Efficiency + deeper verification: benchmark-guided,
behaviour-identical hot-path optimisation with measured
deltas, seeded property/state-machine verification, and
long-soak operation with crash artifacts and retained corpus
growth. Wire formats, registry ids/strengths, and the
error-code registry are unchanged (no new codes); Rosetta
`HUM_VERSION` bumped to 2.9.0 with archive hashes regenerated.
SPEC-v2.9-efficiency-verification.md specifies the methodology,
the optimisations, and their honest limits. Prepared locally,
not published — publish only on Zach's word.

### Added

- **Hot-path profiler (`benchmarks/profile_hotpaths.py`).**
  Median-of-5-rounds ops/s (warm-up, fixed reps, perf_counter,
  in-process, no network/disk) for manifest parse, canonical
  JSON, envelope validate, binary encode/decode, bundle
  validate, bundle routing selection, capability chain verify,
  in-memory audit append, and audit entry hashing, with machine
  context recorded. Timed numbers are advisory; exact metrics
  stay gated by `benchmarks/run_all.py --check`.
- **Property/state-machine verification (`test_hum_v29.py`).**
  Seeded, bounded: capability attenuation never widens
  (randomised narrowing chains pass attenuation + chain
  verification; randomised widening in every dimension —
  expiry, uses, each arg-caveat kind, dropped caveats,
  effects/registers supersets — is refused); bundle custody
  loses and duplicates nothing under randomised
  create/forward/sync/duplicate/partition sequences (invariants
  checked after every step, final drain delivers each bundle
  exactly once); INFRAS testnet ledger conservation under
  randomised entry/partition/merge sequences (convergence,
  exact totals, `flow_overspend` flagged exactly on overspend,
  idempotent re-import, merge entries do not change totals).
- **Long-soak operation (`hum_fuzz.run_soak`, `--crash-dir`).**
  Corpus growth is checkpointed after every round; a fuzz
  failure writes a `crash-<surface>-<seed>-<iteration>.json`
  artifact (input in base64) to `--crash-dir` (default
  `--corpus-out`) and propagates. Long-soak procedure (up to
  the 7-day budget cap), corpus retention, and crash
  reproduction are documented in docs/FUZZING.md and the spec.
  The suite runs a bounded 2s soak plus an injected-failure
  crash-artifact test. A 30s seed-2900 soak for this release
  (26,472 executions, no failures) found new line edges on
  every surface; checked-in seeds must themselves parse, so a
  greedy subset of 7 accepted small UTF-8 inputs was retained
  into `fuzz_corpus/`, raising seed-corpus edge coverage on
  envelope, manifest, sealed, and binary.

### Changed

- **Behaviour-identical optimisation** (same bytes, same
  refusals/codes, same cap-enforcement points; equivalence
  pinned by randomised reference tests plus conformance
  173/173): precompiled manifest/effect regexes; shared
  stateless canonical JSON encoder in `hum._canonical` and
  `hum_capability.canonical_bytes` (no body copy when no `sig`
  to strip); shared audit-hash encoder (existing ledger hashes
  unchanged); binary encoder appends in place with in-place
  varints and type-identity dispatch, decoder one-byte-varint
  fast path and no `bytes` copy; capability `validate_token`
  normalises caveats without deepcopy (minting paths keep
  deepcopy isolation); bundle `next_forward` selects with
  `min()` under the identical key instead of sorting;
  `check_json` cached lengths/locals with identical traversal
  and error precedence.
- **Measured deltas** (build machine: Linux x86_64, Python
  3.12.3, 4 CPUs; median of 5 rounds, before = 2.8.0 tree,
  after = 2.9.0 tree, same session; a few percent noise):
  manifest parse 3,722 -> 4,809 ops/s (+29%), canonical JSON
  88,830 -> 112,726 (+27%), binary encode 37,916 -> 71,000
  (+87%), binary decode 36,053 -> 48,609 (+35%), bundle
  validate 15,163 -> 16,631 (+10%), capability verify
  (chain of 2) 3,684 -> 4,474 (+21%), audit entry hash
  139,699 -> 170,364 (+22%). Envelope validate (+1%), bundle
  routing selection (~0%), and in-memory audit append (~0%)
  are flat as measured — dominated by bounded-walk validation,
  deepcopy isolation, and ring append that must not be
  skipped. Exact metrics unchanged (envelope 165 JSON / 132
  binary bytes, Rosetta archive 153,634 bytes, token counts
  unchanged); benchmark baselines re-recorded for 2.9.0 and
  the strict regression gate passes.
- SBOM inventory now also ignores `.v23-test-*`, `.v28-test-*`,
  and `.compile-test-*` in-tree test-scratch directories (as it
  already did `.v11-test-*`): a killed suite run left
  `.v23-test-*` residue that failed SBOM/preflight on residue
  rather than real drift. Only those exact prefixes are
  ignored; all other files remain drift-checked.
- Version 2.9.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions). SBOM
  regenerated. `MANIFEST.in` and wheel data-files carry the
  new spec and checklist.

Full suite: see CHECKLIST-AUDIT-v2.9.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation), the Rust
PQ backend absence, and PHP execution golden-only.

## [2.8.0] - 2026-12-16

Compiled-binary completeness: the Go compiled client performs
hybrid PQ operations in-binary, both compiled binaries derive
session-v2 transcript-bound keys byte-identical to Python, and
the C surface gains a canonical binary codec executing the
conformance vectors. Wire formats, registry ids/strengths, and
the error-code registry are unchanged (no new codes); Rosetta
`HUM_VERSION` bumped to 2.8.0 with archive hashes regenerated.
SPEC-v2.8-compiled-binary.md specifies the surfaces and their
honest limits. Prepared locally, not published — publish only
on Zach's word.

### Added

- **Go compiled client PQ operations (`hum_compile`).** The Go
  binary imports `crypto/mlkem` + `crypto/mldsa` and implements
  ML-KEM-1024 + ML-DSA-65 in-binary; it now offers the hybrid PQ
  ids it can perform (`ed25519+ml-dsa-65`, `ml-dsa-65`,
  `x25519+ml-kem-768`, `ml-kem-768`) in `--alg-negotiate`, so a
  PQ floor is met against a PQ-capable machine instead of
  refused. ML-KEM-1024 and SLH-DSA are still not offered.
  Building the Go binary now requires a Go toolchain carrying
  those stdlib packages (verified 1.27.5; CI bumped to 1.27) —
  an older toolchain fails the build rather than silently
  producing a classical-only binary.
- **Hybrid PQ exchange (`--pq-exchange`, `POST /hum/pq-exchange`,
  capability `pq-exchange-v1`).** One signed round performing
  the negotiated hybrids end to end: hybrid KEM share
  (encapsulation-key form) + hybrid signature public material
  in, ciphertext-form share + combined-secret proof + hybrid
  signature out, verified in-binary (selection floor, transcript,
  both signature components, decapsulation, combiner, proof).
  Tamper/downgrade negatives refuse with the existing codes
  (`below_policy_floor`, `transcript_mismatch`,
  `bad_confirmation_signature`, `malformed_share`,
  `bad_hybrid_secret`). Python reference:
  `hum_algorithms.make_pq_exchange_request` /
  `respond_pq_exchange` / `verify_pq_exchange_reply`,
  `Machine.pq_exchange` (TOFU pinning; ephemeral identities
  refused at `require_identity` machines). ML-DSA keys are
  ephemeral per exchange; responder authentication is claimed
  only when the reply identity matches the signed negotiation
  confirmation. `--pq-selftest` runs the same
  generation/verification offline including tamper negatives.
  The Rust binary has no ML-KEM/ML-DSA backend in its offline
  crate set: it offers classical ids only and refuses
  `--pq-exchange`/`--pq-selftest` with a precise
  `pq_unavailable` naming the Go client.
- **Session-v2 derivation in compiled binaries
  (`--session-derive`, Go + Rust).** One JSON object on stdin
  (secrets never in argv); derivation, seal, and open are
  byte-identical to Python `SessionEndpoint` (golden vectors
  pin key fingerprints and seal/open both directions).
  Transcript-bound derivation is labelled
  `session-v2-transcript-bound`; unnegotiated derivation is
  labelled `session-v1-unnegotiated`; a stripped, tampered, or
  peer-mismatched transcript refuses in-binary
  (`downgrade_stripped` / `transcript_mismatch`). Output carries
  key fingerprints, never keys. It is a derivation/seal/open
  surface, not a full compiled session endpoint.
- **C canonical binary codec (`sdk/c/hum_binary.h`).**
  Header-only C11, mirroring C++/Python semantics with a strict
  decoder and Python-identical error codes. The conformance
  runner executes the `c` surface (gcc/cc/clang, `-std=c11
  -Wall -Wextra -Werror`, skip-with-reason when absent):
  61/61 binary vectors byte-for-byte. PHP remains
  golden-output only; HTML remains declarative.

### Changed

- Version 2.8.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions). SBOM
  regenerated; benchmark baselines re-recorded for 2.8.0.
  `MANIFEST.in` and wheel data-files carry the new spec,
  checklist, and `sdk/c/hum_binary.h`. CI Go bumped to 1.27,
  C header syntax-checked, runner `--only` list gains `c`.

### Fixed

- **Pre-publish negotiation test assertions
  (`test_hum_v23.py`).** The v2.8 update to the v2.3
  negotiation tests was incomplete: the Python
  `algorithm_hello` test referenced an undefined `lang` (its
  classical-only offer selects classical ids in every
  environment — a PQ-capable responder must not upgrade past
  the initiator's offer; the Python remote client, which
  offers every negotiable id, is now asserted exactly per
  backend availability), and the compiled-client negotiate
  check still asserted classical selection for the Go binary,
  which since v2.8 correctly selects the hybrid PQ ids
  against a PQ-capable machine. Both checks are now PQ-aware
  (hybrid when the PQ backend is available, classical
  otherwise; Rust classical-only as before) with the
  downgrade/tamper negatives unchanged. No product code
  changed; version stays 2.8.0, still unpublished.

Full suite: see CHECKLIST-AUDIT-v2.8.md for the exact run,
skips, runner counts, and the honest remaining partials (§4 PQ
backend presence, §10 sandbox non-Linux invocation), the Rust
PQ backend absence, and PHP execution golden-only.

## [2.7.0] - 2026-12-16

INFRAS design layer: auditable infrastructure-currency design
plus workspace testnet prototype. Wire formats unchanged;
Rosetta HUM_VERSION bumped to 2.7.0, archive hashes regenerated.
SPEC-v2.7-infras.md specifies the design, its hard limits, and
the open questions for the owner. Prepared locally, not
published — publish only on Zach's word.

### Added

- **INFRAS design (SPEC-v2.7-infras.md, docs/INFRAS.md).**
  INFRAS (short for infrastructure) is a
  space-infrastructure-forward, perfectly and easily auditable
  public-funds design: appropriation -> agency -> program ->
  disbursement traceable end to end by anyone with a standalone
  verifier, citizens receiving social services represented only
  by salted commitments and nullifiers while agencies and
  governments are fully auditable, commodity/utility metering
  as signed ledger inputs, and delay-tolerant finality levels
  for interplanetary latency over the DTN bundle layer. The
  relationship to Logos (already named blockchain / store of
  value / governance / utility substrate underneath .hum) is
  reconciled as a clearly-marked proposal for the owner — Logos
  as substrate/governance layer, INFRAS as auditable
  application layer — not a silent replacement. Honest threat
  model included: operator capture, Sybil, coercion, privacy
  leakage, oracle fraud, governance capture, partition attacks.
- **Testnet prototype (`hum_infras.py`).** Append-only
  hash-chained audit ledger (hash-linked DAG with explicit
  merge entries across partitions), Merkle inclusion proofs
  with a standalone verifier, public-funds flow entries with
  agency/program in the clear and recipient commitments,
  selective disclosure by commitment opening, double-
  disbursement detection by nullifier (refused locally, flagged
  on merge), flow-conservation checks, signed metering hooks
  with monotonic counters, DTN bundle export/import of ledger
  segments with partition merge and conflict detection, and
  signed checkpoints reporting provisional / partition-final /
  anchored finality. Writes are capability-gated through the
  .hum spine: owner approval required, capability token
  required when a policy decision point is configured, every
  decision audited by hash, fail-closed throughout. Existing
  primitives only (SHA-256, canonical JSON, MachineIdentity
  signatures); no hand-rolled crypto and no invented
  zero-knowledge — the spec marks the slot where real ZK
  amount/eligibility proofs would be needed.
- **Hard limit, in code and docs:** design + workspace testnet
  only. No token launch, no sale, no mainnet, no value promise
  or offering of any kind; amounts are integer testnet
  accounting units and every entry is labelled `testnet: true`
  (non-testnet entries are refused).

### Changed

- Version 2.7.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions, SBOM
  creator). Conformance 173/173 and hum-core profile 110/110
  unchanged. Benchmark baselines re-recorded for 2.7.0; exact
  metrics unchanged except the Rosetta archive size
  (152,108 -> 153,634 bytes), which grows because the archive
  essentials embed the error-code registry and 45 INFRAS codes
  joined it. `MANIFEST.in` and wheel data-files carry
  the new spec, checklist, and docs/INFRAS.md; `hum_infras`
  joins the wheel modules. The 45 INFRAS error codes are
  registered in `hum_errors` and SPEC-v1.8 §14 (layer
  `infras`), with the envelope/error JSON Schemas regenerated
  to match.

Full suite: see CHECKLIST-AUDIT-v2.7.md for the exact run,
skips, and the honest remaining partials (§4 PQ backend
presence, §10 sandbox non-Linux invocation, PHP execution
golden-only) plus the INFRAS design residuals (commitment
privacy is not ZK privacy; finality reporting is not a
consensus protocol; Logos relationship, privacy mechanism, and
consensus choice are open questions for the owner).

## [2.6.0] - 2026-12-16

Poly-verbiage expansion: C++, PHP, and HTML codegen surfaces.
Wire formats unchanged; Rosetta HUM_VERSION bumped to 2.6.0,
archive hashes regenerated.
SPEC-v2.6-poly-verbiage.md specifies the new surfaces and their
verification levels. Prepared locally, not published — publish
only on Zach's word.

### Added

- **C++ target (checklist §8).** `hum_codegen.generate_cpp`
  emits a header-only C++17 skeleton client via the codegen IR,
  mirroring the C target's semantics with C++ types: transport
  `std::function`s (call + channel item callback), typed args
  structs (`std::string`/`std::int64_t`/`double`/`bool`,
  `std::vector<T>` for `array<T>`, `std::optional<T>` for
  optional, `JsonText` for object/union/unknown), JSON
  serialisation with escaping under a 1 MiB args cap,
  fail-closed (negative status, nothing sent) on overflow and
  non-finite numbers. `examples/cpp/` is drift-checked;
  compile-verified with g++ `-std=c++17 -Wall -Wextra -Werror`
  plus runtime smoke tests (skip-with-reason when no C++
  compiler is present).
- **C++ canonical binary codec.** `sdk/cpp/hum_binary.hpp` is a
  header-only C++17 implementation of the canonical binary
  encoding v1: full signed-128-bit integer range in portable
  C++17 (limb arithmetic, no `__int128`), strict decoder with
  error codes identical to the Python reference, framed form
  and signing bytes. The conformance runner executes it against
  all 61 binary vectors byte-for-byte (signing bytes pinned for
  the hash vector; the C++ standard library has no SHA-256 and
  none is hand-rolled).
- **PHP target.** `hum_codegen.generate_php` emits a PHP 8
  skeleton client via the IR: typed args classes (promoted
  properties, docblock element types), transport callables,
  channel `stream*` methods, `json_encode` serialisation with
  `JSON_THROW_ON_ERROR` under a 1 MiB cap, fail-closed structure
  (non-finite/invalid-UTF-8/overflow throw before anything is
  sent), case-insensitive collision checks. `examples/php/` is
  drift-checked. **Verification is golden-output only**: the
  build host has no PHP interpreter and none was installed, so
  no execution or syntax-check claim is made; the conformance
  runner lists `php` unavailable-with-reason.
- **HTML surface.** `hum_codegen.generate_html` /
  `generate_html_components` render a manifest as declarative
  `<hum-machine>`/`<hum-tool>`/`<hum-param>` custom elements
  plus a static, self-contained documentation page with a fixed
  element-definition script (no manifest data in the script, no
  `innerHTML`). Every manifest string is escaped for its
  attribute/text context; hostile-manifest negative tests pin
  that names/docs/defaults/titles cannot inject markup or
  script. `examples/html/` is drift-checked; contract in
  `docs/HTML.md`. The surface calls no tools and grants no
  authority; the runner lists `html` unavailable-with-reason.
- **Conformance runner accounting** for the new surfaces:
  `cpp` executes the binary section; `c`/`php`/`html` are
  unavailable-with-reason. Measured with all toolchains present:
  417 passed, 0 failed, 967 skipped-with-reason (python 173/173;
  go/typescript/rust/cpp 61/61 binary each). Skips are never
  counted as pass.

### Changed

- Version 2.6.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions, SBOM
  creator). Conformance 173/173 and hum-core profile 110/110
  unchanged. Benchmark baselines re-recorded for 2.6.0; exact
  metrics unchanged (Rosetta archive still 152,108 bytes).
  `MANIFEST.in` now also carries `examples/c/client.h` (`*.h`
  was missing from the examples pattern) and the new
  `.hpp`/`.php`/`.html` files; the wheel data-files carry
  `sdk/cpp/hum_binary.hpp` and `docs/HTML.md`.

Full suite: see CHECKLIST-AUDIT-v2.6.md for the exact run,
skips, and the honest remaining partials (§4 PQ backend
presence, §10 sandbox non-Linux invocation) plus the new named
residual (PHP execution unverified, golden-only).

## [2.5.0] - 2026-12-16

OTLP observability exporter + transcript-bound session keys.
Wire formats unchanged; Rosetta HUM_VERSION bumped to 2.5.0,
archive hashes regenerated.
SPEC-v2.5-observability-session.md specifies the new mechanisms.
Prepared locally, not published — publish only on Zach's word.

### Added

- **OTLP/JSON exporter (checklist §12 residual).**
  `hum_observability.audit_to_otlp` / `metrics_to_otlp` /
  `span_to_otlp` deterministically map hum-audit/1 entries,
  metrics snapshots, and trace context to OpenTelemetry
  resourceLogs/resourceMetrics/resourceSpans (sorted
  attributes, int64 timestamps as strings, detail truncation
  recorded, log-injection-safe encoding). `OtlpFileExporter`
  appends one payload per JSONL line (0600, no network by
  default); `OtlpHttpExporter` POSTs only to an explicit
  owner-configured endpoint, SSRF-guarded like web.fetch
  (http/https, no credentials, public addresses unless the
  owner passes allow_private, re-validated per flush,
  redirects refused). The queue is bounded in items and
  bytes; offers never block or raise into tool execution,
  overflow/failures are drop/error-counted and surfaced via
  exporter health and `health_probe(..., exporter=...)`
  (degraded on any loss). `Hum`/`Machine` accept
  `observability_exporter=`; default off. Health/readiness
  stays authenticated-by-design (a shape, no new endpoint).
  Measured overhead (build machine, median of 5x3,000):
  tool call 9.16 -> 52.57 us/op with the offer attached
  (+43.41 us/op); mapping alone ~20.8 us/op
  (benchmarks/observability_overhead.py).
- **Transcript-bound session keys, session-v2 (§4 residual).**
  `SessionEndpoint(negotiation=...)` mixes
  `negotiation_context` into the HKDF salt
  (`salt = SHA256(session-v1 salt || negotiation_context)`),
  advertises `session-v2` + `transcript_hash` in the
  hello/reply (inside the identity signature when signed),
  and refuses downgrade in both directions: stripped binding
  `downgrade_stripped`, MITM transcript swap
  `transcript_mismatch`, unnegotiated-vs-bound mismatch
  refused, all before key derivation. Unnegotiated sessions
  are unchanged v1 derivation, explicitly labelled
  `session-v1-unnegotiated` vs `session-v2-transcript-bound`
  (`endpoint.key_derivation`). `Machine.establish_session`
  gains `negotiation=` / `negotiate_algorithms=True`;
  `Machine.capabilities` advertises `session-v2`.

### Changed

- Version 2.5.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions, SBOM
  creator). Conformance 173/173 and hum-core profile 110/110
  unchanged. Benchmark baselines re-recorded for 2.5.0 with
  the new `otlp_audit_map_ops_s` metric.

Full suite: see CHECKLIST-AUDIT-v2.5.md for the exact run,
skips, and the honest remaining partials (§4 PQ backend
presence, §10 sandbox non-Linux invocation).

## [2.4.0] - 2026-12-16

Sandbox portability + standalone multi-language conformance
runner. Wire formats unchanged; Rosetta HUM_VERSION bumped to
2.4.0, archive hashes regenerated.
SPEC-v2.4-sandbox-conformance.md specifies the new mechanisms.
Prepared locally, not published — publish only on Zach's word.

### Added

- **Sandbox capability matrix (checklist §10).**
  `sandbox_capabilities()` now reports a mechanism × platform
  matrix (`available`/`reason` per cell; `null` = exists on
  that platform, not probed here) plus per-mechanism reasons
  on this host. The default `required` set is
  platform-appropriate (Linux: rlimits/no-new-privs/Landlock/
  seccomp; macOS: rlimits/Seatbelt; Windows: Job Object;
  other platforms fail closed with the Linux set), `required`
  never silently downgrades, and `auto` reports exactly which
  mechanisms were applied and which were skipped, each skip
  with its reason.
- **macOS Seatbelt layer (§10).** Deny-by-default SBPL profile
  generated from the policy — filesystem allowlist from
  declared paths, explicit network denial, process
  restrictions — applied via `sandbox-exec -p`,
  capability-detected (darwin + `sandbox-exec` present).
  Profile generation is pure and unit-tested on any host,
  including golden profiles and injection-safe path escaping
  (hostile path names cannot break out of the profile;
  control characters and relative paths refused fail-closed).
  The invocation path was not exercised on the Linux build
  host and is not claimed verified.
- **Windows Job Object layer (§10).** Active-process,
  committed-memory, and per-process CPU-time limits plus
  kill-on-job-close, built as a
  `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` struct (construction
  unit-tested on any host) and applied via ctypes `kernel32`
  only on win32, capability-detected; assignment failure
  kills the process and fails closed. Not exercised on the
  Linux build host; Job Objects give no filesystem/network
  confinement and assignment has a brief post-spawn window —
  documented, and why §10 remains partial.
- **Standalone multi-language conformance runner (§8
  residual).** `tools/conformance_runner.py` runs the vectors
  against the Python reference (173/173) and the
  Go/TypeScript/Rust binary SDKs (61/61 binary vectors each,
  byte-equality + exact reject codes), reporting per-language
  pass/fail and skipped-with-reason for every vector class an
  implementation cannot execute — C included (no C binary
  codec in-tree; the codegen C target is harness client code).
  Skips are never counted as pass; `--strict` fails on any
  skip. Runner accounting is unit-tested with a fake
  implementation plus a real bounded python+typescript run;
  CI's e2e job runs it for python/go/rust. Measured totals:
  356 passed, 0 failed, 509 skipped-with-reason.

### Changed

- Version 2.4.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions, SBOM
  creator). Conformance 173/173 and hum-core profile 110/110
  unchanged. Benchmark baselines re-recorded for 2.4.0.
  Sandbox spawn overhead unchanged within noise (build
  machine, median of 15 trivial commands: auto 81.3ms →
  78.6ms, required 81.7ms → 82.0ms, off 27.7ms → 27.0ms; the
  wrapper interpreter dominates).

### Fixed

- Pre-publish verification fix (still 2.4.0, unpublished):
  SBOM/preflight tree scan and release staging now ignore
  `.v11-test-*` in-tree test-scratch directories (compiled
  test binaries, never publishable; a killed suite run can
  leave one behind), with a regression test proving real-file
  drift is still caught. The two SECURITY.md supported-version
  asserts now derive the release line from pyproject /
  `hum.__version__` instead of a hardcoded `2.3.x`.

Full suite: 735 tests (see CHECKLIST-AUDIT-v2.4.md for the
exact run, skips, and the honest remaining partials: §4 PQ
backend presence and §10 sandbox substrate portability,
narrowed but not eliminated).

## [2.3.0] - 2026-12-16

PQ backend independence + session negotiation in binaries +
text-complete repo. Wire formats unchanged; Rosetta
HUM_VERSION bumped to 2.3.0, archive hashes regenerated.
SPEC-v2.3-pq-negotiation.md specifies the new mechanisms.
Prepared locally, not published — publish only on Zach's word.

### Added

- **PQ backend discovery chain (checklist §4).** ML-KEM/ML-DSA
  helper discovery in `hum_algorithms.py` is now ordered and
  capability-verified: `$HUM_PQ_HELPER` owner-pinned helper,
  then an adjacent/bundled `hum-pq-helper` (beside the module,
  in `bin/`, or under `<prefix>/share/og-hum/`), then
  build-on-demand with the local Go toolchain. Every candidate
  must pass an actual self-test (probe + ML-KEM round trip +
  ML-DSA sign/verify) before serving; a helper that only
  claims capabilities is rejected, and if none passes PQ
  fails closed with `pq_unavailable`, never a silent
  downgrade. `pq_status()` now reports `active` and every
  backend tried with its outcome. Helper builds are
  reproducible (`-trimpath`, `-buildvcs=false`,
  `CGO_ENABLED=0`, `GOPROXY=off`, `GOTOOLCHAIN=local`);
  `tools/build_pq_helper.py` builds a helper plus a hash
  manifest (helper sha256, Go version, helper source sha256)
  and verifies shipped helpers against it. No binary is
  vendored and no primitive is hand-rolled. Cold discovery on
  the build machine: prebuilt env helper ~0.10s vs
  build-on-demand ~0.41s; per-operation subprocess cost
  unchanged (ML-KEM-1024 keygen median ~3.1ms).
- **Session-hello algorithm negotiation in compiled binaries
  (checklist §4).** `Machine.algorithm_hello` answers
  `POST /hum/alg-hello`: offer in the session hello
  (optionally identity-signed; unsigned refused at
  `require_identity` machines), responder offer + deterministic
  selection + transcript hash + signed confirmation out.
  `hum.negotiate_algorithms_remote` is the Python client. The
  compiled Go and Rust clients gain `--alg-negotiate`
  (`--alg-require-pq` raises the floor to the hybrid PQ ids):
  they carry their offer in the hello and verify selection,
  transcript, and Ed25519 confirmation in-binary, refusing
  downgraded (`downgrade_stripped`), tampered
  (`transcript_mismatch`), or below-floor
  (`below_policy_floor`) selections. The compiled clients
  offer classical ids only — never offer what you cannot do —
  so a PQ floor against them refuses rather than settling;
  Python machines negotiate the full registry. E2E tests run
  both binaries against a live Python machine, including a
  tampering-proxy negative test.
- **Text-complete fuzz corpus.** Binary/Rosetta seeds are
  stored as `.b64` text (`fuzz_corpus/binary/seed-*.b64`,
  `fuzz_corpus/rosetta/seed-0.b64`), decoded by
  `hum_fuzz.corpus_seeds` to byte-identical seeds
  (hash-pinned to v2.2.0 in tests); raw `.bin` corpora still
  load, malformed `.b64` fails closed, and `--corpus-out`
  saves binary surfaces as text. The publish tree is now
  100% UTF-8. docs/FUZZING.md updated.

### Changed

- Version 2.3.0 everywhere (pyproject, `hum.__version__`,
  Rosetta `HUM_VERSION` + regenerated archive hashes in
  conformance vectors, SECURITY supported versions, SBOM
  creator). Conformance 173/173 and hum-core profile 110/110
  unchanged. Benchmark baselines re-recorded for 2.3.0; every
  exact metric is unchanged (Rosetta archive 152,022 bytes),
  timed metrics refreshed with machine/date context.
- CI e2e job also runs `test_hum_v23`.

Full suite: 711 tests (see CHECKLIST-AUDIT-v2.3.md for the
exact run, skips, and the honest remaining partials: §4 PQ
backend presence and §10 sandbox substrate portability).


## [2.2.0] - 2026-12-15

Production-readiness completion release: every checklist residual from the v2.0 audit landed (OS sandbox, bundle routing/transport, SLH-DSA backend, coverage-guided fuzz/soak, codegen IR + C target), plus CI green-up fixes. Wire formats unchanged; Rosetta HUM_VERSION bumped to 2.2.0, archive hashes regenerated. Prepared locally, not published — publish only on Zach's word.

### Added

- **Codegen IR + C target (checklist \u00a78, last residual).**
  `hum_ir.py` makes the codegen intermediate representation
  explicit: manifest -> ToolDef -> IR (`hum-ir/1`, deterministic
  JSON via `ir_dumps`/`ir_loads`, `python3 -m hum_ir`) ->
  TypeScript/Rust/Go/C emitters. The type grammar (unions,
  `array<T>`, `T[]`, parentheses) is parsed once into an `IRType`
  tree; bounds and duplicate rejection live in `build_ir`;
  emitters accept a ToolDef list or an `IRClient` identically.
  Pre-IR generator output is golden-hash pinned
  (`test_hum_ir_codegen.py`) -- byte-identical for Rust/Go and
  for TypeScript except nested-union types, which now map
  precisely (`(string|integer)[]` -> `Array<string | number>`)
  instead of degrading through string splitting. Fourth language
  target C (`--lang c`): header-only C11 skeleton, stdlib only,
  transport function pointers, typed args serialised to JSON
  with escaping, fail-closed on overflow/NULL/non-finite,
  channel item callbacks; chosen over Zig because gcc/clang
  exist in the workspace -- compile-verified
  `-Wall -Wextra -Werror` plus a runtime smoke test.
  docs/CODEGEN-IR.md, `examples/c/` drift-checked client.
  .

- **Coverage-guided fuzzing + soak (checklist §9).** `hum_fuzz.py`
  gains a coverage-guided engine: line-edge coverage inside the
  `hum*.py` parser modules via `sys.settrace` (stdlib only, no
  coverage package) feeds an AFL-style corpus pool -- inputs
  discovering new edges are retained, scheduled by energy
  (novelty/size/decay), mutated and spliced; iteration-bounded
  runs are seed-deterministic. Plus a wall-clock soak runner
  (round-robin guided slices, corpus saving, crash artifacts),
  greedy corpus minimization (edge set cover + delta-debugging
  shrink preserving outcome and full edge set), `--guided /
  --soak / --seconds / --short / --minimize / --corpus-out /
  --json` CLI, CI guided short mode (~2s), docs/FUZZING.md,
  15 new tests. .

- **SLH-DSA backend (checklist \u00a74).** `slh-dsa-sha2-128s`
  (FIPS 205) graduates from reserved-future to
  current/implemented behind an optional OpenSSL >= 3.5 CLI
  backend (Go stdlib has no SLH-DSA package), capability-detected
  via `openssl list -signature-algorithms` and independent of the
  Go ML-KEM/ML-DSA backend: negotiation offers/selects each PQ id
  only where its own backend works, fail-closed
  (`pq_unavailable`) elsewhere. RFC 9909 key encodings (raw
  64-byte secret / 32-byte public), `slhdsa_keygen/sign/verify`,
  hybrid `ed25519+slh-dsa-sha2-128s` (both components must
  verify), offer schema + conformance vectors updated. On hosts
  without OpenSSL >= 3.5 (incl. this build machine, 3.0.13) the
  real-backend tests skip with the recorded reason and wiring is
  proven against a fake-CLI harness; no primitive is hand-rolled.
- **OS-level tool sandbox (checklist \u00a710).** `hum_sandbox.py`:
  subprocess isolation (process group, scrubbed env, output cap,
  timeout kill), POSIX rlimits, `PR_SET_NO_NEW_PRIVS`, Landlock
  filesystem confinement (+ TCP bind/connect denial on ABI >= 4),
  and a seccomp-BPF denylist for privilege-escalation syscalls,
  applied in the child before exec. `Hum(sandbox=...)` puts shell
  and JavaScript tools under a policy; new
  `register_sandboxed_command` / `register_sandboxed_python` run
  untrusted code isolated (default `required`: fail closed with
  `sandbox_unavailable` before execution if a required mechanism
  is missing -- never a silent downgrade). Capability detection
  via `sandbox_capabilities()`. In-process callables remain
  trusted-by-registration, documented in SECURITY.md. 17 new
  tests. .

- **Bundle routing + transport binding (v2.2).**
  `hum_routing.py` closes the checklist §5 gap: contact-graph
  `RouteTable` with explainable Dijkstra decisions and static
  overrides, `BundleNode` forwarding over a real HTTP binding
  (`POST /hum/bundle`, summary + anti-entropy sync endpoints),
  opportunistic DTN handoff, and custody transfer over the wire
  gated on the existing signed-ack rule. No route / peer down =
  bundle retained, never dropped. 9 new tests incl. 3-node routed
  delivery over loopback HTTP. :
  bumping now would churn CI version pins while the v2.1.0 CI
  green-up is still landing.

### Fixed

- **Benchmark baselines re-recorded against the final tree
  (pre-publish).** `benchmarks/baselines.json` had been recorded
  before the last v2.2 changes to the Rosetta archive's embedded
  spec essentials settled (the SLH-DSA/sandbox/routing wording
  and the generated error-code registry section), so the exact
  metric `rosetta_archive_bytes_64k_payload` was stale:
  152008 recorded vs 152022 fresh (+14 bytes; overhead ratio
  2.319458 -> 2.319672). The delta is exactly accounted for:
  the embedded spec-essentials section is stored twice in every
  archive (primary + mirror copy), so a +7-byte change to that
  text is +14 bytes of archive -- verified by measuring an
  archive built with the essentials truncated by 7 bytes, which
  reproduces 152008 exactly. No format change; the conformance
  Rosetta hashes already matched the current text. Baselines
  regenerated with the project's own tooling
  (`python3 benchmarks/run_all.py --record`, 2026-12-16); all
  other exact metrics unchanged, timed metrics refreshed with
  their machine/date context. The exact-equality test was not
  weakened.
- **Both checklist audits linked from README and docs index.**
  `CHECKLIST-AUDIT-v2.0.md` was linked from mkdocs but missing
  from README.md and docs/index.md (README linked only the v2.2
  audit, and its v2.0 section mislabelled the v2.0 audit's
  9-pass/5-partial result as the v2.2 audit). Both audits are
  now linked in both places, v2.0 marked superseded; docs only,
  the link-completeness test was not weakened.
- **SBOM regeneration is environment-independent (Python 3.9).**
  On 3.9/3.10 there is no `tomllib`, and the regex fallback in
  `read_project_metadata` was missing `re.M`, so the build/dev
  dependency lists parsed as empty and the SBOM regenerated there
  dropped the `setuptools`/`build`/`mkdocs` entries (2 test
  failures on the 3.9 CI job only). The fallback now parses
  identically to the `tomllib` path (optional-dependencies section
  parsed generically), pinned by a test that simulates a
  tomllib-less interpreter and requires byte-identical
  regeneration. The SBOM also no longer carries
  interpreter/toolchain entries (Python/Go/Rust/TypeScript/
  OpenSSL): it inventories only repo files plus dependencies as
  declared in `pyproject.toml`, so nothing in it can drift with
  the generating environment.

- **Manifest line regex works on Python 3.9/3.10.** The
  possessive whitespace runs in the manifest parser used atomic
  groups (`(?>...)`, Python 3.11+), so importing `hum` failed on
  3.9 despite `requires-python = ">=3.9"`. Each run now uses the
  equivalent lookahead-capture idiom
  (`(?=(?P<wsN>\s*))(?P=wsN)`): identical matches, and the
  whitespace-DoS protection (no cubic backtracking across the
  optional params/returns/body groups) is preserved, with
  evil-input timing tests covering every whitespace placement.
  A tree-wide scan found no other 3.10+/3.11+-only syntax or
  APIs (all files parse with `feature_version=(3, 9)`; the one
  `tomllib` use was already guarded with a 3.9 fallback).
- **CI Python job installs build tooling.** `actions/setup-python`
  ships pip only, so the release-preflight test
  (`test_fast_preflight_all_pass`) failed in CI asserting offline
  build tooling (setuptools/wheel/build) is present. The Python
  job now runs `pip install build setuptools wheel` before the
  unit tests; the preflight assertion stays as-is. CI config
  only; no code or wire change.

### Changed

- **.chan given equal billing in the docs.** `DIALECTS-san-kun.md`
  (filename kept so links don't break) now covers all four
  registers — .san, .kun, .chan, .hum — with a full .chan section
  (receiving/channel posture, channel-verb inference, NDJSON
  streaming with backpressure, sealed `sealed_item` flow, write
  channels staying .san, RPS layering with no apex), verified
  against `hum.py`. README registers bullet expanded equally for
  all four; new short page `docs/REGISTERS.md`, wired into the
  mkdocs nav. Also fixed a stale line in `docs/E2E.md` claiming
  streamed .chan items are not sealed (they seal since v0.8 when
  the stream request is sealed). Docs only; no code or wire change.

## [2.1.0] - 2026-12-14

Harness² adapter release. Wire formats unchanged from 2.0.0;
Rosetta `HUM_VERSION` bumped to 2.1.0, so the Rosetta
create-verify archive hashes in conformance/vectors.json were
regenerated (format unchanged).

### Added

- **Harness² adapter** (`hum_harness2.py`, `hum harness2
  import|improve`): import a Harness²-style harness directory (the
  eight editable components) as .hum tool definitions and run its
  propose/probe/compose improvement loop inside the .hum approval
  spine. Every edit is a `.san` write: fail-closed without an
  approver, partial approval rolls back, sentinel quarantine
  surfaces as refusal, lessons recorded in the White Encyclopedia.
  Deterministic model-free editor; demo in
  `examples/harness2_in_hum.py`; positioning in `docs/HARNESS2.md`.

## [2.0.0] - 2026-12-14

Implementer's guide + threat model + operations runbook +
minimal-core profile + observability completion + full checklist
re-audit. This is the release that makes .hum implementable and
operable by a stranger -- human or machine, now or after humans --
and honestly states what remains. Prepared locally and **not
published**; publishing remains the owner's decision
(docs/RELEASING.md ends "publish only on Zach's word").

**Semver note.** 2.0 is a major version for completeness, not
breakage: the spec is frozen (1.8), a minimal-core profile is
defined, and the production-readiness checklist is fully
re-audited. **Wire compatibility: wire formats are unchanged from
1.9** -- envelope 0.2/0.1, bundle 1, capability 1, binary 1,
session/sealed 1, algorithms 1, rosetta 1 (SPEC-v1.8 section
12.1); 1.9 and 2.0 peers interoperate without translation. The
only format-adjacent additions are additive and optional: a
`trace` envelope field (must-ignore, signature-covered when
attached before signing) and versioned observability shapes
(`hum-audit/1`, `hum-health/1`) that no peer is required to emit.
Rosetta `HUM_VERSION` bumped to 2.0.0, so the three Rosetta
create-verify archive hashes in conformance/vectors.json were
regenerated (format unchanged). Conformance 173/173; hum-core
profile 110/110. Full suite: 604 tests.

### Added

- **IMPLEMENTERS.md**: step-by-step guide to a conforming peer
  from SPEC-v1.8 alone (data model -> canonical JSON -> binary ->
  envelope validation -> signing/identity -> manifest ->
  capability -> sealing/sessions -> bundle/Rosetta ->
  negotiation/migration), each step with the spec sections and
  named conformance vectors that prove it, common traps (JS BOM
  stripping, float spelling, unicode keys, varint canonicality),
  and a minimal interop test procedure against the reference.
  A test pins that the guide names at least 20 real vectors.
- **THREAT-MODEL.md**: assets, seven adversary classes (rogue
  agent, MITM relay, hostile peer, compromised tool, supply-chain,
  future cryptanalysis incl. quantum, bit-rot/time), trust
  boundaries, mitigations mapped to mechanisms in the tree,
  residual risks ranked with severity, explicit non-goals.
  Consistent with SECURITY.md and SPEC-v1.8 section 18.
- **RUNBOOK.md**: operations with no tribal knowledge --
  install/verify (reproducible build + SBOM + signature
  verification), deploy, pin peers, rotate/revoke keys with an
  executed drill procedure, capability issue/attenuate/revoke,
  bundle/DTN operations, Rosetta archive/verify/recover,
  backup/restore, incident response (compromised key, rogue peer,
  corrupt store), upgrade/migration, decommission. Commands were
  executed against the tree; untested items are marked honestly.
- **Minimal-core profile** (`PROFILE-CORE.md`,
  `conformance/profile-core.json`, `tools/check_profile.py`):
  hum-core/1, the smallest conforming subset for
  tiny/embedded/future machines -- read/write effects, `.san`/
  `.kun` execution, canonical binary mandatory, signing +
  identity + revocation required, section-16 bounds, extensions
  (sealed/session/bundle/rosetta/capability/PQ) refused cleanly.
  The subset is an additive manifest listing 110 of the 173
  vectors by name; the checker fails closed on missing/duplicate
  names so the subset cannot silently shrink.
- **Observability completion** (`hum_observability.py`, stdlib
  only, no wire change): versioned `hum-audit/1` audit/event
  schema (export wrapper + fail-closed validator over the
  existing hash-chained ledger; known kinds pinned against harness
  call sites), tracing-context propagation adapter (envelope
  `trace` field; bundle sidecar keyed by `bundle_id` because
  bundles reject unknown fields; child-span derivation),
  `hum-health/1` health/readiness probe shape (summarized metrics
  only), and log-injection-safe single-line encoding with a
  hostile-input test.
- **CHECKLIST-AUDIT-v2.0.md**: the production-readiness checklist
  (sections 1-14) re-audited item by item against the tree with
  per-item status and evidence: 9 pass, 5 partial, 0 fail.
  Residual gaps ranked as the post-2.0 queue (OS-level tool
  sandbox, bundle routing/transport binding, PQ backend
  dependence, coverage-guided fuzz/soak, codegen IR).
- `test_hum_v20.py` (20 tests) pinning the above: docs exist,
  cross-linked (README/MkDocs/docs index/symlinks), anchored in
  real vectors; profile subset runs and fails closed;
  observability shapes validate and refuse malformed input;
  version 2.0.0 with spec still 1.8.

### Changed

- Version 2.0.0 everywhere (`hum.__version__`, pyproject,
  Rosetta `HUM_VERSION`, SECURITY.md supported 2.0.x, SBOM tool
  string, benchmark baselines re-recorded); version assertions in
  older test files updated. `hum_observability` added to
  pyproject modules; new docs + profile manifest shipped via
  MANIFEST.in and wheel data-files; MkDocs nav and docs/index.md
  gained the implementer entry points. SBOM regenerated;
  preflight passes.


## [1.9.0] - 2026-12-14

Reproducible builds + SBOM + local signing dry-run + benchmark
regression gate. Release artifacts are now provably reproducible
and inventoried, prepared locally and **not published** --
publishing remains the owner's decision (docs/RELEASING.md ends
"publish only on Zach's word"). **Wire formats unchanged**; spec
stays frozen at 1.8. Rosetta `HUM_VERSION` bumped to 1.9.0, so
the three Rosetta create-verify archive hashes in
conformance/vectors.json were regenerated (format unchanged).
Conformance 173/173. Full suite: 584 tests.

### Added

- **Reproducible build proof** (`tools/build_release.py`, stdlib
  only): builds sdist + wheel from a clean staging copy with
  `SOURCE_DATE_EPOCH` pinned (default 1767225600), hash seed,
  timezone, and locale fixed, running the PEP 517 backend hooks
  directly so nothing is downloaded (fails closed if
  setuptools/wheel are absent). Verified honestly: setuptools
  68.1.2 wheels are already byte-identical under the epoch, but
  its sdist embeds build-time tar/gzip mtimes, so both containers
  are normalized deterministically after the build (sorted
  members, clamped mtimes, uid/gid 0, normalized modes; wheel
  contents/order preserved so RECORD stays valid; file contents
  never altered). The test suite builds twice and asserts
  byte-identical SHA-256. Reproducibility is scoped to the
  toolchain versions recorded in the release manifest.
- **SBOM** (`sbom.spdx.json`, generated by `tools/make_sbom.py`):
  SPDX 2.3 JSON chosen for its file-level checksum model.
  Generated from actual metadata: package/version/MIT license,
  runtime dependencies **none** stated explicitly, build/dev
  dependencies as declared, SDK/toolchain components (Python,
  Go, Rust with no version asserted, TypeScript, OpenSSL), and
  every inventoried file with SHA-256/SHA-1. Deterministic
  generation; drift-checked in preflight and tests.
- **Release manifest + signing dry-run**: `hum-release-manifest/1`
  (artifact hashes/sizes, SBOM hash, package + spec version,
  test/conformance counts, epoch, toolchain) signed with the
  existing `hum_identity` machinery (Ed25519 via OpenSSL when
  available; no hand-rolled crypto) over a domain-prefixed
  canonical form. `--sign-dry-run` uses a throwaway in-memory key,
  verifies, proves tampering is rejected, and discards the key.
  Real signing loads an identity directory **outside** the tree
  (inside-tree refused, fail-closed); a test asserts no
  private-key material exists in the tree. Procedure and
  fingerprint/revocation guidance in docs/RELEASING.md.
- **Benchmark baselines + regression gate**
  (`benchmarks/run_all.py`, `benchmarks/baselines.json`): one
  runner emitting machine-readable JSON, baselines recorded with
  machine/date context, advisory-by-default gate (`--strict`
  exits 1), exact metrics near-zero tolerance, timed metrics 25%.
  Token efficiency re-measured: 450 est. tokens (.hum manifest)
  vs 1,962 (OpenAI schema), ratio 0.229, for the 20-tool set.
  Subprocess-dominated crypto/PQ ops deliberately excluded from
  the gate. Gate logic unit-tested on synthetic numbers.
- **Preflight** (`tools/preflight.py`): automatable pre-publish
  checks, pass/fail per item, workspace-only, no network;
  `--full` adds the reproducible-build proof and signing dry-run.
- **Release checklist** completed in docs/RELEASING.md
  (12 steps, ending at the publish gate).

### Changed

- `pyproject.toml`: version 1.9.0; license in table form
  (`license = { text = "MIT" }`) so the project builds offline
  with setuptools < 77, which rejects the PEP 639 string form;
  SBOM shipped as wheel data file. `MANIFEST.in` carries the
  SBOM, `tools/`, and benchmark baselines in the sdist.
- SECURITY.md supported version now 1.9.x, with a release
  integrity section.

### Honest limits

- Nothing was published, pushed, or uploaded. The signing
  dry-run proves the procedure with a throwaway key; it does
  not authenticate this release. A real signature's fingerprint
  still needs out-of-band publication to prove provenance, not
  just integrity.
- Byte-identical rebuilds are proven for the recorded toolchain
  (Python/setuptools/wheel versions in the release manifest),
  not across arbitrary toolchains.
- The SBOM inventories files and declared components; it is not
  a vulnerability scan and asserts no Rust version (none is
  declared in the tree).

## [1.8.0] - 2026-12-14

Spec freeze + machine-readable schema + error registry +
migration paths. The protocol scattered across v0.2/v0.8 and the
per-feature specs is consolidated into one frozen current spec
a stranger can implement from, with schemas that cannot drift
from code, a complete error-code registry, and a defined path
from every historical version. **Wire formats unchanged**; the
only behavior changes are additive handshake version
advertisement/negotiation (below). Conformance 173/173 (Rosetta
archive hashes regenerated: embedded spec essentials changed,
format unchanged). Full detail: SPEC-v1.8.md.

### Added

- **SPEC-v1.8.md**: single consolidated frozen specification --
  data model, registers/effects/lattice, manifest grammar,
  envelope format + validation, canonical JSON + binary
  encoding, signing/identity/sealing/session, capability
  tokens, algorithm registry/negotiation, bundle/DTN, Rosetta
  archive, resource bounds, error codes, version negotiation,
  unknown-field rules (must-ignore vs must-reject per field
  class, stated explicitly), security spine. Per-feature specs
  are incorporated by normative reference where duplicating
  would invite drift; core wire formats are fully stated.
  Frozen for 1.8: changes ship as a new spec version with a
  migration note. Known spec/code discrepancies found during
  the freeze are listed honestly in SPEC-v1.8.md section 18
  (replies to 0.1 senders are 0.2; conformance session-hello
  shape vs establishment rules; schema integrity limits).
- **Machine-readable schemas** (`schema/*.json`, JSON Schema
  draft 2020-12): envelope, manifest (JSON projection), bundle,
  capability token, identity record, session hello, algorithm
  offer, Rosetta manifest, structured error object. Generated
  from code constants by `hum_schema.build_schemas()` (registers,
  effects, algorithm ids, error codes, versions, caps read from
  their owning modules); checked-in files must equal generated
  output, schema enums must equal code registries, and schemas
  must accept/reject conformance vectors consistently with the
  shipped validators on structural cases (integrity-only cases
  are pinned explicitly -- schemas cannot express hashes).
  `hum_schema.validate` is a minimal stdlib subset validator;
  no `jsonschema` dependency was downloaded, and its limits are
  documented in the module.
- **Error-code registry** (`hum_errors.py`): every structured
  code the codebase emits (236 codes, including the two new
  1.8 codes `migration_failed` and `version_not_negotiable`),
  each with meaning, retryability, and emitting layer. An AST
  scan in the test suite fails if any emitted code literal is
  unregistered; the SPEC-v1.8.md section 14 table must equal
  the registry field for field.
- **Migration translators** (`hum_migrate.py`, stdlib only):
  envelope 0.1 -> 0.2, reply 0.1 -> 0.2, manifest v0
  `@register` spelling -> current, handshake 0.1 -> current
  shape, bundle wrapping a 0.1 payload -> bundle wrapping 0.2.
  These are exactly the historical forms present in the tree;
  bundle/capability/session/identity/offer/Rosetta formats only
  ever shipped at version 1, so they validate as a no-op and
  refuse unknown versions. Each translator is a pure function
  returning a migration report; lossy steps (dropped
  signatures, added `hum_error` code, unpreserved comments,
  absent identity/manifest) are reported, never silent;
  untranslatable input fails closed (`migration_failed`).
  Deprecation policy documented in SPEC-v1.8.md section 12.3.
- **Version negotiation**: handshakes advertise `spec_version`,
  `supported_envelope_versions`, and a per-format `versions`
  map. `register_peer` agrees the highest common envelope
  version (recorded as `negotiated_envelope_version`, plus
  `negotiated_versions` per format) and refuses a peer
  advertising only unknown envelope versions
  (`version_not_negotiable`) before trust state changes.
  `Machine.negotiate` reports the negotiated envelope version;
  `Machine.envelope(..., envelope_version="0.1")` speaks the
  legacy form explicitly and refuses to downgrade sealed/
  session/padded/signed envelopes. Mixed-version tests pin
  old-peer/new-peer agreement and fail-closed refusal.
- **Rosetta essentials aligned with SPEC-v1.8**: section 9 now
  states the freeze, negotiation, unknown-field, and migration
  rules; new section 11 lists the complete error registry,
  generated from `hum_errors` so it cannot drift. Archive
  conformance hashes regenerated accordingly.

### Changed

- Package version 1.8.0 (`hum.__version__`, `hum_rosetta`
  `HUM_VERSION`, pyproject). `hum.SPEC_VERSION = "1.8"` and
  `hum.PROTOCOL_VERSIONS` added. New modules `hum_errors`,
  `hum_migrate`, `hum_schema` and `schema/*.json` ship in the
  wheel/sdist. README points implementers at SPEC-v1.8 first;
  docs nav and SECURITY.md updated.

### Honest limits

- Schemas are structural only: hash equality, signature
  validity, canonical ordering, attenuation, and replay state
  remain validator checks. The subset validator is stricter
  than draft 2020-12 on integers (1.0 is not an integer, matching
  the .hum validators) and refuses unsupported keywords.
- Replies to 0.1 senders remain 0.2 (frozen since 0.2.0); a
  0.1-only peer refuses them fail-closed. Translating replies
  at the boundary is the migration path.
- Migration covers only historical forms present in the tree;
  no history was invented for formats that shipped at version 1.

## [1.7.0] - 2026-12-14

Fuzz corpus + chaos suite + resource-bound hardening: every
externally influenced allocation, loop, and recursion across all
modules inventoried and bounded, a seeded mutational fuzzer
campaigning every parser surface, and a deterministic chaos suite
simulating hostile peers, broken networks, dying disks, and lying
clocks. Wire formats unchanged; conformance 173/173 (6 new
hardening vectors). Deliberate tightenings are listed under
Changed — each refuses an input earlier versions accepted only by
accident. Full detail: SPEC-v1.7-hardening.md.

### Added

- **`hum_limits.py`** (stdlib only): shared documented bound
  constants plus `check_json` (iterative bounded JSON walker —
  depth/nodes/total-chars/string/key/int-bit caps, cycle/DAG-safe),
  `read_capped` (stat-before-read, chunked, refuse before
  allocation), and `atomic_write_bytes` (temp + fsync + replace).
- **Resource bounds everywhere they were missing** (bounds table
  in SPEC-v1.7-hardening.md section 2, each with a proving test):
  whole-envelope depth/node/total-size walk before signature
  canonicalisation; sender/tool/nonce/signature/key/fingerprint
  field caps; manifest/grammar/codegen tool and param caps;
  batch-call cap with malformed-item isolation; peer/session/
  known-definition/trust-pin/rate-bucket/circuit registry caps;
  cache, history, stream, queue, ledger, state, encyclopedia,
  VM, pheromone-field, ND-dimension, flow-event, and BasedValue
  caps; sealed/session AAD and base64-length-before-decode caps;
  bundle store-file/quarantine/seen-set strictness; capability
  canonical-form and tracker/revocation caps; algorithm-offer,
  policy, confirmation, and PQ-message caps; binary-notation
  caps; Rosetta canonical/xor/entry-iterator caps; HTTP handler
  concurrency cap with explicit 503, socket timeout, duplicate
  `Content-Length` refusal; remote client/stream/handshake
  truncation detection and reply bounds; CLI input caps.
  Declared lengths are checked against caps and actual remaining
  bytes before allocating or decoding.
- **`hum_fuzz.py` + `fuzz_corpus/`**: seeded, deterministic,
  defensive mutational fuzzer (stdlib only, never executes tools,
  bounded iterations/input). Nine surfaces — envelope, manifest,
  session hello, sealed, bundle, Rosetta archive, capability
  token, binary encoding, algorithm offer — each with a
  checked-in seed corpus. Invariants: no unhandled exception
  type, no hang, no success on corrupted integrity fields,
  resource caps hold. Test campaign: 2,000 iterations per
  surface (18,000 cases, seed 1700); longer manual campaign via
  `python3 -m hum_fuzz --iterations 50000`.
- **Chaos suite** (`test_hum_v17_chaos.py`) and **bounds tests**
  (`test_hum_v17_bounds.py`): duplicated/corrupted/reordered
  envelopes and bundles with a counting write tool (exactly-once
  or explicit failure), peer death mid-session/mid-custody/
  mid-stream, read-only audit log, disk-full store rollback,
  corrupt store/archive/tracker/trust state, wall-clock jumps
  under logical-time authority, envelope/bundle/session floods
  with legitimate peers still served, approver
  refusal/exception/timeout.
- **Benchmark** `benchmarks/hardening_overhead.py`: envelope
  validate 3.0 -> ~7.7 us/op (the whole-envelope bounded walk);
  bundle validate and canonical encoding show no regression.

### Fixed

Bugs found by probing, fuzz design, and the chaos suite, each
with a regression test:

- Duplicate unsigned envelope re-executed a write tool; unsigned
  writes with nonce+ts are now deduped within the replay window
  (unsigned reads keep legacy replay).
- Approver exception propagated unstructured; now
  `approval_error`, write never runs. `acall` also lacked the
  sentinel hostile-intent check sync/`astream` had.
- Audit ledger chain head advanced before the write (a failed
  write broke the next `prev` link) and completion-audit failure
  masked a successful write, inviting double-executing retry.
  Now: audit preflight before execution (`audit_unavailable`),
  chain head advances only after durable write, completion audit
  is best-effort with a `_audit_failed` flag.
- Forged unsigned custody ack could release a custody-held
  bundle; wire acks must now be signed by the custodian
  (`custody_ack_untrusted`).
- Bundle persistence failure mutated in-memory state before
  `_persist`; persistent stores now roll back on any failure
  (`store_io`) and retry delivers exactly once.
- `Machine.load_state` silently skipped trust-pin failures,
  resetting TOFU; corrupt trust state now refuses
  (`state_corrupt`). State/identity/encryption/encyclopedia
  writes are atomic; corrupt identity files refuse
  (`identity_corrupt`) instead of regenerating.
- Session sealed `seq`/`padding` of 2^70 raised raw
  `OverflowError` before MAC verification; now structured
  refusal. Session hello/negotiation type confusion likewise.
- Sealed padding validation accepted negative multiples of 4096
  and zero (operator-precedence flaw); ciphertext was decoded
  before any size refusal.
- Deeply nested envelope args passed validation, then canonical
  encoding raised raw `RecursionError`; 2M-char senders and
  332k-bit identity integers were accepted.
- `Hum.call_many(None)` / `call_many([123])` raised raw
  `TypeError`; `call_many("abc")` treated a string as calls.
  Malformed items are now isolated per call.
- `PheromoneField(size=100000, channels=100000)`, `nd_project`
  to 10^7 dims, and `xor_parity` block 10^9 attempted enormous
  allocations; negative history limits and malformed flow/VM/
  based-value inputs raised raw errors.
- Outcome-lattice pipeline enumeration was quadratic and ran on
  every definition registration; `_choose` is now analytic.
- Bundle `tick` looped per step; Lamport accepted 10^30;
  missing-fragment errors could list 100,000 indices; store load
  silently dropped malformed seen/delivered entries, resetting
  exactly-once state.
- Capability canonicalisation had no node/string total caps;
  tracker load accepted 1M-char ids, extra fields, and duplicate
  nonces silently collapsing.
- Algorithm offer with a 100,000-char id, unbounded policy
  purposes, and confirmation extra fields could force huge
  canonicalisation.
- Grammar `_refs_in` recursion sat outside its guard; codegen
  and grammar accepted unbounded tool/param/name/type inputs.
- Rosetta `canonical_json` deep values raised raw
  `RecursionError`; entries iterator was materialised before the
  count refusal.
- Binary notation `$int`/`$bytes` decoded before caps.
- Remote client `read(1_000_000)` silently truncated replies;
  HTTP handlers were unbounded threads with no socket timeout.
- `read_capped` requested `max_bytes + 1` at once, so a huge cap
  became a huge allocation for a tiny file (found by the chaos
  suite).

### Changed

Deliberate security tightenings (see SPEC-v1.7-hardening.md
section 6): unsigned external custody acks refused; unsigned
write dedupe (fresh nonce to resend intentionally); strict
persistence loading for state/store/tracker/trust files;
encryption records require a bounded `name`; fingerprints must
be 64 lowercase hex; registry caps refuse new peers/sessions/
pins when full instead of evicting established state; audit
preflight opens the ledger before each wrapped call when
configured. Rosetta spec essentials gained the v1.7 bounds,
error codes, and chaos rules, so the three deterministic archive
SHA-256 conformance vectors were regenerated; the Rosetta format
itself is unchanged.


## [1.6.0] - 2026-12-14

Canonical binary encoding + cross-language byte equality +
property tests: a compact, deterministic second canonical form
for constrained/interplanetary links. Additive only; envelope,
sealed, session, bundle, Rosetta, capability, and algorithm wire
formats unchanged, and a peer that predates v1.6 behaves exactly
as before.

### Added

- **`hum_binary.py`** (stdlib only): canonical binary encoding
  of the .hum data model (null, bool, int, float, string, bytes,
  list, dict with string keys). One tag byte per value
  (`0x00`–`0x08`, rest reserved), minimal LEB128 varints, dict
  keys strictly increasing by UTF-8 bytes, no optional fields —
  one value, one byte string. **Integers are signed 128-bit**
  zigzag varints: a bound Python/Go/TypeScript-`BigInt`/Rust-
  `i128` all hold exactly, chosen over arbitrary precision so no
  peer can sign a value another cannot parse. **Floats are
  pinned IEEE 754 binary64** big-endian bit patterns; NaN and
  infinities refused on encode and decode, `-0.0` normalised to
  `+0.0` (and refused on decode), `1` ≠ `1.0`, subnormals
  bit-exact. Strings UTF-8 unnormalised (combining/astral/BOM
  preserved; lone surrogates and invalid/overlong/surrogate
  UTF-8 refused). Bytes are first-class, distinct from string.
  Strict decoder: overlong varints, duplicate/unsorted keys,
  trailing bytes, reserved tags, and size/depth/node/item/key
  caps (16 MiB / 64 / 1M / 1M / 1 MiB) refused with stable
  codes, every length/count checked against remaining bytes
  before allocating — fail closed, never crash/hang/over-alloc.
  Optional `HUMB` transport framing; JSON notation
  (`$int`/`$float_bits`/`$bytes`/`$dict`) spelling every value
  losslessly for vectors and JSON carriage.
- **Domain separation + adapters**: hashes/signatures over the
  binary form cover `.hum/binary-canonical/v1\0 + encode(value)`,
  a prefix canonical JSON never carries, so signatures cannot
  cross between forms (transplantation tested both ways).
  `envelope_to_binary`/`binary_to_envelope`,
  `bundle_to_binary`/`binary_to_bundle`, `sig_bin` envelope
  signing, and `bundle_core_hash_binary` ship as tested
  adapters; no bundle-format-1/envelope field names the binary
  form yet (that is the documented next format revision, since
  format-1 validators refuse unknown fields).
- **Cross-language byte equality**: Go
  (`sdk/go/humbinary.go`), TypeScript
  (`sdk/typescript/hum-binary.ts`), and Rust
  (`sdk/rust/hum_binary.rs`) reference implementations,
  standard-library only, same error codes, compiled/run in the
  test suite against the golden vectors with byte-identical
  output vs Python (skip-with-reason only when a toolchain is
  absent). The vectors caught a real bug on first run:
  JavaScript `TextDecoder` strips a leading U+FEFF unless
  `ignoreBOM: true`.
- **Golden vectors + conformance**: 61 new `binary` vectors
  (43 encode covering every tag and the int/float/Unicode edges,
  1 framed, 1 domain hash, 16 strict-decoder rejections with
  exact codes); suite now 167/167. Rosetta spec essentials
  gained the canonical-binary paragraph, error codes, and worked
  examples, so the three deterministic archive SHA-256 vectors
  were regenerated; the Rosetta format itself is unchanged.
- **Property + fuzz tests** (`test_hum_v16_binary.py`, 22 tests;
  hypothesis is not vendored, so a small seeded stdlib generator
  is used, nothing downloaded): encode→decode identity,
  decode→encode byte identity, key-order independence, notation
  round-trip, Unicode/integer/float boundaries, depth/size/node
  caps, and seeded mutation/truncation/random hostile-bytes fuzz
  asserting clean error or byte-identical re-encode, never a
  crash.
- **Benchmark** `benchmarks/binary_overhead.py`; measured on the
  build machine 2026-12-14: binary 158 B vs canonical JSON
  205 B on a representative envelope (22.9% smaller), 510 vs
  634 B bundle (19.6%), 1,062 vs 1,414 B for a 1 KiB bytes
  payload (24.9%, no base64), 3,613 vs 5,102 B 100-row table
  (29.2%). Throughput honestly: Python binary encode/decode
  ~33,600/~32,000 ops/s on the envelope vs ~80,300/~212,800 for
  canonical JSON/`json.loads` — C `json` is faster than the
  pure-Python reference; the win is size, exactness, and
  cross-language identity, not Python speed.
- **SPEC-v1.6-binary.md**: complete encoding spec a stranger can
  implement from — every tag/varint rule, canonicality rules,
  caps, float/int decisions and justifications, framing, domain
  separation, integration point, measured numbers, honest
  limits (no compression, no streaming decoder, adapter-level
  wire integration). Example `examples/binary_envelope.py`.

### Changed

- Package version 1.6.0 (`hum.__version__`, `pyproject.toml`,
  `hum_binary` added to py-modules, SDK reference files added to
  wheel data-files and `MANIFEST.in`, docs symlink + mkdocs nav,
  Rosetta manifest `hum_version` records 1.6.0).

## [1.5.0] - 2026-12-14

Algorithm agility registry + post-quantum readiness: explicit,
negotiable, downgrade-resistant cryptography. Additive only;
envelope, sealed, session, bundle, Rosetta, and capability wire
formats unchanged, and a peer that predates v1.5 behaves exactly
as before.

### Added

- **`hum_algorithms.py`** (stdlib only, no hand-rolled crypto): a
  registry giving every algorithm .hum uses a stable explicit id,
  purpose class (hash/mac/signature/kem/kdf/aead-or-composite/
  transport), status (current / legacy-verify-only / deprecated /
  reserved-future), within-class strength rank, implemented flag,
  where it lives, security notes, aliases, components, and exact
  wire sizes. Existing wire ids are registry ids verbatim. A
  grep-style test fails if any algorithm string in shipped
  `hum*.py` is unregistered, so the registry cannot drift behind
  the code. Negotiable (current+implemented) is deliberately
  narrower than verifiable (current+legacy-verify-only).
- **Negotiation**: per-purpose offers, strongest mutually
  supported selection at or above a local policy floor
  (`DEFAULT_POLICY` excludes the HMAC identity fallback;
  `PQ_POLICY` demands hybrid). Unknown ids, wrong-purpose ids,
  reserved/deprecated ids, duplicates, and oversize offers fail
  closed; `below_policy_floor` and `no_common_algorithm` are
  distinct codes, never conflated.
- **Transcript binding**: the negotiation transcript (both offers
  exactly as seen + selection) is identity-signed and confirmed by
  both sides; a relay stripping strong options in flight is
  refused as `downgrade_stripped`. `attach_to_handshake` binds an
  offer into a signed session hello under the existing
  `identity_sig`; full `SessionEndpoint` integration is the
  documented next step, not shipped silently.
- **Hybrid design + implementation**: `x25519+ml-kem-768/1024`
  key establishment combines both shared secrets via the existing
  HKDF-SHA256 (length-prefixed IKM, transcript salt, id in info);
  either secret alone is insufficient, tested at combiner level
  and end-to-end. `ed25519+ml-dsa-65` hybrid signatures require
  both components. Wire slots with registry-pinned component
  sizes are defined now; the hybrid sealed/session composite id
  is reserved until those formats carry it.
- **Real PQ backend**: ML-KEM-1024/1024 (FIPS 203) and ML-DSA-65
  (FIPS 204) via the Go standard library (`crypto/mlkem`,
  `crypto/mldsa`) through a small compiled helper — secrets on
  stdin, per-process private build dir, availability-detected,
  fail-closed `pq_unavailable` where no suitable toolchain
  exists; nothing downloaded, core stays dependency-free.
  Verified in-workspace with Go 1.27.5 (system OpenSSL 3.0.13 has
  no PQ; Python stdlib has none). **SLH-DSA is reserved-only**:
  no library in the supported toolchain set provides FIPS 205;
  the dependency (OpenSSL >= 3.5 / Go stdlib / audited crate) is
  recorded instead of faking the primitive.
- **Rotation/revocation drill** (tests, existing machinery):
  rotate a root identity, old fingerprint revoked and refused for
  new reliance while old signatures still verify at the primitive
  layer, capability chains under the old root denied until
  re-issued under the new root (rotation does not transfer
  delegation authority).
- **Conformance**: 10 new `algorithms` vectors (selection,
  strongest-common, below-floor, no-common, unknown/reserved id,
  hybrid combiner golden values, registry lookups; deterministic,
  backend-independent); suite now 106/106. Rosetta embedded spec
  essentials gained the algorithm-agility paragraph and error
  codes, so the three deterministic archive SHA-256 vectors were
  regenerated; the Rosetta format itself is unchanged.
- **Benchmark** `benchmarks/algorithms_overhead.py`; measured on
  the build machine 2026-12-14: negotiation ~42,093 ops/s
  classical offers, ~16,287 full offers; hybrid combiner ~112,937
  ops/s; PQ via helper subprocess ML-KEM-1024 keygen/encaps/decaps
  ~304/257/304 ops/s, ML-DSA-65 keygen/sign/verify ~245/188/246 —
  dominated by process spawn, not the primitives.
- **SPEC-v1.5-algorithms.md**: registry table, negotiation
  protocol, downgrade model, hybrid design, per-algorithm PQ
  status with evidence, migration path when a primitive breaks,
  honest limits. Tests in `test_hum_v15_algorithms.py` (30 tests:
  registry completeness, negotiation matrix, downgrade/stripping
  refusal, unknown/reserved fail-closed, policy floors, combiner
  properties, real ML-KEM/ML-DSA + hybrid end-to-end, rotation
  drill; PQ tests skip with the recorded reason where no backend
  exists). Example `examples/algorithm_negotiation.py`.

### Changed

- Package version 1.5.0 (`hum.__version__`, `pyproject.toml`,
  `hum_algorithms` added to py-modules, Rosetta manifest
  `hum_version` records 1.5.0).


## [1.4.0] - 2026-12-14

Attenuable capability tokens + policy decision point: delegated
authority that can only ever narrow. Additive only; envelope,
bundle, and Rosetta formats unchanged, and a harness with no
capability gate configured behaves exactly as before.

### Added

- **`hum_capability.py`** (stdlib only; signatures reuse
  `hum_identity.MachineIdentity`, Ed25519 via OpenSSL or HMAC
  pairwise — no hand-rolled crypto): versioned canonical-JSON
  capability tokens naming issuer, subject, one audience machine
  (name + fingerprint), tool scope (exact names or `namespace.*`,
  ASCII-only, never regex, no Unicode normalisation), effects
  (`read`/`write`/`channel`) and registers (`.san`/`.kun`/`.chan`/
  `.hum`), a closed caveat vocabulary (logical-clock expiry and
  not-before, max uses, max delegation depth, request-hash binding,
  argument numeric bounds / string prefix / enum / length bound),
  token id/nonce, and parent token hash. `expires_logical` and
  `max_depth` are always materialised, so a token is never silently
  unbounded in time or depth; `wall_hint` is carried for humans and
  never read for a decision. Unknown versions, fields, caveats,
  effects, or registers fail closed; resource caps throughout
  (token 64 KiB, scope/caveats 64, chain 17).
- **Attenuation**: `delegate()` mints a child that provably cannot
  exceed its parent in any dimension — scope covered pattern by
  pattern, effects/registers subsets, expiry earlier-or-equal,
  not-before later-or-equal, depth exactly stepping down, use
  budget not growing or being dropped, request-hash retained,
  every arg caveat retained same-kind and tightened; audience is
  equality and cannot be re-targeted (there is no parameter for
  it). Widening is refused at delegation time with `widening_*`
  codes and detected again at verification time, so a rogue
  delegator signing a widened child with a real key is denied by
  the decision point. Chain verification walks to a trusted root
  issuer; broken linkage, forged parent hashes, reordering,
  truncation, duplicate ids, and untrusted roots fail closed.
- **Policy decision point**: `authorize(chain, request, context)`
  and the stateful `PolicyDecisionPoint` deny by default and never
  raise on hostile input; every denial carries a distinct
  machine-readable code (decision table in SPEC-v1.4 section 6).
  Proof of possession (subject signs request hash + nonce +
  logical tick) is required by default, binding token to subject,
  audience, exact request, and tick; use budgets count against
  every chain token, so a parent budget bounds total spend through
  its delegations, consumed atomically with the proof nonce in a
  bounded, persistable `UseTracker` (full = fail closed, never
  evict-and-replay). Revocation composes local token/fingerprint
  lists, signed token revocations (effective only from the token's
  issuer or a trusted root), and the existing `TrustRegistry`
  identity revocations. Every decision emits an audit record in
  the harness ledger shape, arguments by hash only.
- **Harness gate**: `Hum(capability_gate=...)` (default `None`,
  pre-1.4 behaviour preserved) checks the capability after binding
  and sentinel quarantine, before approval, on the sync, async,
  and streaming paths. A capability allow never overrides owner
  approval for writes; a raising or non-allow gate fails closed
  and is ledgered (`capability_denied` metric). `CapabilityGate`
  is the tested adapter; `examples/capability_flow.py` runs the
  story. Envelopes deliberately carry no capability field yet —
  chains are presented to local code, wired by the owner like the
  approver (rationale in SPEC-v1.4 section 8).
- **Conformance**: 8 new `capability` vectors (root allow,
  attenuated allow, widening, expiry, audience mismatch, unknown
  caveat, bad signature, revocation; deterministic, test-only HMAC
  secrets labelled as such); suite now 96/96.
- **Benchmark** `benchmarks/capability_overhead.py`; measured on
  the build machine 2026-12-14, full verify+authorize for chains
  of 1 / 3 / 5 tokens: HMAC ~4,382 / ~1,637 / ~1,103 decisions/s
  (0.228 / 0.611 / 0.907 ms); Ed25519 ~84 / ~42 / ~27 decisions/s,
  dominated by one OpenSSL CLI subprocess per signature verified.
- **SPEC-v1.4-capability.md**: token format, scope semantics,
  attenuation table, caveat vocabulary, decision table, threat
  notes, measured numbers, honest limits (tracker locality,
  revocation freshness, HMAC pairwise weakness, caller-supplied
  logical time, no confidentiality, no envelope binding yet,
  approval denial and cache hits spend uses). Tests in
  `test_hum_v14_capability.py` (50 tests: positive paths, widening
  per dimension at delegation and forged past it, forged
  signature/parent hash, reordering/truncation, expiry/exhaustion/
  revocation, audience confusion, replay, unknown caveat, seeded
  malformed-mutation fuzz, depth exhaustion, bool/NaN/Unicode type
  confusion, harness gate incl. capability-never-overrides-
  approval; deterministic, no network).

### Changed

- Package version 1.4.0 (`hum.__version__`, `pyproject.toml`,
  `hum_capability` added to py-modules). Rosetta archive manifest
  `hum_version` now records 1.4.0, so the three deterministic
  archive SHA-256 conformance vectors were regenerated; the
  Rosetta format itself is unchanged.

## [1.3.0] - 2026-12-14

Rosetta archival format: a self-describing archive a future machine
with zero context can decode. Additive only; envelope and bundle
formats unchanged.

### Added

- **`hum_rosetta.py`** (stdlib only, standalone — does not import
  `hum`): `create_archive` / `read_archive` / `extract_entries` /
  `verify_archive` over a single deterministic, clock-free bytes
  artifact (format `hum_rosetta` `"1"`, with migration-note field).
  Layers, most primitive first: tally-mark banner, bootstrap primer
  (counting, decimal, bits/bytes/hex, ASCII, UTF-8 summary, framing
  grammar, SHA-256 specified in full with constants and check
  values, JSON data model and canonical form, repair rules, decode
  procedure, limits) in two redundant encodings — ASCII at the head,
  fixed-width 3-digit decimal byte values at the tail, cross-checked
  and mutually rebuilding — then the .hum specification essentials
  embedded verbatim (spine, registers, manifest grammar, envelope
  format, canonical encoding/signing, error-code registry,
  capability model, bundle summary), worked examples with golden
  vectors, a canonical-JSON manifest, and named payload entries
  (manifest/envelope/bundle/identity/audit/data) with per-entry
  hashes. Entry names are traversal-validated; extraction returns
  bytes only and never executes or writes entries.
- **Integrity and repair**: per-section, per-entry, per-block,
  whole-payload, critical-section, and whole-archive SHA-256;
  mirrored critical sections (separated, hash-arbitrated) plus one
  XOR parity block over 4096-byte payload blocks (fully specified
  in the primer; no hand-rolled cryptography). One damaged critical
  copy, primer encoding, or payload block is repaired and reported;
  damage beyond redundancy and truncation fail closed with
  structured codes — seeded mutation/truncation tests prove wrong
  data is never returned. Strict mode (`recover=False`) refuses any
  damage. No compression, deliberately: raw bytes localise damage
  and a future decoder need not re-derive a compressor; there is no
  decompression-bomb surface. Resource caps throughout (archive
  64 MiB, 4096 entries, 16 MiB/entry, 32 MiB payload) with
  hostile-archive tests.
- **Stranger-decoder proof**: an independent decoder in the test
  file, written from the primer's stated rules and importing nothing
  from `hum_rosetta`'s decoder, extracts entries and repairs payload
  damage; a second test rebuilds SHA-256 from the constants printed
  in the primer. Honest scope (mechanical self-description, not a
  proof for a mind without English/arithmetic) and other limits —
  hashes detect rot but do not authenticate, one parity block
  repairs one block, ~56 KB fixed overhead — are in
  SPEC-v1.3-rosetta.md section 9.
- **Conformance**: 8 new `rosetta` vectors (deterministic archive
  SHA-256 pinned, primer-numeric, XOR parity, truncation refusal,
  parity repair); suite now 88/88.
- **Benchmark** `benchmarks/rosetta_overhead.py`; measured on the
  build machine 2026-12-14: fixed overhead 56,394 bytes empty;
  overhead ratio 64.22x at 1 KiB payload, 2.02x at 64 KiB, 1.09x at
  1 MiB; create ~3,500 ops/s at 1 KiB and ~86 ops/s at 1 MiB,
  verify/read ~2,100 ops/s at 1 KiB and ~70 ops/s at 1 MiB.
- **SPEC-v1.3-rosetta.md**: layer design, primer contents, ECC spec,
  longevity rules, measured numbers, honest limits. Tests in
  `test_hum_v13_rosetta.py` (30 tests: round-trip, determinism,
  bit-rot recovery, unrecoverable corruption, truncation, hostile
  inputs, stranger decoder, primer cross-check, large payload;
  deterministic, no network).

## [1.2.0] - 2026-12-14

Delay-tolerant bundle layer: store-carry-forward for .hum envelopes
across minutes-to-hours latency, partitions, and no shared wall
clock. Additive only; envelope format unchanged.

### Added

- **`hum_bundle.py`** (stdlib only): versioned, self-describing
  bundles wrapping one opaque .hum envelope. `bundle_id` is the
  SHA-256 of the canonical immutable core (kind, source,
  destination, logical creation stamp, hop/age lifetime budget,
  priority class, custody flag, payload); relay-mutable fields
  (`hops_remaining`, `age`, `custodian`, untrusted `wall_hint`) sit
  outside the core and are range-checked, so a relay cannot widen a
  budget, redirect, or alter content without breaking the id.
  Unknown versions/fields fail closed.
- **Logical clocks**: Lamport (causal order + deterministic total
  order) and vector clocks (merge/compare incl. concurrency).
  Ordering and expiry never read wall time; skewed/jumping wall
  clocks are tested to be irrelevant.
- **Persistent bounded store**: atomic whole-state writes (temp +
  fsync + rename), crash recovery of exactly the unexpired,
  undelivered bundles, per-entry corruption quarantined and never
  delivered, wholly corrupt state fails closed (`store_corrupt`).
  Bounds on bundle count, canonical bytes, and per-source quota;
  documented eviction (expired, then lowest priority/oldest; never
  custody-held, never higher-priority-than-incoming).
- **Forwarding**: priority queueing, hop-budget decrement/expiry,
  bounded-LRU duplicate suppression, custody transfer with
  custody-ack bundles (accept ⇒ responsibility moves; refuse ⇒
  sender retains, explicitly), and two-store anti-entropy sync that
  transfers only missing bundles with measured byte counts.
- **Fragmentation/reassembly** for tiny links: per-fragment and
  whole-payload SHA-256, out-of-order reassembly, missing/corrupt
  fragments refuse partial delivery; rebuilt bundle must hash back
  to the original id.
- **Optional signed bundles** reusing `hum_identity.MachineIdentity`
  over the immutable core (Ed25519 or HMAC; survives relaying).
  No new cryptography; hash-only bundles are tamper-evident, not
  authentic — documented in SPEC-v1.2-bundle.md section 9 with the
  other honest limits (no routing/transport binding, bounded
  exactly-once, relay-trusted mutable fields within budget).
- **Conformance**: 8 new `bundle` vectors (valid, fragment,
  tampered, bad version/priority, vector-clock, Lamport order);
  suite now 80/80.
- **Benchmark** `benchmarks/bundle_overhead.py`; measured on the
  build machine 2026-12-14 for a 1,022-byte bundle: encode
  ~41,000 ops/s, decode ~124,000 ops/s, validate (incl. SHA-256 id
  check) ~15,000 ops/s; anti-entropy summary ~67 bytes per held
  bundle regardless of payload size (~6.8x smaller than naive full
  transfer of ~450-byte bundles at 10,000 held).
- **SPEC-v1.2-bundle.md**: format, state machine, invariants,
  measured numbers, honest limits. Simulation tests in
  `test_hum_v12_bundle.py` (30 tests: Mars-latency partition/heal
  exactly-once, clock skew, custody chain with relay death and
  recovery, tiny-MTU fragmentation, bounds/eviction, crash
  recovery, tamper rejection; deterministic, no network).

## [1.1.0] - 2026-12-14

Signed, sealed, TLS-pinned compiled binaries; publish-readiness.

### Added

- **Compiled binaries sign, identity-sign, and seal.** Go and Rust
  `hum compile` binaries accept `--secret-env NAME` (HMAC-SHA256
  envelope signing identical to `sign_envelope`; secret from the
  environment, never argv; validly signed replies required, no
  downgrade), `--identity-key FILE` (origin identity signing
  compatible with Python identity records; Ed25519 or HMAC record,
  PEM PKCS#8, or raw seed), and `--seal-to FILE` (end-to-end sealed
  payloads wire-compatible with Python `hum_crypto` v1 sealing;
  sealed results/stream items opened client-side). Verified
  end-to-end against Python machines with `require_signature`,
  `require_identity`, and `require_encryption`, including refusal
  cases. Go is stdlib-only; Rust uses dalek/aes/ctr/hmac/sha2
  crates from crates.io (first build needs network or a warm cache).
- **Rust TLS** via rustls + webpki-roots; both binaries support
  `--tls-cafile` trust pinning with no skip-verify option. Rust
  pinning requires a CA + CA:FALSE leaf (rustls rejects CA:TRUE
  self-signed leaves); Go accepts a pinned self-signed cert.
- **Publish-readiness:** PyPI metadata (SPDX license, classifiers,
  project URLs, dev/docs extras), wheel + sdist build verified with
  an installed-package smoke test, MkDocs site structure
  (`mkdocs.yml`, docs landing page, examples index), README badges.
  Nothing published yet; badges go live on first publish.

## [1.0.0] - 2026-12-14

Real transport in compiled binaries, cross-compilation, session
identity binding, and release engineering.

### Added

- **Compiled binaries speak real envelopes.** `hum compile` Go and
  Rust binaries handshake (`--handshake`), call (`--call TOOL
  --args JSON`), and stream (`--stream TOOL`) against a live Hum
  machine, printing reply JSON / NDJSON lines and exiting nonzero
  on error replies. Go uses stdlib `net/http` (http + https);
  Rust uses serde_json + std `TcpStream` HTTP/1.1 with chunked
  decoding (http only, clearly refused otherwise). TypeScript SDK
  verified end-to-end against a live Python machine.
- **Cross-compilation:** `hum compile --target` — Go matrix
  linux/amd64, linux/arm64, darwin/arm64, windows/amd64
  (`CGO_ENABLED=0`, artifact magic/arch verified in tests); Rust
  target triples checked against `rustup target list --installed`
  (`target_unavailable` with install hint when missing).
- **Session identity binding:** session hellos/replies (initial
  and rekey) carry `identity_record` + `identity_sig` over the
  canonical handshake, verified against trust-registry pins before
  any key derivation or epoch switch. Relay MITM / impersonation
  against a pinned peer is refused (`session_identity_error`,
  `identity_changed`, `identity_revoked`); unsigned hellos refused
  for pinned peers and `require_identity` machines. Transport API:
  `start_session_hello` / `accept_session_hello` /
  `complete_session_hello` and rekey equivalents. No-identity,
  no-pin machines still establish unauthenticated (documented).
- **Release engineering:** `.github/workflows/ci.yml` (Python
  3.9–3.13 matrix + conformance, Go vet/build + cross-compile
  matrix, Rust compile, TypeScript `tsc --strict`, compiled-binary
  E2E) and `docs/RELEASING.md` checklist.

## [0.9.0] - 2026-12-14

Compiler-verified SDKs and `hum compile`.

### Added

- **`hum compile MANIFEST --lang go|rust -o BINARY`**: generates a
  typed client from a manifest, wraps it in a minimal project with a
  stub transport, and builds a native binary with cargo/go.
  Compilers are found on PATH or via `HUM_TOOLCHAINS`.
- **Compiler verification:** generated Rust, Go, and TypeScript
  clients compile-checked with real toolchains (rustc/cargo, go
  vet/build/run, `tsc --strict`); compile tests run automatically
  when compilers are present.

### Fixed

- TypeScript codegen emitted `this.call<Result>(...)`, leaving the
  args type parameter at its `Record<string, unknown>` default and
  failing `tsc --strict`; now emits `this.call<Result, Args>(...)`
  (same for `stream`).

## [0.8.0] - 2026-12-14

Forward secrecy, sealed streaming, padding, and spec freeze
candidate release.

### Added

- **Forward-secret sessions** (`hum_session.py`): both-sides
  ephemeral X25519 session handshake with session id and epoch,
  directional HKDF keys, strictly increasing sequence numbers
  (replay rejected), rekey after message-count/age limits with
  old-key wiping, and explicit negotiation fallback to v0.7
  sealed payloads when a peer lacks `session-v1`. Handshakes
  advertise `capabilities`.
- **Sealed streaming:** sealed stream requests get item/error/end
  payloads sealed back as `sealed_item`;
  `stream_remote(..., encrypt=True, padding=...)` decrypts
  incrementally over HTTP.
- **Padding buckets** 256/1024/4096 (or auto) for sealed
  payloads, sessions, envelopes, and stream items.
- **SPEC-v0.8.md** consolidating v0.2-v0.8 wire formats with a
  compatibility matrix; conformance vectors extended with
  identity/revocation/sealed/session sections and a
  `hum conformance` runner CLI.

## [0.7.0] - 2026-12-14

End-to-end confidentiality, revocation, and ecosystem release.

### Added

- **E2E sealed args + replies** (`hum_crypto.py`): X25519
  ephemeral-static key agreement via OpenSSL, HKDF-SHA256, and
  AES-256-CTR + HMAC-SHA256 encrypt-then-MAC (`openssl enc` has no
  AEAD; no primitive implemented here). `Machine(encryption=True)`
  or `state_dir` holds the receiving keypair (`encryption.json`,
  0600); `route_call`/`call_peer` seal to the owning machine by
  default so relays carry ciphertext only, plaintext and the
  approval spine live at the destination, and replies seal back to
  the origin. `require_encryption=True` fails closed. Handshakes
  carry `encryption_record` plus transitive `peer_records` so
  routed calls can seal to the owner through relays; `find_tool`
  now also names transitive owners. Docs: `docs/E2E.md`.
- **Revocation + rotation:** signed revocation records (self-signed,
  or third-party only from a pinned issuer) gossip through
  handshakes/`gossip_definitions()`, persist in state, and are
  checked on handshakes and signed envelopes (`identity_revoked`).
  `rotate_identity()` rotates signing + encryption keys and returns
  a signed rotation statement; `accept_rotation()` verifies and
  re-pins, revoking the old fingerprint locally; retired encryption
  keys keep a decrypt grace period. CLI: `hum identity
  show|rotate|revoke --state-dir DIR`. State format 0.7 (0.5/0.6
  still load).
- **Rust + Go SDK skeletons:** `hum_codegen --lang rust|go`
  generates typed Args structs and client stubs (Rust:
  serde/serde_json only; Go: stdlib only) with collision detection,
  alongside the TypeScript client. Examples under `examples/rust/`
  and `examples/go/`.
- **Crypto performance:** per-process identity key-file cache and a
  single-use ephemeral keypair pool; measured by
  `benchmarks/crypto_overhead.py` (verify ~11.9 -> ~6.0 ms, seal
  ~22.5 -> ~11.7 ms median on the OpenSSL subprocess path).

## [0.6.0] - 2026-12-14

Identity and transport-security release.

### Added

- **Per-machine identity** (`hum_identity.py`): Ed25519 keypairs via
  the OpenSSL CLI when available (stdlib has no Ed25519 and no
  primitive is implemented here), HMAC-SHA256 fallback with pinnable
  fingerprints and pairwise-secret verification. TOFU trust registry:
  first handshake pins, changed identity rejected
  (`identity_changed`), explicit re-pin for rotation. Identity
  persists in `state_dir/identity.json` (0600); pins persist in
  state.
- **Origin signatures survive relay:** envelopes carry origin
  identity + signature over relay-immutable fields; relays append hop
  signatures. `require_identity=True` refuses unsigned envelopes.
- **Replay protection:** nonce cache + configurable timestamp window
  on signed envelopes (`replay_detected`, `stale_envelope`).
- **TLS transport:** `serve_machine_tls` (TLS 1.2+, optional mutual
  TLS), client verification by default with `tls_cafile` pinning,
  `generate_self_signed_cert` dev helper.
- **Rate limiting + circuit breaking + load-aware routing:**
  per-peer/per-tool token buckets, per-peer breakers with half-open
  probes, `route_call` round-robin/latency ordering with failover.
- **Docs:** `docs/SECURITY-IDENTITY.md`; SECURITY.md limits updated.

## [0.5.0] - 2026-12-14

Federation, robustness, and adoption release.

### Added

- **Federation:** peer directory (`register_peer` from a Machine,
  handshake dict, or URL; `directory`, `find_tool`, `refresh_peer`
  with manifest-hash drift detection), transitive
  `gossip_definitions()` (definitions propagate as data, never
  callables), and `route_call()` relaying through peers with
  envelope `hops`/`max_hops`/`path` loop prevention. Approval and
  HMAC signing are respected end to end. Handshake now carries the
  full manifest + `manifest_hash`.
- **Persistence:** `WhiteEncyclopedia(path=...)` append-only JSONL
  with hash-chain verification on load (tamper fails closed);
  audit ledger entries are hash-chained and verified on open
  (`Hum.load_ledger` / `verify_ledger`); `Machine(state_dir=...)`,
  `save_state()`, and `Machine.load_state()` restore identity,
  peers, and manifest definitions across restarts.
- **Observability:** `metrics()` on Hum and Machine (calls, errors
  by code, latency histogram buckets, cache stats, quarantine /
  approval counts, routed calls), structured JSON logging
  (`json_log`), and CLI `hum doctor` (version, manifest, grammar,
  server handshake checks; `--json`).
- **Robustness:** seeded fuzz and property tests for manifest
  parse/render round-trips, envelope validation, sign/verify
  tampering, and the GBNF validator; malformed input (wrong types,
  NaN/inf timestamps, duplicate tools/params, bad hop/path fields,
  non-text manifests/grammars) now raises structured `HumError`.
- **Adoption:** runnable examples (two machines, agent tool loop
  with a fake model, approval flow) and `docs/FEDERATION.md`.

## [0.4.0] - 2026-12-14

Streaming, TypeScript, and constrained-decoding release.

### Added

- **`.chan` streaming transport:** `register_channel` (async- or
  sync-generator tools; `Machine.register_tool` auto-detects
  generators), `Hum.astream` / `Machine.astream` async iterators with
  a bounded queue (backpressure), idle timeouts, producer
  cancellation on early break, and the full validation/sentinel/
  approval/audit spine. Write-effect channels stay `.san` and fail
  closed without an approver.
- **HTTP streaming:** `POST /hum/stream` serves chunked NDJSON reply
  envelopes (`{"event": "item"|"end"|"error", ...}`), written as the
  producer yields; client disconnect cancels the producer.
  `stream_remote()` is the async-iterator client (chunked and
  content-length bodies, structured errors raised as `HumError`
  subclasses); `RemoteClient.stream()` wraps it. Handshake now lists
  `channels`. CLI: `hum stream URL TOOL --args '{...}'`.
- **TypeScript SDK:** dependency-free runtime
  `sdk/typescript/hum.ts` (`HumClient` with typed `call` and NDJSON
  `stream`), plus `hum_codegen.py` generating a typed client
  (per-tool Args interfaces, result types, `AsyncGenerator` methods
  for `.chan` tools) from a manifest. Example in
  `examples/typescript/`.
- **GBNF grammar:** `grammar/hum.gbnf` for llama.cpp constrained
  decoding (manifest lines + envelope calls), `hum_grammar.py`
  generating tool-specific grammars (exact tool names, typed
  required/optional args) with a structural validator. See
  `docs/GBNF.md`.

## [0.3.0] - 2026-12-14

Utility and bottleneck release: .hum speaks every agent dialect,
costs fewer tokens, teaches models how to fix bad calls, and stops
paying connection/sequential latency it does not have to.

### Added

- **Interop adapters** (`hum_adapters`): export ToolDefs to OpenAI
  function-calling, Anthropic tool, MCP tool, and JSON Schema
  formats; import all four back. Round-trip tested.
- **Token accounting:** `estimate_tokens()` and `token_report()`;
  `benchmarks/token_efficiency.py` (20 tools: .hum ~450 est. tokens
  vs OpenAI ~1,962, 4.36x smaller).
- **Error hints:** every structured error can carry a model-facing
  `hint` — missing/wrong-typed arguments explained, unknown
  tool/argument names get closest-match suggestions.
- **Capability negotiation:** `Machine.negotiate(peer)` returns
  shared/missing tools, shared registers, negotiated base.
- **Async + batch:** `register_async`, `acall` (timeout-enforced),
  `acall_many` (concurrent), `call_many` (per-call results, partial
  success), `Hum.call(name, args)`.
- **Opt-in read cache:** `Hum(cache_ttl=...)`, read tools only,
  with hit/miss stats. Writes are never cached.
- **Keep-alive transport:** `RemoteClient` reuses one connection
  (transparent reconnect); `call_remote` pools clients per peer.
- **NEURAL-NETS.md:** how and why LLMs/agents benefit, with numbers.

### Changed

- In-memory audit history is a bounded ring (default 10,000);
  previously unbounded. Ledger file behavior unchanged.
- Async tools called synchronously are refused with an `acall`
  hint instead of returning an un-awaited coroutine.

## [0.2.0] - 2026-12-14

Hardening and protocol release. The harness model is unchanged;
v0.2 makes refusals strict, structured, and verifiable, and gives Hum
a command line and a conformance contract.

### Added

- **Command-line interface.** `python3 -m hum` (or `hum` when
  installed) with subcommands `version`, `manifest`, `inspect`,
  `serve`, `handshake`, and `call`. Secrets are passed by
  environment-variable name (`--secret-env`), never on the command
  line. See SPEC-v0.2.md section 13.
- **Structured error codes.** Every `HumError` carries a stable
  machine-readable `code` (`unknown_tool`, `missing_arg`,
  `approval_required`, `private_address`, and peers; full table in
  SPEC-v0.2.md section 6.2), with subclasses `ValidationError`,
  `EnvelopeError`, `SignatureError`, `SSRFError`, and
  `HumTimeoutError`. Wire error replies now carry the `code` beside
  the `error` message instead of a bare string alone.
- **Optional envelope signing.** Machines configured with a shared
  secret sign envelopes and replies with HMAC-SHA256 over canonical
  JSON; receivers configured with a secret (or
  `require_signature=True`) refuse unsigned or badly signed
  envelopes (`signature_error`). Unsigned operation remains
  available for loopback and trusted networks. Envelopes and replies
  also gain `ts` and `nonce` fields. See SPEC-v0.2.md section 11.4
  and SECURITY.md.
- **SSRF guard in `web_fetch`.** Targets resolving to private,
  loopback, link-local, multicast, reserved, or unspecified
  addresses are refused by default (`private_address`), including
  across redirects; URLs with embedded credentials are refused too.
  Deliberately local fetches opt in explicitly with
  `allow_private=True`.
- **Conformance vectors.** `conformance/vectors.json` is the
  machine-readable contract for manifest round-trips, lattice
  addressing, argument validation, and envelope acceptance/refusal,
  run by the test suite.
- **Documentation.** SPEC-v0.2.md (normative), SECURITY.md, and
  CONTRIBUTING.md; README quickstart and CLI sections rewritten.

### Changed

- **Envelope version 0.2.** Senders emit `"hum": "0.2"`; receivers
  accept both `0.2` and `0.1` and always reply as `0.2`. Malformed
  envelopes (missing fields, wrong types, undeclared register,
  out-of-range cell or base) are refused with the matching
  structured code (`bad_version`, `bad_args`, `bad_register`,
  `bad_cell`, and peers) before any tool lookup.
- **Strict argument validation.** Unknown arguments, duplicate
  arguments, excess positionals, missing required arguments, and
  values that cannot satisfy their declared type are refused before
  execution (`unknown_arg`, `duplicate_arg`, `too_many_args`,
  `missing_arg`, `type_error`). A boolean is no longer accepted as
  an integer, a list is not a string, and a non-integral number is
  not an integer. Lossless coercions from v0.1 (numeric string to
  integer, `true`/`1`/`yes`/`false`/`0`/`no` to boolean) are
  retained.

### Breaking

- Wire error replies gain a `code` field beside the `error` message.
  Peers that treat the whole reply as an error string must update.
- Calls that v0.1 coerced or ignored — undeclared arguments,
  ill-typed values — now fail. This is deliberate: fail closed.
- `web_fetch` to private or loopback targets now fails unless the
  caller passes `allow_private=True`.

## [0.1.0] - 2026-12-12

First manifestation. A synthetic-first harness language for
machine-to-machine conversation, by Zachary Scott Nelson
(O.G. Interwebs).

### Added

- **Registers** `.san` (agendered, humble-stateful), `.kun`
  (masculine, direct/fast), `.chan` (feminine, receiving/channel),
  and `.hum` (combined composition), with effect/register inference
  from the verbiage and rhythm of the original code.
- **Canonical ToolDefs** translated after the fact from Python
  (introspection), JavaScript (parse), shell command templates
  (declared data), and `.hum` manifests, with manifest
  parse/render round-tripping. Manifests are data, never code.
- **Layered harness:** audit always; approval and least-privilege for
  writes; recursion budget and timeout for recursive/loopy code;
  fail-closed and timeout for IO; channel log for `.chan`. Kill
  switch via `HUM_KILL_SWITCH=1`. Hum wraps Hum, recursively.
- **Polyglot execution adapters** under the same layers: shell
  templates as argv substitution (never through a shell) and
  JavaScript via Node with JSON in/out.
- **Base-9-squared outcome lattice:** 9 intents x 9 substrates = 81
  cells; pipelines pruned by elimination (no unapproved write) and
  ranked by observed-outcome statistics. Defensive sentinel
  quarantine of hostile-verbiage calls inside the owner's own
  harness.
- **Machine-level VM:** 81x81 memory cells, nine registers, nine core
  opcodes plus `EMIT`, channel queue, and declared traps into
  registered tools. No OS underneath.
- **Recursive layering** with rock-paper-scissors dominance
  (`.kun > .chan > .san > .hum > .kun`, no apex), n-dimensional
  base-9 addressing, second-order-cybernetic external identity
  (permutation-invariant, drift as error signal), and edge-case
  generation with pipeline elimination.
- **Swarm stigmergy:** multi-channel permanent individualized
  pheromone marks, fluid diffusion/evaporation, hormone global
  marking, ant gradient-following, bee waggle encoding, cymatic
  signatures, and defensive flow fingerprinting.
- **Dynamic base per layer:** values translate losslessly across
  bases 2-36, layers re-base at runtime, base can be chosen by
  lattice cell.
- **Machine-to-machine protocol:** discovery, handshake, negotiation
  to the base-9 commons, declared envelopes (version `0.1`) over
  HTTP (`POST /hum`, `GET /hum/handshake`), receive-side verification
  with execution under the receiver's own harness, and gossip
  definition propagation. First primitive: `web_fetch`.
- **White Encyclopedia:** append-only, hash-chained, author-signed
  entries in fact/experience/wisdom/correction layers; corrections
  are new entries, never edits; full-chain audit.
