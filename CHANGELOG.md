# Changelog

All notable changes to Hum (`og-hum`) are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the package uses [Semantic Versioning](https://semver.org/). Envelope
versions are tracked separately from package versions; see
SPEC-v0.2.md section 15.

## [Unreleased]

### Fixed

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
- **Real PQ backend**: ML-KEM-768/1024 (FIPS 203) and ML-DSA-65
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
  ops/s; PQ via helper subprocess ML-KEM-768 keygen/encaps/decaps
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
