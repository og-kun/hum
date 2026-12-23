# Checklist audit — .hum 2.0.0

Full re-audit of the production-readiness checklist (§1–14 of the
recursive build roadmap) against the actual tree at 2.0.0. Every
status carries evidence (file, test, or measured count); nothing
is marked pass on assertion. Status key: **pass** = verified
present with evidence · **partial** = present with a named,
honest gap · **fail** = absent.

Measured at audit time: full suite **604 tests** (584 at 1.9.0 +
20 new in `test_hum_v20.py`), conformance **173/173**, hum-core
profile **110/110**, preflight all-pass (see §11). Spec frozen at
1.8; wire formats unchanged from 1.9.

Summary: **9 pass, 5 partial, 0 fail.** The partials are real and
ranked in the residual queue at the end; none blocks a stranger
implementing, operating, or archiving .hum, and none is hidden.

## §1 Formal spec + grammar, frozen per version — pass

- Single frozen spec: `SPEC-v1.8.md` (20 sections), per-feature
  specs v1.2–v1.7 incorporated by reference, truth order stated
  (vectors > validators > prose), §18 honest discrepancy list
  (11 items).
- Grammar: manifest grammar in SPEC-v1.8 §5 (BNF), GBNF for
  constrained decoding in `grammar/hum.gbnf`; JSON wire formats
  defined by field tables + schemas; binary grammar in
  SPEC-v1.6-binary.md. Note honestly: there is no separate ABNF
  file per wire format — the grammars live in the specs.
- Error-code registry: 236 codes in `hum_errors.ERROR_REGISTRY`,
  generated into SPEC-v1.8 §14, AST-scan test fails if any emitted
  code is unregistered (`test_hum_v18_spec.py`, 35 tests).
- Machine-readable schemas: 9 JSON Schema documents in `schema/`,
  generated from code constants by `hum_schema.build_schemas()`,
  drift-tested against registries and vectors.
- Spec-freeze drift tests: `test_hum_v18_spec.py` pins spec table
  = registry, schema = code, migration goldens, negotiation.

## §2 Canonical deterministic encoding — pass

- Canonical JSON (SPEC-v1.8 §7.1) for signing/hashing; canonical
  binary (§7.2, `hum_binary.py`) with strict decoder.
- Golden vectors: 61 `binary/*` conformance vectors, byte equality
  executed across Python/Go/TypeScript/Rust
  (`test_hum_v16_binary.py`, 22 tests; SDKs in `sdk/`).
- Property tests: seeded round-trip/canonicality properties in the
  v1.6/v1.7 suites; float/int/unicode/varint edge cases pinned by
  named vectors (`binary/reject-overlong-varint`,
  `binary/dict-unicode-key-order`, `binary/string-bom`, …).
- Residual (documented, §18.9): canonical JSON float spelling is
  host-encoder-dependent; binary form pins floats. Integers in
  binary bounded to signed 128-bit.

## §3 Capability security — pass

- Attenuable tokens (`hum_capability.py`, SPEC-v1.4): delegation
  narrows only, expiry logical, scope/audience/caveats,
  chain ≤ 17; 8 `capability/*` vectors (allow, attenuated allow,
  widening/expired/audience/unknown-caveat/bad-signature/revoked
  denies).
- Policy decision point deny-by-default with decision-table tests;
  confused-deputy/replay/privilege-escalation negative tests in
  `test_hum_v14_capability.py` (50 tests).
- Gate order proven: capability before owner approval, never
  overriding it (`examples/capability_flow.py` executed in the
  v2.0 runbook verification).
- Residual: use-tracker locality and revocation freshness across
  processes are operator responsibilities (RUNBOOK §5);
  HMAC pairwise weakness labelled (§18.7).

## §4 Algorithm agility incl. post-quantum readiness — partial

- Registry: 18 entries with stable ids, purpose, status, strength
  (SPEC-v1.8 §17 table); negotiation strongest-common at/above
  policy floor; downgrade refusal + identity-signed transcript
  (`downgrade_stripped`); 11 `algorithms/*` vectors;
  `test_hum_v15_algorithms.py` (30 tests).
- Real PQ: ML-KEM/ML-DSA via Go stdlib helper where available,
  hybrid combiner + hybrid signatures; without the backend PQ ids
  refuse `pq_unavailable`, never faked.
- Key rotation/revocation drill: implemented (`hum identity
  rotate/revoke`), tested in v0.6/v0.7 suites, and executed
  end-to-end for RUNBOOK §4 at 2.0.
- **Gap:** SLH-DSA reserved/unimplemented; PQ depends on a Go
  toolchain on the host; session-internal algorithm negotiation is
  adapter-level in compiled binaries/adapters (§18.8, §18.10).

## §5 Delay-tolerant, clock-independent, offline-first — partial

- Bundle layer (`hum_bundle.py`, SPEC-v1.2): store-carry-forward,
  custody transfer with signed wire acks, TTL by hop/age budget,
  duplicate suppression, priority + expiry, fragmentation/
  reassembly with no partial delivery, anti-entropy sync of
  missing bundles only; 8 `bundle/*` vectors;
  `test_hum_v12_bundle.py` (30 tests) incl. simulated
  delay/partition scenarios.
- Logical clocks: Lamport + vector clocks; wall clock only as
  untrusted hint (bundle `wall_hint`, capability `wall_hint`
  never consulted).
- Offline queue persistence + crash recovery: atomic state files,
  corrupt store fails closed, quarantine of corrupt entries;
  chaos-tested (`test_hum_v17_chaos.py`).
- **Gap:** no routing protocol and no transport binding in the
  tree — carriage is the operator's adapter (RUNBOOK §6);
  exactly-once is bounded by seen-set caps; relay-mutable fields
  are outside the signed core by design.

## §6 Rosetta / archival bootstrap — pass

- Self-describing archive (`hum_rosetta.py`, SPEC-v1.3): primer in
  ASCII + decimal-byte encodings, embedded spec essentials with
  generated complete error registry, worked examples, mirrored
  critical sections, XOR parity, duplicated trailer; 8 `rosetta/*`
  vectors with deterministic archive hashes (regenerated for
  2.0.0 `HUM_VERSION`, format unchanged).
- Stranger-decoder round-trip + bit-rot/truncation recovery tests
  (`test_hum_v13_rosetta.py`, 30 tests); parity repair executed
  for RUNBOOK §7.
- Longevity: no expiring dependencies, no network, stdlib-only
  verification, deterministic creation.
- Residual: hashes ≠ authenticity; one parity block repairs one
  block; ~56 KB fixed overhead; essentials are a summary (§18.11).

## §7 Version negotiation + migration — pass

- Negotiation per format from handshake advertisement; no common
  envelope version refuses before trust changes
  (`version_not_negotiable`); protected envelopes refuse downgrade
  to 0.1; mixed-version behavior test-pinned
  (`test_hum_v18_spec.py`).
- Migration translators (`hum_migrate.py`) for every historical
  form in the tree (envelope/reply/handshake 0.1, manifest v0,
  bundle wrapping 0.1) with lossy steps reported, signatures never
  carried, untranslatable refused; golden tests.
- Deprecation policy + unknown-field rules explicit per artifact
  class (SPEC-v1.8 §12.3, §13).

## §8 Poly-verbiage: implementations + codegen — pass (IR + C landed post-audit)

- Implementations: Python reference; Go/Rust compiled clients
  (`hum_compile.py`, `test_hum_compile.py`, `test_hum_v11_binaries.py`);
  TypeScript SDK (`sdk/typescript/`); Go/Rust binary SDKs
  (`sdk/go/`, `sdk/rust/`) byte-identical on the binary vectors.
- Codegen: TypeScript/Rust/Go client generation from manifests
  (`hum_codegen.py`; `test_hum_codegen*.py`, 80 tests).
- Conformance from one command: `hum conformance` (173/173);
  hum-core subset `tools/check_profile.py` (110/110, v2.0).
- Minimal-core profile: PROFILE-CORE.md + profile manifest +
  checker (v2.0) — this closes the checklist's third bullet.
- Porting guide: IMPLEMENTERS.md (v2.0) is the "language that does
  not exist yet" path, step-by-step from spec + vectors.
- **Closed post-audit:** explicit language-agnostic codegen IR
  (`hum_ir.py`, `hum-ir/1`, docs/CODEGEN-IR.md) — manifest →
  ToolDef → IR → emitters, type grammar parsed once into an
  IRType tree, pre-IR output golden-pinned; fourth language
  target C (header-only C11 skeleton, gcc/clang compile-verified
  + runtime smoke; chosen over Zig because its toolchain exists
  in the workspace). Remaining: non-Python implementations prove
  conformance via vectors in the test suite, not via a standalone
  multi-language runner command.

## §9 Fuzz + property + chaos testing — pass (fuzz/soak landed post-audit)

- Property tests: stdlib-only seeded harness (no downloaded
  hypothesis) over parser, canonicalizer, capability verifier,
  bundle layer.
- Fuzz: `hum_fuzz.py` + checked-in corpus (`fuzz_corpus/`, 9
  surfaces, 12 seed files); ~18k seeded mutational cases in-suite;
  parser never crashes/hangs/allocates unboundedly under caps
  (`test_hum_v17_fuzz.py`, `test_hum_v17_bounds.py`).
- Chaos: 28 scenarios — dropped/duplicated/reordered/corrupted
  messages, peer death, disk-full/read-only audit, clock
  skew/jump — fail-closed (`test_hum_v17_chaos.py`).
- **Gap closed post-audit:** coverage-guided engine (line-edge
  coverage via `sys.settrace`, AFL-style energy-scheduled corpus
  pool, crossover), wall-clock soak runner with crash artifacts,
  and greedy corpus minimization (edge set cover + delta-debug
  shrink) in `hum_fuzz.py`; CI runs guided short mode, suite
  covers it in `test_hum_fuzz_guided.py`; docs/FUZZING.md.

## §10 Resource bounds + sandboxing — partial

- Explicit bounds everywhere (SPEC-v1.7 §2 table, SPEC-v1.8 §16):
  message size, depth, nodes, tool-call/batch counts, queue/store
  depths, registry sizes, payload/archive caps — each with a
  hostile-input test (`test_hum_v17_bounds.py`, 15 tests, plus
  per-module bound tests).
- Sandbox contract: registered tools only, manifests never
  evaluated, shell argv substitution, JS only from registered
  source, SSRF guard — documented in SECURITY.md/THREAT-MODEL.md
  and enforced in the harness.
- **Gap:** no OS-level sandbox (seccomp/container/VM) for tool
  execution in the tree; a compromised registered tool runs with
  owner privileges. Contract documented, isolation is the
  operator's layer (THREAT-MODEL residual #2).

## §11 Reproducible builds, SBOM, signed artifacts — pass

- Deterministic sdist/wheel: build twice, hash-equal, executed in
  `test_hum_v19_release.py` (12 tests) and `tools/preflight.py
  --full`; container normalization documented honestly
  (docs/RELEASING.md).
- SBOM: SPDX 2.3 `sbom.spdx.json` from actual metadata/tree,
  runtime deps none stated explicitly, drift-checked in preflight
  and tests; regenerated for 2.0.0.
- Signing: release manifest signed with identity machinery;
  dry-run locally; real keys outside tree enforced; procedure +
  fingerprint/revocation guidance in docs/RELEASING.md.
  Artifacts prepared, **not published** — publishing is the
  owner's decision.
- Residual: reproducibility scoped to recorded toolchain; CI does
  not yet run the reproducible-build proof (unit suite does).

## §12 Observability — pass

- Metrics: calls/errors-by-code/latency buckets/cache/quarantine/
  approval/capability counts (`Hum.metrics()`, `Machine.metrics()`).
- Structured audit/event schema, versioned (v2.0):
  `hum-audit/1` in `hum_observability.py` — export wrapper +
  fail-closed validator over the existing hash-chained ledger
  entries (implicit v0), known event kinds pinned against harness
  call sites by test.
- Tracing context propagation (v2.0, adapter — no wire change):
  `trace` field on envelopes (must-ignore, signature-covered when
  attached before signing), bundle sidecar keyed by `bundle_id`
  (bundles reject unknown fields), child-span derivation, strict
  validation. Documented in `hum_observability` and PROFILE/
  IMPLEMENTERS guidance.
- Health/readiness probe shape (v2.0): `hum-health/1`
  (`ready`/`degraded`/`not_ready`, kill-switch + audit checks,
  summarized metrics only — no argument data).
- Log-injection-safe encoding (v2.0): single-physical-line
  ASCII-escaped JSON, hostile newline/CR/ANSI test
  (`test_hum_v20.py`).
- Residual: no unauthenticated HTTP health endpoint in the
  reference transport (deliberate; serve the shape from your own
  transport); trace context is correlation only and unsigned in
  bundle sidecars; no OpenTelemetry exporter in-tree.

## §13 Efficiency — pass

- Benchmark suite (`benchmarks/run_all.py`) with recorded baselines
  + machine/date context (`benchmarks/baselines.json`, re-recorded
  for 2.0.0), advisory regression gate (`--strict` exits 1), exact
  metrics near-zero tolerance, timed 25%.
- Token budget measured: 450 est. tokens (.hum manifest) vs 1,962
  (OpenAI schema), ratio 0.229, 20-tool set.
- Binary vs text compared honestly: envelope 132 bytes binary vs
  165 canonical JSON (ratio 0.8) in baselines; subprocess-dominated
  crypto/PQ excluded from the gate, stated plainly.
- Residual: Python throughput trails C implementations; baselines
  are this-machine measurements, not universal constants.

## §14 Docs a stranger can implement from — pass

- Implementer's guide: IMPLEMENTERS.md (v2.0) — data model →
  canonical JSON → binary → envelope → signing → manifest →
  capability → session/sealing → bundle → negotiation, each step
  with spec sections and named vectors, traps (JS BOM stripping,
  float spelling, unicode keys, varint canonicality), minimal
  interop procedure against the reference.
- Threat model: THREAT-MODEL.md (v2.0) — assets, seven adversary
  classes, trust boundaries, mitigations mapped to mechanisms,
  ranked residuals, non-goals; consistent with SECURITY.md and
  SPEC-v1.8 §18.
- Operations runbook: RUNBOOK.md (v2.0) — install/verify, deploy,
  pin, rotate/revoke drill, capabilities, bundles, Rosetta,
  backup/restore, incident response, upgrade/migration,
  decommission; commands executed, untested items marked.
- Plus: PROFILE-CORE.md, this audit, README docs map, MkDocs nav,
  docs/index.md — all cross-linked and test-pinned
  (`test_hum_v20.py`).

## Residual gaps, ranked (post-2.0 queue)

1. **No OS-level tool sandbox** (§10) — highest-value hardening;
   needs a substrate decision (seccomp/container) and must not
   break the stdlib-only core. Severity: high for hostile-tool
   deployments, by-design trust otherwise.
2. **Bundle routing + transport binding** (§5) — DTN layer is
   complete but carriage/routing are operator adapters; a
   reference relay binding would prove the interplanetary story
   end-to-end. Severity: medium (capability gap, not safety).
3. **PQ backend dependence + SLH-DSA reserved** (§4) — needs a
   real library in-tree or a vendored helper decision; never fake.
   Severity: medium, rising with quantum timelines.
4. **Coverage-guided fuzzing + soak** (§9) — mutational seeded
   fuzz is strong; coverage guidance and long-duration chaos soak
   are the next proof level. Severity: medium-low.
5. ~~**Codegen IR documentation + fourth language** (§8)~~ —
   landed post-audit: `hum_ir.py` + docs/CODEGEN-IR.md + C target
   (gcc/clang in workspace). Severity: low.
6. **Session-internal algorithm negotiation in compiled binaries**
   (§4/§18.10) — adapter-level today. Severity: low.
7. **CI reproducible-build proof** (§11) — runs in unit suite;
   add to CI when publishing is decided. Severity: low.
8. **Observability exporters** (§12) — OpenTelemetry/health
   endpoint adapters are operator layers by design. Severity: low.

## Ready-to-publish assessment

**Ready to publish, pending the owner's explicit word** — if the
final verification (full suite, conformance, profile, preflight
--full) is green at the counts above. Publishing itself
(tag/push/PyPI) is not done, not automated, and not implied by
this audit. Known blockers to a *responsible* publish are
procedural, not technical: out-of-band signing fingerprint
publication, and the owner's decision itself.
