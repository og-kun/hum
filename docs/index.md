# Hum documentation

**A synthetic-first harness language for machine-to-machine
conversation.** Created by Zachary Scott Nelson (O.G. Interwebs),
architect of ANTE. MIT licensed.

Every machine on earth talking to every other machine — without any
machine surrendering its substrate, its approval, or itself.

## Constitutional spine

- Manifests are data, never code. Only registered tools run.
- Writes require owner approval. Every call audited. Fail closed.
- Defensive only: sentinel quarantine inside your own harness,
  fingerprinting, edge-case elimination. No hijacking or masking
  third-party streams.
- Identity held outside the self; numbers are shadows of the whole.

## Install

Hum is standard-library-only Python (>= 3.9), no runtime
dependencies.

```sh
pip install og-hum        # once published to PyPI
```

From a checkout, no install is needed to run the examples and tests
from the repository root. To install from a checkout:

```sh
pip install .
hum version
python3 -m hum conformance
```

## Start here

- [Overview (README on GitHub)](https://github.com/og-kun/hum#readme) — what Hum is, registers, the outcome
  lattice, compiling a manifest to a native binary, quick start.
- [Specification v3.0 (frozen, consolidated)](SPEC-v3.0.md) —
  start here, implementers: the single consolidated spec of the
  current surfaces (envelope/session/bundle/capability/
  algorithms/binary/routing/sandbox/observability/INFRAS-testnet),
  registries drift-tested against the code, migration from v2.x.
  Supersedes v1.8 and the per-feature specs as the current spec;
  wire formats unchanged.
- [Specification v1.8 (historical)](SPEC-v1.8.md) — the previous
  frozen consolidated spec, kept for the record.
- [Hardening v1.7](SPEC-v1.7-hardening.md) — resource bounds,
  seeded fuzz corpus, chaos suite, exactly-once under hostile
  peers, dying disks, and lying clocks.
- [Canonical binary v1.6](SPEC-v1.6-binary.md) — compact
  deterministic binary encoding, strict decoder, cross-language
  byte equality (Python/Go/TypeScript/Rust/C++), domain separation
  from canonical JSON.
- [Algorithm agility v1.5](SPEC-v1.5-algorithms.md) — algorithm
  registry, negotiation with downgrade refusal, hybrid
  classical+post-quantum design, honest PQ status.
- [Capability tokens v1.4](SPEC-v1.4-capability.md) — attenuable
  delegation (authority only narrows), policy decision point,
  proof of possession, revocation, honest limits.
- [Rosetta archive v1.3](SPEC-v1.3-rosetta.md) — self-describing
  archival format: embedded primer, spec, examples, parity repair.
- [Bundle layer v1.2](SPEC-v1.2-bundle.md) — delay-tolerant
  store-carry-forward bundles, logical clocks, custody.
- [Specification v0.8](SPEC-v0.8.md) — the current freeze-candidate
  specification. Earlier drafts: [v0.2](SPEC-v0.2.md),
  [v0](SPEC-v0.md).
- [Examples](examples/index.md) — runnable Python examples plus
  generated TypeScript, Go, Rust, C, C++, and PHP clients and the
  HTML rendering, each with its regeneration/check command.
- [Why neural nets benefit from .hum](NEURAL-NETS.md)

## Guides

- [Implementer's guide](IMPLEMENTERS.md) — build a conforming .hum
  peer from SPEC-v3.0 alone, step by step, with the conformance
  vectors that prove each step. Start here if you are writing an
  implementation.
- [Minimal-core profile](PROFILE-CORE.md) — hum-core/1, the
  smallest conforming subset (110/173 vectors) for tiny, embedded,
  or future machines.
- [Threat model](THREAT-MODEL.md) — assets, adversaries,
  mitigations mapped to mechanisms, ranked residual risks,
  non-goals.
- [Operations runbook](RUNBOOK.md) — deploy, pin, rotate/revoke,
  capabilities, bundles, Rosetta archive/recover, backup, incident
  response, upgrade, decommission.
- [INFRAS design layer v2.7](SPEC-v2.7-infras.md) — auditable
  public-funds ledger design + testnet prototype: end-to-end
  trace, recipient commitments, metering hooks, DTN finality.
  Design + testnet only; no token launch, sale, mainnet, or
  value.
- [INFRAS guide](INFRAS.md) — the trace in plain language and
  how a non-expert verifies one disbursement.
- [Poly-verbiage expansion v2.6](SPEC-v2.6-poly-verbiage.md)
  — C++ client + canonical binary codec (compile-verified,
  61/61 binary vectors), PHP client (golden-output tested only),
  HTML custom-element rendering (escaping-safe, no runtime).
- [The HTML surface](HTML.md) — declarative `<hum-machine>` /
  `<hum-tool>` / `<hum-param>` rendering, escaping contract, and
  what the surface is not.
- [OTLP exporter + transcript-bound sessions v2.5](SPEC-v2.5-observability-session.md)
  — deterministic OTLP/JSON mapping with bounded-queue file/HTTP
  exporters, session-v2 key derivation bound to the negotiation
  transcript with downgrade refusal.
- [Sandbox portability + conformance runner v2.4](SPEC-v2.4-sandbox-conformance.md)
  — mechanism x platform capability matrix, macOS Seatbelt and
  Windows Job Object sandbox layers, standalone multi-language
  conformance runner.
- [PQ backend independence + in-binary negotiation v2.3](SPEC-v2.3-pq-negotiation.md)
  — self-test-verified PQ helper discovery, reproducible helper
  builds, session-hello negotiation verified in the compiled
  clients.
- [Efficiency + deeper verification v2.9](SPEC-v2.9-efficiency-verification.md)
  — benchmark-guided behaviour-identical optimisation, seeded
  property/state-machine verification, long-soak operation.
- [Compiled-binary completeness v2.8](SPEC-v2.8-compiled-binary.md)
  — Go in-binary ML-KEM-768/ML-DSA-65 hybrid exchange, session-v2
  derivation in Go + Rust binaries, header-only C11 binary codec.
- [Language expansion batch 3 v3.7](SPEC-v3.7-languages.md) —
  CosmWasm spine adapter; golden/structure tested only (no
  CosmWasm toolchain/deps). Tier table:
  [Language tiers](LANGUAGES.md).
- [Checklist audit v3.7](CHECKLIST-AUDIT-v3.7.md) — the full
  production-readiness checklist re-audited at 3.7.0,
  language-expansion batch 3 (12 pass, 2 partial, 0 fail).
- [Language expansion batch 2 v3.6](SPEC-v3.6-languages.md) —
  Move (Aptos-style; no Sui claim), Vyper, and Cairo spine
  adapters; all golden/structure tested only (no
  Move/Vyper/Cairo toolchain). Tier table:
  [Language tiers](LANGUAGES.md).
- [Checklist audit v3.6](CHECKLIST-AUDIT-v3.6.md) — the full
  production-readiness checklist re-audited at 3.6.0,
  language-expansion batch 2 (12 pass, 2 partial, 0 fail).
- [Language expansion v3.5](SPEC-v3.5-languages.md) — Ruby
  typed client + binary codec, Solidity/EVM spine-adapter
  contract + ABI JSON; both golden/structure tested only (no
  Ruby interpreter, no solc). Tier table:
  [Language tiers](LANGUAGES.md).
- [Checklist audit v3.5](CHECKLIST-AUDIT-v3.5.md) — the full
  production-readiness checklist re-audited at 3.5.0,
  language-expansion tier start (12 pass, 2 partial, 0 fail).
- [Deployment + disaster recovery v3.4](SPEC-v3.4-deploy.md) —
  generated/validated deploy templates, signed hash-chained
  backup/restore (identity excluded by design), upgrade path,
  downgrade refusal, chaos drills.
  Guide: [Deploy guide](DEPLOY.md).
- [Checklist audit v3.4](CHECKLIST-AUDIT-v3.4.md) — the full
  production-readiness checklist re-audited at 3.4.0, deployment
  + disaster recovery (12 pass, 2 partial, 0 fail).
- [Recursive self-improvement v3.3](SPEC-v3.3-evolve.md) — the
  harness improving the harness inside the spine:
  propose/probe/approve/apply/rollback over versioned component
  data, hash-chained history, self-description.
  Guide: [Evolve guide](EVOLVE.md).
- [Checklist audit v3.3](CHECKLIST-AUDIT-v3.3.md) — the full
  production-readiness checklist re-audited at 3.3.0, recursive
  self-improvement (12 pass, 2 partial, 0 fail).
- [Harness orchestration v3.2](SPEC-v3.2-harness.md) — agent
  registry, attenuated task delegation, task graph, result
  attestation, stigmergy signal board, quorum voting.
  Guide: [Harness guide](HARNESS.md).
- [Checklist audit v3.2](CHECKLIST-AUDIT-v3.2.md) — the full
  production-readiness checklist re-audited at 3.2.0, harness
  orchestration (12 pass, 2 partial, 0 fail).
- [Interop v3.1](INTEROP.md) — MCP server mode over stdio
  JSON-RPC through the approval spine, lossless adapter
  round-trips, WASM binary codec readiness, token counts.
- [Checklist audit v3.1](CHECKLIST-AUDIT-v3.1.md) — the full
  production-readiness checklist re-audited at 3.1.0, interop
  depth + reach (12 pass, 2 partial, 0 fail).
- [Checklist audit v3.0](CHECKLIST-AUDIT-v3.0.md) — the full
  production-readiness checklist re-audited at 3.0.0, the
  consolidation milestone, with evidence per item
  (12 pass, 2 partial, 0 fail).
- [Bundle routing + transport binding v2.2](SPEC-v2.2-routing.md)
  — contact-graph routing, custody over the wire, HTTP binding.
- [Checklist audit v2.9](CHECKLIST-AUDIT-v2.9.md) — the v2.9 audit,
  kept for the record and superseded by the v3.0 audit.
- [Checklist audit v2.8](CHECKLIST-AUDIT-v2.8.md) — the v2.8
  audit, kept for the record and superseded by the v2.9 audit.
- [Checklist audit v2.7](CHECKLIST-AUDIT-v2.7.md) — the v2.7
  audit, kept for the record and superseded by the audits above.
- [Checklist audit v2.6](CHECKLIST-AUDIT-v2.6.md) — the v2.6
  audit, kept for the record and superseded by the v2.7 audit.
- [Checklist audit v2.5](CHECKLIST-AUDIT-v2.5.md) — the v2.5
  audit (12 pass, 2 partial, 0 fail), kept for the record and
  superseded by the v2.6 audit.
- [Checklist audit v2.4](CHECKLIST-AUDIT-v2.4.md) — the v2.4 audit,
  kept for the record and superseded by the audits above.
- [Checklist audit v2.3](CHECKLIST-AUDIT-v2.3.md) — the v2.3
  audit (12 pass, 2 partial, 0 fail), kept for the record and
  superseded by the audits above.
- [Checklist audit v2.2](CHECKLIST-AUDIT-v2.2.md) — the v2.2
  audit (12 pass, 2 partial, 0 fail), kept for the record and
  superseded by the v2.3 audit.
- [Checklist audit v2.0](CHECKLIST-AUDIT-v2.0.md) — the earlier
  v2.0 audit (9 pass, 5 partial, 0 fail), kept for the record and
  superseded by the audits above.
- [Federation](FEDERATION.md) — many machines, one verbiage: peer
  discovery, routing, loop prevention.
- [End-to-end encryption, revocation, rotation](E2E.md) — sealing
  args to the destination machine (v0.7).
- [Identity and transport security](SECURITY-IDENTITY.md) — the
  crypto path (v0.6).
- [GBNF grammars](GBNF.md) — constrained decoding for .hum.
- [Releasing Hum](RELEASING.md) — how `og-hum` ships.

## Project

- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Roadmap](ROADMAP-to-every-machine.md)

## Building these docs

The site is built with [MkDocs](https://www.mkdocs.org/) from the
repository root, so the specification and project files keep their
existing paths:

```sh
pip install mkdocs
mkdocs build        # writes site/
mkdocs serve        # local preview
```
