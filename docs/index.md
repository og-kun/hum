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

- [Overview (README on GitHub)](https://github.com/interwebs-san/hum#readme) — what Hum is, registers, the outcome
  lattice, compiling a manifest to a native binary, quick start.
- [Specification v1.8 (frozen)](SPEC-v1.8.md) — start here,
  implementers: the single consolidated current protocol spec,
  error registry, version negotiation, unknown-field rules.
- [Hardening v1.7](SPEC-v1.7-hardening.md) — resource bounds,
  seeded fuzz corpus, chaos suite, exactly-once under hostile
  peers, dying disks, and lying clocks.
- [Canonical binary v1.6](SPEC-v1.6-binary.md) — compact
  deterministic binary encoding, strict decoder, cross-language
  byte equality (Python/Go/TypeScript/Rust), domain separation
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
  generated TypeScript, Go, and Rust clients, each with its run
  command.
- [Why neural nets benefit from .hum](NEURAL-NETS.md)

## Guides

- [Implementer's guide](IMPLEMENTERS.md) — build a conforming .hum
  peer from SPEC-v1.8 alone, step by step, with the conformance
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
- [Checklist audit v2.0](CHECKLIST-AUDIT-v2.0.md) — the full
  production-readiness checklist re-audited with evidence per item.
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
