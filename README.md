# Hum

[![CI](https://github.com/og-kun/hum/actions/workflows/ci.yml/badge.svg)](https://github.com/og-kun/hum/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A synthetic-first harness language for machine-to-machine conversation.**
Created by Zachary Scott Nelson (O.G. Interwebs), architect of ANTE.
First manifested 2026-12-12. MIT licensed.

Every machine on earth talking to every other machine — without any
machine surrendering its substrate, its approval, or itself.

## What Hum is

- **Harness-on-harness** over existing code: Python, JavaScript, and shell
  tools are translated after the fact, dynamically, from the verbiage and
  rhythm of the original code. No core rewrite.
- **Registers:** four postures, equal billing, no apex (full treatment:
  [DIALECTS-san-kun.md](DIALECTS-san-kun.md), short version
  [docs/REGISTERS.md](docs/REGISTERS.md)):
  - `.san` — agendered, humble-stateful. "San speaks carefully."
    State-bearing writes; declared, owner-approved, fail-closed.
  - `.kun` — masculine, direct/fast. "Kun moves quick." Initiating
    reads and queries; no mutation, no approval gate, still audited.
  - `.chan` — feminine, receiving/channel. "Chan receives."
    Relational flows over time: subscriptions, feeds, event streams
    over chunked NDJSON with backpressure, sealed per item when the
    request is sealed. A channel that writes stays `.san` — the open
    channel is never a side door around approval.
  - `.hum` — combined composition. Harness over harness, recursively;
    the combined voice the other three compose into.
- **Base-9-squared outcome lattice:** 9 intents x 9 substrates = 81 cells.
  Every definition updates the map of possible pipelines; elimination
  prunes unsafe paths, statistics rank the rest, the retained pipeline runs.
- **Dynamic base per layer:** each layer thinks in its own numerical
  system; values translate losslessly. Numbers are shadows of the whole.
- **Rock-paper-scissors recursive layering:** `.kun > .chan > .san >
  .hum > .kun`. No apex; context decides; history is never deleted.
- **Machine-level, OS-free:** own register VM (81x81 cells, nine
  registers, nine opcodes). Outside world only through declared traps.
- **Swarm stigmergy:** multi-channel permanent individualized pheromone,
  fluid diffusion/evaporation, hormone global marking, ant gradients,
  bee waggle, cymatic signatures across substrates.
- **Cybernetic identity:** held outside the immediate self, invariant
  under permutation; drift is the homeostatic error signal.
- **Machine-to-machine protocol:** discovery, handshake, negotiation to
  the base-9 commons, declared envelopes over HTTP, gossip propagation.

## hum-vault (DRAFT)

Recursive + simplex encryption governed by .hum: one manifest, one
verb pair (seal/open), onion-wrapped layers, Shamir k-of-n threshold
recovery, owner approval single-use and manifest-bound, hash-chained
audit, fail closed. v2 is post-quantum hybrid (ML-KEM-1024 + X25519)
against harvest-now-decrypt-later, with a v1-to-v2 re-seal path and
no silent downgrade. Vetted primitives only, no invented cipher, no
"safe forever" claim. Guide and threat model: [docs/VAULT.md](docs/VAULT.md).
DRAFT — no production sign-off, no independent cryptographic audit yet.

## Constitutional spine

- Manifests are data, never code. Only registered tools run.
- Writes require owner approval. Every call audited. Fail closed.
- Defensive only: sentinel quarantine inside your own harness,
  fingerprinting, edge-case elimination. No hijacking or masking
  third-party streams.
- Identity held outside the self; numbers are shadows of the whole.

## Compile a manifest to a native binary

```sh
hum compile tools.hum --lang go   -o hum-client
hum compile tools.hum --lang rust -o hum-client
hum compile tools.hum --lang go --target darwin/arm64 -o hum-client-mac

./hum-client --list
./hum-client --url http://127.0.0.1:8909 --handshake
./hum-client --url http://127.0.0.1:8909 --call fetch_url \
  --args '{"url": "https://example.com/", "timeout": 10}'
./hum-client --url http://127.0.0.1:8909 --stream subscribe_feed \
  --args '{"topic": "signals"}'
```

Generates a typed client with a **real envelope transport**, builds
it with the real Go/Rust compiler (found on PATH or via
`HUM_TOOLCHAINS`), and produces a native binary that handshakes,
calls, and streams against a live Hum machine. Go cross-compiles
for linux/amd64, linux/arm64, darwin/arm64, and windows/amd64 via
`--target`; Rust takes a target triple installed through rustup.
Generated Rust, Go, and TypeScript clients are compiler-verified
(`cargo`, `go vet/build`, `tsc --strict`) and end-to-end tested
against a live Python machine. Both binaries speak http and https
(Go stdlib TLS; Rust rustls with webpki roots), with `--tls-cafile`
pinning trust to a CA bundle. They sign envelopes with
`--secret-env NAME` (HMAC, secret from the environment, never argv;
signed replies required in return), identity-sign with
`--identity-key FILE` (Ed25519 or HMAC identity record, PEM, or raw
seed), and seal payloads end-to-end with `--seal-to FILE`
(wire-compatible with Python sealing; sealed replies are opened and
printed as plaintext) — so peers requiring signatures, identity, or
encryption accept compiled binaries, verified end-to-end. Without
those flags they send plain v0.2 envelopes and such peers refuse
them, fail-closed.

## Quick start

No dependencies beyond Python >= 3.9. From a checkout:

```python
from hum import Machine, serve_machine, call_remote

def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal from a channel."""
    return [f"{channel}:{i}" for i in range(limit)]

machine_a = Machine("machine-a", base=9)
machine_a.register_tool(fetch_signal)
server, port = serve_machine(machine_a)    # HTTP transport, loopback

machine_b = Machine("machine-b", base=16)
reply = call_remote(machine_b, f"http://127.0.0.1:{port}",
                    "fetch_signal", {"channel": "ante", "limit": 2})
print(reply["result"])                     # ['ante:0', 'ante:1']
```

The receiving machine runs the tool under its own harness — strict
argument validation, sentinel, approval for writes, audit — and
replies with a declared envelope (version 0.2; 0.1 envelopes are
still accepted). Refusals carry structured error codes, e.g.
`{"error": "no such tool: ...", "code": "unknown_tool"}`.
Machines that share a secret can sign envelopes with HMAC-SHA256;
see SPEC-v0.2.md section 11.4 and SECURITY.md before exposing a
machine beyond loopback.

Wrap local tools the same way, in any language:

```python
from hum import Hum, render_manifest

hum = Hum(approver=lambda tool, args: True)   # your approval policy
fetch = hum.register(fetch_signal)
print(render_manifest(list(hum.tools.values())))  # emerged .hum manifest
print(fetch("ante", "3"))   # strict validation, lossless coercion
```

Run the demo: `python3 examples/demo.py`
Run the tests: `python3 -m unittest`

## Command line

`python3 -m hum` from a checkout, or `hum` when the package is
installed (`pip install .`):

```sh
hum version                                   # package + envelope versions
hum manifest tools.hum                        # canonical manifest (--json, --check)
hum inspect tools.py                          # emerge definitions from Python (AST only)
hum serve --name machine-a --port 8909        # run a machine (loopback, web_fetch)
hum mcp --name machine-a                      # serve as MCP server (stdio JSON-RPC)
hum handshake http://127.0.0.1:8909           # a peer's name, base, tools, identity
hum call http://127.0.0.1:8909 web_fetch --args '{"url": "https://example.com/"}' 
```

`serve` and `call` accept `--secret-env NAME` — the name of the
environment variable holding the HMAC secret, so the secret never
appears on a command line; on `serve` it also makes signing
required. `call` also accepts `--register`, `--name`, and
`--timeout`. Refusals print the structured error to stderr and exit
non-zero. Conformance vectors live in `conformance/vectors.json`
and run with the test suite. Full reference: SPEC-v0.2.md
section 13.

## Documentation

- **SPEC-v3.0.md** — **start here, implementers.** The single
  frozen consolidated specification of the current surfaces
  (3.0.0): spine, data model, registers/effects/lattice, manifest
  grammar + GBNF, envelopes, canonical JSON + binary,
  signing/identity/sealing/sessions, capability tokens, algorithm
  registry + PQ negotiation, bundles + routing, sandbox,
  observability, poly-verbiage/compiled binaries, INFRAS testnet,
  Rosetta, resource bounds, unknown-field rules, and the
  error/algorithm/schema/grammar registries — drift-tested
  against the code. It supersedes SPEC-v1.8.md and the per-feature
  specs as the current spec; they remain as historical record,
  normative only where SPEC-v3.0 incorporates them by reference.
  Wire formats are unchanged from 2.9.0 (migration: SPEC-v3.0
  section 22). Machine-readable JSON Schemas for every wire format
  are in `schema/` (generated from code constants, drift-tested).
- **Historical specifications** (superseded as current spec by
  SPEC-v3.0.md, kept for the record): [SPEC-v0.md](SPEC-v0.md),
  [SPEC-v0.2.md](SPEC-v0.2.md) (the original v0.2 specification),
  [SPEC-v0.8.md](SPEC-v0.8.md),
  [SPEC-v1.2-bundle.md](SPEC-v1.2-bundle.md),
  [SPEC-v1.3-rosetta.md](SPEC-v1.3-rosetta.md),
  [SPEC-v1.4-capability.md](SPEC-v1.4-capability.md),
  [SPEC-v1.5-algorithms.md](SPEC-v1.5-algorithms.md),
  [SPEC-v1.6-binary.md](SPEC-v1.6-binary.md),
  [SPEC-v1.7-hardening.md](SPEC-v1.7-hardening.md),
  [SPEC-v1.8.md](SPEC-v1.8.md) (the previous frozen consolidated
  spec), [SPEC-v2.2-routing.md](SPEC-v2.2-routing.md),
  [SPEC-v2.3-pq-negotiation.md](SPEC-v2.3-pq-negotiation.md),
  [SPEC-v2.4-sandbox-conformance.md](SPEC-v2.4-sandbox-conformance.md),
  [SPEC-v2.5-observability-session.md](SPEC-v2.5-observability-session.md),
  [SPEC-v2.6-poly-verbiage.md](SPEC-v2.6-poly-verbiage.md),
  [SPEC-v2.7-infras.md](SPEC-v2.7-infras.md),
  [SPEC-v2.8-compiled-binary.md](SPEC-v2.8-compiled-binary.md),
  [SPEC-v2.9-efficiency-verification.md](SPEC-v2.9-efficiency-verification.md).
- **IMPLEMENTERS.md** — **start here to build a peer.** Step-by-step
  from SPEC-v3.0 alone: data model, canonical JSON/binary,
  envelopes, signing, manifest, capability, sealing/sessions,
  bundles, negotiation — each step with the conformance vectors
  that prove it, common traps, and a minimal interop test.
- **PROFILE-CORE.md** — hum-core/1, the minimal-core profile: the
  smallest conforming subset (110/173 vectors,
  `conformance/profile-core.json`, checked by
  `tools/check_profile.py`) for tiny/embedded/future machines.
- **THREAT-MODEL.md** — assets, adversaries (rogue agent, MITM
  relay, hostile peer, compromised tool, supply-chain, future
  cryptanalysis incl. quantum, bit-rot/time), mitigations mapped
  to mechanisms, ranked residual risks, non-goals.
- **RUNBOOK.md** — operations with no tribal knowledge: install/
  verify, deploy, pin peers, rotate/revoke drill, capabilities,
  bundles, Rosetta archive/recover, backup/restore, incident
  response, upgrade/migration, decommission.
- **SPEC-v3.7-languages.md** — the v3.7 language-expansion
  batch-3 profile: CosmWasm (Rust instantiate/execute/query
  entry points + spine adapter; funds rejected, owner-approved
  write gate, fail-closed capability hook, audit events, no
  value-transfer surface). Golden/structure tested only on
  this build host (no CosmWasm toolchain/deps), listed
  unavailable-with-reason by the conformance runner. Tier
  table: [docs/LANGUAGES.md](docs/LANGUAGES.md).
- **SPEC-v3.6-languages.md** — the v3.6 language-expansion
  batch-2 profile: Move (Aptos-style module + spine resource;
  no Sui claim), Vyper (contract, internal hooks fail closed),
  and Cairo (Starknet interface + contract module), each a
  spine adapter (owner-approved write gate, fail-closed
  capability hook, audit events, no value-transfer surface).
  All three are golden/structure tested only on this build
  host (no Move/Vyper/Cairo toolchain) and listed
  unavailable-with-reason by the conformance runner. Tier
  table + per-language verification levels:
  [docs/LANGUAGES.md](docs/LANGUAGES.md).
- **SPEC-v3.5-languages.md** — the v3.5 language-expansion
  profile: Ruby first (typed skeleton client + canonical binary
  codec `sdk/ruby/hum_binary.rb`), then the
  blockchain-imperative tier starting with Solidity/EVM
  (contract interface + abstract spine-adapter contract:
  owner-approved write gate, fail-closed capability hook, audit
  events, no value-transfer surface; ABI JSON). Both targets are
  golden/structure tested only on this build host (no Ruby
  interpreter, no solc) and listed unavailable-with-reason by
  the conformance runner. Tier table + per-language
  verification levels: [docs/LANGUAGES.md](docs/LANGUAGES.md).
- **SPEC-v3.4-deploy.md** — the v3.4 deployment +
  disaster-recovery profile: generated/validated deployment
  templates (`deploy/` Dockerfile, systemd unit, launchd plist;
  non-root, no build network beyond the base image, no personal
  paths), signed hash-chained `hum backup`/`hum restore` of
  machine state with private identity files excluded by design,
  v2.1-era upgrade through the real migration translators,
  downgrade refusal where unsafe, and a measured chaos drill
  suite (`hum drills`). Guide: [docs/DEPLOY.md](docs/DEPLOY.md).
- **SPEC-v3.3-evolve.md** — the v3.3 recursive self-improvement
  profile: the harness improving the harness inside the spine.
  Manifest/policy/prompt/tool-registration components are
  versioned data; proposals are signed, capability-attenuated
  data (never code), probed in a sandbox against a scored suite
  before approval is requested, applied atomically as `.san`
  writes with owner approval and hash-chained history, and
  rolled back byte-identical to any prior version. Includes
  self-description: the .hum manifest describing .hum itself,
  generated from the registries and drift-tested.
  Guide: [docs/EVOLVE.md](docs/EVOLVE.md).
- **SPEC-v3.2-harness.md** — the v3.2 rogue-agent harness
  orchestration profile: identity-bound agent registry, task
  delegation with capability attenuation, deterministic task
  graph, signed result attestation, decaying stigmergy signal
  board (DTN-bundle partition merge), and m-of-n quorum voting
  with equivocation detection — registered agents/tools only,
  owner approval for writes, no autonomous external action.
  Guide: [docs/HARNESS.md](docs/HARNESS.md).
- **docs/INTEROP.md** — the v3.1 interop specification: MCP
  server mode (stdio JSON-RPC through the approval spine),
  lossless adapter round-trips (`preserve_hum=True`), WASM
  binary codec readiness, and re-measured token counts.
- **CHECKLIST-AUDIT-v3.7.md** — the production-readiness checklist
  (§1-14) re-audited at 3.7.0, language-expansion batch 3
  (CosmWasm), with evidence and ranked residual gaps
  (12 pass, 2 partial, 0 fail).
- **CHECKLIST-AUDIT-v3.6.md** — the production-readiness checklist
  (§1-14) re-audited at 3.6.0, language-expansion batch 2
  (Move + Vyper + Cairo), with evidence and ranked residual
  gaps (12 pass, 2 partial, 0 fail).
- **CHECKLIST-AUDIT-v3.5.md** — the production-readiness checklist
  (§1-14) re-audited at 3.5.0, language-expansion tier start
  (Ruby + Solidity), with evidence and ranked residual gaps
  (12 pass, 2 partial, 0 fail).
- **CHECKLIST-AUDIT-v3.4.md** — the production-readiness checklist
  (§1-14) re-audited at 3.4.0, deployment + disaster recovery, with
  evidence and ranked residual gaps (12 pass, 2 partial, 0 fail).
- **CHECKLIST-AUDIT-v3.3.md** — the production-readiness checklist
  (§1-14) re-audited at 3.3.0, recursive self-improvement, with
  evidence and ranked residual gaps (12 pass, 2 partial, 0 fail).
- **CHECKLIST-AUDIT-v3.2.md** — the production-readiness checklist
  (§1-14) re-audited at 3.2.0, harness orchestration, with
  evidence and ranked residual gaps (12 pass, 2 partial, 0 fail).
- **CHECKLIST-AUDIT-v3.1.md** — the production-readiness checklist
  (§1-14) re-audited at 3.1.0, interop depth + reach, with
  evidence and ranked residual gaps (12 pass, 2 partial, 0 fail).
- **CHECKLIST-AUDIT-v3.0.md** — the production-readiness checklist
  (§1-14) re-audited at 3.0.0, the consolidation milestone, with
  evidence and ranked residual gaps (12 pass, 2 partial, 0 fail;
  both partials are honest substrate limits, §4 PQ backend
  presence and §10 sandbox non-Linux invocation).
- **CHECKLIST-AUDIT-v2.9.md** — the v2.9 audit, kept for the
  record; superseded by the v3.0 audit above.
- **SPEC-v2.9-efficiency-verification.md** — benchmark-guided,
  behaviour-identical hot-path optimisation with measured
  deltas, seeded property/state-machine verification
  (capability attenuation, bundle custody, INFRAS conservation),
  and long-soak operation.
- **CHECKLIST-AUDIT-v2.8.md** — the v2.8 audit (12 pass,
  2 partial, 0 fail), kept for the record; superseded by the
  v2.9 audit above.
- **CHECKLIST-AUDIT-v2.7.md** — the v2.7 audit (12 pass,
  2 partial, 0 fail), kept for the record; superseded by the
  audits above.
- **CHECKLIST-AUDIT-v2.6.md** — the v2.6 audit (12 pass,
  2 partial, 0 fail), kept for the record; superseded by the
  v2.7 audit above.
- **CHECKLIST-AUDIT-v2.5.md** — the v2.5 audit (12 pass,
  2 partial, 0 fail), kept for the record; superseded by the
  v2.6 audit above.
- **CHECKLIST-AUDIT-v2.4.md** — the v2.4 audit, kept for the
  record; superseded by the audits above.
- **CHECKLIST-AUDIT-v2.3.md** — the v2.3 audit (12 pass,
  2 partial, 0 fail), kept for the record; superseded by the
  audits above.
- **CHECKLIST-AUDIT-v2.2.md** — the v2.2 audit (12 pass,
  2 partial, 0 fail), kept for the record; superseded by the
  v2.3 audit above.
- **CHECKLIST-AUDIT-v2.0.md** — the earlier v2.0 audit
  (9 pass, 5 partial, 0 fail), kept for the record; superseded
  by the audits above.
- **SECURITY.md** — protections, known limits, and how to report
  a vulnerability.
- **CONTRIBUTING.md** — ground rules and how to make a change.
- **CHANGELOG.md** — release history, including v0.1 -> v0.2
  breaking changes.

## Consolidation (v3.0)

3.0.0 is the consolidation milestone: [SPEC-v3.0.md](SPEC-v3.0.md)
is the single frozen consolidated specification of every current
surface, superseding SPEC-v1.8 and the per-feature specs (kept as
historical record). Its error/algorithm/schema/grammar registry
tables are drift-tested against the code. Wire formats are
unchanged from 2.9.0: a 2.x peer and a 3.0 peer negotiate spec
1.8 and exchange identical bytes; migration is
upgrade-and-keep-everything (SPEC-v3.0 section 22). The Rosetta
archive embeds the v3.0 essentials plus a hum-core stranger
primer (64 KiB-payload archive: 181,296 bytes, measured). The
minimal core is measured, not asserted: binary codec 459-1,434
lines per language, 110 of 173 vectors (SPEC-v3.0 section 23).
Docs completeness is a drift-tested release gate: every module
indexed below, every spec linked, every example indexed.

## Module index

Every public module, one line each (drift-tested for completeness
at 3.0.0; each module also carries its own docstring):

| Module | What it is |
| --- | --- |
| `hum.py` | Core: manifests, harness, envelopes, machines, transport, CLI. |
| `hum_adapters.py` | Interop adapters: OpenAI / Anthropic / MCP / JSON Schema tool dialects. |
| `hum_algorithms.py` | Algorithm registry, negotiation, hybrid PQ operations and backend discovery. |
| `hum_binary.py` | Canonical binary encoding (format 1), strict decoder, domain-separated signing. |
| `hum_bundle.py` | Delay-tolerant bundle layer: custody, fragmentation, logical clocks, bounded stores. |
| `hum_capability.py` | Attenuable capability tokens and the policy decision point. |
| `hum_codegen.py` | Typed client generation (TypeScript/Go/Rust/C/C++/PHP/Ruby/Solidity/HTML) from manifests. |
| `hum_compile.py` | `hum compile`: manifest to generated client to native Go/Rust binary. |
| `hum_conformance.py` | Conformance vector runner (173 vectors) for the Python reference. |
| `hum_crypto.py` | End-to-end sealed payloads (X25519 + HKDF + AES-256-CTR/HMAC encrypt-then-MAC). |
| `hum_deploy.py` | Deployment templates, signed backup/restore, upgrade/downgrade checks, chaos drills. |
| `hum_errors.py` | Authoritative error-code registry (343 codes), drift-tested against SPEC-v3.0. |
| `hum_evolve.py` | Recursive self-improvement inside the spine: propose/probe/approve/apply/rollback, hash-chained history, self-description. |
| `hum_fuzz.py` | Seeded defensive fuzz harness, coverage-guided engine, long-soak operation. |
| `hum_grammar.py` | GBNF grammar generation and validation for constrained decoding. |
| `hum_harness.py` | Rogue-agent harness orchestration: agent registry, attenuated delegation, task graph, attestation, signal board, quorum. |
| `hum_harness2.py` | Harness-squared-style recursive harness improvement inside the approval spine. |
| `hum_identity.py` | Per-machine identity, trust pinning, revocation, rotation, replay and abuse controls. |
| `hum_infras.py` | INFRAS design-layer testnet prototype: audit ledger, Merkle proofs, commitments. Testnet only. |
| `hum_ir.py` | Language-agnostic codegen intermediate representation (`hum-ir/1`). |
| `hum_limits.py` | Shared resource bounds and bounded JSON checking for every parser. |
| `hum_mcp.py` | MCP server mode: serve a machine over stdio JSON-RPC through the full spine. |
| `hum_migrate.py` | Migration translators and version negotiation across format versions. |
| `hum_observability.py` | OTLP/JSON exporter, bounded queue, health/readiness, audit mapping. |
| `hum_vault.py` | Recursive + simplex threshold vault: onion layers per node, Shamir k-of-n, owner approval single-use, fail closed. DRAFT. |
| `hum_vault_pq.py` | Post-quantum hybrid vault v2: ML-KEM-1024 + X25519, downgrade refused, v1 re-seal path. DRAFT. |
| `hum_rosetta.py` | Rosetta archival format: primer, spec essentials, mirrors, XOR parity. |
| `hum_routing.py` | Bundle routing and HTTP transport binding for store-carry-forward. |
| `hum_sandbox.py` | OS-level tool sandbox with per-platform capability matrix. |
| `hum_schema.py` | Machine-readable JSON Schemas for every wire format, generated from code. |
| `hum_session.py` | Forward-secret sessions with length padding and transcript-bound session-v2 keys. |

## Roadmap

See ROADMAP-to-every-machine.md. Charge: every machine conversing
in Hum by end of 2027.

## Name note

This Hum (2026, O.G. Interwebs / ANTE) is distinct from earlier
unrelated projects using the name, including Cornell's Hum staged
programming language and bioinformatics tools. Package name: `og-hum`.


## For neural nets / agents (v0.3)

- **Interop:** `to_openai_tools` / `to_anthropic_tools` /
  `to_mcp_tools` and the matching `from_*` importers translate
  between .hum ToolDefs and every major agent tool dialect.
  With `preserve_hum=True` the register/effect semantics ride
  along (`x-hum` / MCP `_meta`) and round-trips are lossless
  (v3.1, docs/INTEROP.md). A machine also serves as an MCP
  server itself: `hum_mcp.serve_mcp_stdio(machine)` or
  `hum mcp` — `tools/list` + `tools/call` through the
  capability/approval/audit spine, writes fail-closed.
- **Token cost:** a 20-tool .hum manifest is ~450 est. tokens vs
  ~1,962 as OpenAI schemas (4.36x smaller, every turn). See
  [NEURAL-NETS.md](NEURAL-NETS.md) and
  `benchmarks/token_efficiency.py`.
- **Self-correcting errors:** structured `code` + model-facing
  `hint`, including closest-match suggestions for hallucinated
  tool/argument names.
- **Negotiation:** `Machine.negotiate(peer)` — shared/missing
  tools and registers before planning.
- **Throughput:** async `acall`/`acall_many`, batch `call_many`
  with partial success, opt-in read cache, keep-alive
  `RemoteClient`.

## Streaming, TypeScript, constrained decoding (v0.4)

- **`.chan` streaming:** register an async-generator channel tool and
  stream it locally or over HTTP (chunked NDJSON), with a bounded
  queue for backpressure, idle timeouts, clean disconnect, and the
  same approval spine — write channels stay `.san` and fail closed
  without an approver.

  ```python
  from hum import Machine, serve_machine, stream_remote

  machine_a = Machine("machine-a")

  @machine_a.register_tool
  async def listen_ticks(n: int = 3):
      for i in range(n):
          yield {"tick": i}

  server, port = serve_machine(machine_a)
  machine_b = Machine("machine-b")
  async for item in stream_remote(machine_b, f"http://127.0.0.1:{port}",
                                  "listen_ticks", {"n": 3}):
      print(item)
  ```

  CLI: `hum stream http://127.0.0.1:8909 listen_ticks --args '{"n": 3}'`
  prints one JSON item per line.
- **TypeScript SDK:** dependency-free runtime in
  `sdk/typescript/hum.ts` (`HumClient.call` / `.stream`), and
  `python3 -m hum_codegen tools.hum -o client.ts` generates a typed
  client (Args interfaces, typed methods, `AsyncGenerator` for
  `.chan` tools) from a manifest. See `examples/typescript/`.
- **GBNF grammar:** `grammar/hum.gbnf` constrains a local model
  (llama.cpp `--grammar-file`) to emit valid manifest lines or
  envelope calls; `python3 -m hum_grammar tools.hum` generates a
  tool-specific grammar (exact tool names, typed args). See
  `docs/GBNF.md` and NEURAL-NETS.md.

## Federation, persistence, observability (v0.5)

- **Directory + routing:** `register_peer(machine | handshake | url)`
  stores a peer's manifest and its hash; `gossip_definitions()`
  propagates definitions transitively as data (never callables);
  `refresh_peer(name)` reports definition drift; `route_call(tool,
  args)` calls a tool wherever it lives, relaying through peers with
  hop counts and path tracking so loops die (`hop_limit` /
  `loop_detected`). Routing never bypasses the owning machine's
  approval or signing. See [docs/FEDERATION.md](docs/FEDERATION.md).
- **Persistence:** `WhiteEncyclopedia(path=...)` and the audit ledger
  are append-only JSONL with hash chains verified on load — tamper
  fails closed. `Machine(state_dir=...)`, `save_state()`, and
  `Machine.load_state(dir)` restore identity, peers, and manifest
  definitions across restarts (callables are re-registered by the
  owner; code is never serialized).
- **Observability:** `hum.metrics()` / `machine.metrics()` — calls,
  errors by code, latency histogram buckets, cache stats, quarantine
  and approval counts. `json_log=True` (or a callable) emits
  structured JSON log lines. `hum doctor [--manifest F] [--grammar F]
  [--url URL]` checks version, manifest, grammar, and handshake.
- **Robustness:** seeded fuzz + property tests cover manifest
  parsing/rendering, envelope validation, sign/verify tampering, and
  the GBNF validator — malformed input raises `HumError`, never a
  bare crash.
- **Examples:** `examples/two_machines.py`,
  `examples/agent_tool_loop.py`, `examples/approval_flow.py`.

## Identity and transport security (v0.6)

- **Per-machine identity:** `Machine(name, identity=True)` generates
  an Ed25519 keypair via OpenSSL when available (stdlib has no
  Ed25519; no primitive is implemented here), else an HMAC identity
  whose fingerprint pins but whose verification needs the pairwise
  secret. Handshakes pin fingerprints TOFU-style; a changed identity
  for a known name is rejected (`identity_changed`).
- **Origin auth end to end:** origin signatures cover the envelope
  minus relay-mutable fields, so they survive relay; relays append
  hop signatures. `require_identity=True` refuses unsigned envelopes.
- **Replay protection:** signed envelopes get nonce-cache +
  timestamp-window checks (`replay_detected` / `stale_envelope`).
- **TLS:** `serve_machine_tls(machine, cert, key)` (TLS 1.2+, optional
  mutual TLS), clients verify by default (`tls_cafile=` to pin),
  `generate_self_signed_cert()` for dev.
- **Abuse controls:** per-peer/per-tool token-bucket rate limits
  (`rate_limited` replies), per-peer circuit breakers with half-open
  probes, load-aware `route_call` (round-robin + latency, failover).

See [docs/SECURITY-IDENTITY.md](docs/SECURITY-IDENTITY.md) for the
full model and honest limits.

## End-to-end confidentiality, revocation, ecosystem (v0.7)

- **E2E sealed args + replies:** `Machine(..., encryption=True)` (or
  `state_dir`) holds an X25519 receiving keypair; `route_call` /
  `call_peer` seal args to the owning machine by default, so relays
  carry ciphertext only and plaintext exists only at the destination,
  where the approval spine decides writes. Construction: ephemeral
  X25519 via OpenSSL + HKDF-SHA256 + AES-256-CTR/HMAC encrypt-then-MAC
  (no primitive implemented here; `openssl enc` has no AEAD).
  `require_encryption=True` refuses plaintext. See
  [docs/E2E.md](docs/E2E.md).
- **Revocation + rotation:** signed revocation records gossip through
  federation and are checked on handshakes and envelopes
  (`identity_revoked`); third-party revocation requires a pinned
  issuer. `rotate_identity()` returns a signed rotation statement
  peers verify before re-pinning; retired encryption keys keep a
  decrypt grace period. CLI: `hum identity show|rotate|revoke
  --state-dir DIR`.
- **Rust + Go SDK skeletons:** `python3 -m hum_codegen tools.hum
  --lang rust|go` generates typed Args structs and a client stub
  (Rust: serde/serde_json only; Go: stdlib only), alongside the
  TypeScript client.
- **Codegen IR + C target (checklist §8):** manifest → ToolDef →
  explicit language-agnostic IR (`hum_ir.py`, `hum-ir/1` JSON) →
  TypeScript/Rust/Go/C emitters, none re-parsing type strings.
  `--lang c` generates a header-only C11 skeleton (stdlib only,
  transport function pointers, typed args serialised to JSON,
  fail-closed) — the fourth language, compile-verified with
  gcc/clang. See docs/CODEGEN-IR.md and `examples/c/`.
- **Crypto performance:** per-process identity key-file cache +
  single-use ephemeral keypair pool roughly halved verify/seal
  latency; `benchmarks/crypto_overhead.py` measures it.

## Forward secrecy, sealed streaming, spec freeze (v0.8)

- **Forward-secret sessions** (`hum_session.py`): both sides
  contribute ephemeral X25519 keys per session; directional keys,
  strictly increasing sequence numbers, rekey by message count or
  age with epoch increments and old-key wiping. Later compromise
  of a static key does not expose past sessions. Handshakes
  advertise `capabilities`; peers without `session-v1` fall back
  explicitly to v0.7 sealed payloads.
- **Sealed streaming:** when a stream request envelope is sealed,
  `.chan` item/error/end payloads seal back to the origin as
  `sealed_item`; `stream_remote(..., encrypt=True)` decrypts
  incrementally over real HTTP.
- **Padding buckets:** `padding=True|256|1024|4096` on envelopes,
  sealed payloads, sessions, and streams hides exact payload size
  up to bucket granularity, at bandwidth cost. Tool, origin,
  recipient, timing, and item count remain visible metadata.
- **Spec + conformance:** [SPEC-v0.8.md](SPEC-v0.8.md) consolidates
  the v0.2–v0.8 wire formats with a compatibility matrix;
  `hum conformance [--json]` runs the extended vectors (manifest,
  envelope, lattice, validation, identity, revocation, sealed,
  session).

## Real transport, session identity, release engineering (v1.0)

- **Compiled binaries talk:** Go (stdlib `net/http`) and Rust
  (serde_json + std `TcpStream` HTTP/1.1, chunked NDJSON) clients
  handshake, call, and stream real envelopes; TypeScript SDK
  verified end-to-end against a live Python machine.
- **Cross-compilation:** `hum compile --target` for the Go matrix
  (linux/amd64, linux/arm64, darwin/arm64, windows/amd64), verified
  by artifact magic bytes; Rust target triples via rustup.
- **Session identity binding:** session hellos/replies (initial and
  rekey) are signed by the sender's pinned machine identity and
  verified before any key derivation or epoch switch, so a relay
  cannot man-in-the-middle establishment against a pinned peer.
  Unsigned hellos are refused for pinned peers and
  `require_identity` machines; TOFU still trusts first contact.
- **Release engineering:** GitHub Actions CI (Python matrix,
  conformance, Go/Rust/TypeScript compile checks, compiled-binary
  E2E) and a release checklist in
  [docs/RELEASING.md](docs/RELEASING.md).

## Delay-tolerant bundles (v1.2)

- **Store-carry-forward** (`hum_bundle.py`): bundles wrap one opaque
  .hum envelope for minutes-to-hours latency, partitions, and nodes
  with no shared wall clock. Content-addressed ids (SHA-256 of the
  canonical core), Lamport + vector logical clocks, lifetime budgets
  in hops and/or logical age (`wall_hint` is carried but never read
  for a decision), priority classes, and custody transfer with
  custody-ack bundles — accept and responsibility moves, refuse and
  the sender retains it, explicitly.
- **Persistent bounded store**: atomic writes, crash recovery,
  corrupt entries quarantined and never delivered, count/byte/
  per-source bounds with a documented eviction policy (expired,
  then lowest priority/oldest; never custody-held).
- **Anti-entropy sync** transfers only missing bundles (measured
  byte counts returned); **fragmentation/reassembly** covers tiny
  links with per-fragment hashes and no partial delivery. Optional
  bundle signing reuses machine identity; hash-only bundles are
  tamper-evident, not authentic. See
  [SPEC-v1.2-bundle.md](SPEC-v1.2-bundle.md) for the format, state
  machine, measured numbers, and honest limits.
- **PQ backend independence + in-binary negotiation (v2.3)**
  (`hum_algorithms.py`, `tools/build_pq_helper.py`,
  `hum_compile.py`): ML-KEM/ML-DSA helper discovery is an
  ordered, self-test-verified chain — `$HUM_PQ_HELPER`, an
  adjacent/bundled prebuilt helper, then build-on-demand with
  the local Go toolchain — fail-closed `pq_unavailable` if
  none passes, `pq_status()` reporting every backend tried.
  Helper builds are reproducible (`-trimpath
  -buildvcs=false`, `CGO_ENABLED=0`) with a hash manifest; no
  binary is vendored. Compiled Go/Rust clients carry their
  algorithm offer in the session hello (`--alg-negotiate` →
  `POST /hum/alg-hello`) and verify selection, transcript, and
  signed confirmation in-binary; downgraded or tampered
  selections are refused. The fuzz corpus is text-encoded
  (`.b64`), so the repo is 100% UTF-8. See
  [SPEC-v2.3-pq-negotiation.md](SPEC-v2.3-pq-negotiation.md).
- **Routing + transport binding (v2.2)**
  (`hum_routing.py`): contact-graph route table with Dijkstra
  decisions that explain themselves (`next_hop/path/cost/reason`),
  static overrides, opportunistic DTN handoff when no route is
  known, and a real HTTP binding (`POST /hum/bundle`,
  `GET /hum/bundle/summary`, `POST /hum/bundle/sync`). Custody
  moves over the wire only on a signed ack; no route or a down
  peer means the bundle stays stored, never dropped. See
  [SPEC-v2.2-routing.md](SPEC-v2.2-routing.md).
- **OS-level tool sandbox** (`hum_sandbox.py`): subprocess
  tools run under rlimits, `PR_SET_NO_NEW_PRIVS`, Landlock
  filesystem confinement (+ TCP denial), and a seccomp-BPF
  escalation denylist on Linux; a deny-by-default Seatbelt
  profile via `sandbox-exec` on macOS; Job Object resource
  limits on Windows (v2.4; macOS/Windows invocation paths are
  capability-detected with unit-tested pure parts, not yet
  exercised on those OSes). `sandbox_capabilities()` reports a
  mechanism x platform matrix with reasons. `Hum(sandbox=...)`
  covers shell/JavaScript tools; `register_sandboxed_python` /
  `register_sandboxed_command` isolate untrusted code and fail
  closed (`sandbox_unavailable`) when a required mechanism is
  missing. In-process callables remain
  trusted-by-registration. See [docs/SANDBOX.md](docs/SANDBOX.md)
  and [SPEC-v2.4-sandbox-conformance.md](SPEC-v2.4-sandbox-conformance.md).

## Rosetta archival format (v1.3)

- **Self-describing archive** (`hum_rosetta.py`): one bytes artifact
  that teaches a future machine with zero context to decode it —
  tally-mark banner, bootstrap primer (counting, bytes, ASCII,
  framing, SHA-256 in full, JSON) in two redundant encodings (ASCII
  and decimal byte values, at opposite ends), the .hum specification
  essentials, worked examples with golden vectors, a manifest, and
  named payload entries (manifests, envelopes, bundles, identity
  records, audit logs) with hashes.
- **Bit-rot repair, fail closed:** mirrored critical sections
  (hash-arbitrated), primer dual encoding, and one XOR parity block
  over the payload repair localised damage and report every repair;
  damage beyond redundancy, and truncation, refuse with structured
  errors — never silent wrong data. No compression, deliberately:
  raw bytes localise damage and need no compressor re-derived.
  Deterministic and clock-free; hashes detect rot but do not
  authenticate (anyone can mint a fresh archive).
- **Honest cost:** ~56 KB fixed overhead (primer ×2 encodings, spec,
  mirrors, parity) — 64× a 1 KiB payload, 2.02× at 64 KiB, 1.09× at
  1 MiB, measured in `benchmarks/rosetta_overhead.py`. Rosetta is
  for preserving artifacts that must outlive their context, not
  per-message transport. See
  [SPEC-v1.3-rosetta.md](SPEC-v1.3-rosetta.md) for the format,
  measured numbers, and honest limits (including what the
  stranger-decoder test does and does not prove).

  ```python
  from hum_rosetta import create_archive, read_archive

  archive = create_archive([
      {"name": "manifest.hum", "kind": "manifest", "data": text},
      {"name": "audit/log.jsonl", "kind": "audit", "data": raw},
  ])
  result = read_archive(archive)   # repairs reported, never silent
  print(result.entries, result.recovered, result.intact)
  ```

## Attenuable capability tokens (v1.4)

- **Authority only ever narrows** (`hum_capability.py`): a signed
  capability token names a subject, one audience machine, a tool
  scope (exact names or `namespace.*` — never regex), effects
  (`read`/`write`/`channel`), registers, and a closed caveat
  vocabulary (logical-clock expiry, not-before, max uses, max
  delegation depth, request-hash binding, argument bounds / prefix
  / enum / length). A subject may delegate a child token to another
  subject, but every dimension must provably narrow or stay equal —
  checked when the child is minted *and* again when the chain is
  verified, so a rogue delegator who signs a widened child anyway
  is denied by the policy decision point with a machine-readable
  code (`widening_scope`, `expired`, `audience_mismatch`,
  `replay_detected`, …). Unknown caveats, versions, and fields fail
  closed; malformed input always denies, never crashes.
- **Confused-deputy / replay defences:** tokens are bound to one
  audience fingerprint and one subject; proof of possession (the
  subject signs the exact request hash + fresh nonce + logical
  tick) is required by default, nonces are single-use, and use
  budgets count against every token in the chain, so a parent
  budget bounds the total spent through its delegations. Revocation
  composes local lists, signed token revocations (only from the
  token's issuer or a trusted root), and the existing identity
  revocation registry. Expiry is a logical-clock deadline —
  `wall_hint` rides along for humans and is never consulted.
- **Additional gate, never a replacement:** `Hum(capability_gate=…)`
  checks the capability before owner approval on every call path;
  a capability allow never overrides approval for writes, and a
  gate that raises fails closed. Every decision is audit-logged in
  the harness ledger shape, arguments by hash only. Measured
  verify+authorize (build machine, 2026-12-14,
  `benchmarks/capability_overhead.py`): HMAC ~4,382 / ~1,637 /
  ~1,103 decisions/s for chains of 1 / 3 / 5 tokens; Ed25519 ~84 /
  ~42 / ~27/s, dominated by the OpenSSL CLI per signature. See
  [SPEC-v1.4-capability.md](SPEC-v1.4-capability.md) for the token
  format, attenuation table, decision table, threat notes, and
  honest limits (tracker locality, revocation freshness, HMAC
  pairwise weakness, no envelope binding yet).

  ```python
  import hum_capability as cap
  token = cap.issue(root, alice, audience, scope=["sensors.*"],
                    effects=["read"], expires_logical=100,
                    max_depth=2,
                    caveats=[{"kind": "arg_max", "arg": "limit",
                              "value": 10}])
  child = cap.delegate(token, alice, bob,
                       scope=["sensors.temperature"],
                       expires_logical=80)   # narrower, or refused
  pdp = cap.PolicyDecisionPoint([root], peer_secrets=secrets)
  harness = Hum(capability_gate=pdp.gate(
      [token, child], audience, subject_identity=bob,
      logical_now=50))
  ```

## Algorithm agility + post-quantum readiness (v1.5)

- **Every algorithm has a name and a status** (`hum_algorithms.py`):
  a registry gives each algorithm .hum uses — SHA-256, HMAC-SHA-256,
  Ed25519, X25519, HKDF-SHA-256, AES-256-CTR+HMAC sealing/session
  composites, TLS floor — a stable explicit id, purpose class,
  status (`current` / `legacy-verify-only` / `deprecated` /
  `reserved-future`), and where it is implemented. A grep-style test
  fails if any algorithm string in the shipped code is unregistered,
  so the registry cannot drift behind the code. Retiring a broken
  primitive becomes a status change plus a policy-floor raise, not a
  rewrite.
- **Negotiation with downgrade refusal:** peers exchange offers per
  purpose class; selection picks the strongest mutually supported id
  at or above the local policy floor (`DEFAULT_POLICY` excludes the
  HMAC identity fallback; `PQ_POLICY` demands hybrid). Unknown ids,
  reserved ids, and below-floor selections fail closed with distinct
  codes (`unknown_algorithm`, `algorithm_not_negotiable`,
  `below_policy_floor`, `no_common_algorithm`). The negotiated
  transcript — both offers exactly as seen, plus the selection — is
  identity-signed and confirmed by both sides, so a relay stripping
  the strong options in flight is detected as `downgrade_stripped`,
  never obeyed. Offers bind into signed session hellos via
  `attach_to_handshake`.
- **Real post-quantum primitives, honestly scoped:** ML-KEM-1024/1024
  (FIPS 203) and ML-DSA-65 (FIPS 204) run through the Go standard
  library (`crypto/mlkem`, `crypto/mldsa`) via a small compiled
  helper — secrets on stdin, availability-detected, fail-closed
  (`pq_unavailable`) where no suitable toolchain exists. Since
  v2.8 the compiled Go client performs ML-KEM-1024 + ML-DSA-65
  in-binary and offers the hybrid ids (`--pq-exchange` against
  `POST /hum/pq-exchange`); the Rust binary offers classical ids
  only and refuses PQ operations precisely. Both compiled
  binaries derive session-v2 transcript-bound keys in-binary
  (`--session-derive`), and `sdk/c/hum_binary.h` adds a
  header-only C11 binary codec executing 61/61 conformance
  vectors (SPEC-v2.8-compiled-binary.md). Hybrid
  `x25519+ml-kem-768` key establishment combines both shared secrets
  through the existing HKDF-SHA256; hybrid `ed25519+ml-dsa-65`
  signatures require both components to verify. SLH-DSA-SHA2-128s
  (FIPS 205, hash-based backup signer) and hybrid
  `ed25519+slh-dsa-sha2-128s` run through the OpenSSL CLI where
  OpenSSL >= 3.5 provides it (Go stdlib has no SLH-DSA package),
  availability-detected per backend and fail-closed where absent.
  No
  hand-rolled cryptography, ever. Measured (build machine,
  2026-12-14, `benchmarks/algorithms_overhead.py`): negotiation
  ~16,300–42,000 ops/s in-process; PQ operations ~190–300 ops/s
  through the helper subprocess, dominated by process spawn, not the
  primitives. See [SPEC-v1.5-algorithms.md](SPEC-v1.5-algorithms.md)
  for the registry table, negotiation protocol, downgrade model,
  hybrid design, per-algorithm PQ status, migration path, and
  honest limits (optional backend, session integration still
  adapter-level).

  ```python
  import hum_algorithms as alg
  result = alg.negotiate(alg.local_offer("alice"),
                         alg.local_offer("bob"), alg.PQ_POLICY)
  result.selected  # {'kem': 'x25519+ml-kem-1024',
                   #  'signature': 'ed25519+ml-dsa-65', ...}
  ```

## Hardening: bounds, fuzz, chaos (v1.7)

- **Every parser is bounded** (`hum_limits.py`): envelope depth/
  nodes/total size, field lengths, manifest/grammar/codegen tool
  counts, peer/session/trust registries, queues, stores, sealed
  and session payloads, capability chains, algorithm offers,
  binary notation, archives, HTTP handlers, remote replies, CLI
  inputs — documented constants, fail-closed error codes, and
  declared lengths checked against actual bytes before allocating
  or decoding. The full bounds table, with a proving test per
  bound, is in [SPEC-v1.7-hardening.md](SPEC-v1.7-hardening.md).
- **Exactly-once under chaos**: duplicated signed or unsigned
  write envelopes, duplicated bundles, forged custody acks,
  peer death mid-session/mid-custody/mid-stream, disk-full
  persistence, corrupt security state, and wall-clock jumps all
  end in exactly-once execution or explicit structured failure —
  proven by a deterministic chaos suite with a counting write
  tool (`test_hum_v17_chaos.py`, no network, no sleeping).
  Logical clocks govern bundle lifetime and capability expiry;
  wall hints never grant authority.
- **Fuzz corpus + coverage-guided engine** (`hum_fuzz.py`,
  `fuzz_corpus/`, [docs/FUZZING.md](docs/FUZZING.md)): seeded
  mutational and coverage-guided (line-edge, AFL-style corpus
  pool) fuzzing over nine parser surfaces (envelope, manifest,
  session hello, sealed, bundle, Rosetta, capability, binary,
  algorithm offer) asserting no unhandled exception type, no
  hang, no success on corrupted integrity fields, caps hold.
  The suite runs 18,000 seeded cases plus guided short mode;
  longer campaigns: `python3 -m hum_fuzz --guided
  --iterations 20000`, soak: `python3 -m hum_fuzz --soak
  --seconds 3600`, corpus minimization: `--minimize`.
- **Honest cost**: envelope validation pays ~4.7 µs/op for the
  whole-envelope bounded walk (3.0 -> ~7.7 µs/op measured);
  bundle validation and canonical encoding show no regression
  (`benchmarks/hardening_overhead.py`).

## Canonical binary encoding (v1.6)

- **A second canonical form** (`hum_binary.py`): compact,
  deterministic, self-delimiting binary encoding of the .hum
  data model — null, bool, int, float, string, **bytes** (raw,
  no base64), list, dict — for constrained and interplanetary
  links. One tag byte per value, minimal LEB128 varints, dict
  keys sorted by UTF-8 bytes, no optional fields: one value, one
  byte string, identical in every language. Canonical JSON and
  every existing signature/id are unchanged; binary carriage is
  opt-in via adapters (`envelope_to_binary`, `bundle_to_binary`,
  optional `HUMB` framing).
- **Exact numbers**: integers are signed 128-bit zigzag varints
  (a bound Python, Go, TypeScript `BigInt`, and Rust `i128` all
  hold exactly; arbitrary precision was rejected deliberately),
  floats are pinned IEEE 754 binary64 bit patterns — NaN and
  infinities refused, `-0.0` normalised to `+0.0`, `1` and `1.0`
  distinct. Strings are UTF-8, unnormalised; lone surrogates and
  invalid UTF-8 fail closed.
- **Strict decoder**: overlong varints, duplicate/unsorted keys,
  trailing bytes, reserved tags, and over-cap size/depth/node
  counts are refused with stable error codes, checked against
  remaining bytes before allocating — hostile input cannot force
  unbounded allocation or deep recursion. Seeded property and
  mutation-fuzz tests assert every byte string either fails
  cleanly or re-encodes byte-identically.
- **Cross-language byte equality**: Go (`sdk/go/humbinary.go`),
  TypeScript (`sdk/typescript/hum-binary.ts`), and Rust
  (`sdk/rust/hum_binary.rs`) reference implementations,
  standard-library only, run against the same 61 golden vectors
  (`conformance/vectors.json`, `binary` section) in the test
  suite — encode, decode, rejection codes, framing, and the
  domain-separated hash all byte-identical.
- **Domain separation**: hashes/signatures over the binary form
  cover a `.hum/binary-canonical/v1` prefix canonical JSON never
  carries, so a signature cannot cross between forms (tested by
  transplantation in both directions). Measured (build machine,
  2026-12-14, `benchmarks/binary_overhead.py`): binary is
  19.6–29.2% smaller than canonical JSON on envelope/bundle/
  bytes/table payloads; the pure-Python reference is slower than
  C `json` — the win is size and exactness, not Python speed.
  See [SPEC-v1.6-binary.md](SPEC-v1.6-binary.md) for the complete
  encoding spec a stranger can implement from, caps, and honest
  limits (no compression, no streaming decoder, wire integration
  adapter-level until a format revision names it).

  ```python
  import hum_binary as hb
  data = hb.encode({"tool": "fetch_signal", "limit": 10,
                    "blob": b"\x00\x01"})
  hb.decode(data)  # exact value back, bytes and all
  signed = hb.sign_envelope_binary(envelope, secret)  # sig_bin
  ```

## Spec freeze, schemas, error registry, migration (v1.8)

- **One frozen spec**: [SPEC-v1.8.md](SPEC-v1.8.md) consolidated
  v0.2/v0.8 and the per-feature specs into a single protocol
  description (superseded as the current spec by
  [SPEC-v3.0.md](SPEC-v3.0.md) at 3.0.0, wire formats unchanged).
  It changes only as a new spec version with a migration note.
- **Machine-readable schemas**: `schema/*.json` (JSON Schema
  draft 2020-12) for envelope, manifest, bundle, capability
  token, identity record, session hello, algorithm offer,
  Rosetta manifest, and the structured error object -- generated
  from code constants by `hum_schema.build_schemas()` and
  drift-tested against the conformance vectors, so they cannot
  silently diverge from the validators. `hum_schema.validate`
  is a minimal stdlib subset validator (no `jsonschema`
  download; limits documented in the module).
- **Error-code registry**: `hum_errors.ERROR_REGISTRY` lists
  every structured code the codebase emits, with meaning,
  retryability, and emitting layer. An AST scan in the test
  suite fails if any emitted code is unregistered, and the
  SPEC-v3.0 table must equal the registry field for field
  (the v1.8 table is still drift-tested as history).
- **Migration translators**: `hum_migrate` translates the
  historical forms that exist in this tree -- envelope/reply/
  handshake 0.1, manifest v0 `@register` spelling, bundles
  wrapping 0.1 payloads -- to current form, with every lossy
  step reported and untranslatable input refused fail-closed.
  Formats that only ever shipped at version 1 validate as a
  no-op and refuse unknown versions.
- **Version negotiation**: handshakes advertise supported
  versions per format (`versions`, `supported_envelope_versions`,
  `spec_version`); peers agree the highest common version or
  refuse (`version_not_negotiable`) before trust state changes.
  Speaking envelope 0.1 to a legacy peer is explicit and
  protected envelopes refuse to downgrade.

## Reproducible builds, SBOM, signing, benchmark gate (v1.9)

Release artifacts are prepared locally, provably reproducible,
and inventoried — publishing is a separate, explicit decision
(see [docs/RELEASING.md](docs/RELEASING.md), which ends "publish
only on Zach's word").

- **Byte-identical rebuilds** (`tools/build_release.py`, stdlib
  only): sdist + wheel built from a clean staging copy with
  `SOURCE_DATE_EPOCH` pinned, backend hooks run directly so
  nothing is downloaded. setuptools wheels are already
  reproducible under the epoch; its sdist embeds build-time
  tar/gzip mtimes, so both containers are normalized
  deterministically (contents never altered, wheel `RECORD`
  stays valid). The test suite builds twice and compares
  SHA-256. Reproducibility is scoped to the toolchain versions
  recorded in the release manifest.
- **SBOM** ([sbom.spdx.json](sbom.spdx.json), SPDX 2.3 JSON,
  generated by `tools/make_sbom.py`): package, MIT license,
  runtime dependencies **none** (stated explicitly — the core
  is standard-library only), build/dev dependencies as
  declared, and every inventoried file with SHA-256/SHA-1. No
  interpreter/toolchain/installed-package entries, so generation
  is environment-independent and byte-identical on Python
  3.9–3.13; drift-checked in tests and preflight.
- **Signed release manifest**: artifact hashes, SBOM hash,
  package + spec version, and test/conformance counts, signed
  with the existing identity machinery (Ed25519 via OpenSSL
  when available). `--sign-dry-run` proves sign/verify/tamper-
  rejection with a throwaway key; real keys live outside the
  tree, enforced fail-closed, and no private-key material may
  exist in the tree (tested).
- **Benchmark gate** (`benchmarks/run_all.py`,
  `benchmarks/baselines.json`): consolidated runner,
  machine-readable JSON, baselines recorded with machine/date
  context, advisory-by-default regression gate. Token
  efficiency re-measured for the 20-tool set: 450 est. tokens
  (.hum manifest) vs 1,962 (OpenAI schema) — ratio 0.229.
- **Preflight** (`tools/preflight.py`): automatable
  pre-publish checks, pass/fail per item, no network;
  `--full` adds the rebuild proof and signing dry-run.

## Implementer's guide, threat model, runbook, minimal core (v2.0)

The release that makes .hum implementable and operable by a
stranger — human or machine, now or after humans — and honestly
states what remains. **Wire formats unchanged**; the spec stays
frozen at 1.8, and 1.9/2.0 peers interoperate without translation.
2.0 is a major version for completeness, not breakage: frozen
spec + minimal-core profile + full checklist re-audit.

- **IMPLEMENTERS.md**: build a conforming peer from SPEC-v3.0
  alone, step by step, every claim pointed at a spec section or a
  named conformance vector; traps collected (JS BOM stripping,
  float spelling, unicode keys, varint canonicality).
- **THREAT-MODEL.md**: seven adversary classes, trust boundaries,
  mitigations mapped to mechanisms in the tree, residual risks
  ranked with severity, explicit non-goals; consistent with
  SECURITY.md and SPEC-v3.0 section 25.
- **RUNBOOK.md**: deploy, pin, rotate/revoke (drill executed),
  capability issue/attenuate/revoke, bundle/DTN operations,
  Rosetta archive/verify/recover, backup/restore, incident
  response, upgrade/migration, decommission. Commands executed
  against the tree; untested items marked honestly.
- **Minimal-core profile** (`PROFILE-CORE.md`,
  `conformance/profile-core.json`, `tools/check_profile.py`):
  hum-core/1 — read/write effects, `.san`/`.kun` execution,
  canonical binary mandatory, signing + identity + revocation
  required, extensions refused cleanly. 110/173 vectors.
- **Observability completion + OTLP exporter**
  (`hum_observability.py`, additive, no wire change): versioned
  `hum-audit/1` event schema over the existing ledger,
  tracing-context propagation adapter (envelope field + bundle
  sidecar), `hum-health/1` probe shape (authenticated-by-design,
  no unauthenticated endpoint), log-injection-safe encoding, and
  (v2.5) deterministic OTLP/JSON mapping with bounded-queue
  file/HTTP exporters — drop-counted, never blocking tool calls,
  network only to an explicit SSRF-guarded owner endpoint. See
  [SPEC-v2.5-observability-session.md](SPEC-v2.5-observability-session.md).
- **Transcript-bound session keys** (session-v2, v2.5):
  negotiated peers mix the algorithm-negotiation transcript into
  session key derivation; stripped/swapped transcripts refuse
  establishment (`downgrade_stripped` / `transcript_mismatch`),
  unnegotiated sessions stay v1 and explicitly labelled.
- **CHECKLIST-AUDIT-v2.0.md**: §1-14 re-audited with evidence per
  item — 9 pass, 5 partial, 0 fail — and the residual gaps ranked
  as the post-2.0 queue. No pass claimed without evidence.
  (Superseded by CHECKLIST-AUDIT-v2.7.md: 12 pass, 2 partial,
  0 fail.)
- **Multi-language conformance runner**
  (`tools/conformance_runner.py`, v2.4; C++/PHP/HTML accounting
  v2.6; Ruby/Solidity accounting v3.5; Move/Vyper/Cairo
  accounting v3.6; CosmWasm accounting v3.7): one command runs the
  conformance vectors against the Python reference (173/173) and
  the Go/TypeScript/Rust/C++/C binary SDKs (61/61 binary vectors
  each, byte-equality), reporting per-language pass/fail and
  skipped-with-reason for every vector class an implementation
  cannot execute (356 passed / 0 failed / 2066
  skipped-with-reason at 3.7.0 on the build host, where
  go/rust toolchains were absent:
  ruby/php/solidity/move/vyper/cairo/cosmwasm/html
  unavailable-with-reason).
- **Language-expansion tier** (v3.5): Ruby typed skeleton
  client + canonical binary codec (`sdk/ruby/hum_binary.rb`),
  then Solidity/EVM contract interface + abstract spine-adapter
  contract (owner-approved write gate, fail-closed capability
  hook, audit events, ABI JSON, no value-transfer surface).
  Both **golden/structure tested only** — no Ruby interpreter
  or solc on the build host, no execution/compile/deployment
  claim; the runner lists `ruby`/`solidity`
  unavailable-with-reason. Tier table:
  [docs/LANGUAGES.md](docs/LANGUAGES.md); profile:
  [SPEC-v3.5-languages.md](SPEC-v3.5-languages.md).
- **Language-expansion batch 2** (v3.6): Move (Aptos-style
  module + spine resource; no Sui claim), Vyper (contract,
  internal hooks fail closed), and Cairo (Starknet interface +
  contract module) spine adapters — owner-approved write gate,
  fail-closed capability hook, audit events, no
  value-transfer surface. All three **golden/structure tested
  only** — no Move/Vyper/Cairo toolchain on the build host, no
  compile/deployment claim; the runner lists
  `move`/`vyper`/`cairo` unavailable-with-reason. Tier table:
  [docs/LANGUAGES.md](docs/LANGUAGES.md); profile:
  [SPEC-v3.6-languages.md](SPEC-v3.6-languages.md).
- **Poly-verbiage expansion** (v2.6): C++ header-only C++17
  skeleton client (compile-verified, runtime smoke) plus a
  canonical binary codec (`sdk/cpp/hum_binary.hpp`, full
  signed-128-bit range, 61/61 binary vectors byte-for-byte);
  PHP 8 skeleton client (**golden-output tested only** — no PHP
  interpreter on the build host, no execution claim); HTML
  manifest-rendering surface (declarative `<hum-machine>` /
  `<hum-tool>` / `<hum-param>` custom elements + static docs
  page, escaping-safe against hostile manifests, no runtime).
  See [SPEC-v2.6-poly-verbiage.md](SPEC-v2.6-poly-verbiage.md)
  and [docs/HTML.md](docs/HTML.md).
- **INFRAS design layer** (v2.7): auditable
  infrastructure-currency design plus workspace testnet
  prototype (`hum_infras.py`) — hash-chained public-funds audit
  ledger (appropriation -> agency -> program -> disbursement),
  Merkle proofs with a standalone verifier, recipient privacy
  by salted commitment + nullifier while agencies stay fully
  auditable, signed metering hooks, DTN segment merge with
  conflict detection, and partition-tolerant finality levels.
  **Design + testnet only: no token launch, no sale, no
  mainnet, no value.** The Logos relationship is a marked
  proposal for the owner, not a replacement. See
  [SPEC-v2.7-infras.md](SPEC-v2.7-infras.md) and
  [docs/INFRAS.md](docs/INFRAS.md).

## Harness² inside .hum (Unreleased, post-2.0)

Harness² (Google Cloud AI Research + Northwestern, arXiv:2610.14224,
October 2026) optimizes the files around a frozen model. .hum
(manifested 2026-12-12, independently) is the language/protocol
machines use to talk to each other safely. They compose: the
optimizer runs inside the approval spine.

- **`hum_harness2.py`**: import a Harness²-style harness directory
  (system prompt, guardrails, memory, tool guidance, subagents,
  skills, scripts, plugins) as .hum tool definitions — reads are
  `.kun`, writes are `.san` with the approval layer.
- **Governed improvement loop**: propose / probe / compose with a
  deterministic, model-free editor; applying edits requires owner
  approval, partial approval rolls back, sentinel-quarantined edits
  surface as refusals, and every outcome is recorded as a lesson in
  the White Encyclopedia. No approver, zero bytes changed.
- **CLI**: `hum harness2 import DIR`, `hum harness2 improve DIR
  --task "..." [--approve]`.
- **Proof**: `examples/harness2_in_hum.py`; positioning and the
  honest record in [docs/HARNESS2.md](docs/HARNESS2.md).

## Support and consulting

.hum is open source (MIT) and built by one man and his COMrads.
If it saves your machines tokens, time, or a rogue-agent incident:

- **Sponsor:** GitHub Sponsors link coming soon
  (`.github/FUNDING.yml` is ready to fill in).
- **Consulting / integration:** [oginterwebs.com](https://oginterwebs.com)
  — harness design, agent approval spines, .hum adoption for your
  fleet. Sliding scale: very little for regular folks and
  value-aligned nonprofits, more for consultation that makes
  individuals wealthier.
- **Hire:** see [oginterwebs.com](https://oginterwebs.com).
