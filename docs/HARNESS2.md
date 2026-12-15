# .hum and Harness²: optimizer vs language

Two systems, one insight, different layers. They compose; they do
not compete.

## The record, plainly

- **Harness²** — Google Cloud AI Research + Northwestern University,
  *Recursive Agent Harnessing for an Open World*, arXiv:2610.14224,
  paper and code released **October 2026**. An optimizer: with model
  weights frozen, an editor recursively improves the eight editable
  files around a model (system prompt, guardrails, memory, tool
  guidance, subagents, skills, scripts, plugins) via
  propose / probe / compose.
- **.hum** — manifested **2026-12-12** by Zachary Scott Nelson
  (O.G. Interwebs) with his COMrads, independently, before he had
  heard of Harness². A language/protocol: manifests are data, only
  registered tools run, writes require owner approval, every call is
  audited, fail closed — plus identity, end-to-end sealing, forward
  secret sessions, federation, and compiled clients in four
  languages.

.hum does not predate Harness² and does not claim to. The overlap is
convergent: the harness around the model matters as much as the
model, and it should improve recursively. Same pressure, same shape,
found independently.

## The difference that matters

Harness² lets an agent rewrite its own instructions. Its research
release runs executors with unrestricted network access and, for
Codex, the sandbox disabled — appropriate for a benchmark, not for a
machine you own.

.hum is the opposite instinct. A harness improver is exactly the
kind of actor that must not be able to talk past its owner:

| | Harness² (research release) | .hum |
|---|---|---|
| What it is | harness optimizer | language + protocol + approval spine |
| Who approves an edit | the editor model | the owner, per write, fail closed |
| Audit | run logs | hash-chained ledger + White Encyclopedia |
| Identity / encryption | none | Ed25519 identity, E2E sealing, forward secrecy |
| Tool description cost | files handed to the model | manifest, measured ~4.36× smaller than OpenAI schema for 20 tools (`benchmarks/token_efficiency.py`) |
| Federation | single harness | peer discovery, gossip, routed sealed calls |

Superiority claims here are only the measured ones: token cost,
fail-closed approval vs sandbox-disabled execution, end-to-end
crypto, federation. Harness²'s benchmark gains on harness
optimization are theirs and real; .hum does not claim them.

## Composition: Harness² inside .hum

`hum_harness2.py` imports a Harness²-style directory as .hum tool
definitions — each component becomes a `.kun read_<component>` and a
`.san write_<component>` — and runs the propose / probe / compose
loop inside the approval spine:

```sh
hum harness2 import path/to/harness
hum harness2 improve path/to/harness --task "..."            # refused, zero bytes changed
hum harness2 improve path/to/harness --task "..." --approve  # owner-approved edits apply
```

Every edit is a `.san` write: no approver, no write. Partial
approval rolls back. Sentinel-quarantined edits surface as refusals,
never as applied. Every outcome, applied or refused, is recorded as
a lesson in the White Encyclopedia. The bundled editor is
deterministic and makes no model calls, like the Harness² demo; a
model-backed editor can be plugged in, and its proposals still
cannot touch disk except through the gate.

Runnable proof: `examples/harness2_in_hum.py`.

They built a system that lets agents rewrite their own instructions.
.hum is the language machines use to talk to each other safely
while they do it.
