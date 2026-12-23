# Recursive self-improvement (v3.3)

`hum_evolve.py` is the harness improving the harness, safely:
manifests, policies, prompts-as-data, and tool registrations are
versioned data, and every change runs one cycle — propose, probe
in a sandbox against a scored suite, owner approval, atomic
apply — with rollback to any prior version. Proposals are data,
never code, and owner approval is never bypassed by evolution.
Normative details: [SPEC-v3.3-evolve.md](../SPEC-v3.3-evolve.md).

## The cycle

- **Propose** — a signed, capability-attenuated proposal record.
  The proposer's token covers `evolve.propose` only (write effect,
  `.san` register, expiry and use budget covering the proposal);
  bound to a `hum_harness.Harness`, proposing delegates a child
  task instead, so budget is deducted from the parent task and
  expiry narrows — widening refuses. Proposing changes no state
  and requests no approval yet.
- **Probe** — the proposal is applied to a sandboxed deep copy
  and scored against a declarative suite (contains / equals /
  manifest-tool / JSON-value checks, integer milliunit scores).
  The live state hash is verified unchanged. A failed probe
  rejects the proposal before approval is requested; only a
  stored passing report lets apply ask.
- **Approve + apply** — apply is a `.san` write: the owner
  approver sees the probe evidence (scores, hashes, proposer,
  rationale) and either refusal or a missing/raising approver
  leaves the live bytes byte-identical. Apply is atomic and
  appends a hash-chained version record.
- **Rollback** — to any prior version, owner-approved, appending
  a new version whose component bytes are byte-identical to the
  target's. History is append-only and tamper-evident
  (`history_tampered`).
- **Self-description** — `self_description()` generates the .hum
  manifest describing .hum itself (tools, registers, capabilities,
  modules, error registry, schemas) from the registries,
  drift-tested; `self_handshake(machine)` enumerates a machine's
  own surface; `install_evolve_tools` registers the callable
  evolve tools on a `Hum`/`Machine` (write tools double-gated by
  both approvers).

## Example

```python
import hum_capability
from hum_evolve import Evolver, make_probe_suite, self_handshake
from hum_identity import MachineIdentity

owner = MachineIdentity.generate("owner")
audience = MachineIdentity.generate("audience-machine")
proposer = MachineIdentity.generate("proposer-a")

evolver = Evolver(
    {"main-manifest": {
         "kind": "manifest",
         "content": ".kun fetch_signal(channel: string) "
                    "-> array { fetch signal }\n"},
     "prompt": {"kind": "prompt", "content": "be careful"}},
    approver=lambda action, detail: True)

# The proposer's attenuated token: evolve.propose only.
token = hum_capability.issue(
    owner, proposer, audience, scope=["evolve.propose"],
    effects=["write"], registers=[".san"],
    expires_logical=100, max_depth=1, max_uses=10)
proposal = evolver.propose(
    proposer, component="prompt", kind="prompt",
    content="be careful and cite sources",
    expires_logical=50, budget=4, capability_chain=[token],
    created_logical=1, rationale="cite sources")

# Probe in the sandbox before approval is requested.
suite = make_probe_suite("quality", [
    {"name": "cites", "kind": "contains", "component": "prompt",
     "weight": 2, "needle": "cite sources"},
    {"name": "careful", "kind": "contains", "component": "prompt",
     "weight": 1, "needle": "careful"},
    {"name": "tool", "kind": "manifest_tool",
     "component": "main-manifest", "weight": 1,
     "tool": "fetch_signal", "register": ".kun",
     "effect": "read"},
], threshold_milli=1000)
report = evolver.probe(proposal["proposal_id"], suite, 2)
assert report["baseline_score_milli"] == 500
assert report["candidate_score_milli"] == 1000
assert report["passed"]

# Owner approval gates the .san write; apply is atomic.
record = evolver.apply(proposal["proposal_id"],
                       report["probe_hash"], 3)
assert record["version"] == 1

# Rollback restores byte-identical prior state, history grows.
evolver.rollback(0, 4)
assert evolver.component("prompt")["content"] == "be careful"
assert evolver.version == 2
assert evolver.verify_history()

# A machine handshakes with itself and enumerates its surface.
handshake = self_handshake(evolver=evolver)
assert handshake["compatible"]
print(handshake["evolve_tools_described"])
```

## Rules that do not bend

- Proposals are data, never code. Nothing executes, imports, or
  evaluates proposal content; a policy that says approval is off
  is inert text.
- No approver, no write. Apply and rollback require owner
  approval, fail-closed; probe success and capability tokens are
  evidence for the owner, never substitutes.
- Probing precedes approval, and a failed or fabricated probe
  cannot be approved over.
- Proposers cannot widen their own capability: attenuation is
  re-verified link by link, and the reserved `evolve.*` surface
  cannot be redefined by a component.
- History is hash-chained and append-only; rollback restores
  byte-identical state without truncating anything.
- Logical ticks only; everything audited by hash. Budgets are
  abstract accounting units; nothing here is a token, a sale, a
  mainnet, or a value promise, and INFRAS remains design plus
  testnet prototype only.
