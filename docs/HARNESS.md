# The harness orchestration layer (v3.2)

`hum_harness.py` is the rogue-agent harness: many agents, one
spine. It coordinates registered agents and registered tools
only, takes no autonomous external action, and puts every local
write behind owner approval. Normative details:
[SPEC-v3.2-harness.md](../SPEC-v3.2-harness.md).

## The pieces

- **Agent registry** — identity-bound agent records. A name pins
  to an identity fingerprint; registration is signed proof of
  possession; a different identity under a known name refuses.
- **Task delegation** — a delegated task carries a capability
  token narrowed by `hum_capability.delegate` (scope, effects,
  registers, expiry, uses, depth only shrink), a budget deducted
  from the parent's remaining budget, and an expiry no later
  than the parent's. Widening refuses with precise codes.
- **Task graph** — dependencies, deterministic scheduling
  (Kahn, lexicographic tie-break), cycle refusal at admission,
  budget/expiry enforcement, and failure propagation: dependents
  of a failed task are blocked and never execute, independent
  tasks still run.
- **Result attestation** — signed result envelopes verified
  against the registered fingerprint pin. Unsigned results are
  labelled and never verify.
- **Signal board** — pheromone-style stigmergy: signed signals
  with integer milliunit strength decaying linearly over logical
  ticks (no wall clock, no floats). Merge is set union with
  signature verification, and boards cross partitions inside DTN
  bundles (`export_bundle` / `import_bundle`).
- **Quorum voting** — m-of-n signed votes over a fixed roster,
  with equivocation detection: a voter signing two choices is
  excluded from the tally and both votes are kept as evidence.
  Attributable agreement, not Byzantine consensus.

## Example

```python
import hum_capability
from hum import Hum
from hum_harness import Harness
from hum_identity import MachineIdentity

owner = MachineIdentity.generate("owner")
audience = MachineIdentity.generate("audience-machine")
agent_a = MachineIdentity.generate("agent-a")
agent_b = MachineIdentity.generate("agent-b")

# The owner's tool spine: only registered tools ever run.
machine = Hum(approver=lambda tool, args: True)

def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal."""
    return [channel] * limit

machine.register(fetch_signal)

# The orchestration layer shares the owner-approval rule.
harness = Harness(approver=lambda action, detail: True)
harness.register_agent(agent_a, tools=["fetch_signal"])
harness.register_agent(agent_b, tools=["fetch_signal"])

root_token = hum_capability.issue(
    owner, agent_a, audience, scope=["fetch_signal"],
    effects=["read"], expires_logical=100, max_depth=2,
    max_uses=10)
root = harness.create_task(
    title="survey", tool="fetch_signal", assignee="agent-a",
    budget=10, expires_logical=100,
    capability_chain=[root_token],
    args={"channel": "ante", "limit": 2})

# Delegation can only narrow: smaller budget, earlier expiry,
# attenuated capability token carried by the child task.
child = harness.delegate_task(
    root["task_id"], "agent-a", assignee="agent-b",
    title="survey-east", tool="fetch_signal", budget=4,
    expires_logical=50, args={"channel": "east", "limit": 1},
    dependencies=[root["task_id"]])

results = harness.execute(
    lambda task: machine.call(task["tool"], task["args"]),
    logical_now=10)
for task in (root, child):
    result = results[task["task_id"]]
    assert harness.verify_result(result, expected_task=task)
    print(task["title"], result["status"], result["output"])

# Stigmergy: a decaying mark other agents can merge and read.
harness.post_signal("agent-a", "ante/trail", "food", 1000,
                    created_logical=10, expires_logical=100,
                    decay_per_tick_milli=50)
print(harness.board.snapshot(20)[0]
      ["effective_strength_milli"])  # 500

# Quorum: 2-of-2 here; equivocation would be detected and
# the equivocating voter excluded from the tally.
quorum = harness.open_quorum("deploy?", ["agent-a", "agent-b"], 2)
quorum.cast(agent_a, "go", logical_tick=11)
quorum.cast(agent_b, "go", logical_tick=12)
print(quorum.require_decision())  # "go"
```

## Rules that do not bend

- No approver, no write. Registering agents, adding/delegating
  tasks, posting/merging signals, casting votes, and executing
  write tasks all require owner approval, fail-closed.
- Capability attenuation is checked at delegation time and again
  on chain verification. A capability never replaces approval.
- Logical ticks only. Expiry, decay, and deadlines never read
  the wall clock.
- Everything is audited (`harness.audit_log`), payloads by hash.
- Budgets are abstract accounting units for the owner's swarm.
  Nothing here is a token, a sale, a mainnet, or a value promise;
  INFRAS remains design plus testnet prototype only.
