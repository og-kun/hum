"""An agent tool loop over .hum: manifest in, structured errors out.

Run from the repository root:  python3 examples/agent_tool_loop.py

No LLM and no network: a tiny deterministic stand-in "model" emits tool
calls the way a real model would -- including a typo and a write it is
not allowed to make -- and the loop shows what .hum gives back:

  * the manifest is the contract the model plans against (data, not
    code; only registered callables ever run);
  * call_many batches calls and preserves partial success;
  * failures come back as {error, code, hint}, so the next turn can
    repair the call instead of guessing;
  * a denied write is terminal for that call -- the hint says do not
    retry without approval, and the loop obeys.

Swap `model_next_calls` for a real model (feed it render_manifest(...)
or to_openai_tools(...) / to_anthropic_tools(...) / to_mcp_tools(...))
and the rest of the loop is unchanged.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hum import Hum, render_manifest, token_report

# A miniature catalogue. The read tools are free; create_order is a
# write (leading verb), so the harness puts it behind approval.
CATALOG = {"relay": 12, "sensor": 4, "antenna": 2}
ORDERS = []


def search_catalog(query: str, limit: int = 5):
    """Search the catalogue for items matching a query."""
    return [name for name in sorted(CATALOG)
            if query.lower() in name][:limit]


def get_stock(item: str):
    """Get the stock level of one item."""
    if item not in CATALOG:
        raise ValueError(f"unknown item: {item}")
    return {"item": item, "stock": CATALOG[item]}


def create_order(item: str, quantity: int):
    """Create an order for an item."""
    ORDERS.append({"item": item, "quantity": quantity})
    return {"ordered": item, "quantity": quantity}


def model_next_calls(step, observations):
    """Deterministic stand-in for a model. Returns (calls, final).

    A real model would read the manifest plus `observations` and emit
    the next calls; this one is scripted so the example is repeatable,
    but it still *reacts* to structured errors the way a model should.
    """
    if step == 0:
        # First attempt contains a typo'd tool name on purpose.
        return ([{"tool": "search_catalg", "args": {"query": "re"}},
                 {"tool": "get_stock", "args": {"item": "relay"}}],
                None)
    if step == 1:
        # Repair from the hint: the unknown_tool error named the real
        # tool. quantity is sent as a string; coercion handles it.
        return ([{"tool": "search_catalog",
                  "args": {"query": "re", "limit": "3"}},
                 {"tool": "create_order",
                  "args": {"item": "relay", "quantity": "2"}}],
                None)
    # Step 2: the write was denied. Do not retry it -- report that it
    # needs a human, and answer from what the reads established.
    stock = next(o["result"]["stock"] for o in observations
                 if o["tool"] == "get_stock" and o["ok"])
    return ([], f"relay is in stock ({stock} on hand). Ordering 2 "
                f"needs owner approval; nothing was ordered.")


def main():
    # The approver is the owner's policy, not the model's. Here it
    # denies every write, so the loop must cope with refusal.
    hum = Hum(approver=lambda tool, args: False)
    for fn in (search_catalog, get_stock, create_order):
        hum.register(fn)

    print("== manifest the model plans against ==")
    print(render_manifest(list(hum.tools.values())), end="")
    report = token_report(list(hum.tools.values()))
    print(f"manifest ~{report['hum_manifest']['est_tokens']} tokens vs "
          f"openai-style ~{report['openai']['est_tokens']} "
          f"(ratio {report['hum_vs_openai_ratio']})")

    observations = []
    for step in range(8):  # hard step budget: loops must terminate
        calls, final = model_next_calls(step, observations)
        if final is not None:
            print(f"== final answer ==\n{final}")
            break
        print(f"== step {step}: {len(calls)} call(s) ==")
        # One batch, partial success preserved: a bad call never kills
        # the good ones beside it.
        for result in hum.call_many(calls):
            observations.append(result)
            if result["ok"]:
                print(f"  {result['tool']}: ok -> {result['result']!r}")
            else:
                print(f"  {result['tool']}: {result['code']} -- "
                      f"{result['error']}")
                if result.get("hint"):
                    print(f"    hint: {result['hint']}")
    else:
        print("step budget exhausted without a final answer")

    print(f"orders placed: {ORDERS}")
    print("== audit history ==")
    for entry in hum.history:
        print(f"  {entry['kind']}: {entry['name']}")

    # v0.5 adds Hum.metrics() (call/error/approval counters); probe for
    # it so this example runs unchanged on v0.4.
    metrics = getattr(hum, "metrics", None)
    if callable(metrics):
        m = metrics()
        keys = ("calls", "errors", "errors_by_code",
                "approval_denied", "quarantines", "tools")
        print("metrics:", {k: m[k] for k in keys if k in m})


if __name__ == "__main__":
    main()
