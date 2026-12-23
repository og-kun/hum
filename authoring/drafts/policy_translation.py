"""Policy translation proof (draft): compiled doc -> adapter structs.

The Solidity adapter registers owner-translated structs; policyHash
commits to the structs, but nothing proved the structs faithfully
translate the compiled .hum document. This module is that proof:
translate() deterministically derives the struct form from the
compiled doc, policy_hash() commits to it, and verify() recomputes
from the doc and requires EXACT equality with a presented struct +
hash. A weakened guard, dropped cap, or swapped approval in
translation is detected, not trusted. Unknown cap kinds / guard
ops / effects are refused at translation — never silently dropped.
© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, json

CAP_KINDS = ("max", "allowlist", "calls")
GUARD_OPS = ("==", "!=", "<", "<=", ">", ">=", "in", "truthy")
EFFECTS = ("read", "write", "channel")

class Refuse(ValueError): pass

def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()

def translate(doc, tool_name):
    tool = next((t for t in doc.get("tools", [])
                 if t["name"] == tool_name), None)
    if tool is None: raise Refuse(f"unknown_tool {tool_name}")
    if "policy" not in doc: raise Refuse("policy block missing")
    if tool["effect"] not in EFFECTS: raise Refuse("bad effect")
    pol = doc["policy"].get(tool_name, {})
    guards = []
    for g in pol.get("guards", []):
        if g.get("op") not in GUARD_OPS: raise Refuse(f"bad guard op {g}")
        guards.append({k: g[k] for k in sorted(g)})
    caps = []
    for c in pol.get("caps", []):
        if c.get("kind") not in CAP_KINDS:
            raise Refuse(f"unknown cap kind {c.get('kind')!r} — refuse, "
                         "never drop")
        if c["kind"] == "calls" and c.get("per") not in ("hour", "day"):
            raise Refuse("bad calls period")
        caps.append({k: c[k] for k in sorted(c)})
    errors = pol.get("errors")
    if errors is not None:
        errors = {"codes": list(errors.get("codes", [])),
                  **({"on_err": errors["on_err"]}
                     if "on_err" in errors else {})}
    return {
        "tool_id": hashlib.sha256(tool_name.encode()).hexdigest(),
        "tool": tool_name,
        "register": tool["register"],
        "effect": tool["effect"],
        "params": [{"name": p["name"], "type": p["type"],
                    "required": bool(p["required"])}
                   for p in tool["params"]],
        "approval": pol.get("approval"),
        "guards": guards,
        "caps": caps,
        "errors": errors,
    }

def policy_hash(struct):
    return hashlib.sha256(b".hum/policy-translation/v1\x00"
                          + _canon(struct)).hexdigest()

def verify(doc, tool_name, struct, claimed_hash):
    """True only if struct is the exact translation of doc's policy
    for tool_name and claimed_hash commits to it."""
    try:
        expected = translate(doc, tool_name)
    except Refuse:
        return False
    return struct == expected and claimed_hash == policy_hash(expected)
