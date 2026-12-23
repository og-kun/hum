"""Policy translation proof (draft): compiled doc -> adapter structs.

The Solidity adapter registers owner-translated structs; policyHash
commits to the structs, but nothing proved the structs faithfully
translate the compiled .hum document. This module is that proof:
translate() deterministically derives the struct form from the
compiled doc, policy_hash() commits to it, and verify() recomputes
from the doc and requires EXACT equality with a presented struct +
hash. A weakened guard, dropped cap, or swapped approval in
translation is detected, not trusted. Unknown cap kinds / guard
ops / effects / approval modes are refused at translation — never
silently dropped.

Defaults are COMPLETE: every field of every struct is present with an
explicit value or explicit null. Params carry has_default + default
(an explicit null default is distinguishable from no default);
guards carry source/value/state/other_param/values keys always;
caps carry param/max/per/values always; errors is always
{declared, codes, on_err}; approval is the mode or null plus
approval_required derived from register/effect. Exact rationals
travel as {"$rational": [num, den]}. Floats in policy literals are
refused — a float cannot state a guard bound exactly, and NaN/inf
must never reach an adapter as a bound that compares false to
everything. translate_solidity() emits the HumGate registerTool
argument shape (effect/approvalMode codes, param/guard/cap structs
with complete Value defaults) from the same translation, so the
on-chain structs and this proof cannot drift apart silently.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, json, math
from fractions import Fraction

CAP_KINDS = ("max", "allowlist", "calls")
GUARD_OPS = ("==", "!=", "<", "<=", ">", ">=", "in", "truthy")
EFFECTS = ("read", "write", "channel")
APPROVAL_MODES = ("exact-args single-use", "exact-args", "each-time")
# Solidity codes (HumGate.sol): keep in lockstep, tested both sides.
EFFECT_CODE = {"read": 0, "write": 1, "channel": 2}
APPROVAL_CODE = {None: 0, "each-time": 1, "exact-args": 2,
                 "exact-args single-use": 3}
TYPE_KIND = {"integer": 1, "boolean": 2, "string": 3, "array": 4,
             "object": 5, "any": 6, "decimal": 7, "number": 8,
             "logos": 8}  # number/logos -> K_RATIONAL exact
OP_CODE = {"truthy": 0, "==": 1, "!=": 2, "<=": 3, ">=": 4,
           "<": 5, ">": 6, "in": 7}
CAP_CODE = {"max": 0, "allowlist": 1, "calls": 2}

class Refuse(ValueError): pass

def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()

def _value(v, what):
    """Policy literal -> canonical exact form. Floats refuse."""
    if isinstance(v, Fraction):
        return {"$rational": [v.numerator, v.denominator]}
    if isinstance(v, float):
        raise Refuse(f"{what}: float literal refused (exact rational "
                     "or integer required; NaN/inf never a bound)")
    if isinstance(v, dict) and set(v) == {"$rational"}:
        pair = v["$rational"]
        if not (isinstance(pair, list) and len(pair) == 2
                and all(isinstance(x, int) and not isinstance(x, bool)
                        for x in pair) and pair[1] != 0):
            raise Refuse(f"{what}: malformed $rational")
        f = Fraction(pair[0], pair[1])
        return {"$rational": [f.numerator, f.denominator]}
    if isinstance(v, (str, bool, int)) or v is None:
        return v
    if isinstance(v, list):
        return [_value(x, what) for x in v]
    raise Refuse(f"{what}: unsupported literal {type(v).__name__}")

def translate(doc, tool_name):
    tool = next((t for t in doc.get("tools", [])
                 if t["name"] == tool_name), None)
    if tool is None: raise Refuse(f"unknown_tool {tool_name}")
    if "policy" not in doc: raise Refuse("policy block missing")
    if tool["effect"] not in EFFECTS: raise Refuse("bad effect")
    pol = doc["policy"].get(tool_name, {})
    approval = pol.get("approval")
    if approval is not None and approval not in APPROVAL_MODES:
        raise Refuse(f"unknown approval mode {approval!r}")
    approval_required = (tool["effect"] == "write"
                         or tool.get("register") == ".san")
    if approval_required and not approval:
        raise Refuse("write tool with no approval binding in policy "
                     "— refuse to translate an unapproved write")
    if not approval_required and approval:
        raise Refuse("approval binding on non-write tool")
    logos = list(pol.get("logos_params", []))
    params = []
    for p in tool["params"]:
        has_default = p.get("has_default", p.get("default") is not None)
        params.append({
            "name": p["name"],
            "type": "logos" if p["name"] in logos else p["type"],
            "required": bool(p["required"]),
            "has_default": bool(has_default),
            "default": _value(p.get("default"), "param default")
                       if has_default else None,
        })
    guards = []
    for g in pol.get("guards", []):
        if g.get("op") not in GUARD_OPS: raise Refuse(f"bad guard op {g}")
        guards.append({
            "param": g["param"],
            "source": g.get("source", "args"),
            "op": g["op"],
            "value": _value(g["value"], "guard value")
                     if "value" in g else None,
            "state": g.get("state"),
            "other_param": g.get("other_param"),
            "values": [_value(v, "guard values")
                       for v in g["values"]] if "values" in g else None,
        })
    caps = []
    for c in pol.get("caps", []):
        if c.get("kind") not in CAP_KINDS:
            raise Refuse(f"unknown cap kind {c.get('kind')!r} — refuse, "
                         "never drop")
        if c["kind"] == "calls" and c.get("per") not in ("hour", "day"):
            raise Refuse("bad calls period")
        if c["kind"] == "calls" and (isinstance(c.get("max"), bool)
                or not isinstance(c.get("max"), int) or c["max"] < 0):
            raise Refuse("bad calls max")
        caps.append({
            "kind": c["kind"],
            "param": c.get("param"),
            "max": _value(c["max"], "cap max") if "max" in c else None,
            "per": c.get("per"),
            "values": [_value(v, "cap values")
                       for v in c["values"]] if "values" in c else None,
        })
    errors = pol.get("errors")
    if errors is None:
        errors = {"declared": False, "codes": [], "on_err": None}
    else:
        errors = {"declared": True,
                  "codes": list(errors.get("codes", [])),
                  "on_err": errors.get("on_err")}
    return {
        "tool_id": hashlib.sha256(tool_name.encode()).hexdigest(),
        "tool": tool_name,
        "register": tool["register"],
        "effect": tool["effect"],
        "returns": tool.get("returns"),
        "language": tool.get("language"),
        "layers": list(tool.get("layers", [])),
        "owner": doc.get("owner"),
        "agent_name": doc.get("agent", {}).get("name"),
        "agent_base": doc.get("agent", {}).get("base"),
        # Numerical semantics are execution fields: changing how a
        # number means (exact rational vs float) changes decisions,
        # so it is inside the translation hash.
        "numerical_semantics": {
            "logos": "exact_rational",
            "number": "exact_rational_or_finite_float",
            "integer": "exact_integer",
            "decimal": "exact_coeff_scale",
            "guard_literals": "exact_rational",
            "cap_literals": "exact_rational",
            "non_finite": "refuse",
        },
        "params": params,
        "logos_params": logos,
        "approval": approval,
        "approval_required": approval_required,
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

# --- keccak-256 (Ethereum), pure Python, for Solidity struct hashes.
# hashlib.sha3_256 is NIST SHA-3, NOT keccak; using it would silently
# produce hashes the contract never matches. Test vector:
# keccak256(b"") = c5d24601...d85a470.
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
       0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
       0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
       0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
       0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
       0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
       0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
      [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_MASK = (1 << 64) - 1

def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x

def keccak256(data=b""):
    rate, st = 136, [0] * 25
    pad = bytearray(data); pad.append(0x01)
    while len(pad) % rate != rate - 1: pad.append(0)
    pad.append(0x80)
    for off in range(0, len(pad), rate):
        blk = pad[off:off + rate]
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(blk[i * 8:i * 8 + 8], "little")
        for rc in _RC:
            c = [st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]
                 for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    st[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(st[x + 5 * y],
                                                            _R[x][y])
            for x in range(5):
                for y in range(5):
                    st[x + 5 * y] = (b[x + 5 * y]
                                     ^ ((~b[(x + 1) % 5 + 5 * y])
                                        & b[(x + 2) % 5 + 5 * y])) & _MASK
            st[0] ^= rc
    return b"".join(st[i].to_bytes(8, "little") for i in range(4))[:32]

def _sol_value(v):
    """Canonical literal -> HumGate Value struct dict, complete fields.
    kind: 0 missing 1 number 2 bool 3 string 4 array 5 object 6 any
    7 decimal 8 rational. den is 1 except rational; unused fields 0."""
    base = {"kind": 0, "num": 0, "boolean": False,
            "hash": "0x" + "00" * 32, "length": 0, "scale": 0, "den": 1}
    if v is None:
        return base
    if isinstance(v, bool):
        return {**base, "kind": 2, "boolean": v}
    if isinstance(v, int):
        return {**base, "kind": 1, "num": v}
    if isinstance(v, dict) and set(v) == {"$rational"}:
        num, den = v["$rational"]
        return {**base, "kind": 8, "num": num, "den": den}
    if isinstance(v, str):
        return {**base, "kind": 3,
                "hash": "0x" + keccak256(v.encode()).hex(),
                "length": len(v.encode())}
    raise Refuse(f"cannot emit Solidity value for {v!r}")

def translate_solidity(doc, tool_name, state_index=None):
    """HumGate registerTool arguments derived from translate().
    state_index maps state.* names to storedState indices (the
    deployer owns state layout); a state guard without an index
    refuses rather than guessing an index."""
    st = translate(doc, tool_name)
    state_index = state_index or {}
    idx = {p["name"]: i for i, p in enumerate(st["params"])}
    params = [{
        "nameHash": "0x" + keccak256(p["name"].encode()).hex(),
        "typeKind": TYPE_KIND[p["type"]],
        "required": p["required"],
        "hasDefault": p["has_default"],
        "defaultValue": _sol_value(p["default"]) if p["has_default"]
                        else _sol_value(None),
    } for p in st["params"]]
    guards = []
    for g in st["guards"]:
        if g["source"] == "state":
            if g["param"] not in state_index:
                raise Refuse(f"state guard {g['param']} needs state_index")
            param_idx, source_state = state_index[g["param"]], True
        else:
            param_idx, source_state = idx[g["param"]], False
        if g["state"] is not None:
            if g["state"] not in state_index:
                raise Refuse(f"state rhs {g['state']} needs state_index")
            rhs_kind, rhs_idx, literal = 1, state_index[g["state"]], _sol_value(None)
        elif g["other_param"] is not None:
            rhs_kind, rhs_idx, literal = 2, idx[g["other_param"]], _sol_value(None)
        elif g["op"] in ("truthy", "in"):
            rhs_kind, rhs_idx, literal = 0, 0, _sol_value(None)
        else:
            rhs_kind, rhs_idx, literal = 0, 0, _sol_value(g["value"])
        guards.append({
            "paramIdx": param_idx, "sourceState": source_state,
            "op": OP_CODE[g["op"]], "rhsKind": rhs_kind,
            "rhsIdx": rhs_idx, "literal": literal,
            "values": [_sol_value(v) for v in (g["values"] or [])],
        })
    caps = []
    for c in st["caps"]:
        if c["kind"] == "calls":
            caps.append({"kind": 2, "paramIdx": 0, "max": c["max"],
                         "values": [], "scale": 0, "den": 1,
                         "windowSeconds": 3600 if c["per"] == "hour"
                                          else 86400})
        elif c["kind"] == "max":
            mv = c["max"]
            if isinstance(mv, dict):  # rational cap: num/den exact
                caps.append({"kind": 0, "paramIdx": idx[c["param"]],
                             "max": mv["$rational"][0], "values": [],
                             "scale": 0, "den": mv["$rational"][1],
                             "windowSeconds": 0})
            else:
                caps.append({"kind": 0, "paramIdx": idx[c["param"]],
                             "max": mv, "values": [], "scale": 0,
                             "den": 1, "windowSeconds": 0})
        else:
            caps.append({"kind": 1, "paramIdx": idx[c["param"]],
                         "max": 0,
                         "values": [_sol_value(v) for v in c["values"]],
                         "scale": 0, "den": 1, "windowSeconds": 0})
    return {
        "toolId": "0x" + keccak256(tool_name.encode()).hex(),
        "effect": EFFECT_CODE[st["effect"]],
        "approvalMode": APPROVAL_CODE[st["approval"]],
        "params": params, "guards": guards, "caps": caps,
        "hasErrors": st["errors"]["declared"],
        "anyError": st["errors"]["declared"] and not st["errors"]["codes"],
        "errorCodes": ["0x" + keccak256(c.encode()).hex()
                       for c in st["errors"]["codes"]],
        "onErr": ("0x" + keccak256(st["errors"]["on_err"].encode()).hex()
                  if st["errors"]["on_err"] else "0x" + "00" * 32),
        "translationHash": policy_hash(st),
    }
