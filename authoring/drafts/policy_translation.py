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
with complete Value defaults, computed policyHash) from the same
translation, so the on-chain structs and this proof cannot drift
apart silently; emission refuses anything registration would
revert on. verify() compares type-tagged, so 1/True/1.0 lookalike
structs do not pass as exact.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, json, math, re
try:
    from hum_error_registry import REGISTRY as _ERR_REGISTRY
except Exception:  # package import context
    from .hum_error_registry import REGISTRY as _ERR_REGISTRY
from fractions import Fraction

CAP_KINDS = ("max", "allowlist", "calls")
GUARD_OPS = ("==", "!=", "<", "<=", ">", ">=", "in", "truthy")
EFFECTS = ("read", "write", "channel")
APPROVAL_MODES = ("exact-args single-use", "each-time", "exact-args")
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
REGISTER_CODE = {".san": 0, ".kun": 1, ".chan": 2, ".hum": 3}

class Refuse(ValueError): pass

REGISTERS = (".san", ".kun", ".chan", ".hum")
REGISTER_EFFECT = {".kun": "read", ".chan": "channel"}  # .san: any effect, approval-gated
PARAM_TYPES = ("string", "integer", "number", "boolean", "array",
               "object", "any", "logos", "decimal")
LAYERS = ("audit", "guard", "approval", "least_privilege", "channel_log")
INT256_MIN, INT256_MAX = -(1 << 255), (1 << 255) - 1
MAX_CALLS_CAP = 1_000_000
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,255}")
_PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_ERR_CODE = re.compile(r"[a-z][a-z0-9_]{0,255}")

_MAX_NODES = 100_000
_MAX_STR = 1_000_000

def _tagged(obj, _seen=None, _depth=0, _budget=None):
    """Type-tagged canonical form for hashing: 1, 1.0, True, "1",
    (1,), [1], Fraction(1,2) and {"$rational":[1,2]} all hash
    distinctly; circular/set/bytes/custom/non-finite refuse.
    Node/int/string budgets refuse shared-DAG expansion and
    huge-int conversion crashes as structured Refuse."""
    if _budget is None:
        _budget = [_MAX_NODES]
    _budget[0] -= 1 + (len(obj) // 4096 if type(obj) is str else 0)
    if _budget[0] < 0:
        raise Refuse("value too large (node budget)")
    if _depth > 100:
        raise Refuse("value nested too deep")
    if obj is None: return ["null"]
    if type(obj) is bool: return ["bool", obj]
    if type(obj) is int:
        if obj.bit_length() > 4096:
            raise Refuse("integer too large")
        return ["int", str(obj)]
    if type(obj) is Fraction:
        if obj.numerator.bit_length() > 4096 \
                or obj.denominator.bit_length() > 4096:
            raise Refuse("fraction too large")
        return ["fraction", str(obj.numerator), str(obj.denominator)]
    if type(obj) is float:
        if not math.isfinite(obj):
            raise Refuse("non-finite float refused")
        return ["float", obj.hex()]
    if type(obj) is str:
        if len(obj) > _MAX_STR:
            raise Refuse("string too large")
        try: obj.encode("utf-8", "strict")
        except UnicodeEncodeError: raise Refuse("string is not utf-8")
        return ["str", obj]
    if isinstance(obj, (list, tuple, dict)):
        if _seen is None: _seen = set()
        if id(obj) in _seen: raise Refuse("circular value refused")
        _seen.add(id(obj))
        try:
            if type(obj) is list:
                return ["list", [_tagged(v, _seen, _depth + 1, _budget)
                                  for v in obj]]
            if isinstance(obj, tuple):
                return ["tuple", [_tagged(v, _seen, _depth + 1, _budget)
                                   for v in obj]]
            items = []
            for k, v in obj.items():
                if not (k is None or isinstance(k, (str, int, bool,
                                                    float, Fraction))):
                    raise Refuse(f"unsupported dict key {type(k).__name__}")
                items.append([_tagged(k, _seen, _depth + 1, _budget),
                              _tagged(v, _seen, _depth + 1, _budget)])
            items.sort(key=lambda kv: json.dumps(kv[0], sort_keys=True))
            return ["dict", items]
        finally:
            _seen.discard(id(obj))
    raise Refuse(f"unsupported value {type(obj).__name__} "
                 "(set/bytes/custom objects are not policy data)")

def _canon(obj):
    return json.dumps(_tagged(obj), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode()

def _value(v, what, _seen=None, _depth=0, _budget=None):
    """Policy literal -> canonical exact form. Floats refuse; so do
    tuples/sets/circular structures/non-$rational dicts — a policy
    literal is JSON data plus exact rationals, nothing else."""
    if _budget is None:
        _budget = [10_000]
    _budget[0] -= 1 + (len(v) // 4096 if type(v) is str else 0)
    if _budget[0] < 0:
        raise Refuse(f"{what}: literal too large (node budget)")
    if _depth > 100:
        raise Refuse(f"{what}: nested too deep")
    if type(v) is Fraction:
        if v.denominator == 1:
            return v.numerator
        return {"$rational": [v.numerator, v.denominator]}
    if type(v) is float:
        raise Refuse(f"{what}: float literal refused (exact rational "
                     "or integer required; NaN/inf never a bound)")
    if type(v) is dict:
        if set(v) != {"$rational"}:
            raise Refuse(f"{what}: unsupported dict literal "
                         "(only {\"$rational\": [num, den]})")
        pair = v["$rational"]
        if not (type(pair) is list and len(pair) == 2
                and all(type(x) is int and not type(x) is bool
                        for x in pair) and pair[1] != 0):
            raise Refuse(f"{what}: malformed $rational")
        if pair[0].bit_length() > 4096 or pair[1].bit_length() > 4096:
            raise Refuse(f"{what}: $rational too large")
        f = Fraction(pair[0], pair[1])
        return f.numerator if f.denominator == 1 else \
            {"$rational": [f.numerator, f.denominator]}
    if type(v) is bool or v is None:
        return v
    if type(v) is int:
        if v.bit_length() > 4096:
            raise Refuse(f"{what}: integer literal too large")
        return v
    if type(v) is str:
        if len(v) > _MAX_STR:
            raise Refuse(f"{what}: string too large")
        try: v.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise Refuse(f"{what}: string is not utf-8")
        return v
    if type(v) is list:
        if _seen is None: _seen = set()
        if id(v) in _seen:
            raise Refuse(f"{what}: circular literal refused")
        _seen.add(id(v))
        try:
            return [_value(x, what, _seen, _depth + 1, _budget) for x in v]
        finally:
            _seen.discard(id(v))
    raise Refuse(f"{what}: unsupported literal {type(v).__name__}")

def _is_exact_int(v):
    return type(v) is int and not type(v) is bool

def _require(cond, msg):
    if not cond: raise Refuse(msg)

def _check_keys(obj, allowed, what):
    _require(type(obj) is dict, f"{what} must be an object")
    unknown = set(obj) - set(allowed)
    _require(not unknown,
             f"{what}: unknown field(s) {sorted(map(str, unknown))} "
             "— refuse to drop unrecognized policy semantics")

def _is_rational_form(v):
    return type(v) is dict and set(v) == {"$rational"}

def _literal_fits(v, type_name, what):
    """Canonical literal vs declared param type, strict."""
    if type_name == "any":
        return
    if v is None:
        raise Refuse(f"{what}: null does not fit type {type_name}")
    if type_name == "integer":
        _require(_is_exact_int(v), f"{what}: not an integer")
    elif type_name in ("number", "logos", "decimal"):
        _require(_is_exact_int(v) or _is_rational_form(v),
                 f"{what}: not an exact number")
        if type_name == "decimal":
            _require(_is_exact_int(v),
                     f"{what}: decimal literal must be coeff int here")
    elif type_name == "string":
        _require(type(v) is str, f"{what}: not a string")
    elif type_name == "boolean":
        _require(type(v) is bool, f"{what}: not a boolean")
    elif type_name == "array":
        _require(type(v) is list, f"{what}: not an array")
    elif type_name == "object":
        raise Refuse(f"{what}: object literals are not policy data")
    else:
        raise Refuse(f"{what}: unknown type {type_name!r}")

def _translate_one(doc, tool_name):
    _require(type(doc) is dict, "doc must be an object")
    _check_keys(doc, {"hum", "agent", "owner", "default_approval",
                      "tools", "policy"}, "doc")
    _require(type(tool_name) is str and _NAME.fullmatch(tool_name),
             f"bad tool name {tool_name!r}")
    _require(doc.get("hum") in (None, "0.1", "0.2"),
             f"unknown hum version {doc.get('hum')!r} — refuse to "
             "apply known semantics to an unknown envelope")
    _require(type(doc.get("tools")) is list and doc["tools"]
             and len(doc["tools"]) <= 1024,
             "tools must be a non-empty list (max 1024)")
    _require(type(doc.get("policy")) is dict,
             "policy block missing or not an object")
    # Duplicate tools: first-match lookup would let a read shadow a
    # write of the same name. Refuse the whole document.
    names = []
    for t in doc["tools"]:
        _require(type(t) is dict, "tool entry must be an object")
        _require(type(t.get("name")) is str
                 and _NAME.fullmatch(t["name"]),
                 f"bad tool name {t.get('name')!r}")
        names.append(t["name"])
    _require(len(set(names)) == len(names),
             "duplicate tool names — refuse (downgrade by shadowing)")
    for t in doc["tools"]:
        # Every tool is validated, not just the translated one: a
        # downgraded sibling must not ride along in a proven doc.
        _require(t.get("register") in REGISTERS
                 and t.get("effect") in EFFECTS,
                 f"tool {t['name']} bad register/effect")
        if t["register"] in REGISTER_EFFECT:
            _require(t["effect"] == REGISTER_EFFECT[t["register"]],
                     f"tool {t['name']} register/effect downgrade")
        _require(type(doc["policy"].get(t["name"])) is dict,
                 f"tool {t['name']} policy entry must be an object")
    _require(set(doc["policy"]) == set(names),
             "policy keys must match tool names exactly "
             "(missing entry drops guards/caps; extra entry is "
             "unrecognized privilege)")
    tool = next((t for t in doc["tools"] if t["name"] == tool_name),
                None)
    if tool is None: raise Refuse(f"unknown_tool {tool_name}")
    _check_keys(tool, {"name", "language", "register", "effect",
                       "params", "returns", "doc", "rhythm", "layers"},
                f"tool {tool_name}")
    register, effect = tool.get("register"), tool.get("effect")
    _require(register in REGISTERS, f"bad register {register!r}")
    _require(effect in EFFECTS, f"bad effect {effect!r}")
    if register in REGISTER_EFFECT:
        _require(effect == REGISTER_EFFECT[register],
                 f"register {register} means effect "
                 f"{REGISTER_EFFECT[register]}, not {effect} "
                 "— downgrade refused")
    _require(type(tool.get("params")) is list
             and len(tool["params"]) <= 1024,
             "params must be a list (max 1024)")
    for opt in ("returns", "language", "doc"):
        _require(tool.get(opt) is None
                 or (type(tool.get(opt)) is str
                     and len(tool[opt]) <= 65536),
                 f"tool {opt} must be a bounded string or null")
    rhythm = tool.get("rhythm", {})
    _require(type(rhythm) is dict and len(rhythm) <= 64
             and all(type(k) is str and _PARAM_NAME.fullmatch(k)
                     for k in rhythm),
             "rhythm must be a small object with identifier keys")
    # Free-form rhythm must not smuggle policy semantics past the
    # proof: keys naming privilege are refused, values are plain
    # bounded data (checked by _value below).
    _require(not (set(rhythm) & {"approval", "guard", "guards",
            "cap", "caps", "rate", "effect", "register", "policy",
            "errors", "on_err"}),
            "rhythm carries policy semantics — refuse")
    rhythm = {k: _value(v, "rhythm value") for k, v in rhythm.items()}
    agent = doc.get("agent")
    if agent is None:
        agent = {}
    _check_keys(agent, {"name", "base"}, "agent")
    _require(agent.get("name") is None
             or (type(agent.get("name")) is str
                 and _NAME.fullmatch(agent["name"])),
             "bad agent name")
    base = agent.get("base", 9)
    _require(base == "logos" or (_is_exact_int(base)
                                 and 2 <= base <= 36),
             f"bad agent base {base!r}")
    owner = doc.get("owner")
    _require(owner is None or (type(owner) is str and owner
                               and _NAME.fullmatch(owner)),
             f"bad owner {owner!r}")
    default_approval = doc.get("default_approval")
    _require(default_approval is None
             or default_approval in APPROVAL_MODES,
             f"bad default_approval {default_approval!r}")
    pol = doc["policy"][tool_name]
    _check_keys(pol, {"approval", "caps", "guards", "logos_params",
                      "errors", "effect_override", "stateless"},
                f"policy {tool_name}")
    _require(pol.get("stateless") in (None, True, False),
             "stateless must be boolean")
    approval = pol.get("approval")
    if approval is not None and approval not in APPROVAL_MODES:
        raise Refuse(f"unknown approval mode {approval!r}")
    approval_required = (effect == "write" or register == ".san")
    # Owner default_approval is a floor (humc semantics): it fills
    # a missing binding and no tool may be weaker than it.
    _strength = {None: 0, "exact-args": 2, "each-time": 3,
                 "exact-args single-use": 3}
    if approval is None and default_approval is not None \
            and approval_required:
        approval = default_approval
    if default_approval is not None and approval_required \
            and _strength[approval] < _strength[default_approval]:
        raise Refuse("approval weaker than owner default_approval "
                     "floor — downgrade refused")
    if approval_required and not approval:
        raise Refuse("write tool with no approval binding in policy "
                     "— refuse to translate an unapproved write")
    if not approval_required and approval:
        raise Refuse("approval binding on non-write tool")
    logos = pol.get("logos_params", [])
    _require(type(logos) is list and len(logos) <= 1024
             and all(type(x) is str for x in logos)
             and len(set(logos)) == len(logos),
             "logos_params must be a list of unique param names")
    params, param_types = [], {}
    for p in tool["params"]:
        _check_keys(p, {"name", "type", "required", "has_default",
                        "default"}, "param")
        name, type_name = p.get("name"), p.get("type")
        _require(type(name) is str and _PARAM_NAME.fullmatch(name),
                 f"bad param name {name!r}")
        _require(name not in param_types, f"duplicate param {name}")
        _require(type_name in PARAM_TYPES,
                 f"unknown param type {type_name!r}")
        _require(type(p.get("required")) is bool,
                 f"param {name} required must be boolean")
        has_default = p.get("has_default", p.get("default") is not None)
        _require(type(has_default) is bool,
                 f"param {name} has_default must be boolean")
        _require(not (p["required"] and has_default),
                 f"param {name} is required and has a default "
                 "— ambiguous, refuse")
        if not has_default:
            _require(p.get("default") is None,
                     f"param {name} has_default=false but a "
                     "non-null default is present")
        eff_type = "logos" if name in logos else type_name
        if type_name == "logos":
            _require(name in logos,
                     f"param {name} type logos but not in "
                     "logos_params — inconsistent")
        if name in logos:
            _require(type_name in ("number", "logos"),
                     f"logos param {name} has type {type_name}")
        default = None
        if has_default:
            default = _value(p.get("default"), "param default")
            _literal_fits(default, eff_type,
                          f"default for {name}")
        param_types[name] = eff_type
        params.append({
            "name": name, "type": eff_type,
            "required": p["required"], "has_default": has_default,
            "default": default,
        })
    _require(all(x in param_types for x in logos),
             "logos_params names an unknown param")
    guards_raw = pol.get("guards", [])
    _require(type(guards_raw) is list
             and len(guards_raw) <= 1024,
             "guards must be a list (max 1024)")
    guards = []
    for g in guards_raw:
        _check_keys(g, {"param", "source", "op", "value", "state",
                        "other_param", "values"}, "guard")
        _require(g.get("op") in GUARD_OPS, f"bad guard op {g!r}")
        source = g.get("source", "args")
        _require(source in ("args", "state"),
                 f"bad guard source {source!r}")
        param = g.get("param")
        _require(type(param) is str and _PARAM_NAME.fullmatch(param),
                 f"bad guard param {param!r}")
        if source == "args":
            _require(param in param_types,
                     f"guard names unknown param {param}")
        rhs = [k for k in ("value", "state", "other_param", "values")
               if k in g]  # value may legitimately be null
        op = g["op"]
        if op == "truthy":
            _require(not rhs, "truthy guard takes no right side")
        elif op == "in":
            _require(rhs == ["values"]
                     and type(g["values"]) is list and g["values"]
                     and len(g["values"]) <= 1024,
                     "in guard needs a non-empty values list only")
        else:
            _require(len(rhs) == 1 and rhs[0] != "values",
                     "comparison guard needs exactly one of "
                     "value/state/other_param")
        if g.get("state") is not None:
            _require(type(g["state"]) is str
                     and _PARAM_NAME.fullmatch(g["state"]),
                     "bad guard state name")
        if g.get("other_param") is not None:
            _require(g["other_param"] in param_types,
                     "guard other_param is not a param")
        value = _value(g["value"], "guard value") \
            if "value" in g else None
        values = [_value(v, "guard values") for v in g["values"]] \
            if g.get("values") is not None else None
        if source == "args":
            if "value" in g:
                _literal_fits(value, param_types[param], "guard value")
            for v in values or []:
                _literal_fits(v, param_types[param], "guard values")
        if op in ("<", "<=", ">", ">=") and value is not None:
            _require(_is_exact_int(value) or _is_rational_form(value)
                     or type(value) is str,
                     "ordering guard bound must be numeric or string")
        guards.append({
            "param": param, "source": source, "op": op,
            "value": value, "state": g.get("state"),
            "other_param": g.get("other_param"), "values": values,
        })
    caps_raw = pol.get("caps", [])
    _require(type(caps_raw) is list and len(caps_raw) <= 1024,
             "caps must be a list (max 1024)")
    caps = []
    for c in caps_raw:
        _check_keys(c, {"kind", "param", "max", "per", "values"}, "cap")
        kind = c.get("kind")
        if kind not in CAP_KINDS:
            raise Refuse(f"unknown cap kind {kind!r} — refuse, "
                         "never drop")
        if kind == "calls":
            _require(c.get("param") is None and c.get("values") is None,
                     "calls cap takes no param/values")
            _require(c.get("per") in ("hour", "day"),
                     "bad calls period")
            _require(_is_exact_int(c.get("max"))
                     and 0 <= c["max"] <= MAX_CALLS_CAP,
                     "bad calls max")
            caps.append({"kind": kind, "param": None,
                         "max": c["max"], "per": c["per"],
                         "values": None})
        elif kind == "max":
            _require(c.get("param") in param_types,
                     "cap names unknown param")
            _require(c.get("per") is None and c.get("values") is None,
                     "max cap takes no per/values")
            _require("max" in c, "max cap needs a max")
            mv = _value(c["max"], "cap max")
            _require(_is_exact_int(mv) or _is_rational_form(mv),
                     "cap max must be an exact number")
            _require(param_types[c["param"]] not in
                     ("boolean", "object"),
                     "cap max on boolean/object param is meaningless")
            _mv_num = mv["$rational"][0] / mv["$rational"][1] \
                if type(mv) is dict else mv
            _require(_mv_num >= 0, "cap max must be >= 0")
            if param_types[c["param"]] in ("string", "array"):
                _require(_is_exact_int(mv),
                         "length cap must be an exact integer")
            caps.append({"kind": kind, "param": c["param"],
                         "max": mv, "per": None, "values": None})
        else:  # allowlist
            _require(c.get("param") in param_types,
                     "cap names unknown param")
            _require(c.get("per") is None and c.get("max") is None,
                     "allowlist cap takes no per/max")
            _require(type(c.get("values")) is list
                     and c["values"] and len(c["values"]) <= 1024,
                     "allowlist cap needs non-empty values")
            vals = [_value(v, "cap values") for v in c["values"]]
            for v in vals:
                _literal_fits(v, param_types[c["param"]], "cap values")
            caps.append({"kind": kind, "param": c["param"],
                         "max": None, "per": None, "values": vals})
    errors = pol.get("errors")
    if errors is None:
        errors = {"declared": False, "codes": [], "on_err": None}
    else:
        _check_keys(errors, {"codes", "on_err"}, "errors")
        codes = errors.get("codes", [])
        _require(type(codes) is list and len(codes) <= 1024
                 and all(type(x) is str and _ERR_CODE.fullmatch(x)
                         for x in codes)
                 and len(set(codes)) == len(codes),
                 "error codes must be unique snake_case strings")
        # Declared codes are domain errors; the frozen registry
        # holds gate/refusal codes. A domain code colliding with
        # a refusal code (or ok) would be ambiguous on the wire.
        _require(all(c not in _ERR_REGISTRY for c in codes),
                 "error code collides with a reserved gate code")
        on_err = errors.get("on_err")
        if on_err is not None:
            _require(type(on_err) is str and on_err in names,
                     "on_err names an unregistered tool")
            dest = next(t for t in doc["tools"]
                        if t["name"] == on_err)
            _require(dest.get("effect") == "channel"
                     and dest.get("register") in (".chan", ".hum"),
                     "on_err target must be a channel tool")
        errors = {"declared": True, "codes": list(codes),
                  "on_err": on_err}
    layers = tool.get("layers")
    if layers is None:
        layers = ["audit"] + (["guard"] if guards else []) + \
            (["approval", "least_privilege"] if effect == "write"
             else ["channel_log"] if effect == "channel" else [])
    _require(type(layers) is list
             and all(x in LAYERS for x in layers)
             and len(set(layers)) == len(layers),
             f"bad layers {layers!r}")
    _require("audit" in layers, "layers must include audit")
    if guards:
        _require("guard" in layers, "guarded tool lacks guard layer")
    if effect == "write":
        _require("approval" in layers
                 and "least_privilege" in layers,
                 "write tool lacks approval/least_privilege layers")
    if effect == "channel":
        _require("channel_log" in layers,
                 "channel tool lacks channel_log layer")
    return {
        "hum": doc.get("hum"),
        "tool_id": hashlib.sha256(tool_name.encode()).hexdigest(),
        "tool": tool_name,
        "register": register,
        "effect": effect,
        "returns": tool.get("returns"),
        "language": tool.get("language"),
        "doc": tool.get("doc"),
        "rhythm": rhythm,
        "layers": list(layers),
        "owner": owner,
        "agent_name": agent.get("name"),
        "agent_base": base,
        "default_approval": default_approval,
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
        "logos_params": list(logos),
        "approval": approval,
        "approval_required": approval_required,
        "guards": guards,
        "caps": caps,
        "errors": errors,
        "stateless": pol.get("stateless") is True,
        "effect_override": pol.get("effect_override"),
    }

def translate(doc, tool_name):
    """Strict translation: the whole document validates, not
    just the named tool — a malformed/downgraded sibling tool or
    policy entry refuses the translation of any tool."""
    result = _translate_one(doc, tool_name)
    for t in doc["tools"]:
        if t["name"] != tool_name:
            _translate_one(doc, t["name"])
    return result

def policy_hash(struct):
    """Hash of a translation struct. Type-tagged canon: a struct
    with tuple/Fraction/int-key lookalikes hashes differently from
    the JSON struct, and circular/set/custom content refuses."""
    if not type(struct) is dict:
        raise Refuse("policy struct must be an object")
    return hashlib.sha256(b".hum/policy-translation/v1\x00"
                          + _canon(struct)).hexdigest()

def verify(doc, tool_name, struct, claimed_hash):
    """True only if struct is the exact translation of doc's policy
    for tool_name and claimed_hash commits to it. Malformed input
    of any shape is False, never an exception."""
    if not type(claimed_hash) is str or not type(struct) is dict:
        return False
    try:
        expected = translate(doc, tool_name)
        # Type-tagged equality, not ==: 1 == True == 1.0 in Python,
        # so a lookalike struct (required=0, agent_base=9.0,
        # default=True for 1) must not pass as the exact struct.
        return _canon(struct) == _canon(expected) and \
            claimed_hash == policy_hash(expected)
    except Exception:
        return False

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
    while len(pad) % rate: pad.append(0)
    pad[-1] |= 0x80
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

def _sol_value(v, type_name=None):
    """Canonical literal -> HumGate Value struct dict, complete fields.
    kind: 0 missing 1 number 2 bool 3 string 4 array 5 object 6 any
    7 decimal 8 rational. den is 1 except rational; unused fields 0.
    With type_name (param defaults), the emitted kind matches the
    declared typeKind — HumGate registration reverts when a default
    kind differs from its param type, so an integer default for a
    number/logos param emits rational kind 8 and a decimal coeff
    emits decimal kind 7 (scale 0), never plain kind 1."""
    base = {"kind": 0, "num": 0, "boolean": False,
            "hash": "0x" + "00" * 32, "length": 0, "scale": 0, "den": 1}
    if v is None:
        return base
    if type(v) is bool:
        return {**base, "kind": 2, "boolean": v}
    if type(v) is int:
        if not INT256_MIN <= v <= INT256_MAX:
            raise Refuse("integer literal out of int256 range")
        if type_name in ("number", "logos"):
            return {**base, "kind": 8, "num": v, "den": 1}
        if type_name == "decimal":
            return {**base, "kind": 7, "num": v, "scale": 0}
        return {**base, "kind": 1, "num": v}
    if type(v) is dict and set(v) == {"$rational"}:
        num, den = v["$rational"]
        if not (INT256_MIN <= num <= INT256_MAX
                and 1 <= den <= INT256_MAX):
            raise Refuse("rational literal out of int256 range")
        return {**base, "kind": 8, "num": num, "den": den}
    if type(v) is str:
        return {**base, "kind": 3,
                "hash": "0x" + keccak256(v.encode()).hex(),
                "length": len(v.encode())}
    raise Refuse(f"cannot emit Solidity value for {v!r}")

def _abi_word(value):
    """One abi.encode word: uint/bool/int (sign-extended) as
    32-byte big-endian two's complement."""
    if type(value) is bool:
        value = int(value)
    return (value % (1 << 256)).to_bytes(32, "big")

def _abi_bytes32(hexstr):
    raw = bytes.fromhex(hexstr[2:] if hexstr.startswith("0x")
                        else hexstr)
    if len(raw) != 32:
        raise Refuse("bytes32 field must be 32 bytes")
    return raw

def _hash_sol_value(h, v):
    return keccak256(h + b"".join((
        _abi_word(v["kind"]), _abi_word(v["num"]),
        _abi_word(v["boolean"]), _abi_bytes32(v["hash"]),
        _abi_word(v["length"]), _abi_word(v["scale"]),
        _abi_word(v["den"]))))

def _sol_policy_hash(header, params, guards, caps, error_codes):
    """HumGate.computePolicyHash, mirrored exactly (abi.encode
    word order per the contract): the emitted structs are directly
    registrable instead of carrying a zero policyHash placeholder
    registration would revert on."""
    h = keccak256(b"".join((
        _abi_bytes32(header["toolId"]), _abi_word(header["effect"]),
        _abi_word(header["registerKind"]),
        _abi_word(header["approvalMode"]),
        _abi_word(header["maxStateAgeBlocks"]),
        _abi_word(header["hasErrors"]), _abi_word(header["anyError"]),
        _abi_bytes32(header["onErr"]),
        _abi_bytes32(header["translationHash"]),
        _abi_word(header.get("stateless") is True))))
    for p in params:
        h = keccak256(h + b"".join((
            _abi_bytes32(p["nameHash"]), _abi_word(p["typeKind"]),
            _abi_word(p["required"]), _abi_word(p["hasDefault"]))))
        h = _hash_sol_value(h, p["defaultValue"])
    for g in guards:
        h = keccak256(h + b"".join((
            _abi_word(g["paramIdx"]), _abi_word(g["sourceState"]),
            _abi_word(g["op"]), _abi_word(g["rhsKind"]),
            _abi_word(g["rhsIdx"]))))
        h = _hash_sol_value(h, g["literal"])
        for v in g["values"]:
            h = _hash_sol_value(h, v)
    for c in caps:
        h = keccak256(h + b"".join((
            _abi_word(c["kind"]), _abi_word(c["paramIdx"]),
            _abi_word(c["max"]), _abi_word(c["scale"]),
            _abi_word(c["den"]), _abi_word(c["windowSeconds"]))))
        for v in c["values"]:
            h = _hash_sol_value(h, v)
    for code in error_codes:
        h = keccak256(h + _abi_bytes32(code))
    return "0x" + h.hex()

def translate_solidity(doc, tool_name, state_index=None,
                       max_state_age_blocks=0):
    """HumGate registerTool arguments derived from translate().
    state_index maps state.* names to storedState indices (the
    deployer owns state layout); a state guard without an index
    refuses rather than guessing an index. Emission refuses
    anything HumGate registration would revert on (state index
    past MAX_PARAMS, calls cap outside 1..10000) instead of
    emitting unregistrable structs."""
    st = translate(doc, tool_name)
    _require(_is_exact_int(max_state_age_blocks)
             and 0 <= max_state_age_blocks <= (1 << 64) - 1,
             "max_state_age_blocks must be an exact uint64")
    if state_index is None:
        state_index = {}
    if not type(state_index) is dict or any(
            not type(k) is str or not _PARAM_NAME.fullmatch(k)
            or not _is_exact_int(v) or not 0 <= v <= 63
            for k, v in state_index.items()):
        raise Refuse("state_index must map state names to exact "
                     "indices in 0..63 (HumGate MAX_PARAMS)")
    if len(set(state_index.values())) != len(state_index):
        raise Refuse("state_index aliases two state names to one "
                     "slot — refuse")
    _used_state = {g["param"] for g in st["guards"]
                   if g["source"] == "state"} | \
        {g["state"] for g in st["guards"] if g["state"] is not None}
    if set(state_index) != _used_state:
        raise Refuse("state_index must name exactly the state "
                     "variables the guards use (no missing, no "
                     "unused layout entries) — layout is committed")
    # HumGate adapter limits (MAX_PARAMS/GUARDS/CAPS/VALUES/CODES).
    for what, items in (("params", st["params"]),
                        ("guards", st["guards"]),
                        ("caps", st["caps"]),
                        ("error codes", st["errors"]["codes"])):
        if len(items) > 64:
            raise Refuse(f"too many {what} for HumGate (max 64)")
    for g in st["guards"]:
        if len(g["values"] or []) > 64:
            raise Refuse("guard values exceed HumGate max 64")
        if g["op"] in ("<", "<=", ">", ">=") \
                and type(g["value"]) is str:
            raise Refuse("string ordering guard cannot emit to "
                         "HumGate (numeric-only on-chain)")
    for c in st["caps"]:
        if len(c["values"] or []) > 64:
            raise Refuse("cap values exceed HumGate max 64")
        if c["kind"] == "calls" and not 1 <= c["max"] <= 10000:
            raise Refuse("calls cap max outside HumGate "
                         "1..10000 — refuse to emit an "
                         "unregistrable rate cap")
    idx = {p["name"]: i for i, p in enumerate(st["params"])}
    params = [{
        "nameHash": "0x" + keccak256(p["name"].encode()).hex(),
        "typeKind": TYPE_KIND[p["type"]],
        "required": p["required"],
        "hasDefault": p["has_default"],
        "defaultValue": _sol_value(p["default"], p["type"])
                        if p["has_default"] else _sol_value(None),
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
            _sol_value(mv)  # int256 range check, structured Refuse
            if type(mv) is dict:  # rational cap: num/den exact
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
    header = {
        "toolId": "0x" + keccak256(tool_name.encode()).hex(),
        "effect": EFFECT_CODE[st["effect"]],
        "registerKind": REGISTER_CODE[st["register"]],
        "approvalMode": APPROVAL_CODE[st["approval"]],
        "maxStateAgeBlocks": max_state_age_blocks,
        "policyHash": "0x" + "00" * 32,
        "hasErrors": st["errors"]["declared"],
        "anyError": st["errors"]["declared"] and not st["errors"]["codes"],
        "onErr": ("0x" + keccak256(st["errors"]["on_err"].encode()).hex()
                  if st["errors"]["on_err"] else "0x" + "00" * 32),
        "stateless": st.get("stateless") is True,
        "translationHash": "0x" + hashlib.sha256(
            b".hum/solidity-translation/v2\x00" + _canon({
                "struct": st,
                "state_index": dict(sorted(state_index.items())),
                "max_state_age_blocks": max_state_age_blocks,
            })).hexdigest(),
    }
    error_codes = ["0x" + keccak256(c.encode()).hex()
                   for c in st["errors"]["codes"]]
    header["policyHash"] = _sol_policy_hash(
        header, params, guards, caps, error_codes)
    return {
        **header, "header": header,
        "params": params, "guards": guards, "caps": caps,
        "errorCodes": error_codes,
    }


def verify_solidity(doc, tool_name, emitted, state_index=None,
                    max_state_age_blocks=0):
    """True only if `emitted` is EXACTLY translate_solidity(doc,
    tool_name, state_index, max_state_age_blocks) — type-tagged
    equality over the whole emitted structure (header, duplicated
    top-level fields, params, guards, caps, error codes, both
    hashes). A weakened guard, dropped cap, swapped state slot,
    or changed freshness bound presented with a genuine
    translationHash fails. Registrar pipelines MUST call this
    before registerTool; on-chain registration alone checks only
    internal consistency. Malformed input is False."""
    try:
        expected = translate_solidity(doc, tool_name, state_index,
                                      max_state_age_blocks)
        return _canon(emitted) == _canon(expected)
    except Exception:
        return False
