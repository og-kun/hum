#!/usr/bin/env python3
"""humc — prototype compiler for writable .hum source.

Compiles human-written .hum source (a strict superset of the manifest
line syntax in hum.py v3.7.0: `.san name(params) -> ret { doc }`) into
the canonical manifest JSON projection {tools: [ToolDef, ...]} plus an
authoring policy block (agent header, caps, approval bindings).

Fail-closed rules the current line parser does not enforce:
  * register/effect consistency — effect is declared by the register,
    and verb inference must not contradict it (today `.san fetch_x`
    parses as a read with no approval layer);
  * every .san tool must carry an approval binding, in its own clause
    or an agent-level default — missing binding is a compile error;
  * caps must name real params; unknown clauses are errors;
  * [guard <condition>] — the call is refused and audited unless
    the condition holds ("unless otherwise notified" shape).
    A guard can only narrow: it never replaces approval, never
    changes register/effect, and removing OR weakening one in a
    diff (or replacing it with anything not provably at least as
    strong) is a privilege escalation for owner review. Guards may
    read authoritative harness state (`state.quota`) that the
    caller can never supply as an argument;
  * argument types are validated before guards/caps/approval —
    wrong type, unknown arg, bool-as-int: refused `bad_args`;
  * the canonical projection carries the policy block; a
    tools-only projection refuses rather than silently drop it;
  * structured errors — `-> T | err` / `-> T | err(code|code)`
    declares the error return path; `[on_err tool]` routes it to a
    registered .chan tool only, so an error can never trigger an
    unapproved write. Undeclared error codes fail closed;
  * the verb->effect table is published (VERB_EFFECT, `humc.py
    verbs`) and quoted in mismatch errors; ambiguous lead verbs
    (sync, refresh, ...) must declare [effect ...] explicitly;
  * duplicate tools/params, bad bases, bad defaults are errors,
    always with a line number.

Manifests are data, never code. This compiler never executes source.

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
"""
import hashlib
import hmac
import json
import math
import re
import secrets
import sys
import threading
import time
from fractions import Fraction

REGISTERS = (".san", ".kun", ".chan", ".hum")
REGISTER_EFFECT = {".san": "write", ".kun": "read", ".chan": "channel"}
EFFECTS = ("read", "write", "channel")
APPROVAL_MODES = ("exact-args single-use", "exact-args", "each-time")
KNOWN_TYPES = {"string", "integer", "number", "boolean", "array",
               "object", "any"}

# Verb sets mirror hum.py infer_effect (leading verb weighs most).
# Published as one table (review pinch #4): authors must be able to
# see exactly which verb implies which effect, in docs, in the
# `verbs` CLI, and inside every mismatch error — never guess.
WRITE_VERBS = {"write", "save", "create", "delete", "send", "publish",
               "deploy", "execute", "update", "remove", "post", "put",
               "set", "add", "mint", "rotate", "revoke", "pay", "move"}
CHANNEL_VERBS = {"listen", "watch", "receive", "subscribe", "stream",
                 "relay", "nurture", "hold", "await", "on"}
READ_VERBS = {"get", "fetch", "read", "list", "search", "inspect",
              "check", "show", "find", "query", "status", "describe"}
# Lead verbs whose effect honestly depends on the body. Inference
# refuses to guess: the author declares [effect ...] on the record.
AMBIGUOUS_VERBS = {"sync", "refresh", "process", "handle", "manage",
                   "run", "apply", "resolve", "prepare", "open",
                   "close", "start", "stop"}
VERB_EFFECT = {**{v: "write" for v in WRITE_VERBS},
               **{v: "channel" for v in CHANNEL_VERBS},
               **{v: "read" for v in READ_VERBS},
               **{v: "ambiguous" for v in AMBIGUOUS_VERBS}}


def verb_table():
    """The published verb->effect table, grouped and sorted."""
    table = {"read": [], "write": [], "channel": [], "ambiguous": []}
    for verb, effect in sorted(VERB_EFFECT.items()):
        table[effect].append(verb)
    return table


def _verb_table_text():
    table = verb_table()
    return "; ".join(f"{effect}: {', '.join(table[effect])}"
                     for effect in ("read", "write", "channel",
                                    "ambiguous"))

_LINE = re.compile(
    r"^(?P<reg>\.san|\.kun|\.chan|\.hum)\s+(?P<name>[\w.-]+)"
    r"(?:\((?P<params>[^)]*)\))?\s*"
    r"(?:->\s*(?P<returns>[\w.\[\]|() ]+?))?\s*"
    r"(?:\{(?P<doc>[^}]*)\})?\s*"
    r"(?:\[(?P<clauses>[^\]]*)\])?\s*$")
_AGENT = re.compile(r"^agent\s+(?P<name>[\w.-]+)(?:\s+base\s+(?P<base>\d+|logos))?\s*$")
_DEFAULT_APPROVAL = re.compile(r"^owner\s+approval\s+(?P<mode>.+?)\s*$")
_OWNER = re.compile(r"^owner\s+(?P<id>[\w.-]+)\s*$")
_PARAM = re.compile(
    r"^(?P<name>[A-Za-z_]\w*)\s*(?::\s*(?P<type>[\w.\[\]]+))?"
    r"(?:\s*=\s*(?P<default>.+))?$")
_CAP_MAX = re.compile(
    r"^cap\s+(?P<param>[A-Za-z_]\w*)\s*<=\s*"
    r"(?P<max>-?\d+(?:\.\d+)?(?:@\d+)?)$")
_CAP_ENUM = re.compile(r"^cap\s+(?P<param>[A-Za-z_]\w*)\s+in\s+(?P<vals>[\w.|-]+)$")
_CAP_CALLS = re.compile(r"^cap\s+calls\s*<=\s*(?P<max>\d+)/(?P<per>hour|day)$")
# Guard: [guard param], [guard param <op> literal|param|state.x],
# [guard param in a|b], [guard state.flag]. `state.*` is
# authoritative harness state, resolved by the harness — never a
# caller argument, so a caller cannot lie about e.g. a quota.
# One condition per clause; several guard clauses AND together.
# No or/not/calls — a guard is data.
_GUARD_LHS = r"(?P<param>(?:state\.)?[A-Za-z_]\w*)"
_GUARD_CMP = re.compile(
    r"^guard\s+" + _GUARD_LHS + r"\s*(?P<op><=|>=|==|!=|<|>)\s*"
    r"(?P<rhs>.+?)\s*$")
_GUARD_IN = re.compile(
    r"^guard\s+" + _GUARD_LHS + r"\s+in\s+(?P<vals>[\w.|-]+)$")
_GUARD_FLAG = re.compile(r"^guard\s+" + _GUARD_LHS + r"$")
_STATE_REF = re.compile(r"^state\.([A-Za-z_]\w*)$")
# Words a guard may never touch: privilege vocabulary. A guard that
# mentions approval/effect/register is trying to widen, not narrow.
_GUARD_FORBIDDEN = {"approval", "effect", "register", "always",
                    "blanket", "approved", "owner", "sudo", "or",
                    "not", "and"}


class CompileError(Exception):
    def __init__(self, line_no, message):
        super().__init__(f"line {line_no}: {message}")
        self.line_no = line_no
        self.message = message


def lead_verb(name):
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)
    words = re.findall(r"[a-z]+", spaced.lower())
    return words[0] if words else ""


def infer_effect(name, doc=""):
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)
    words = re.findall(r"[a-z]+", (spaced + " " + doc).lower())
    lead = words[0] if words else ""
    if lead in VERB_EFFECT and VERB_EFFECT[lead] != "ambiguous":
        return VERB_EFFECT[lead]
    if any(w in WRITE_VERBS for w in words):
        return "write"
    if any(w in CHANNEL_VERBS for w in words):
        return "channel"
    return "read"


_ERR_CODE = re.compile(r"^[a-z][a-z0-9_]*$")


def _parse_returns(raw, line_no):
    """Parse `T`, `T | err`, or `T | err(code|code)`.

    Returns (success_type, error_codes) where error_codes is None
    (no error path declared), [] (`| err`: any structured error),
    or a list of declared codes. Fail-closed on every other shape:
    err must be last, codes are snake_case, no duplicates."""
    if raw is None:
        return "any", None
    parts = [p.strip() for p in raw.split("|")]
    # err(code|code) contains '|' inside parens; rejoin that tail.
    if "(" in raw:
        head, _, tail = raw.partition("|")
        parts = [head.strip(), tail.strip()]
    if len(parts) == 1:
        if parts[0] == "err" or parts[0].startswith("err("):
            raise CompileError(
                line_no, "err is an error path, not a success type: "
                "write `-> T | err` or `-> T | err(code|code)`")
        if not re.fullmatch(r"[\w.\[\]]+", parts[0]):
            raise CompileError(line_no, f"bad return type: {raw!r}")
        return parts[0], None
    if len(parts) != 2 or not parts[0]:
        raise CompileError(
            line_no, f"bad return union: {raw!r} (shape: "
            "`-> T | err` or `-> T | err(code|code)`)")
    success, err = parts
    if not re.fullmatch(r"[\w.\[\]]+", success) or success == "err":
        raise CompileError(line_no, f"bad return type: {success!r}")
    if err == "err":
        return success, []
    m = re.fullmatch(r"err\((?P<codes>[^)]*)\)", err)
    if not m:
        raise CompileError(
            line_no, f"bad error union: {err!r} (only `err` or "
            "`err(code|code)` may follow `|`; err is always last)")
    codes = [c.strip() for c in m.group("codes").split("|")]
    if not codes or any(not _ERR_CODE.match(c) for c in codes):
        raise CompileError(
            line_no, f"bad error codes: {m.group('codes')!r} "
            "(snake_case codes separated by |)")
    if len(set(codes)) != len(codes):
        raise CompileError(line_no, "duplicate error code in err(...)")
    return success, codes


def _exact(value):
    """Collapse an exact rational to int when integral. Fractions are
    the Logos invariant: 0.1@3 is exactly 1/3, never a float."""
    if isinstance(value, Fraction) and value.denominator == 1:
        return value.numerator
    return value

def rational_json(value):
    """JSON form of an exact rational: {"$rational": [num, den]}."""
    f = Fraction(value)
    return {"$rational": [f.numerator, f.denominator]}

def _decode_rational(value):
    """Accept Fraction/int or the {"$rational":[num,den]} JSON form.
    Returns Fraction/int, or None if not an exact rational spelling.
    Floats (incl. NaN/inf) are never exact rationals here."""
    if isinstance(value, Fraction):
        return _exact(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, dict) and set(value) == {"$rational"}:
        pair = value["$rational"]
        if (isinstance(pair, list) and len(pair) == 2
                and all(isinstance(x, int) and not isinstance(x, bool)
                        for x in pair) and pair[1] != 0):
            return _exact(Fraction(pair[0], pair[1]))
    return None

def _canon_obj(obj):
    """Canonical JSON-able form: Fractions become $rational, non-finite
    floats become distinct markers (hashing must neither crash nor
    conflate NaN with a number), dict keys sorted by the dumps call."""
    if isinstance(obj, Fraction):
        return rational_json(obj)
    if isinstance(obj, float) and not math.isfinite(obj):
        return {"$non_finite": "nan" if math.isnan(obj)
                else ("inf" if obj > 0 else "-inf")}
    if isinstance(obj, dict):
        return {str(k): _canon_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_canon_obj(v) for v in obj]
    return obj

def _canon_json(obj):
    return json.dumps(_canon_obj(obj), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)

def _has_non_finite(obj):
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_non_finite(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_has_non_finite(v) for v in obj)
    return False

def parse_shadow(raw, line_no):
    """A number as a shadow of the whole: `digits@base` is the value
    whose base-`base` projection is `digits`. The value is invariant;
    the base is only the view it was written in. Plain digits are
    base 10. Returns the invariant EXACT value: int when integral,
    otherwise a Fraction (0.1@3 == 1/3 exactly, 1.1@2 == 3/2).
    No float ever enters: a decimal shadow is a rational with
    denominator base**len(frac), reduced."""
    if "@" in raw:
        digits, _, base_s = raw.partition("@")
        if not base_s.isdigit() or not 2 <= int(base_s) <= 36:
            raise CompileError(line_no, f"shadow base must be 2..36: {raw!r}")
        base = int(base_s)
        sign = -1 if digits.startswith("-") else 1
        digits = digits.lstrip("-")
        try:
            if "." in digits:
                # Decimal shadow: 1.1@2 == 1.5, value invariant.
                whole, _, frac = digits.partition(".")
                if not whole or not frac:
                    raise ValueError
                value = Fraction(int(whole, base)) + sum(
                    Fraction(int(d, base), base ** (i + 1))
                    for i, d in enumerate(frac))
                return _exact(sign * value)
            return sign * int(digits, base)
        except ValueError:
            raise CompileError(line_no, f"bad shadow literal: {raw!r} "
                               "(digits must exist in that base)")
    if "." in raw:
        whole, _, frac = raw.lstrip("-").partition(".")
        sign = -1 if raw.startswith("-") else 1
        return _exact(sign * Fraction(int(whole + frac), 10 ** len(frac)))
    return int(raw)


def _parse_default(raw, line_no):
    raw = raw.strip()
    if re.fullmatch(r"-?[0-9a-z]+(?:\.[0-9a-z]+)?@\d+", raw):
        return parse_shadow(raw, line_no)
    if raw in ("true", "false"):
        return raw == "true"
    if raw == "null":
        return None
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return parse_shadow(raw, line_no)  # exact rational, never float
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1]
    raise CompileError(line_no, f"bad default literal: {raw!r} "
                       "(use a number, true/false, null, or \"string\")")


def _parse_literal(raw, line_no):
    """Guard/cap literal. Reserved literals (true/false/null,
    numbers, shadows, quoted strings) parse BEFORE the bare-word
    string fallback, so [guard enabled==true] compares against
    the boolean True, never the string "true"."""
    raw = raw.strip()
    if raw in ("true", "false", "null") or \
            re.fullmatch(r"-?\d+(?:\.\d+)?", raw) or \
            re.fullmatch(r"-?[0-9a-z]+(?:\.[0-9a-z]+)?@\d+", raw) or \
            (len(raw) >= 2 and raw[0] == raw[-1] == '"'):
        return _parse_default(raw, line_no)
    if re.fullmatch(r"[A-Za-z_][\w.-]*", raw):
        return raw  # bare word: string literal, [guard mode==live]
    return _parse_default(raw, line_no)  # raises with line number


def _parse_allowlist(raw, line_no):
    """Typed allowlist values: true/false/null/numbers keep their
    types, bare words are strings. Membership is strict — no
    string coercion of the compared value, ever."""
    vals = [_parse_literal(v, line_no)
            for v in raw.split("|") if v.strip()]
    if not vals:
        raise CompileError(line_no, "empty allowlist")
    return vals


def _is_number(v):
    """Finite numbers only: int, Fraction, finite float. NaN/inf are
    not numbers for any guard/cap/allowlist purpose — NaN is neither
    <= nor > a bound, so treating it as a number lets it slip past
    every comparison. (Defined here; used throughout.)"""
    if isinstance(v, bool):
        return False
    if isinstance(v, (int, Fraction)):
        return True
    return isinstance(v, float) and math.isfinite(v)

def _exact_eq(a, b):
    """Exact numeric equality. A float equals a rational only when the
    float's exact binary value is that rational (0.5 == 1/2, but the
    float 0.1 != 1/10)."""
    if not (_is_number(a) and _is_number(b)):
        return False
    return Fraction(a) == Fraction(b)

def _strict_in(value, values):
    for v in values:
        # $rational JSON spellings decode before comparison.
        dv = _decode_rational(v)
        if dv is not None:
            v = dv
        if isinstance(value, bool) or isinstance(v, bool):
            if type(value) is type(v) and value == v:
                return True
        elif _is_number(value) and _is_number(v):
            if _exact_eq(value, v):
                return True
        elif type(value) is type(v) and value == v:
            return True
    return False


def _type_ok(value, type_name):
    """Strict argument typing. bool is not an integer; NaN/inf
    are not numbers; unknown types fail closed."""
    if type_name == "any":
        return True
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return _is_number(value)
    if type_name == "logos":
        # Exact invariant only: int/Fraction/shadow. A float (even a
        # finite one) cannot state the invariant exactly — bad_args.
        return isinstance(value, (int, Fraction)) and \
            not isinstance(value, bool)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "object":
        return isinstance(value, dict)
    return False


def _literal_fits(value, type_name):
    """Compile-time guard/cap literal vs declared param type.
    Numeric literals fit integer/number/logos (decimal comparison
    against an integer param is meaningful); everything else must
    match exactly. state.* / any: unprovable here, runtime decides."""
    if type_name in (None, "any"):
        return True
    if type_name in ("integer", "number", "logos"):
        return _is_number(value) and not isinstance(value, float)
    return _type_ok(value, type_name)


def _parse_params(raw, line_no):
    params, seen = [], set()
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        m = _PARAM.match(part)
        if not m:
            raise CompileError(line_no, f"bad parameter: {part!r}")
        name = m.group("name")
        if name in seen:
            raise CompileError(line_no, f"duplicate parameter: {name}")
        seen.add(name)
        type_name = m.group("type") or "any"
        if type_name not in KNOWN_TYPES and type_name != "logos":
            raise CompileError(
                line_no, f"unknown param type: {type_name!r} (one of "
                + ", ".join(sorted(KNOWN_TYPES | {"logos"})) + ")")
        has_default = m.group("default") is not None
        default = _parse_default(m.group("default"), line_no) \
            if has_default else None
        if has_default and default is not None and \
                not _literal_fits(default, type_name):
            raise CompileError(
                line_no, f"default for {name} does not fit type "
                f"{type_name}: {m.group('default')!r}")
        params.append({
            "name": name,
            "type": type_name,
            "required": not has_default,
            # Complete defaults: has_default distinguishes "no default"
            # from an explicit `= null` default. default is always
            # present (null when has_default is false).
            "has_default": has_default,
            "default": default,
        })
    return params


def _guard_lhs(raw, line_no, param_types):
    """(guard_fields, declared_type) for a guard left side: a real
    param, or state.<name> authoritative harness state."""
    m = _STATE_REF.match(raw)
    if m:
        return {"param": m.group(1), "source": "state"}, None
    if raw not in param_types:
        raise CompileError(line_no, f"guard names unknown param: {raw}")
    return {"param": raw}, param_types[raw]


def _parse_guard(clause, line_no, param_types):
    """Parse one guard clause to a condition dict. Fail-closed:
    unknown params, privilege vocabulary, literal/type mismatch,
    and anything that is not a single plain condition are compile
    errors. Boolean/null/number literals parse before bare-word
    strings; state.* reads authoritative harness state."""
    words = set(re.findall(r"[a-z_]+", clause.lower()))
    bad = words & _GUARD_FORBIDDEN
    if bad:
        raise CompileError(
            line_no, f"guard may not mention {sorted(bad)[0]!r}: a "
            "guard only narrows — it cannot grant approval, change "
            "effect/register, or combine conditions with or/not/and "
            "(write several guard clauses; they AND together)")
    if "(" in clause or ")" in clause:
        raise CompileError(line_no, "guard is a condition, not a "
                           "call: [guard param<=value]")
    m = _GUARD_IN.match(clause)
    if m:
        fields, type_name = _guard_lhs(m.group("param"), line_no,
                                       param_types)
        vals = _parse_allowlist(m.group("vals"), line_no)
        for v in vals:
            if not _literal_fits(v, type_name):
                raise CompileError(
                    line_no, f"guard allowlist value {v!r} does not "
                    f"fit type {type_name}")
        return {**fields, "op": "in", "values": vals}
    m = _GUARD_CMP.match(clause)
    if m:
        fields, type_name = _guard_lhs(m.group("param"), line_no,
                                       param_types)
        rhs = m.group("rhs").strip()
        sm = _STATE_REF.match(rhs)
        if sm:
            return {**fields, "op": m.group("op"),
                    "state": sm.group(1)}
        if rhs in param_types:
            other = param_types[rhs]
            numeric = ("integer", "number", "logos")
            if type_name and other and type_name != other and not (
                    type_name in numeric and other in numeric):
                raise CompileError(
                    line_no, f"guard compares {type_name} param "
                    f"{m.group('param')} with {other} param {rhs}")
            return {**fields, "op": m.group("op"), "other_param": rhs}
        value = _parse_literal(rhs, line_no)
        if not _literal_fits(value, type_name):
            raise CompileError(
                line_no, f"guard literal {value!r} does not fit "
                f"type {type_name} of {m.group('param')}")
        return {**fields, "op": m.group("op"), "value": value}
    m = _GUARD_FLAG.match(clause)
    if m:
        fields, type_name = _guard_lhs(m.group("param"), line_no,
                                       param_types)
        if type_name not in (None, "boolean", "any"):
            raise CompileError(
                line_no, f"guard flag {m.group('param')} is "
                f"{type_name}, not boolean: write a comparison")
        return {**fields, "op": "truthy"}
    raise CompileError(
        line_no, f"malformed guard: {clause!r} (shapes: "
        "[guard flag], [guard amount<=state.quota], "
        "[guard mode==live], [guard region in home|away])")


def _parse_clauses(raw, line_no, param_types):
    """Return (effect_override, approval_mode, caps, guards, on_err)."""
    effect_override, approval, caps, guards, on_err = \
        None, None, [], [], None
    if raw is None:
        return effect_override, approval, caps, guards, on_err
    for clause in raw.split(","):
        clause = clause.strip()
        if not clause:
            continue
        if clause.startswith("effect "):
            eff = clause[len("effect "):].strip()
            if eff not in EFFECTS:
                raise CompileError(line_no, f"unknown effect: {eff!r} "
                                   f"(one of {', '.join(EFFECTS)})")
            effect_override = eff
        elif clause.startswith("approval "):
            mode = clause[len("approval "):].strip()
            if mode not in APPROVAL_MODES:
                raise CompileError(
                    line_no, f"unknown approval mode: {mode!r} (one of "
                    + ", ".join(APPROVAL_MODES) +
                    "; blanket approval does not exist)")
            approval = mode
        elif _CAP_CALLS.match(clause):
            m = _CAP_CALLS.match(clause)
            caps.append({"kind": "calls", "max": int(m.group("max")),
                         "per": m.group("per")})
        elif _CAP_MAX.match(clause):
            m = _CAP_MAX.match(clause)
            if m.group("param") not in param_types:
                raise CompileError(line_no, f"cap names unknown param: "
                                   f"{m.group('param')}")
            if param_types[m.group("param")] in ("boolean", "object"):
                raise CompileError(
                    line_no, f"cap max on {param_types[m.group('param')]} "
                    f"param {m.group('param')} is meaningless")
            # Decimal caps are first-class: [cap amount<=1.5],
            # shadow form [cap amount<=1.1@2] == 1.5.
            caps.append({"kind": "max", "param": m.group("param"),
                         "max": parse_shadow(m.group("max"), line_no)})
        elif _CAP_ENUM.match(clause):
            m = _CAP_ENUM.match(clause)
            if m.group("param") not in param_types:
                raise CompileError(line_no, f"cap names unknown param: "
                                   f"{m.group('param')}")
            vals = _parse_allowlist(m.group("vals"), line_no)
            for v in vals:
                if not _literal_fits(v, param_types[m.group("param")]):
                    raise CompileError(
                        line_no, f"cap allowlist value {v!r} does not "
                        f"fit type {param_types[m.group('param')]}")
            caps.append({"kind": "allowlist", "param": m.group("param"),
                         "values": vals})
        elif clause.startswith("guard ") or clause == "guard":
            guards.append(_parse_guard(clause, line_no, param_types))
        elif clause.startswith("on_err "):
            target = clause[len("on_err "):].strip()
            if not re.fullmatch(r"[\w.-]+", target):
                raise CompileError(
                    line_no, f"bad on_err target: {target!r} (shape: "
                    "[on_err channel_tool])")
            if on_err is not None:
                raise CompileError(line_no, "duplicate on_err clause")
            on_err = target
        else:
            raise CompileError(line_no, f"unknown clause: {clause!r} "
                               "(known: effect, approval, cap, guard, "
                               "on_err)")
    return effect_override, approval, caps, guards, on_err


def _layers(effect, guards=()):
    layers = ["audit"]
    if guards:
        layers += ["guard"]
    if effect == "write":
        layers += ["approval", "least_privilege"]
    if effect == "channel":
        layers += ["channel_log"]
    return layers


def compile_source(text):
    """Compile .hum source text to the manifest document (dict).

    Raises CompileError (fail-closed) on any inconsistency.
    """
    agent = {"name": None, "base": 9}
    default_approval = None
    owner = None
    tools, policy, seen, on_err_lines = [], {}, set(), {}
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _AGENT.match(line)
        if m:
            if agent["name"] is not None:
                raise CompileError(line_no, "duplicate agent header")
            if tools:
                raise CompileError(line_no, "agent header must come "
                                   "before tool lines")
            agent["name"] = m.group("name")
            if m.group("base") == "logos":
                # The whole, not one shadow of it: each layer projects
                # numbers in its own base (dynamic-base numerics);
                # values stay invariant across the boundary.
                agent["base"] = "logos"
            elif m.group("base"):
                base = int(m.group("base"))
                if not 2 <= base <= 36:
                    raise CompileError(line_no, f"base must be 2..36, "
                                       f"got {base}")
                agent["base"] = base
            continue
        m = _OWNER.match(line)
        if m and not line.startswith("owner approval"):
            if owner is not None:
                raise CompileError(line_no, "duplicate owner line")
            if tools:
                raise CompileError(line_no, "owner line must come "
                                   "before tool lines")
            owner = m.group("id")
            continue
        m = _DEFAULT_APPROVAL.match(line)
        if m:
            mode = m.group("mode").strip()
            if mode not in APPROVAL_MODES:
                raise CompileError(line_no, f"unknown approval mode: "
                                   f"{mode!r}")
            default_approval = mode
            continue
        m = _LINE.match(line)
        if not m:
            raise CompileError(line_no, f"unparseable .hum line: {raw!r}")
        reg, name = m.group("reg"), m.group("name")
        if name in seen:
            raise CompileError(line_no, f"duplicate tool: {name}")
        seen.add(name)
        params = _parse_params(m.group("params"), line_no)
        doc = (m.group("doc") or "").strip()
        override, approval, caps, guards, on_err = _parse_clauses(
            m.group("clauses"), line_no, {p["name"]: p["type"] for p in params})
        returns, error_codes = _parse_returns(m.group("returns"),
                                              line_no)
        if on_err is not None and error_codes is None:
            raise CompileError(
                line_no, f"{name} routes errors with [on_err "
                f"{on_err}] but declares no error path; add "
                "`| err` or `| err(code|code)` to the return type")
        if on_err == name:
            raise CompileError(line_no, "on_err may not route to itself")

        # Register declares the effect; inference must not contradict.
        declared = REGISTER_EFFECT.get(reg)
        if reg == ".hum":
            if override is None:
                raise CompileError(
                    line_no, f".hum tool {name} composes others; declare "
                    "its effect: [effect read|write|channel]")
            declared = override
        elif override is not None and override != declared:
            raise CompileError(
                line_no, f"register {reg} means effect {declared}, but "
                f"clause says {override} — fix the register, not the "
                "clause")
        lead = lead_verb(name)
        if lead in AMBIGUOUS_VERBS and override is None:
            raise CompileError(
                line_no, f"ambiguous lead verb {lead!r}: its effect "
                "depends on the body, so inference will not guess. "
                f"Declare [effect {declared}] on the record. "
                f"Verb table — {_verb_table_text()}")
        inferred = infer_effect(name, doc)
        if inferred != declared and override is None:
            raise CompileError(
                line_no, f"register/effect mismatch: {reg} declares "
                f"{declared}, but the name/doc reads as {inferred} "
                f"(lead verb {lead!r} -> "
                f"{VERB_EFFECT.get(lead, 'unlisted')}). "
                "Rename the tool, fix the register, or declare "
                f"[effect {declared}] if the verbiage misleads. "
                f"Verb table — {_verb_table_text()}")
        effect = declared

        if effect == "write":
            approval = approval or default_approval
            if approval is None:
                raise CompileError(
                    line_no, f".san tool {name} has no approval binding; "
                    "add [approval exact-args single-use] or an "
                    "'owner approval ...' default — writes fail closed")
        elif approval is not None:
            raise CompileError(
                line_no, f"{name} is a {effect} tool; approval clauses "
                "belong on .san writes only")

        tools.append({
            "name": name,
            "language": "hum",
            "register": reg,
            "effect": effect,
            "params": params,
            "returns": "number" if returns == "logos" else returns,
            "doc": doc,
            "rhythm": {},
            "layers": _layers(effect, guards),
        })
        logos_params = [p["name"] for p in params if p["type"] == "logos"]
        for p in params:
            if p["type"] == "logos":
                p["type"] = "number"
        # Complete policy defaults: EVERY tool carries every policy
        # field, explicitly. approval null means "no approval binding"
        # (only legal for read/channel; writes fail closed at call
        # time if a hand-built doc omits it). errors null means no
        # error path declared; on_err null means no routing. Nothing
        # is left for an adapter to guess or default differently.
        entry = {
            "approval": approval,
            "caps": caps,
            "guards": guards,
            "logos_params": logos_params,
            "errors": None,
        }
        if error_codes is not None:
            entry["errors"] = {"codes": error_codes, "on_err": on_err}
            if on_err is not None:
                on_err_lines[name] = line_no
        policy[name] = entry
    if not tools:
        raise CompileError(0, "no tools declared")
    # on_err targets resolve after the whole file is read (forward
    # references allowed), and only to .chan tools: an error path
    # must never trigger a write nobody approved.
    by_name = {t["name"]: t for t in tools}
    for tool_name, line_no in on_err_lines.items():
        target = policy[tool_name]["errors"]["on_err"]
        dest = by_name.get(target)
        if dest is None:
            raise CompileError(
                line_no, f"on_err names unregistered tool: {target} "
                "(registered tools only, errors included)")
        if dest["effect"] != "channel":
            raise CompileError(
                line_no, f"on_err target {target} is a "
                f"{dest['effect']} tool; errors route to .chan "
                "channel tools only — an error must never trigger "
                "an unapproved write")
    return {
        "hum": "0.2",
        "agent": agent,
        "owner": owner,
        "default_approval": default_approval,
        "tools": tools,
        "policy": policy,
    }


def canonical_tools_json(doc):
    """The canonical projection: tools AND policy, ToolDef key
    order preserved. Policy (approval/caps/guards/errors) is part
    of the privilege surface — a projection that silently drops
    it would let a guarded write travel as a bare write, so this
    refuses a document whose policy block is missing instead of
    emitting tools alone."""
    if "policy" not in doc:
        raise ValueError(
            "refusing canonical projection: policy block missing — "
            "tools without their approval/caps/guards must not travel")
    return json.dumps(_canon_obj({
        "agent": doc.get("agent"), "owner": doc.get("owner"),
        "default_approval": doc.get("default_approval"),
        "tools": doc["tools"], "policy": doc["policy"]}),
        indent=2, ensure_ascii=False) + "\n"


def _guard_rhs_key(guard):
    if "state" in guard:
        return ("state", guard["state"])
    if "other_param" in guard:
        return ("param", guard["other_param"])
    return ("value", guard.get("value"))


def _guard_implies(new, old):
    """True only if `new` provably implies `old` (new at least as
    strong). Anything unprovable is False: the diff then flags
    owner review rather than waving a weaker guard through."""
    if new == old:
        return True
    if new.get("param") != old.get("param") or \
            new.get("source") != old.get("source"):
        return False
    nop, oop = new["op"], old["op"]
    if oop == "truthy":
        return (nop == "==" and new.get("value") is True) or \
            (nop == "in" and new["values"] == [True])
    if oop == "in":
        if nop == "in":
            return all(_strict_in(v, old["values"])
                       for v in new["values"])
        if nop == "==" and "value" in new:
            return _strict_in(new["value"], old["values"])
        return False
    if nop == "in":
        # Every allowed value must satisfy the old condition.
        return all(_guard_implies(
            {"param": new["param"], "op": "==", "value": v,
             **({"source": "state"} if new.get("source") else {})},
            old) for v in new["values"])
    if nop == "==" and "value" in new:
        v = new["value"]
        if oop == "==":
            return "value" in old and _strict_in(v, [old["value"]])
        if oop == "!=":
            return "value" in old and not _strict_in(v, [old["value"]])
        if _is_number(v) and _is_number(old.get("value")):
            return {"<=": v <= old["value"], "<": v < old["value"],
                    ">=": v >= old["value"],
                    ">": v > old["value"]}[oop]
        return False
    if nop in ("<=", "<", ">=", ">") and oop in ("<=", "<", ">=", ">"):
        upper = ("<=", "<")
        if (nop in upper) != (oop in upper):
            return False
        if _guard_rhs_key(new) == _guard_rhs_key(old):
            # Same bound: strict implies non-strict, not reverse.
            return nop == oop or (nop in ("<", ">") and
                                  oop in ("<=", ">="))
        nv, ov = new.get("value"), old.get("value")
        if _is_number(nv) and _is_number(ov):
            if nop in upper:
                return nv < ov or (nv == ov and
                                   (nop == oop or nop == "<"))
            return nv > ov or (nv == ov and
                               (nop == oop or nop == ">"))
    return False


def _guards_weaker(old_guards, new_guards):
    """Weakening = some old guard is no longer implied by the new
    set. Removal, a raised bound, an expanded allowlist, or a
    replacement that cannot be proven at least as strong all
    count — owner review, fail-closed."""
    return any(not any(_guard_implies(n, o) for n in new_guards)
               for o in old_guards)


def _caps_weaker(old_caps, new_caps):
    def key(cap):
        return (cap["kind"], cap.get("param"), cap.get("per"))
    new_by = {key(c): c for c in new_caps}
    for cap in old_caps:
        match = new_by.get(key(cap))
        if match is None:
            return True  # cap removed (or period changed)
        if cap["kind"] in ("max", "calls") and \
                match["max"] > cap["max"]:
            return True
        if cap["kind"] == "allowlist" and not all(
                _strict_in(v, cap["values"]) for v in match["values"]):
            return True
    return False


_APPROVAL_RANK = {"exact-args single-use": 3, "exact-args": 2,
                  "each-time": 1}


def diff_manifests(old, new):
    """Privilege diff between two compiled documents.

    Returns (summary_line, detail_lines, escalated_bool).
    """
    def by_name(doc):
        return {t["name"]: t for t in doc["tools"]}
    o, n = by_name(old), by_name(new)
    details, escalated = [], False
    for name in sorted(set(n) - set(o)):
        t = n[name]
        pol = new.get("policy", {}).get(name, {})
        extra = f", approval {pol['approval']}" if pol.get("approval") else ""
        details.append(f"+ {t['register']} {name} ({t['effect']}{extra})")
        if t["effect"] == "write":
            escalated = True
    for name in sorted(set(o) - set(n)):
        t = o[name]
        details.append(f"- {t['register']} {name} ({t['effect']})")
    for name in sorted(set(o) & set(n)):
        if o[name]["effect"] != n[name]["effect"]:
            details.append(f"~ {name}: effect {o[name]['effect']} -> "
                           f"{n[name]['effect']}")
            if n[name]["effect"] == "write":
                escalated = True
        elif o[name] != n[name]:
            details.append(f"~ {name}: definition changed "
                           f"({n[name]['effect']} unchanged)")
        op = old.get("policy", {}).get(name, {})
        np_ = new.get("policy", {}).get(name, {})
        if op != np_:
            details.append(f"~ {name}: policy {op or '{}'} -> {np_ or '{}'}")
            if op.get("approval") and (
                    not np_.get("approval") or
                    _APPROVAL_RANK.get(np_["approval"], 0) <
                    _APPROVAL_RANK.get(op["approval"], 0)):
                escalated = True
            # Removing OR weakening a guard widens privilege —
            # including same-count replacement with a weaker or
            # unprovably-equivalent condition.
            if _guards_weaker(op.get("guards", []),
                              np_.get("guards", [])):
                escalated = True
            if _caps_weaker(op.get("caps", []), np_.get("caps", [])):
                escalated = True
    added_w = sum(1 for d in details if d.startswith("+") and "(write" in d)
    added_r = sum(1 for d in details if d.startswith("+") and "(read" in d)
    added_c = sum(1 for d in details if d.startswith("+") and "(channel" in d)
    removed = sum(1 for d in details if d.startswith("-"))
    if not details:
        summary = "no privilege change"
    else:
        parts = []
        if added_w:
            parts.append(f"+{added_w} write tool{'s' if added_w != 1 else ''}")
        if added_r:
            parts.append(f"+{added_r} read tool{'s' if added_r != 1 else ''}")
        if added_c:
            parts.append(f"+{added_c} channel tool{'s' if added_c != 1 else ''}")
        if removed:
            parts.append(f"-{removed} tool{'s' if removed != 1 else ''}")
        changed = len(details) - added_w - added_r - added_c - removed
        if changed:
            parts.append(f"{changed} change{'s' if changed != 1 else ''}")
        summary = "; ".join(parts)
        if escalated:
            summary += " — PRIVILEGE ESCALATION (owner review)"
    return summary, details, escalated


class AuditLog:
    """Hash-chained JSONL audit, same discipline as the products:
    every decision lands, args hashed, never the content."""

    def __init__(self):
        self.entries = []
        self._prev = "0" * 64

    def record(self, event, tool, detail):
        entry = {"seq": len(self.entries), "event": event, "tool": tool,
                 "detail": detail, "prev": self._prev}
        blob = _canon_json(entry).encode()
        entry["hash"] = hashlib.sha256(blob).hexdigest()
        self._prev = entry["hash"]
        self.entries.append(entry)
        return entry


def _guard_holds(guard, args, state=None):
    """True only if the condition provably holds. Missing values,
    type mismatches, and anything unprovable are False — the call
    is refused unless the guard is satisfied, never the reverse.
    `state.*` reads authoritative harness state only; caller args
    can never satisfy it. `in` membership is strict, no coercion."""
    source = state if guard.get("source") == "state" else args
    if not isinstance(source, dict) or guard["param"] not in source:
        return False
    left = source[guard["param"]]
    dec = _decode_rational(left)
    if dec is not None:
        left = dec
    if _has_non_finite(left):
        return False  # NaN/inf satisfies no guard, not even !=
    op = guard["op"]
    if op == "truthy":
        return left is True
    if op == "in":
        return _strict_in(left, guard["values"])
    if "state" in guard:
        if not isinstance(state, dict) or guard["state"] not in state:
            return False
        right = state[guard["state"]]
    elif "other_param" in guard:
        if guard["other_param"] not in args:
            return False
        right = args[guard["other_param"]]
    else:
        right = guard["value"]
    dec = _decode_rational(right)
    if dec is not None:
        right = dec
    if _has_non_finite(right):
        return False
    # bool is an int subclass; keep the types honest.
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    # Incompatible types satisfy NEITHER == nor != : "x" != 1 must
    # not pass a guard. Compatibility: both numbers, both strings,
    # both bools, both lists, both dicts, or both None.
    def _compat(a, b):
        if _is_number(a) and _is_number(b): return True
        if type(a) is not type(b): return False
        return isinstance(a, (str, bool, list, dict)) or a is None
    if not _compat(left, right):
        return False
    if op in ("==", "!="):
        equal = _strict_in(left, [right])
        return equal if op == "==" else not equal
    if not (_is_number(left) and _is_number(right)):
        # Ordering is numeric only; strings/bools do not order.
        if not (isinstance(left, str) and isinstance(right, str)):
            return False
    if _is_number(left) and _is_number(right):
        # Exact ordering: rationals compare as rationals; a float
        # compares by its exact binary value. No float rounding of
        # 1/3 can make it <= a bound it truly exceeds.
        left, right = Fraction(left), Fraction(right)
    try:
        if op == "<=":
            return left <= right
        if op == ">=":
            return left >= right
        if op == "<":
            return left < right
        if op == ">":
            return left > right
    except TypeError:
        return False
    return False


def _guard_text(guard):
    lhs = ("state." if guard.get("source") == "state" else "") + \
        guard["param"]
    if guard["op"] == "truthy":
        return lhs
    if guard["op"] == "in":
        vals = "|".join(str(v).lower() if isinstance(v, bool)
                        else str(v) for v in guard["values"])
        return f"{lhs} in {vals}"
    if "state" in guard:
        rhs = "state." + guard["state"]
    elif "other_param" in guard:
        rhs = guard["other_param"]
    else:
        rhs = guard.get("value")
        if isinstance(rhs, bool):
            rhs = str(rhs).lower()
    return f"{lhs}{guard['op']}{rhs}"


def _validate_args(tool, args, pol):
    """Typed argument validation, run before guards/caps/approval.
    Returns (normalized_args, error) where error is
    (param, expected, got_type) or None. Unknown args refused —
    a caller-supplied `quota` cannot sneak past a state guard.
    Defaults fill in; logos shadow dicts decode to the value."""
    if not isinstance(args, dict):
        return None, (None, "object", type(args).__name__)
    params = {p["name"]: p for p in tool["params"]}
    for key in args:
        if key not in params:
            return None, (key, "no such param", type(args[key]).__name__)
    if _has_non_finite(args):
        return None, (None, "finite values only", "non_finite")
    normalized = {}
    logos = set(pol.get("logos_params", []))
    for name, param in params.items():
        if name not in args:
            if param["required"]:
                return None, (name, param["type"], "missing")
            # has_default distinguishes explicit null from no default;
            # older docs without the field fall back to default!=null.
            if param.get("has_default", param.get("default") is not None):
                dv = _decode_rational(param.get("default"))
                normalized[name] = dv if dv is not None \
                    else param.get("default")
            continue
        value = args[name]
        if name in logos and isinstance(value, dict) \
                and set(value) != {"$rational"}:
            # {base, digits} shadow of the whole; decode losslessly.
            try:
                base, digits = value["base"], str(value["digits"])
                if not isinstance(base, int) or \
                        isinstance(base, bool) or not 2 <= base <= 36:
                    raise ValueError
                value = parse_shadow(f"{digits}@{base}", 0)
            except (KeyError, TypeError, ValueError, CompileError):
                return None, (name, "logos shadow {base, digits}",
                              "object")
        if name in logos:
            dec = _decode_rational(value)
            if dec is not None:
                value = dec
            elif isinstance(value, float):
                return None, (name, "logos exact rational", "float")
        if not _type_ok(value, param["type"]):
            return None, (name, param["type"], type(value).__name__)
        normalized[name] = value
    return normalized, None


_RATE_WINDOWS = {"hour": 3600.0, "day": 86400.0}


class RateCounter:
    """Sliding-window call counter for `cap calls<=N/hour|day`.

    Monotonic seconds only (wall-clock jumps neither expire nor
    extend a window). Reservation is atomic under a lock: a call
    reserves its slot at the cap stage, so concurrent calls cannot
    both pass the last slot; the slot is refunded if owner approval
    is then refused (the tool never ran). Structured-error outcomes
    keep the slot — the tool ran. In-memory only: a harness that
    needs restart-surviving limits must persist timestamps itself.
    """

    def __init__(self):
        self._hits = {}  # tool -> [monotonic timestamps]
        self._lock = threading.Lock()

    def reserve(self, tool, caps, now):
        """Reserve one slot against every calls cap. Returns the
        violated cap dict, or None if reserved. All-or-nothing."""
        calls = [c for c in caps if c.get("kind") == "calls"]
        if not calls:
            return None
        if not _is_number(now) or isinstance(now, Fraction):
            return calls[0]  # NaN/inf clock: fail closed, never prune
        with self._lock:
            # Independent counter per (tool, window): an hour cap and
            # a day cap never share/prune each other's history.
            for cap in calls:
                window = _RATE_WINDOWS.get(cap.get("per"))
                if window is None or not isinstance(cap.get("max"), int) \
                        or isinstance(cap.get("max"), bool) \
                        or cap["max"] < 0:
                    return cap  # malformed cap: fail closed
                hits = self._hits.setdefault((tool, cap["per"]), [])
                hits[:] = [t for t in hits if t > now - window]
                if len(hits) >= cap["max"]:
                    return cap
            for cap in calls:
                self._hits[(tool, cap["per"])].append(now)
            return None

    def refund(self, tool, now, caps=None):
        with self._lock:
            keys = [(tool, c["per"]) for c in caps
                    if c.get("kind") == "calls"] if caps else \
                   [k for k in self._hits if k[0] == tool]
            for k in keys:
                hits = self._hits.get(k, [])
                if now in hits:
                    hits.remove(now)

    def count(self, tool, per, now):
        window = _RATE_WINDOWS[per]
        with self._lock:
            return sum(1 for t in self._hits.get((tool, per), [])
                       if t > now - window)


class ApprovalGrant:
    """An owner approval proof, minted only by OwnerAuthority.
    Bound to (tool, exact normalized args hash, policy approval mode,
    approver, monotonic expiry, single-use nonce). A caller-supplied
    boolean is not an approval and is refused as approval_required:
    whether approval is needed, and of what mode, is derived from the
    compiled policy — never from the caller."""
    __slots__ = ("tool", "args_hash", "mode", "approver", "nonce",
                 "expires_ns", "mac", "manifest_hash")
    def __init__(self, tool, args_hash, mode, approver, nonce,
                 expires_ns, mac, manifest_hash=""):
        self.tool, self.args_hash, self.mode = tool, args_hash, mode
        self.approver, self.nonce = approver, nonce
        self.expires_ns, self.mac = expires_ns, mac
        self.manifest_hash = manifest_hash

class OwnerAuthority:
    """Harness-side owner authority. The harness constructs this with
    the owner identity from the compiled policy (doc["owner"]) or its
    own trusted configuration, and issues grants only after the owner
    actually approved through an authenticated channel. `verify`
    callback, if given, is the harness's authentication check
    (signature/session); without it, approver must equal owner_id
    exactly — that identity must come from the authenticated
    transport, never from request data. Grants are HMAC-bound with a
    per-authority secret, so a grant cannot be forged or transplanted
    to other args/tools/modes, and single-use nonces are consumed
    here. Expiry is monotonic (time.monotonic_ns), never wall."""
    def __init__(self, owner_id, verify=None, ttl_ns=300_000_000_000,
                 clock_ns=None):
        if not owner_id or not isinstance(owner_id, str):
            raise ValueError("owner_id required")
        if isinstance(ttl_ns, bool) or not isinstance(ttl_ns, int) \
                or ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive integer ns")
        self.owner_id, self.verify_cb = owner_id, verify
        self.ttl_ns = ttl_ns
        self._clock_ns = clock_ns or time.monotonic_ns
        self._secret = secrets.token_bytes(32)
        self._used_nonces = set()
        self._lock = threading.Lock()

    def _mac(self, tool, args_hash, mode, approver, nonce, expires_ns,
             manifest_hash=""):
        msg = _canon_json([tool, args_hash, mode, approver, nonce,
                           expires_ns, manifest_hash]).encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def issue(self, doc, tool_name, args, approver):
        """Mint a grant for one exact call, or raise ValueError.
        The approval MODE comes from the compiled policy; a tool the
        policy does not bind approval for gets no grant."""
        tool = next((t for t in doc.get("tools", [])
                     if t["name"] == tool_name), None)
        if tool is None:
            raise ValueError(f"unknown_tool {tool_name}")
        pol = doc.get("policy", {}).get(tool_name, {})
        mode = pol.get("approval")
        if not _approval_required(tool, pol):
            raise ValueError(f"{tool_name} needs no approval")
        if not mode or mode not in APPROVAL_MODES:
            raise ValueError(f"{tool_name} has no approval binding "
                             "in policy — fail closed")
        if doc.get("owner") and doc["owner"] != self.owner_id:
            raise ValueError("authority owner does not match policy owner")
        if self.verify_cb is not None:
            if not self.verify_cb(approver, tool_name, args):
                raise ValueError("approver not authenticated as owner")
        elif approver != self.owner_id:
            raise ValueError("approver is not the policy owner")
        normalized, error = _validate_args(tool, args, pol)
        if error is not None:
            raise ValueError(f"bad_args: {error}")
        args_hash = _args_hash(normalized)
        manifest_hash = hashlib.sha256(
            _canon_json(doc).encode()).hexdigest()
        nonce = secrets.token_hex(16)
        expires = self._clock_ns() + self.ttl_ns
        return ApprovalGrant(
            tool_name, args_hash, mode, approver, nonce, expires,
            self._mac(tool_name, args_hash, mode, approver, nonce,
                      expires, manifest_hash), manifest_hash)

    def verify_and_consume(self, grant, tool_name, args_hash, mode,
                           manifest_hash=None):
        """(ok, reason). Consumes the nonce for single-use modes
        (exact-args single-use, each-time) on success; exact-args
        grants are reusable until monotonic expiry."""
        if not isinstance(grant, ApprovalGrant):
            return False, "not_a_grant"
        if grant.tool != tool_name or grant.mode != mode:
            return False, "mode_or_tool_mismatch"
        if grant.args_hash != args_hash:
            return False, "args_mismatch"
        if grant.approver != self.owner_id:
            return False, "not_owner"
        if manifest_hash is not None \
                and grant.manifest_hash != manifest_hash:
            return False, "manifest_mismatch"
        expect = self._mac(grant.tool, grant.args_hash, grant.mode,
                           grant.approver, grant.nonce, grant.expires_ns,
                           grant.manifest_hash)
        if not hmac.compare_digest(expect, grant.mac or ""):
            return False, "forged"
        if self._clock_ns() >= grant.expires_ns:
            return False, "expired"
        if mode in ("exact-args single-use", "each-time"):
            with self._lock:
                if grant.nonce in self._used_nonces:
                    return False, "replayed"
                self._used_nonces.add(grant.nonce)
        return True, "ok"

def _approval_required(tool, pol):
    """Derived from policy/register, never the caller: a .san register
    or write effect requires approval even if a hand-built doc claims
    effect=read for a .san tool."""
    return tool.get("effect") == "write" or tool.get("register") == ".san"

def _args_hash(normalized_args):
    return hashlib.sha256(_canon_json(normalized_args).encode()).hexdigest()

def simulate_call(doc, tool_name, args, audit, approval=None,
                  authority=None,
                  outcome=None, state=None, rate_state=None,
                  now=None):
    """Simulate one envelope against a compiled manifest.

    Returns (ok, code, message). Registered tools only; argument
    types validated before guards/caps/approval; caps enforced
    fail-closed. Nothing executes. Approval is derived from the
    compiled policy: a write needs an ApprovalGrant minted by an
    OwnerAuthority for these exact args under the policy's mode.
    approval=True (or any caller boolean) is refused.
    `state` is authoritative harness state for `state.*` guards —
    resolved by the harness, never taken from caller args.
    `outcome={"error": code}` simulates the tool body returning a
    structured error: declared codes return as `err:<code>` (the
    tool ran; on_err routing is audited), undeclared codes are
    refused fail-closed as `undeclared_error`.
    """
    tool = next((t for t in doc["tools"] if t["name"] == tool_name), None)
    args_hash = _args_hash(args if isinstance(args, dict) else
                           {"_args": str(type(args).__name__)})[:16]
    if tool is None:
        audit.record("refused", tool_name,
                     {"code": "unknown_tool", "args_sha256": args_hash})
        return False, "unknown_tool", f"no such tool: {tool_name}"
    pol = doc.get("policy", {}).get(tool_name, {})
    # Typed validation first: a wrong-typed or unknown arg is
    # bad_args, never a guard verdict the caller can probe.
    args, error = _validate_args(tool, args, pol)
    if error is not None:
        param, expected, got = error
        audit.record("refused", tool_name,
                     {"code": "bad_args", "param": param,
                      "expected": expected, "got": got,
                      "args_sha256": args_hash, "ran": False})
        if got == "missing":
            return False, "bad_args", f"missing arg: {param}"
        return False, "bad_args", (
            f"bad arg {param}: expected {expected}, got {got}")
    # Guards run before caps and before any approval prompt: a call
    # whose condition does not hold never reaches the owner.
    for guard in pol.get("guards", []):
        if not _guard_holds(guard, args, state):
            audit.record("refused", tool_name,
                         {"code": "guard_failed",
                          "guard": _guard_text(guard),
                          "args_sha256": args_hash, "ran": False})
            return False, "guard_failed", (
                f"{tool_name} refused: guard "
                f"[{_guard_text(guard)}] does not hold — not run")
    param_names = {pp["name"] for pp in tool["params"]}
    for cap in pol.get("caps", []):
        if cap.get("kind") not in ("max", "allowlist", "calls"):
            audit.record("refused", tool_name,
                         {"code": "cap_exceeded", "kind": cap.get("kind"),
                          "reason": "unknown_cap_kind",
                          "args_sha256": args_hash, "ran": False})
            return False, "cap_exceeded", (
                f"{tool_name} declares unknown cap kind "
                f"{cap.get('kind')!r} — refused fail-closed")
        if cap["kind"] in ("max", "allowlist") \
                and cap.get("param") not in param_names:
            audit.record("refused", tool_name,
                         {"code": "cap_exceeded", "param": cap.get("param"),
                          "reason": "cap_names_unknown_param",
                          "args_sha256": args_hash, "ran": False})
            return False, "cap_exceeded", (
                f"{tool_name} cap names unknown param "
                f"{cap.get('param')!r} — refused fail-closed")
        if cap["kind"] == "max" and cap["param"] in args:
            v = args[cap["param"]]
            size = len(v) if isinstance(v, (str, list)) else v
            cap_max = _decode_rational(cap.get("max"))
            if cap_max is None:
                cap_max = cap.get("max")
            # Non-finite size or bound: NaN is neither <= nor > max,
            # so it must refuse explicitly, never pass by comparison.
            if not _is_number(size) or not _is_number(cap_max) \
                    or Fraction(size) > Fraction(cap_max):
                audit.record("refused", tool_name,
                             {"code": "cap_exceeded", "param": cap["param"],
                              "max": _canon_obj(cap_max)})
                return False, "cap_exceeded", (
                    f"{cap['param']} exceeds cap {cap_max}")
        if cap["kind"] == "allowlist" and cap["param"] in args:
            if not _strict_in(args[cap["param"]], cap["values"]):
                audit.record("refused", tool_name,
                             {"code": "cap_exceeded", "param": cap["param"]})
                return False, "cap_exceeded", (
                    f"{cap['param']} not in allowlist {cap['values']}")
    # Rate caps: counted, not just declared. A calls cap with no
    # counter supplied is refused fail-closed — never silently
    # unenforced. Reservation is atomic; refunded on approval refusal.
    calls_caps = [c for c in pol.get("caps", [])
                  if c.get("kind") == "calls"]
    rate_now = None
    if calls_caps:
        rate_now = time.monotonic() if now is None else now
        if rate_state is None:
            audit.record("refused", tool_name,
                         {"code": "cap_exceeded", "kind": "calls",
                          "reason": "rate_state_required",
                          "args_sha256": args_hash, "ran": False})
            return False, "cap_exceeded", (
                f"{tool_name} declares a calls cap but no rate "
                "counter was supplied — refused fail-closed")
        violated = rate_state.reserve(tool_name, calls_caps, rate_now)
        if violated is not None:
            audit.record("refused", tool_name,
                         {"code": "cap_exceeded", "kind": "calls",
                          "max": violated.get("max"),
                          "per": violated.get("per"),
                          "args_sha256": args_hash, "ran": False})
            return False, "cap_exceeded", (
                f"{tool_name} exceeds cap calls<={violated.get('max')}"
                f"/{violated.get('per')}")
    if _approval_required(tool, pol):
        mode = pol.get("approval")
        ok, reason = False, "no_grant"
        if not mode or mode not in APPROVAL_MODES:
            reason = "no_approval_binding_in_policy"
        elif authority is None:
            reason = "no_authority"
        else:
            ok, reason = authority.verify_and_consume(
                approval, tool_name, _args_hash(args), mode,
                manifest_hash=hashlib.sha256(
                    _canon_json(doc).encode()).hexdigest())
        if not ok:
            if calls_caps:
                rate_state.refund(tool_name, rate_now, calls_caps)
            audit.record("refused", tool_name,
                         {"code": "approval_required",
                          "approval": mode, "reason": reason,
                          "args_sha256": args_hash,
                          "ran": False})
            return False, "approval_required", (
                f"{tool_name} is a .san write; owner approval "
                f"({mode}) required — not run ({reason})")
    if outcome and "error" in outcome:
        code = outcome["error"]
        declared = pol.get("errors")
        if declared is None or (declared["codes"]
                                 and code not in declared["codes"]):
            audit.record("refused", tool_name,
                         {"code": "undeclared_error", "error": code,
                          "args_sha256": args_hash, "ran": True})
            return False, "undeclared_error", (
                f"{tool_name} returned undeclared error {code!r}; "
                "declare it in `| err(code|code)` — fail-closed")
        detail = {"code": code, "args_sha256": args_hash, "ran": True}
        if "on_err" in declared:
            detail["on_err"] = declared["on_err"]
        audit.record("error", tool_name, detail)
        routed = (f"; routed to {declared['on_err']}"
                  if "on_err" in declared else "")
        return False, f"err:{code}", (
            f"{tool_name} returned structured error {code}{routed} "
            "(simulation; nothing executed)")
    audit.record("allowed", tool_name,
                 {"effect": tool["effect"], "args_sha256": args_hash,
                  "guards_passed": len(pol.get("guards", []))})
    return True, "ok", f"{tool_name} would run (simulation; nothing executed)"


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__.splitlines()[0])
        print("usage: humc.py compile FILE.hum [--tools-only]")
        print("       humc.py check OLD.hum NEW.hum [--fail-on-escalation]")
        print("       humc.py call FILE.hum TOOL [--approve-as OWNER_ID]")
        print("              [--args JSON]  owner grant minted by authority")
        print("              [--error CODE]  simulate a structured error")
        print("              [--state JSON]  authoritative harness state")
        print("       humc.py verbs   print the verb->effect table")
        return 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "verbs":
            for effect, verbs in verb_table().items():
                print(f"{effect}: {', '.join(verbs)}")
            print("ambiguous lead verbs must declare [effect ...]; "
                  "unlisted verbs infer from the doc, default read")
            return 0
        if cmd == "compile":
            tools_only = "--tools-only" in rest
            path = [a for a in rest if not a.startswith("--")][0]
            doc = compile_source(open(path).read())
            if tools_only:
                if doc["policy"]:
                    print("refusing --tools-only: policy block "
                          "(approval/caps/guards) would be dropped; "
                          "compile without the flag", file=sys.stderr)
                    return 1
                sys.stdout.write(json.dumps(
                    _canon_obj({"tools": doc["tools"]}), indent=2) + "\n")
            else:
                print(json.dumps(_canon_obj(doc), indent=2,
                                 ensure_ascii=False))
            return 0
        if cmd == "check":
            fail = "--fail-on-escalation" in rest
            paths = [a for a in rest if not a.startswith("--")]
            old = compile_source(open(paths[0]).read())
            new = compile_source(open(paths[1]).read())
            summary, details, escalated = diff_manifests(old, new)
            print(summary)
            for d in details:
                print(" ", d)
            return 1 if (fail and escalated) else 0
        if cmd == "call":
            # No --approved boolean: approval is a grant minted by an
            # OwnerAuthority for the policy owner. --approve-as names
            # the approver identity the (simulating) harness asserts;
            # it must match doc["owner"] when the policy declares one.
            approve_as = None
            args, paths, outcome, state, i = {}, [], None, None, 0
            while i < len(rest):
                if rest[i] == "--approve-as":
                    approve_as = rest[i + 1]
                    i += 2
                elif rest[i] == "--args":
                    args = json.loads(rest[i + 1])
                    i += 2
                elif rest[i] == "--error":
                    outcome = {"error": rest[i + 1]}
                    i += 2
                elif rest[i] == "--state":
                    state = json.loads(rest[i + 1])
                    i += 2
                elif rest[i].startswith("--"):
                    i += 1
                else:
                    paths.append(rest[i])
                    i += 1
            doc = compile_source(open(paths[0]).read())
            audit = AuditLog()
            authority = grant = None
            if approve_as is not None:
                authority = OwnerAuthority(doc.get("owner") or approve_as)
                try:
                    grant = authority.issue(doc, paths[1], args, approve_as)
                except ValueError as e:
                    print(f"REFUSED [approval_required] {e}")
                    return 1
            ok, code, msg = simulate_call(
                doc, paths[1], args, audit, approval=grant,
                authority=authority, outcome=outcome, state=state)
            print(f"{'OK' if ok else 'REFUSED'} [{code}] {msg}")
            for e in audit.entries:
                print("audit:", _canon_json(e))
            return 0 if ok else 1
    except CompileError as e:
        print(f"compile error: {e}", file=sys.stderr)
        return 1
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
