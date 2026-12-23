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
import unicodedata
from fractions import Fraction

REGISTERS = (".san", ".kun", ".chan", ".hum")
REGISTER_EFFECT = {".kun": "read", ".chan": "channel"}  # .san: any effect, approval-gated
EFFECTS = ("read", "write", "channel")
APPROVAL_MODES = ("exact-args single-use", "each-time", "exact-args")
APPROVAL_RANK = {"exact-args single-use": 3, "each-time": 3,
                 "exact-args": 2}
KNOWN_TYPES = {"string", "integer", "number", "boolean", "array",
               "object", "any"}

# Verb sets mirror hum.py infer_effect (leading verb weighs most).
# Published as one table (review pinch #4): authors must be able to
# see exactly which verb implies which effect, in docs, in the
# `verbs` CLI, and inside every mismatch error — never guess.
WRITE_VERBS = {"write", "save", "create", "delete", "send", "publish",
               "deploy", "execute", "update", "remove", "post", "put",
               "set", "add", "mint", "rotate", "revoke", "pay", "move",
               # Synonyms whose absence let a write compile as a read
               # with no approval layer (round-5 audit).
               "erase", "destroy", "drop", "truncate", "edit",
               "modify", "upload", "transfer", "grant", "approve",
               "authorize", "charge", "refund", "withdraw", "deposit",
               "reset", "disable", "enable", "import", "copy",
               "rename", "lock", "unlock", "sign", "issue", "cancel",
               "commit", "push", "merge", "register", "install"}
CHANNEL_VERBS = {"listen", "watch", "receive", "subscribe", "stream",
                 "relay", "nurture", "hold", "await", "on", "broadcast"}
READ_VERBS = {"get", "fetch", "read", "list", "search", "inspect",
              "check", "show", "find", "query", "status", "describe",
              "download", "view"}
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


_IRREGULAR_VERBS = {"sent": "send", "written": "write",
                    "wrote": "write", "paid": "pay", "ran": "run"}


def _verb_base(word):
    """Base form of a lead verb: publishes/deleting/writes/sent must
    not slip past the table by morphology. Only suffix forms that
    land on a table verb count; anything else stays itself."""
    if word in VERB_EFFECT:
        return word
    if word in _IRREGULAR_VERBS:
        return _IRREGULAR_VERBS[word]
    candidates = []
    if word.endswith("ies") and len(word) > 3:
        candidates.append(word[:-3] + "y")
    if word.endswith("es"):
        candidates += [word[:-2], word[:-1]]
    elif word.endswith("s"):
        candidates.append(word[:-1])
    for suffix in ("ing", "ed"):
        if word.endswith(suffix) and len(word) > len(suffix) + 1:
            stem = word[:-len(suffix)]
            candidates += [stem, stem + "e"]
            if len(stem) > 1 and stem[-1] == stem[-2]:
                candidates += [stem[:-1], stem[:-1] + "e"]
    if word.endswith("d"):
        candidates.append(word[:-1])
    for cand in candidates:
        if cand in VERB_EFFECT:
            return cand
    return word


def _name_words(name):
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)
    return re.findall(r"[a-z]+", spaced.lower())


def lead_verb(name):
    words = _name_words(name)
    return _verb_base(words[0]) if words else ""


def infer_effect(name, doc=""):
    """Strongest effect the verbiage states, anywhere it states it:
    the lead verb (morphology-normalized), any exact table verb in
    the rest of the name (fetch_delete is not a read), and any exact
    table verb in the doc (get_x { delete everything } is not a
    read). A weaker lead verb never masks a stronger one; the
    author resolves misleading verbiage with [effect ...] on the
    record. Unlisted verbiage is "unknown", never read: unknown
    must not equal ungated (round 7)."""
    words = _name_words(name)
    effects = set()
    if words:
        lead = _verb_base(words[0])
        if lead in VERB_EFFECT and VERB_EFFECT[lead] != "ambiguous":
            effects.add(VERB_EFFECT[lead])
    # Name words are identifiers: morphology-normalize them too
    # (fetch_deletes is fetch_delete). Doc words are prose: exact
    # table verbs only, so "list updates" stays a read.
    for w in words[1:]:
        base = _verb_base(w)
        if base in VERB_EFFECT and VERB_EFFECT[base] != "ambiguous":
            effects.add(VERB_EFFECT[base])
    for w in re.findall(r"[a-z]+", doc.lower()):
        if w in VERB_EFFECT and VERB_EFFECT[w] != "ambiguous":
            effects.add(VERB_EFFECT[w])
    for effect in ("write", "channel", "read"):
        if effect in effects:
            return effect
    return "unknown"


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
        if parts[0] not in KNOWN_TYPES and parts[0] != "logos":
            raise CompileError(
                line_no, f"unknown return type: {parts[0]!r} (one of "
                + ", ".join(sorted(KNOWN_TYPES | {"logos"})) + ")")
        return parts[0], None
    if len(parts) != 2 or not parts[0]:
        raise CompileError(
            line_no, f"bad return union: {raw!r} (shape: "
            "`-> T | err` or `-> T | err(code|code)`)")
    success, err = parts
    if success not in KNOWN_TYPES and success != "logos":
        raise CompileError(line_no, f"unknown return type: {success!r}")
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

def _canon_obj(obj, _seen=None, _depth=0):
    """Canonical JSON-able form for PROJECTION/display: Fractions
    become $rational, non-finite floats become distinct markers.
    Circular/set/bytes/custom values raise ValueError — structured,
    never a RecursionError/TypeError crash. (Hashing uses the
    type-tagged form below; projection is not a hash input.)"""
    if _depth > 100:
        raise ValueError("value nested too deep")
    if isinstance(obj, Fraction):
        return rational_json(obj)
    if isinstance(obj, float) and not math.isfinite(obj):
        return {"$non_finite": "nan" if math.isnan(obj)
                else ("inf" if obj > 0 else "-inf")}
    if obj is None or isinstance(obj, (bool, int, float, str)):
        if isinstance(obj, str):
            obj.encode("utf-8", "strict")  # surrogates raise ValueError
        return obj
    if isinstance(obj, (dict, list)):
        if _seen is None:
            _seen = set()
        if id(obj) in _seen:
            raise ValueError("circular value refused")
        _seen.add(id(obj))
        try:
            if isinstance(obj, dict):
                # String keys only: str(k) coercion silently merged
                # {1: "a"} into {"1": "b"} (and True into "True"),
                # dropping a value from the projection and colliding
                # audit hashes. The $non_finite marker shape is
                # reserved for actual non-finite floats.
                if set(obj) == {"$non_finite"} and obj["$non_finite"] \
                        in ("nan", "inf", "-inf"):
                    raise ValueError(
                        "reserved $non_finite marker refused as data")
                out = {}
                for k, v in obj.items():
                    if not isinstance(k, str):
                        raise ValueError(
                            f"non-string dict key {type(k).__name__} "
                            "refused (keys are never coerced)")
                    out[k] = _canon_obj(v, _seen, _depth + 1)
                return out
            return [_canon_obj(v, _seen, _depth + 1) for v in obj]
        finally:
            _seen.discard(id(obj))
    raise ValueError(f"non-JSON value {type(obj).__name__} refused")

def _canon_json(obj):
    return json.dumps(_canon_obj(obj), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)

def _tagged_canon(obj, _seen=None, _depth=0):
    """Type-tagged exact canonical form for HASHING (args, manifest,
    MAC, audit). Every type is distinct: 1 != 1.0 != True != "1",
    tuple != list, Fraction(1,2) != {"$rational":[1,2]},
    {1:"a"} != {"1":"a"} != {True:"a"}, -0.0 != 0.0. Circular,
    set/frozenset, bytes and custom objects raise ValueError so
    callers can refuse structured (bad_args) instead of crashing
    or — worse — hashing two different calls to the same approval.
    This algorithm is mirrored in hum_toctou._canon; the manifest
    hash must agree across both."""
    if _depth > 100:
        raise ValueError("value nested too deep")
    if obj is None:
        return ["null"]
    if isinstance(obj, bool):
        return ["bool", obj]
    if isinstance(obj, int):
        return ["int", str(obj)]
    if isinstance(obj, Fraction):
        return ["fraction", str(obj.numerator), str(obj.denominator)]
    if isinstance(obj, float):
        if not math.isfinite(obj):
            return ["non_finite", "nan" if math.isnan(obj)
                    else ("inf" if obj > 0 else "-inf")]
        return ["float", obj.hex()]
    if isinstance(obj, str):
        obj.encode("utf-8", "strict")
        return ["str", obj]
    if isinstance(obj, (list, tuple, dict)):
        if _seen is None:
            _seen = set()
        if id(obj) in _seen:
            raise ValueError("circular value refused")
        _seen.add(id(obj))
        try:
            if isinstance(obj, list):
                return ["list", [_tagged_canon(v, _seen, _depth + 1)
                                  for v in obj]]
            if isinstance(obj, tuple):
                return ["tuple", [_tagged_canon(v, _seen, _depth + 1)
                                   for v in obj]]
            items = []
            for k, v in obj.items():
                if not (k is None or isinstance(
                        k, (str, int, bool, float, Fraction))):
                    raise ValueError(
                        f"unsupported dict key {type(k).__name__}")
                items.append([_tagged_canon(k, _seen, _depth + 1),
                              _tagged_canon(v, _seen, _depth + 1)])
            items.sort(key=lambda kv: json.dumps(kv[0], sort_keys=True))
            return ["dict", items]
        finally:
            _seen.discard(id(obj))
    raise ValueError(f"non-JSON value {type(obj).__name__} refused "
                     "(set/bytes/custom objects are not exact args)")

def _tagged_json(obj):
    return json.dumps(_tagged_canon(obj), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False)

def _exact_value_error(obj, _seen=None, _depth=0):
    """None if obj is exact-args data (JSON types + Fraction/tuple,
    finite, acyclic, utf-8 strings, scalar dict keys), else a
    short reason. Sets/bytes/custom/circular/non-finite refuse."""
    if _depth > 100:
        return "nested too deep"
    if obj is None or isinstance(obj, (bool, int, Fraction)):
        return None
    if isinstance(obj, float):
        return None if math.isfinite(obj) else "non_finite"
    if isinstance(obj, str):
        try:
            obj.encode("utf-8", "strict")
        except UnicodeEncodeError:
            return "string is not utf-8"
        return None
    if isinstance(obj, (list, tuple, dict)):
        if _seen is None:
            _seen = set()
        if id(obj) in _seen:
            return "circular value"
        _seen.add(id(obj))
        try:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if not (k is None or isinstance(
                            k, (str, int, bool))):
                        return f"bad dict key {type(k).__name__}"
                    err = _exact_value_error(k, _seen, _depth + 1) \
                        or _exact_value_error(v, _seen, _depth + 1)
                    if err:
                        return err
                return None
            for v in obj:
                err = _exact_value_error(v, _seen, _depth + 1)
                if err:
                    return err
            return None
        finally:
            _seen.discard(id(obj))
    return f"non-JSON value {type(obj).__name__}"

def _has_non_finite(obj, _seen=None):
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, (dict, list, tuple)):
        if _seen is None:
            _seen = set()
        if id(obj) in _seen:
            return False  # circularity is refused elsewhere, no hang
        _seen.add(id(obj))
        try:
            values = obj.values() if isinstance(obj, dict) else obj
            return any(_has_non_finite(v, _seen) for v in values)
        finally:
            _seen.discard(id(obj))
    return False

def parse_shadow(raw, line_no):
    """A number as a shadow of the whole: `digits@base` is the value
    whose base-`base` projection is `digits`. The value is invariant;
    the base is only the view it was written in. Plain digits are
    base 10. Returns the invariant EXACT value: int when integral,
    otherwise a Fraction (0.1@3 == 1/3 exactly, 1.1@2 == 3/2).
    No float ever enters: a decimal shadow is a rational with
    denominator base**len(frac), reduced."""
    # Bounded literals: an unbounded digit string crashes int()
    # (ValueError, not CompileError) or builds a gigantic rational.
    if len(raw) > 128:
        raise CompileError(line_no, "numeric literal too long "
                           "(128 characters max)")
    if "@" in raw:
        digits, _, base_s = raw.partition("@")
        if len(base_s) > 2 or not base_s.isdigit() \
                or not 2 <= int(base_s) <= 36:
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
    if len(raw) > 128 and not raw.startswith('"'):
        raise CompileError(line_no, "literal too long "
                           "(128 characters max)")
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
    parts = raw.split("|")
    if len(parts) > 1024:
        raise CompileError(line_no, "allowlist too long "
                           "(1024 values max)")
    if any(not v.strip() for v in parts):
        raise CompileError(line_no, "empty allowlist segment "
                           "(a dropped segment is a silent edit)")
    vals = [_parse_literal(v, line_no) for v in parts]
    if not vals:
        raise CompileError(line_no, "empty allowlist")
    for i, v in enumerate(vals):
        if any(_strict_in(v, [w]) for w in vals[:i]):
            raise CompileError(line_no, f"duplicate allowlist "
                               f"value: {v!r}")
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


# Names a param may never take: literal vocabulary (a param named
# `true` hijacked [guard mode==true] into a caller-controlled
# comparison) and the authoritative-state namespace.
_RESERVED_PARAMS = {"true", "false", "null", "state"}


def _parse_params(raw, line_no):
    params, seen = [], set()
    if raw is not None and raw.strip():
        parts = raw.split(",")
        if any(not p.strip() for p in parts):
            raise CompileError(line_no, "empty parameter segment "
                               "(trailing/double comma)")
    else:
        parts = []
    for part in parts:
        part = part.strip()
        m = _PARAM.match(part)
        if not m:
            raise CompileError(line_no, f"bad parameter: {part!r}")
        name = m.group("name")
        if name in _RESERVED_PARAMS:
            raise CompileError(
                line_no, f"reserved parameter name: {name} (literal/"
                "state vocabulary cannot be a caller argument)")
        if name.casefold() in seen:
            raise CompileError(line_no, f"duplicate parameter: {name} "
                               "(case variants shadow each other)")
        seen.add(name.casefold())
        type_name = m.group("type") or "any"
        if type_name not in KNOWN_TYPES and type_name != "logos":
            raise CompileError(
                line_no, f"unknown param type: {type_name!r} (one of "
                + ", ".join(sorted(KNOWN_TYPES | {"logos"})) + ")")
        has_default = m.group("default") is not None
        default = _parse_default(m.group("default"), line_no) \
            if has_default else None
        # Strict: explicit null fits only `any`; a fractional
        # default does not fit integer; no scalar fits array/object.
        # (A default is validated exactly like a supplied arg.)
        if has_default and not _type_ok(default, type_name):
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
        # Reserved literals are literals, never param references
        # (params named true/false/null/state are refused anyway).
        # A bare word that is BOTH a param name and a plausible
        # literal for the left side is ambiguous: [guard mode==live]
        # with a string param `live` silently became a comparison
        # against a caller-controlled argument, satisfiable by
        # setting live=mode. Refuse; quote the literal or rename.
        bare = re.fullmatch(r"[A-Za-z_][\w.-]*", rhs) \
            and rhs not in ("true", "false", "null")
        if bare and rhs in param_types:
            other = param_types[rhs]
            numeric = ("integer", "number", "logos")
            compatible = not type_name or not other \
                or type_name == other or type_name == "any" \
                or other == "any" \
                or (type_name in numeric and other in numeric)
            if compatible and _literal_fits(rhs, type_name):
                raise CompileError(
                    line_no, f"ambiguous guard right side {rhs!r}: "
                    f"the string literal or the {other} param of "
                    f"that name? Write [guard {m.group('param')}"
                    f"{m.group('op')}\"{rhs}\"] for the literal, or "
                    "rename the param")
            if compatible:
                if m.group("op") in ("<", "<=", ">", ">=") and (
                        type_name in ("boolean", "array", "object")
                        or other in ("boolean", "array", "object")):
                    raise CompileError(
                        line_no, "ordering guard on a non-orderable "
                        f"type ({type_name} vs {other})")
                return {**fields, "op": m.group("op"),
                        "other_param": rhs}
            # Param reading is type-incompatible; the literal
            # reading is the only one left — fall through to it.
        value = _parse_literal(rhs, line_no)
        if not _literal_fits(value, type_name):
            raise CompileError(
                line_no, f"guard literal {value!r} does not fit "
                f"type {type_name} of {m.group('param')}")
        if m.group("op") in ("<", "<=", ">", ">=") and (
                type_name in ("boolean", "array", "object")
                or isinstance(value, bool) or value is None):
            raise CompileError(
                line_no, "ordering guard needs orderable operands "
                f"({m.group('param')} is {type_name}, literal "
                f"{value!r} never orders — the guard could never hold)")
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
    """Return (effect_override, approval, caps, guards, on_err,
    stateless)."""
    effect_override, approval, caps, guards, on_err = \
        None, None, [], [], None
    stateless = False
    if raw is None:
        return effect_override, approval, caps, guards, on_err, stateless
    if not raw.strip() or any(not c.strip() for c in raw.split(",")):
        raise CompileError(line_no, "empty clause segment "
                           "([] and trailing/double commas are "
                           "silent edits, not clauses)")
    for clause in raw.split(","):
        clause = clause.strip()
        if clause.startswith("effect "):
            if effect_override is not None:
                raise CompileError(
                    line_no, "duplicate effect clause — the second "
                    "must not silently override the first")
            eff = clause[len("effect "):].strip()
            if eff not in EFFECTS:
                raise CompileError(line_no, f"unknown effect: {eff!r} "
                                   f"(one of {', '.join(EFFECTS)})")
            effect_override = eff
        elif clause.startswith("approval "):
            if approval is not None:
                raise CompileError(
                    line_no, "duplicate approval clause — a weaker "
                    "second binding must not override the first")
            mode = clause[len("approval "):].strip()
            if mode not in APPROVAL_MODES:
                raise CompileError(
                    line_no, f"unknown approval mode: {mode!r} (one of "
                    + ", ".join(APPROVAL_MODES) +
                    "; blanket approval does not exist)")
            approval = mode
        elif _CAP_CALLS.match(clause):
            m = _CAP_CALLS.match(clause)
            if "calls" in param_types:
                raise CompileError(
                    line_no, "ambiguous cap: [cap calls<=N/hour] is "
                    "the rate cap, but a param named `calls` exists "
                    "— rename the param so the bound cannot be "
                    "silently reinterpreted")
            if len(m.group("max")) > 18:
                raise CompileError(line_no, "calls cap too large")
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
            cap_max = parse_shadow(m.group("max"), line_no)
            if cap_max < 0 and param_types[m.group("param")] \
                    in ("string", "array"):
                raise CompileError(
                    line_no, f"cap max {cap_max} on "
                    f"{param_types[m.group('param')]} param "
                    f"{m.group('param')} bounds a length and can "
                    "never hold")
            caps.append({"kind": "max", "param": m.group("param"),
                         "max": cap_max})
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
        elif clause == "stateless":
            if stateless:
                raise CompileError(line_no, "duplicate stateless clause")
            stateless = True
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
    return effect_override, approval, caps, guards, on_err, stateless


def _layers(effect, guards=()):
    layers = ["audit"]
    if guards:
        layers += ["guard"]
    if effect == "write":
        layers += ["approval", "least_privilege"]
    if effect == "channel":
        layers += ["channel_log"]
    return layers


def _name_key(name):
    """Shadowing key: case, unicode normalization, and separator
    spelling must not let a second tool hide behind the first
    (get_x / GET_X / get-x / get.x are one name to any adapter
    that normalizes, so they are one name here)."""
    return re.sub(r"[-._]+", "_",
                  unicodedata.normalize("NFC", name).casefold())


def _valid_name(name):
    return isinstance(name, str) and bool(name) \
        and unicodedata.normalize("NFC", name) == name \
        and re.fullmatch(r"[^\W\d_][\w-]*(?:\.[^\W\d_][\w-]*)*",
                         name, re.UNICODE) is not None


def _check_name(name, line_no, what):
    if not _valid_name(name):
        raise CompileError(
            line_no, f"bad {what} name: {name!r} (letter-led "
            "segments of letters/digits/_/-, dot-separated, "
            "NFC-normalized)")


def compile_source(text):
    """Compile .hum source text to the manifest document (dict).

    Raises CompileError (fail-closed) on any inconsistency.
    """
    if not isinstance(text, str):
        raise CompileError(0, f"source must be text, got "
                           f"{type(text).__name__}")
    if len(text) > 4_000_000:
        raise CompileError(0, "source too large (4M characters max)")
    if text.startswith("\ufeff"):
        text = text[1:]  # encoding marker, not content
    try:
        text.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise CompileError(0, "source is not valid utf-8 text "
                           "(lone surrogates refused)")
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
            _check_name(m.group("name"), line_no, "agent")
            agent["name"] = m.group("name")
            if m.group("base") == "logos":
                # The whole, not one shadow of it: each layer projects
                # numbers in its own base (dynamic-base numerics);
                # values stay invariant across the boundary.
                agent["base"] = "logos"
            elif m.group("base"):
                if len(m.group("base")) > 2:
                    raise CompileError(line_no, "base must be 2..36")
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
            _check_name(m.group("id"), line_no, "owner")
            owner = m.group("id")
            continue
        m = _DEFAULT_APPROVAL.match(line)
        if m:
            if default_approval is not None:
                raise CompileError(
                    line_no, "duplicate owner approval line — a "
                    "second default must not override the first")
            if tools:
                raise CompileError(line_no, "owner approval line "
                                   "must come before tool lines")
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
        _check_name(name, line_no, "tool")
        if _name_key(name) in seen:
            raise CompileError(
                line_no, f"duplicate tool: {name} (case/separator/"
                "normalization variants shadow the first definition)")
        seen.add(_name_key(name))
        params = _parse_params(m.group("params"), line_no)
        doc = (m.group("doc") or "").strip()
        override, approval, caps, guards, on_err, stateless = _parse_clauses(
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

        # Register declares posture. .kun=read, .chan=channel;
        # .san = approval-gated, ANY effect (round-7 ruling, aligned
        # with Ruby/Solidity): a sensitive read/channel is authored
        # .san + [effect read|channel] + approval, never ungated.
        # .hum composes and declares its effect.
        inferred = infer_effect(name, doc)
        lead = lead_verb(name)
        if reg == ".hum":
            if override is None:
                raise CompileError(
                    line_no, f".hum tool {name} composes others; declare "
                    "its effect: [effect read|write|channel]")
            declared = override
        elif reg == ".san":
            declared = override if override is not None else "write"
        else:
            declared = REGISTER_EFFECT[reg]
            if override is not None and override != declared:
                raise CompileError(
                    line_no, f"register {reg} means effect {declared}, but "
                    f"clause says {override} — fix the register, not the "
                    "clause")
        if lead in AMBIGUOUS_VERBS and override is None:
            raise CompileError(
                line_no, f"ambiguous lead verb {lead!r}: its effect "
                "depends on the body, so inference will not guess. "
                f"Declare [effect {declared}] on the record. "
                f"Verb table — {_verb_table_text()}")
        if lead not in VERB_EFFECT and override is None:
            raise CompileError(
                line_no, f"unlisted lead verb {lead!r}: unknown is not "
                "read. Declare [effect "
                f"{declared}] on the record if {declared} is honest, "
                "or rename with a listed verb. "
                f"Verb table — {_verb_table_text()}")
        _strength = {"read": 0, "channel": 1, "write": 2, "unknown": 2}
        if inferred != declared and override is None:
            raise CompileError(
                line_no, f"register/effect mismatch: {reg} declares "
                f"{declared}, but the name/doc reads as {inferred} "
                f"(lead verb {lead!r} -> "
                f"{VERB_EFFECT.get(lead, 'unlisted')}). "
                "Rename the tool, fix the register, or declare "
                f"[effect {declared}] if the verbiage misleads. "
                f"Verb table — {_verb_table_text()}")
        if inferred != "unknown" and \
                _strength.get(inferred, 2) > _strength[declared] \
                and reg != ".san":
            # Known-verb downgrade (delete_* as read/channel): an
            # [effect ...] clause alone no longer ungates it. The
            # honest shape is .san + [effect ...] + approval.
            raise CompileError(
                line_no, f"{name} reads as {inferred} but {reg} would "
                f"run it ungated as {declared}; author it .san with "
                f"[effect {declared}, approval ...] so the downgrade "
                "is gated and on the record, or rename it")
        effect = declared
        if stateless and any(g.get("source") == "state" or g.get("state")
                             for g in guards):
            raise CompileError(line_no, f"{name} declares [stateless] "
                               "but guards on state.* — contradiction")

        if effect == "write" or reg == ".san":
            if approval is not None and default_approval is not None \
                    and APPROVAL_RANK[approval] < \
                    APPROVAL_RANK[default_approval]:
                # Rank matches enforcement (each-time consumes). The owner
                # default is a floor: a per-tool clause weaker than
                # it is a silent downgrade, same as a weaker second
                # approval clause.
                raise CompileError(
                    line_no, f"{name} approval {approval!r} is "
                    f"weaker than the owner default "
                    f"{default_approval!r} — the default is a floor, "
                    "raise the clause or lower the default on the "
                    "record")
            approval = approval or default_approval
            if approval is None:
                raise CompileError(
                    line_no, f"{reg} tool {name} has no approval binding; "
                    "add [approval exact-args single-use] or an "
                    "'owner approval ...' default — writes fail closed")
        elif approval is not None:
            raise CompileError(
                line_no, f"{name} is a {effect} tool; approval clauses "
                "belong on .san / write tools only")

        tools.append({
            "name": name,
            "language": "hum",
            "register": reg,
            "effect": effect,
            "params": params,
            "returns": "number" if returns == "logos" else returns,
            "doc": doc,
            "rhythm": {},
            "layers": _layers("write" if reg == ".san" else effect, guards) + (["channel_log"] if reg == ".san" and effect == "channel" else []),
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
            "stateless": stateless,
            "effect_override": (
                {"declared": declared, "inferred": inferred,
                 "lead_verb": lead} if override is not None else None),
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
        _ov = policy[target].get("effect_override")
        if _ov and _ov.get("inferred") in ("write", "unknown"):
            raise CompileError(
                line_no, f"on_err target {target} carries a "
                f"{_ov.get('inferred')}->channel effect override; "
                "error routing needs an ungated channel with no "
                "downgrade on the record")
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
    if not isinstance(doc, dict) or "policy" not in doc \
            or not isinstance(doc.get("policy"), dict) \
            or not isinstance(doc.get("tools"), list):
        raise ValueError(
            "refusing canonical projection: policy block missing — "
            "tools without their approval/caps/guards must not travel")
    names = [t.get("name") if isinstance(t, dict) else None
             for t in doc["tools"]]
    if len(set(names)) != len(names) or None in names \
            or not all(isinstance(n, str) and n for n in names):
        raise ValueError(
            "refusing canonical projection: duplicate/malformed "
            "tool entries (a read must not shadow a write)")
    if len({_name_key(n) for n in names}) != len(names):
        raise ValueError(
            "refusing canonical projection: tool names shadow each "
            "other under case/separator normalization")
    # Policy must cover exactly the tools, completely: a missing
    # entry or field is dropped guards/caps/approval, an extra
    # entry is unrecognized privilege. Neither travels.
    if set(doc["policy"]) != set(names):
        raise ValueError(
            "refusing canonical projection: policy keys do not "
            "match tool names exactly (missing entry drops "
            "guards/caps; extra entry is unrecognized privilege)")
    for tool in doc["tools"]:
        if tool.get("register") not in REGISTERS \
                or tool.get("effect") not in EFFECTS:
            raise ValueError(
                f"refusing canonical projection: {tool['name']} "
                "has unknown register/effect")
        if tool["register"] in REGISTER_EFFECT and \
                tool["effect"] != REGISTER_EFFECT[tool["register"]]:
            raise ValueError(
                f"refusing canonical projection: {tool['name']} "
                f"register {tool['register']} means "
                f"{REGISTER_EFFECT[tool['register']]}, not "
                f"{tool['effect']} — downgrade refused")
        pol = doc["policy"][tool["name"]]
        if not isinstance(pol, dict) or set(pol) != {
                "approval", "caps", "guards", "logos_params",
                "errors", "effect_override", "stateless"}:
            raise ValueError(
                f"refusing canonical projection: {tool['name']} "
                "policy entry incomplete (approval/caps/guards/"
                "logos_params/errors must all be present)")
        if pol["approval"] is not None \
                and pol["approval"] not in APPROVAL_MODES:
            raise ValueError(
                f"refusing canonical projection: {tool['name']} "
                "unknown approval mode")
        if (tool["effect"] == "write"
                or tool["register"] == ".san") \
                and not pol["approval"]:
            raise ValueError(
                f"refusing canonical projection: write "
                f"{tool['name']} has no approval binding")
        if not isinstance(pol["caps"], list) \
                or not isinstance(pol["guards"], list) \
                or not isinstance(pol["logos_params"], list):
            raise ValueError(
                f"refusing canonical projection: {tool['name']} "
                "caps/guards/logos_params must be lists")
    agent = doc.get("agent")
    if not isinstance(agent, dict) or set(agent) != {"name", "base"} \
            or not (agent["name"] is None
                    or _valid_name(agent["name"])) \
            or not (agent["base"] == "logos"
                    or (isinstance(agent["base"], int)
                        and not isinstance(agent["base"], bool)
                        and 2 <= agent["base"] <= 36)):
        raise ValueError(
            "refusing canonical projection: malformed agent header")
    if not (doc.get("owner") is None
            or _valid_name(doc.get("owner"))):
        raise ValueError(
            "refusing canonical projection: malformed owner")
    if not (doc.get("default_approval") is None
            or doc.get("default_approval") in APPROVAL_MODES):
        raise ValueError(
            "refusing canonical projection: malformed "
            "default_approval")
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
    count — owner review, fail-closed. Malformed guards count as
    weaker (unprovable), never crash the diff."""
    if not isinstance(old_guards, list):
        return bool(old_guards)
    if not isinstance(new_guards, list):
        return bool(old_guards)
    def implies(n, o):
        try:
            return isinstance(n, dict) and isinstance(o, dict) \
                and _guard_implies(n, o)
        except Exception:
            return False
    return any(not any(implies(n, o) for n in new_guards)
               for o in old_guards)


def _cap_at_least_as_strong(new_cap, old_cap):
    try:
        if not isinstance(new_cap, dict) \
                or not isinstance(old_cap, dict):
            return False
        if new_cap.get("kind") != old_cap.get("kind") \
                or new_cap.get("param") != old_cap.get("param") \
                or new_cap.get("per") != old_cap.get("per"):
            return False
        if old_cap["kind"] in ("max", "calls"):
            nv = _decode_rational(new_cap.get("max"))
            ov = _decode_rational(old_cap.get("max"))
            return nv is not None and ov is not None and nv <= ov
        if old_cap["kind"] == "allowlist":
            return isinstance(new_cap.get("values"), list) \
                and isinstance(old_cap.get("values"), list) \
                and all(_strict_in(v, old_cap["values"])
                        for v in new_cap["values"])
        return False  # unknown kind: unprovable, counts weaker
    except Exception:
        return False

def _caps_weaker(old_caps, new_caps):
    """Every old cap needs SOME new cap at least as strong.
    Duplicate caps (same kind/param/period, different bounds) are
    matched individually — a dict keyed by (kind,param,per) would
    keep only the last and hide a weakened duplicate."""
    if not isinstance(old_caps, list):
        return bool(old_caps)
    if not isinstance(new_caps, list):
        return bool(old_caps)
    return any(not any(_cap_at_least_as_strong(n, o)
                       for n in new_caps)
               for o in old_caps)


_APPROVAL_RANK = APPROVAL_RANK  # each-time consumes like single-use
# Type widening lattice: a higher rank accepts strictly more
# values. Incomparable types (string vs boolean...) changing at
# all is widening for review purposes; `any` accepts everything.
_TYPE_RANK = {"integer": 1, "decimal": 2, "logos": 2, "number": 3,
              "any": 4}

def _type_wider(old_type, new_type):
    if old_type == new_type:
        return False
    if new_type == "any":
        return True
    if old_type in _TYPE_RANK and new_type in _TYPE_RANK:
        return _TYPE_RANK[new_type] > _TYPE_RANK[old_type]
    return True  # incomparable change: unprovable narrowing

def _errors_wider(old_errors, new_errors):
    """Error-path widening: gaining an error path, expanding the
    declared codes (or going to any-error `[]`), or gaining /
    changing on_err routing all need owner review."""
    if old_errors is None:
        return new_errors is not None
    if new_errors is None:
        return False
    if not isinstance(old_errors, dict) \
            or not isinstance(new_errors, dict):
        return old_errors != new_errors
    old_codes = old_errors.get("codes")
    new_codes = new_errors.get("codes")
    def _code_set(codes):
        if not isinstance(codes, list) \
                or not all(isinstance(c, str) for c in codes):
            return None  # malformed: unprovable, never crash
        return set(codes)
    old_set, new_set = _code_set(old_codes), _code_set(new_codes)
    if old_set is None or new_set is None:
        return old_errors != new_errors
    if old_set:
        if not new_set:
            return True  # declared codes -> any error
        if not new_set <= old_set:
            return True
    if new_errors.get("on_err") != old_errors.get("on_err") \
            and new_errors.get("on_err") is not None:
        return True
    return False

def diff_manifests(old, new):
    """Privilege diff between two compiled documents.

    Returns (summary_line, detail_lines, escalated_bool).
    Escalation (owner review) covers: added writes, effect
    widening, approval weakening, guard/cap weakening, OWNER
    change, param type/required/default widening, logos-param
    removal (exact -> float-accepting), error-path widening, and
    duplicate/malformed manifests that cannot be diffed safely.
    """
    details, escalated = [], False
    def tools_of(doc, label):
        nonlocal escalated
        if not isinstance(doc, dict) \
                or not isinstance(doc.get("tools"), list):
            details.append(f"! {label} manifest malformed")
            escalated = True
            return {}
        by_name = {}
        for t in doc["tools"]:
            if not isinstance(t, dict) \
                    or not _valid_name(t.get("name")):
                # A name with a newline could spoof diff lines in
                # the owner-review output; malformed names are
                # escalated and never echoed raw.
                details.append(f"! {label} manifest has a "
                               "malformed tool entry")
                escalated = True
                continue
            if t["name"] in by_name:
                details.append(f"! {label} manifest duplicates "
                               f"tool {t['name']} (shadowing)")
                escalated = True
                continue
            by_name[t["name"]] = t
        return by_name
    o, n = tools_of(old, "old"), tools_of(new, "new")
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    if old.get("owner") != new.get("owner"):
        details.append(f"~ owner {old.get('owner')!r} -> "
                       f"{new.get('owner')!r}")
        escalated = True  # who approves changed: always review
    old_da, new_da = old.get("default_approval"), \
        new.get("default_approval")
    if old_da != new_da:
        details.append(f"~ default approval {old_da!r} -> {new_da!r}")
        if old_da and _APPROVAL_RANK.get(new_da, 0) < \
                _APPROVAL_RANK.get(old_da, 0):
            escalated = True
    if old.get("agent") != new.get("agent"):
        details.append(f"~ agent {old.get('agent')} -> "
                       f"{new.get('agent')}")
        escalated = True  # who/what the agent is: always review
    for label, doc, by_name in (("old", old, o), ("new", new, n)):
        pol_keys = set(doc["policy"]) \
            if isinstance(doc.get("policy"), dict) else None
        if pol_keys != set(by_name):
            details.append(f"! {label} manifest policy keys do not "
                           "match its tools (dropped or extra "
                           "privilege)")
            escalated = True
    for name in sorted(set(n) - set(o)):
        t = n[name]
        pol = new.get("policy", {}).get(name, {}) \
            if isinstance(new.get("policy"), dict) else {}
        if not isinstance(pol, dict):
            pol = {}
        extra = f", approval {pol['approval']}" if pol.get("approval") else ""
        details.append(f"+ {t.get('register')} {name} "
                       f"({t.get('effect')}{extra})")
        if t.get("effect") == "write":
            escalated = True
    for name in sorted(set(o) - set(n)):
        t = o[name]
        details.append(f"- {t.get('register')} {name} "
                       f"({t.get('effect')})")
    for name in sorted(set(o) & set(n)):
        ot, nt = o[name], n[name]
        if ot.get("effect") != nt.get("effect"):
            details.append(f"~ {name}: effect {ot.get('effect')} -> "
                           f"{nt.get('effect')}")
            # Narrowing only when landing on read; write->channel
            # drops approval, read->channel/write gains privilege.
            if nt.get("effect") != "read":
                escalated = True
        elif ot.get("register") != nt.get("register"):
            details.append(f"~ {name}: register "
                           f"{ot.get('register')} -> "
                           f"{nt.get('register')}")
            escalated = True
        elif ot != nt:
            details.append(f"~ {name}: definition changed "
                           f"({nt.get('effect')} unchanged)")
        # Param-level widening.
        # Layer removal drops a defense an adapter may key on,
        # even when policy still carries the binding.
        old_layers = ot.get("layers")
        new_layers = nt.get("layers")
        if isinstance(old_layers, list) and old_layers and not (
                isinstance(new_layers, list)
                and set(map(str, old_layers))
                <= set(map(str, new_layers))):
            details.append(f"~ {name}: layers removed "
                           f"{old_layers} -> {new_layers}")
            escalated = True
        def params_of(t, label):
            out = {}
            if isinstance(t.get("params"), list):
                for p in t["params"]:
                    if isinstance(p, dict) \
                            and isinstance(p.get("name"), str):
                        if p["name"] in out:
                            details.append(
                                f"! {label} {name} duplicates param "
                                f"{p['name']} (shadowing)")
                            nonlocal_escalate()
                        out[p["name"]] = p
            return out
        def nonlocal_escalate():
            nonlocal escalated
            escalated = True
        op_params = params_of(ot, "old")
        np_params = params_of(nt, "new")
        for pname in sorted(set(np_params) - set(op_params)):
            details.append(f"~ {name}: param +{pname} "
                           f"({np_params[pname].get('type')})")
            if not np_params[pname].get("required"):
                escalated = True  # new optional call surface
        for pname in sorted(set(op_params) & set(np_params)):
            op_, np__ = op_params[pname], np_params[pname]
            if _type_wider(op_.get("type"), np__.get("type")):
                details.append(
                    f"~ {name}.{pname}: type {op_.get('type')} -> "
                    f"{np__.get('type')} (wider)")
                escalated = True
            if op_.get("required") and not np__.get("required"):
                details.append(f"~ {name}.{pname}: required -> "
                               "optional")
                escalated = True
            old_has = op_.get("has_default",
                              op_.get("default") is not None)
            new_has = np__.get("has_default",
                              np__.get("default") is not None)
            try:
                default_changed = new_has and _tagged_canon(
                    op_.get("default")) != _tagged_canon(
                        np__.get("default"))
            except ValueError:
                default_changed = True
            if old_has != new_has or default_changed:
                details.append(f"~ {name}.{pname}: default changed")
                escalated = True
        if _type_wider(ot.get("returns"), nt.get("returns")) \
                and ot.get("returns") != nt.get("returns"):
            details.append(f"~ {name}: returns {ot.get('returns')} "
                           f"-> {nt.get('returns')} (wider)")
            escalated = True
        op = old.get("policy", {}).get(name, {}) \
            if isinstance(old.get("policy"), dict) else {}
        np_ = new.get("policy", {}).get(name, {}) \
            if isinstance(new.get("policy"), dict) else {}
        if not isinstance(op, dict):
            op, escalated = {}, True
        if not isinstance(np_, dict):
            np_, escalated = {}, True
        if op != np_:
            details.append(f"~ {name}: policy changed")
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
            def _logos_set(pol):
                raw = pol.get("logos_params")
                if raw is None:
                    return set()
                if not isinstance(raw, list) or not all(
                        isinstance(x, str) for x in raw):
                    return None  # malformed: unprovable, no crash
                return set(raw)
            old_logos, new_logos = _logos_set(op), _logos_set(np_)
            if old_logos is None or new_logos is None:
                details.append(f"~ {name}: malformed logos_params")
                escalated = True
                old_logos = old_logos or set()
                new_logos = new_logos or set()
            if old_logos - new_logos:
                details.append(
                    f"~ {name}: logos params removed "
                    f"{sorted(old_logos - new_logos)} "
                    "(exact rational -> float-accepting)")
                escalated = True
            if np_.get("effect_override") != op.get("effect_override") \
                    and np_.get("effect_override"):
                details.append(f"~ {name}: effect override "
                               f"{np_['effect_override']}")
                escalated = True
            if _errors_wider(op.get("errors"), np_.get("errors")):
                details.append(f"~ {name}: error path widened")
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
    """HMAC-chained audit (round 7): keyed, exact-shape, anchored
    verify. Default key is ephemeral per-instance (in-process
    verify; file-only forgery fails). Supply key= (>=16 bytes) +
    log_id= for durable/cross-process verification. Entries are
    copies on read; verify(entries) without expected_head/len
    refuses external entries (truncation must not verify)."""

    def __init__(self, key=None, log_id=None):
        if key is None:
            key = secrets.token_bytes(32)
            self._ephemeral = True
        else:
            if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
                raise ValueError("audit key must be >=16 bytes")
            key = bytes(key); self._ephemeral = False
        self._key = key
        self._log_id = log_id or secrets.token_hex(8)
        self._entries = []
        self._prev = "0" * 64
        self._lock = threading.Lock()

    @property
    def entries(self):
        with self._lock:
            return [dict(e) for e in self._entries]

    @property
    def log_id(self):
        return self._log_id

    def _mac(self, entry):
        msg = b".hum/auditlog/v1\x00" + self._log_id.encode() + b"\x00" \
            + _canon_json(entry).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def record(self, event, tool, detail):
        with self._lock:
            entry = {"seq": len(self._entries), "event": event,
                     "tool": tool, "detail": detail,
                     "prev": self._prev}
            entry["hash"] = self._mac(entry)
            self._prev = entry["hash"]
            self._entries.append(entry)
            return dict(entry)

    def export(self):
        with self._lock:
            return ([dict(e) for e in self._entries],
                    self._prev, len(self._entries))

    def verify(self, entries=None, expected_head=None,
               expected_len=None):
        if entries is None:
            entries, head, n = self.export()
            expected_head = head if expected_head is None else expected_head
            expected_len = n if expected_len is None else expected_len
        elif expected_head is None or expected_len is None:
            return False  # unanchored external log: truncation risk
        if not isinstance(entries, list) or len(entries) != expected_len:
            return False
        prev = "0" * 64
        for i, entry in enumerate(entries):
            if not isinstance(entry, dict) or set(entry) != {
                    "seq", "event", "tool", "detail", "prev", "hash"}:
                return False
            if type(entry["seq"]) is not int or entry["seq"] != i \
                    or entry["prev"] != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            try:
                digest = self._mac(body)
            except (ValueError, TypeError):
                return False
            if not isinstance(entry["hash"], str) or \
                    not hmac.compare_digest(digest, entry["hash"]):
                return False
            prev = entry["hash"]
        return prev == expected_head


_GUARD_OPS = ("==", "!=", "<", "<=", ">", ">=", "in", "truthy")

def _guard_shape_error(guard, param_names=None):
    """None if the guard dict is well-formed, else a reason.
    Malformed guards (hand-built docs) refuse structured
    malformed_guard — never KeyError, never silently pass."""
    if not isinstance(guard, dict):
        return "guard is not an object"
    if set(guard) - {"param", "source", "op", "value", "state",
                     "other_param", "values"}:
        return "guard has unknown fields"
    if not isinstance(guard.get("param"), str) or not guard["param"]:
        return "guard param missing"
    if guard.get("source", "args") not in ("args", "state"):
        return "guard source unknown"
    if guard.get("source", "args") == "args" \
            and param_names is not None \
            and guard["param"] not in param_names:
        return "guard names unknown param"
    op = guard.get("op")
    if op not in _GUARD_OPS:
        return "guard op unknown"
    # Key presence, not non-null: [guard x==null] is a real guard
    # whose value is None.
    rhs = [k for k in ("value", "state", "other_param", "values")
           if k in guard]
    if op == "truthy":
        if rhs:
            return "truthy guard takes no right side"
    elif op == "in":
        if rhs != ["values"] or not isinstance(guard["values"], list) \
                or not guard["values"]:
            return "in guard needs non-empty values"
        if _exact_value_error(guard["values"]):
            return "guard values are not exact data"
    else:
        if len(rhs) != 1 or rhs[0] == "values":
            return "comparison guard needs exactly one right side"
        if rhs[0] == "value" and _exact_value_error(guard["value"]):
            return "guard value is not exact data"
        if rhs[0] in ("state", "other_param") and not (
                isinstance(guard[rhs[0]], str) and guard[rhs[0]]):
            return f"guard {rhs[0]} must be a name"
        if rhs[0] == "other_param" and param_names is not None \
                and guard["other_param"] not in param_names:
            return "guard other_param is not a param"
    return None

def _guard_holds(guard, args, state=None):
    """True only if the condition provably holds. Missing values,
    type mismatches, and anything unprovable are False — the call
    is refused unless the guard is satisfied, never the reverse.
    `state.*` reads authoritative harness state only; caller args
    can never satisfy it. `in` membership is strict, no coercion."""
    if _guard_shape_error(guard) is not None:
        return False
    if not isinstance(args, dict):
        return False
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
    if not isinstance(guard, dict) \
            or _guard_shape_error(guard) is not None:
        return "<malformed guard>"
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
    Defaults fill in and are validated EXACTLY like supplied args
    (type, finiteness, exact-data): a hand-built doc cannot smuggle
    a NaN/wrong-typed default past the checks a caller faces.
    Logos shadow dicts decode to the value. Circular/set/bytes/
    custom values anywhere in args refuse bad_args."""
    if not isinstance(args, dict):
        return None, (None, "object", type(args).__name__)
    if not isinstance(tool, dict) \
            or not isinstance(tool.get("params"), list) \
            or not isinstance(pol, dict):
        return None, (None, "well-formed tool/policy", "malformed")
    params = {}
    for p in tool["params"]:
        if not isinstance(p, dict) \
                or not isinstance(p.get("name"), str) \
                or p.get("type") not in KNOWN_TYPES | {"logos"} \
                or not isinstance(p.get("required"), bool) \
                or p["name"] in params:
            return None, (None, "well-formed params", "malformed")
        if "has_default" in p \
                and not isinstance(p["has_default"], bool):
            return None, (p["name"], "boolean has_default",
                          type(p["has_default"]).__name__)
        params[p["name"]] = p
    for key in args:
        if key not in params:
            return None, (key if isinstance(key, str) else repr(key),
                          "no such param", type(args[key]).__name__)
    logos_raw = pol.get("logos_params", [])
    if not isinstance(logos_raw, list) or not all(
            isinstance(x, str) for x in logos_raw):
        return None, (None, "logos_params list", "malformed")
    logos = set(logos_raw)
    normalized = {}
    for name, param in params.items():
        if name not in args:
            if param["required"]:
                return None, (name, param["type"], "missing")
            # has_default distinguishes explicit null from no default;
            # older docs without the field fall back to default!=null.
            if not param.get("has_default",
                             param.get("default") is not None):
                continue
            value = param.get("default")
            is_default = True
        else:
            value = args[name]
            is_default = False
        if name in logos and isinstance(value, dict) \
                and set(value) != {"$rational"}:
            # {base, digits} shadow of the whole; decode losslessly.
            # Exactly those two keys; digits is text (or an int whose
            # decimal spelling is the digits).
            try:
                if set(value) != {"base", "digits"}:
                    raise ValueError
                base, digits = value["base"], value["digits"]
                if isinstance(digits, int) \
                        and not isinstance(digits, bool):
                    digits = str(digits)
                if not isinstance(base, int) or \
                        isinstance(base, bool) or not 2 <= base <= 36 \
                        or not isinstance(digits, str) \
                        or not digits or len(digits) > 128:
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
        err = _exact_value_error(value)
        if err is not None:
            return None, (name, "exact finite JSON value", err)
        type_name = "logos" if name in logos else param["type"]
        if not _type_ok(value, type_name):
            return None, (name, param["type"],
                          ("default:" if is_default else "")
                          + type(value).__name__)
        normalized[name] = value
    return normalized, None


_RATE_WINDOWS = {"hour": 3600.0, "day": 86400.0}


class RateCounter:
    """Sliding-window call counter for `cap calls<=N/hour|day`.

    Monotonic seconds only (wall-clock jumps neither expire nor
    extend a window). `now` is harness-injected monotonic time;
    the counter enforces it never rewinds: a `now` earlier than
    any previously seen refuses (fail closed, no pruning), so a
    caller cannot rewind the clock to resurrect spent slots. A
    far-future jump is accepted once (a legitimately idle harness
    looks the same) but then poisons the counter for earlier
    times — subsequent real calls refuse rather than pass.
    Reservation is atomic under a lock: a call reserves its slot
    at the cap stage, so concurrent calls cannot both pass the
    last slot; the slot is refunded if owner approval is then
    refused (the tool never ran). Structured-error outcomes keep
    the slot — the tool ran. In-memory only: a harness that needs
    restart-surviving limits must persist timestamps itself.
    """

    def __init__(self):
        self._hits = {}  # (tool, per) -> [monotonic timestamps]
        self._lock = threading.Lock()
        self.last_now = None

    def reserve(self, tool, caps, now):
        """Reserve one slot against every calls cap. Returns the
        violated cap dict, or None if reserved. All-or-nothing.
        Malformed caps and rewound/non-finite clocks fail closed
        by returning a cap (the caller refuses cap_exceeded)."""
        if not isinstance(tool, str) or not isinstance(caps, list):
            return {"kind": "calls", "max": 0, "per": None}
        calls = [c for c in caps if isinstance(c, dict)
                 and c.get("kind") == "calls"]
        if len(calls) != len([c for c in caps
                              if isinstance(c, dict)]):
            return {"kind": "calls", "max": 0, "per": None}
        if not calls:
            return None
        if not _is_number(now) or isinstance(now, Fraction):
            return calls[0]  # NaN/inf clock: fail closed, never prune
        with self._lock:
            if self.last_now is not None and now < self.last_now:
                return calls[0]  # clock rewind: refuse, never prune
            self.last_now = now
            # Independent counter per (tool, window): an hour cap and
            # a day cap never share/prune each other's history.
            # Duplicate caps on one window share ONE hit list and
            # reserve ONE slot, checked against every bound.
            windows = {}
            for cap in calls:
                window = _RATE_WINDOWS.get(cap.get("per"))
                if window is None or not isinstance(cap.get("max"), int) \
                        or isinstance(cap.get("max"), bool) \
                        or cap["max"] < 0:
                    return cap  # malformed cap: fail closed
                hits = self._hits.setdefault((tool, cap["per"]), [])
                hits[:] = [t for t in hits if t > now - window]
                windows[cap["per"]] = hits
                if len(hits) >= cap["max"]:
                    return cap
            for hits in windows.values():
                hits.append(now)
            return None

    def refund(self, tool, now, caps=None):
        with self._lock:
            if caps:
                keys = list({(tool, c["per"]) for c in caps
                             if isinstance(c, dict)
                             and c.get("kind") == "calls"
                             and c.get("per") in _RATE_WINDOWS})
            else:
                keys = [k for k in self._hits if k[0] == tool]
            for k in keys:
                hits = self._hits.get(k, [])
                if now in hits:
                    hits.remove(now)

    def count(self, tool, per, now):
        if per not in _RATE_WINDOWS:
            raise ValueError(f"bad rate window {per!r}")
        if not _is_number(now) or isinstance(now, Fraction):
            raise ValueError("now must be finite monotonic seconds")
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
    (or an authenticated DELEGATE) actually approved through an
    authenticated channel. `verify` callback, if given, is the
    harness's authentication check (signature/session) and may
    authenticate delegates — grants it mints for a delegate verify
    here, because the HMAC proves this authority issued them after
    that check. Without a callback, approver must equal owner_id
    exactly — that identity must come from the authenticated
    transport, never from request data. Grants are HMAC-bound with
    a per-authority secret, so a grant cannot be forged or
    transplanted to other args/tools/modes, and single-use nonces
    are consumed here. Expiry is monotonic, never wall; a rewound
    or malformed clock reading fails closed."""
    def __init__(self, owner_id, verify=None, ttl_ns=300_000_000_000,
                 clock_ns=None):
        if not owner_id or not isinstance(owner_id, str):
            raise ValueError("owner_id required")
        if isinstance(ttl_ns, bool) or not isinstance(ttl_ns, int) \
                or ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive integer ns")
        if verify is not None and not callable(verify):
            raise ValueError("verify must be callable")
        if clock_ns is not None and not callable(clock_ns):
            raise ValueError("clock_ns must be callable")
        self.owner_id, self.verify_cb = owner_id, verify
        self.ttl_ns = ttl_ns
        self._clock_ns = clock_ns or time.monotonic_ns
        self._secret = secrets.token_bytes(32)
        self._used_nonces = set()
        self._lock = threading.Lock()
        self._last_now = None

    def _now(self):
        """Validated monotonic reading; None if malformed/rewound."""
        try:
            now = self._clock_ns()
        except Exception:
            return None
        if isinstance(now, bool) or not isinstance(now, int):
            return None
        with self._lock:
            if self._last_now is not None and now < self._last_now:
                return None  # rewind: fail closed, keep high-water
            self._last_now = now
        return now

    def _mac(self, tool, args_hash, mode, approver, nonce, expires_ns,
             manifest_hash=""):
        msg = _tagged_json([tool, args_hash, mode, approver, nonce,
                            expires_ns, manifest_hash]).encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def issue(self, doc, tool_name, args, approver):
        """Mint a grant for one exact call, or raise ValueError.
        The approval MODE comes from the compiled policy; a tool
        with no approval binding and no write effect gets no grant.
        A binding on any tool (even a read) is honored: it gets a
        grant, and simulate_call will require it."""
        if not isinstance(doc, dict) \
                or not isinstance(doc.get("tools"), list):
            raise ValueError("malformed manifest")
        matches = [t for t in doc["tools"] if isinstance(t, dict)
                   and t.get("name") == tool_name]
        if not matches:
            raise ValueError(f"unknown_tool {tool_name}")
        if len(matches) > 1:
            raise ValueError(f"duplicate tool {tool_name} — refuse")
        tool = matches[0]
        if tool.get("effect") not in EFFECTS \
                or tool.get("register") not in REGISTERS:
            raise ValueError(f"{tool_name} has unknown "
                             "effect/register — fail closed")
        policy = doc.get("policy")
        if not isinstance(policy, dict) \
                or not isinstance(policy.get(tool_name), dict):
            raise ValueError(f"{tool_name} has no policy entry "
                             "— fail closed")
        pol = policy[tool_name]
        if tool["register"] in REGISTER_EFFECT and \
                tool["effect"] != REGISTER_EFFECT[tool["register"]]:
            raise ValueError(
                f"{tool_name} register {tool['register']} means "
                f"{REGISTER_EFFECT[tool['register']]}, not "
                f"{tool['effect']} — downgrade refused")
        if set(pol) != {"approval", "caps", "guards",
                        "logos_params", "errors", "effect_override", "stateless"}:
            raise ValueError(f"{tool_name} policy entry incomplete "
                             "— fail closed")
        mode = pol.get("approval")
        if not _approval_required(tool, pol):
            raise ValueError(f"{tool_name} needs no approval")
        if not mode or mode not in APPROVAL_MODES:
            raise ValueError(f"{tool_name} has no approval binding "
                             "in policy — fail closed")
        if doc.get("owner") and doc["owner"] != self.owner_id:
            raise ValueError("authority owner does not match policy owner")
        if not isinstance(approver, str) or not approver:
            raise ValueError("approver identity required")
        if self.verify_cb is not None:
            try:
                authenticated = self.verify_cb(approver, tool_name,
                                               args)
            except Exception:
                authenticated = False
            if not authenticated:
                raise ValueError("approver not authenticated")
        elif approver != self.owner_id:
            raise ValueError("approver is not the policy owner")
        normalized, error = _validate_args(tool, args, pol)
        if error is not None:
            raise ValueError(f"bad_args: {error}")
        now = self._now()
        if now is None:
            raise ValueError("clock malformed or rewound")
        args_hash = _args_hash(normalized)
        manifest_hash = _manifest_hash(doc)
        nonce = secrets.token_hex(16)
        expires = now + self.ttl_ns
        return ApprovalGrant(
            tool_name, args_hash, mode, approver, nonce, expires,
            self._mac(tool_name, args_hash, mode, approver, nonce,
                      expires, manifest_hash), manifest_hash)

    def _claims(self, grant):
        """Snapshot grant fields ONCE, exact types only: subclass
        properties re-read at MAC/expiry/replay stages must not
        present different values (round-7 audit)."""
        if type(grant) is not ApprovalGrant:
            return None
        try:
            vals = (grant.tool, grant.args_hash, grant.mode,
                    grant.approver, grant.nonce, grant.expires_ns,
                    grant.mac, grant.manifest_hash)
        except Exception:
            return None
        if not all(type(x) is str for x in
                   vals[:5] + vals[6:]) or type(vals[5]) is not int:
            return None
        return vals

    def verify(self, grant, tool_name, args_hash, mode,
               manifest_hash=None):
        c = self._claims(grant)
        if c is None:
            return False, "forged"
        tool, ah, gmode, approver, nonce, expires, mac, mh = c
        if tool != tool_name or gmode != mode:
            return False, "mode_or_tool_mismatch"
        if ah != args_hash:
            return False, "args_mismatch"
        if manifest_hash is not None and mh != manifest_hash:
            return False, "manifest_mismatch"
        expect = self._mac(tool, ah, gmode, approver, nonce,
                           expires, mh)
        if not hmac.compare_digest(expect, mac):
            return False, "forged"
        now = self._now()
        if now is None or now >= expires:
            return False, "expired"
        if mode in ("exact-args single-use", "each-time"):
            with self._lock:
                if nonce in self._used_nonces:
                    return False, "replayed"
        return True, "ok"

    def consume(self, grant, tool_name, args_hash, mode,
                manifest_hash=None):
        c = self._claims(grant)
        if c is None:
            return False, "forged"
        ok, reason = self.verify(grant, tool_name, args_hash, mode,
                                 manifest_hash=manifest_hash)
        if not ok:
            return False, reason
        if mode in ("exact-args single-use", "each-time"):
            with self._lock:
                if c[4] in self._used_nonces:
                    return False, "replayed"
                self._used_nonces.add(c[4])
        return True, "ok"

    def verify_and_consume(self, grant, tool_name, args_hash, mode,
                           manifest_hash=None):
        return self.consume(grant, tool_name, args_hash, mode,
                            manifest_hash=manifest_hash)

def _approval_required(tool, pol):
    """Derived from policy/register, never the caller: a .san register
    or write effect requires approval even if a hand-built doc claims
    effect=read for a .san tool — and an approval BINDING present in
    policy requires approval whatever the effect claims."""
    if not isinstance(tool, dict):
        return True
    if tool.get("effect") == "write" or tool.get("register") == ".san":
        return True
    return isinstance(pol, dict) and pol.get("approval") is not None

def _state_dependent(tool, pol):
    """State-dependent = not declared [stateless] and (non-read
    effect, .san register, or an approval binding) — the gate's
    definition (hum_toctou._state_dependent_write), so simulate
    rehearses the same snapshot requirement execution enforces.
    A write with no state guard still depends on the state it
    mutates; [stateless] is the on-record exemption."""
    if isinstance(pol, dict) and pol.get("stateless") is True:
        return False
    if not isinstance(tool, dict):
        return True
    return tool.get("effect") != "read" \
        or tool.get("register") == ".san" \
        or (isinstance(pol, dict) and pol.get("approval") is not None)

def _args_hash(normalized_args):
    """Exact-args hash, type-tagged: {1:"a"} != {"1":"a"},
    (1,2) != [1,2], Fraction(1,2) != {"$rational":[1,2]}.
    Raises ValueError on circular/set/non-JSON args."""
    return hashlib.sha256(
        _tagged_json(normalized_args).encode()).hexdigest()

def _manifest_hash(doc):
    """Manifest hash, type-tagged. Mirrored by hum_toctou._hash so
    a grant minted here verifies at the two-phase gate."""
    return hashlib.sha256(_tagged_json(doc).encode()).hexdigest()

def _cap_shape_error(cap, param_names):
    """None if well-formed, else reason. Unknown kind is its own
    reason so the caller can keep the cap_exceeded code for it."""
    if not isinstance(cap, dict):
        return "cap is not an object"
    if set(cap) - {"kind", "param", "max", "per", "values"}:
        return "cap has unknown fields"
    kind = cap.get("kind")
    if kind not in ("max", "allowlist", "calls"):
        return "unknown_cap_kind"
    if kind == "calls":
        if cap.get("param") is not None \
                or cap.get("values") is not None:
            return "calls cap takes no param/values"
        if cap.get("per") not in ("hour", "day"):
            return "calls cap period unknown"
        if isinstance(cap.get("max"), bool) \
                or not isinstance(cap.get("max"), int) \
                or cap["max"] < 0:
            return "calls cap max must be a non-negative integer"
        return None
    if cap.get("param") not in param_names:
        return "cap_names_unknown_param"
    if kind == "max":
        if cap.get("per") is not None \
                or cap.get("values") is not None:
            return "max cap takes no per/values"
        if "max" not in cap:
            return "max cap needs a max"
        cap_max = _decode_rational(cap.get("max"))
        if cap_max is None or not _is_number(cap_max):
            return "cap max must be an exact finite number"
        return None
    # allowlist
    if cap.get("per") is not None or cap.get("max") is not None:
        return "allowlist cap takes no per/max"
    if not isinstance(cap.get("values"), list) or not cap["values"]:
        return "allowlist cap needs non-empty values"
    if _exact_value_error(cap["values"]):
        return "allowlist values are not exact data"
    return None

def simulate_call(doc, tool_name, args, audit, approval=None,
                  authority=None,
                  outcome=None, state=None, state_version=None,
                  rate_state=None, now=None):
    """Simulate one envelope against a compiled manifest.

    Returns (ok, code, message). Registered tools only; argument
    types validated before guards/caps/approval; caps enforced
    fail-closed. Nothing executes. Approval is derived from the
    compiled policy: a .san tool of ANY effect, a write, or any
    tool carrying an approval binding needs an ApprovalGrant
    minted by an OwnerAuthority for these exact args under the
    policy's mode. When an authority is configured there is NO
    approver-string fallback: approval=True / "owner" / any caller
    assertion is refused.
    `state` is authoritative harness state for `state.*` guards —
    resolved by the harness, never taken from caller args.
    Snapshot requirement (round-7, gate-aligned): a
    state-dependent tool (not [stateless], and non-read / .san /
    approval-bound) must carry a snapshot — `state` as a dict
    plus `state_version` as an exact int >= 0 — or the call
    refuses `stale_snapshot` before guards/caps/approval, so no
    grant is spent and no rate slot reserved on a snapshot-less
    rehearsal of a double-spend. Ungated reads/channels and
    [stateless] tools need no snapshot; a malformed
    state_version refuses for every tool. The version here is
    harness-asserted (simulation binds it to the state content
    hash in audit); execution authenticity is the gate's
    store-issued Snapshot, not this rehearsal.
    `outcome={"error": code}` simulates the tool body returning a
    structured error: declared codes return as `err:<code>` (the
    tool ran; on_err routing is audited), undeclared codes are
    refused fail-closed as `undeclared_error`.
    Malformed manifests/guards/caps/args refuse structured
    (bad_policy / guard_failed / cap_exceeded with a
    malformed_* audit reason / bad_args),
    never crash and never pass. A capped param absent from the
    call (optional, no default) fails its cap — absence is not
    a way around a bound.
    """
    def refuse(code, message, detail=None):
        entry = {"code": code, "args_sha256": args_hash, "ran": False}
        if detail:
            entry.update(detail)
        audit.record("refused", tool_name, entry)
        return False, code, message
    try:
        args_hash = _args_hash(
            args if isinstance(args, dict)
            else {"_args": str(type(args).__name__)})[:16]
    except ValueError:
        args_hash = hashlib.sha256(
            f"non-exact-args:{type(args).__name__}".encode()
        ).hexdigest()[:16]
    if not isinstance(doc, dict) \
            or not isinstance(doc.get("tools"), list) \
            or not isinstance(tool_name, str):
        return refuse("bad_policy", "malformed manifest")
    matches = [t for t in doc["tools"] if isinstance(t, dict)
               and t.get("name") == tool_name]
    if not matches:
        return refuse("unknown_tool", f"no such tool: {tool_name}")
    if len(matches) > 1:
        return refuse("bad_policy",
                      f"duplicate tool {tool_name} — a read must "
                      "not shadow a write")
    tool = matches[0]
    if tool.get("effect") not in EFFECTS \
            or tool.get("register") not in REGISTERS:
        return refuse("bad_policy",
                      f"{tool_name} has unknown effect/register "
                      "— refused fail-closed")
    if tool["register"] in REGISTER_EFFECT and \
            tool["effect"] != REGISTER_EFFECT[tool["register"]]:
        return refuse("bad_policy",
                      f"{tool_name} register {tool['register']} "
                      f"means {REGISTER_EFFECT[tool['register']]}, "
                      f"not {tool['effect']} — downgrade refused")
    policy = doc.get("policy")
    if not isinstance(policy, dict) \
            or not isinstance(policy.get(tool_name), dict):
        return refuse("bad_policy",
                      f"{tool_name} has no policy entry — "
                      "guards/caps/approval must not be dropped")
    pol = policy[tool_name]
    if set(pol) != {"approval", "caps", "guards", "logos_params",
                    "errors", "effect_override", "stateless"}:
        # Complete defaults are the contract: a missing field is
        # dropped guards/caps/logos/errors, not a default to guess.
        return refuse("bad_policy",
                      f"{tool_name} policy entry incomplete — "
                      "approval/caps/guards/logos_params/errors "
                      "must all be present")
    guards = pol["guards"]
    caps = pol["caps"]
    if not isinstance(guards, list) or not isinstance(caps, list):
        return refuse("bad_policy", "guards/caps must be lists")
    declared_errors = pol["errors"]
    if declared_errors is not None and (
            not isinstance(declared_errors, dict)
            or set(declared_errors) != {"codes", "on_err"}
            or not isinstance(declared_errors["codes"], list)
            or not all(isinstance(c, str) and _ERR_CODE.match(c)
                       for c in declared_errors["codes"])
            or len(set(declared_errors["codes"]))
            != len(declared_errors["codes"])
            or not (declared_errors["on_err"] is None
                    or isinstance(declared_errors["on_err"], str))):
        return refuse("bad_policy", "malformed errors declaration")
    if declared_errors is not None \
            and declared_errors["on_err"] is not None:
        # Same rule as the compiler, for hand-built docs: errors
        # route to a registered channel tool only, never to a
        # write (or to the tool itself).
        target = declared_errors["on_err"]
        dests = [t for t in doc["tools"] if isinstance(t, dict)
                 and t.get("name") == target]
        if len(dests) != 1 or dests[0].get("effect") != "channel" \
                or target == tool_name:
            return refuse("bad_policy",
                          f"on_err target {target!r} is not a "
                          "registered channel tool")
    # Typed validation first: a wrong-typed or unknown arg is
    # bad_args, never a guard verdict the caller can probe.
    args, error = _validate_args(tool, args, pol)
    if error is not None:
        param, expected, got = error
        if got == "missing":
            return refuse("bad_args", f"missing arg: {param}",
                          {"param": param, "expected": expected,
                           "got": got})
        return refuse("bad_args",
                      f"bad arg {param}: expected {expected}, "
                      f"got {got}",
                      {"param": param, "expected": expected,
                       "got": got})
    param_names = {pp["name"] for pp in tool["params"]}
    logos_params = pol["logos_params"]
    if not isinstance(logos_params, list) \
            or not all(isinstance(x, str) for x in logos_params) \
            or len(set(logos_params)) != len(logos_params) \
            or not set(logos_params) <= param_names:
        return refuse("bad_policy",
                      f"{tool_name} logos_params must be unique "
                      "names of real params")
    # Malformed guard/cap shapes refuse before any verdict, so a
    # broken policy cannot be probed guard-by-guard.
    for guard in guards:
        shape = _guard_shape_error(guard, param_names)
        if shape is not None:
            return refuse("guard_failed",
                          f"{tool_name} declares a malformed guard "
                          f"({shape}) — refused fail-closed",
                          {"reason": "malformed_guard: " + shape})
    for cap in caps:
        shape = _cap_shape_error(cap, param_names)
        if shape == "unknown_cap_kind":
            return refuse("cap_exceeded",
                          f"{tool_name} declares unknown cap kind "
                          f"{cap.get('kind')!r} — refused fail-closed",
                          {"kind": str(cap.get("kind")),
                           "reason": shape})
        if shape is not None:
            return refuse("cap_exceeded",
                          f"{tool_name} declares a malformed cap "
                          f"({shape}) — refused fail-closed",
                          {"reason": "malformed_cap: " + shape})
    # Snapshot requirement, before guards/caps/approval: a
    # state-dependent tool rehearsed without a versioned state
    # snapshot is exactly the double-spend shape the gate refuses
    # at execution, so simulation refuses it too — and refuses
    # before spending a grant or reserving a rate slot.
    if not isinstance(pol["stateless"], bool):
        return refuse("bad_policy",
                      f"{tool_name} stateless must be a boolean — "
                      "a truthy non-bool must not waive the snapshot")
    state_hash = None
    if state_version is not None and (
            type(state_version) is not int or state_version < 0):
        return refuse("stale_snapshot",
                      f"{tool_name} state_version must be an exact "
                      "int >= 0 — refused fail-closed",
                      {"reason": "bad_state_version"})
    if _state_dependent(tool, pol):
        if not isinstance(state, dict) or state_version is None:
            return refuse(
                "stale_snapshot",
                f"{tool_name} is state-dependent; simulate with a "
                "snapshot (state={...} and state_version=N), or "
                "declare [stateless] on the record — unversioned "
                "state-dependent writes refuse",
                {"reason": "snapshot_required"})
        try:
            state_hash = _args_hash(state)[:16]
        except ValueError:
            return refuse("stale_snapshot",
                          f"{tool_name} snapshot state is not exact "
                          "finite data — refused fail-closed",
                          {"reason": "snapshot_not_exact"})
    # Guards run before caps and before any approval consumption:
    # a guard failure never spends a single-use grant.
    for guard in guards:
        if not _guard_holds(guard, args, state):
            return refuse("guard_failed",
                          f"{tool_name} refused: guard "
                          f"[{_guard_text(guard)}] does not hold "
                          "— not run",
                          {"guard": _guard_text(guard)})
    for cap in caps:
        if cap["kind"] in ("max", "allowlist") \
                and cap["param"] not in args:
            return refuse("cap_exceeded",
                          f"{tool_name} cap on {cap['param']}: "
                          "capped param absent — absence does not "
                          "satisfy a cap",
                          {"param": cap["param"],
                           "reason": "capped_param_absent"})
        if cap["kind"] == "max":
            v = args[cap["param"]]
            size = len(v) if isinstance(v, (str, list)) else v
            cap_max = _decode_rational(cap.get("max"))
            # Non-finite size or bound: NaN is neither <= nor > max,
            # so it must refuse explicitly, never pass by comparison.
            if not _is_number(size) or not _is_number(cap_max) \
                    or Fraction(size) > Fraction(cap_max):
                return refuse("cap_exceeded",
                              f"{cap['param']} exceeds cap {cap_max}",
                              {"param": cap["param"],
                               "max": _canon_obj(cap_max)})
        if cap["kind"] == "allowlist":
            if not _strict_in(args[cap["param"]], cap["values"]):
                return refuse("cap_exceeded",
                              f"{cap['param']} not in allowlist "
                              f"{cap['values']}",
                              {"param": cap["param"]})
    # Rate caps: counted, not just declared. A calls cap with no
    # counter supplied is refused fail-closed — never silently
    # unenforced. Reservation is atomic; refunded on approval refusal.
    calls_caps = [c for c in caps if c.get("kind") == "calls"]
    rate_now = None
    if calls_caps:
        rate_now = time.monotonic() if now is None else now
        if rate_state is None:
            return refuse("cap_exceeded",
                          f"{tool_name} declares a calls cap but no "
                          "rate counter was supplied — refused "
                          "fail-closed",
                          {"kind": "calls",
                           "reason": "rate_state_required"})
        last_now = getattr(rate_state, "last_now", None)
        if last_now is not None and _is_number(rate_now) \
                and rate_now < last_now:
            return refuse("cap_exceeded",
                          f"{tool_name} rate clock rewound — "
                          "refused fail-closed",
                          {"kind": "calls", "reason": "clock_rewind"})
        violated = rate_state.reserve(tool_name, calls_caps, rate_now)
        if violated is not None:
            return refuse("cap_exceeded",
                          f"{tool_name} exceeds cap "
                          f"calls<={violated.get('max')}"
                          f"/{violated.get('per')}",
                          {"kind": "calls",
                           "max": violated.get("max"),
                           "per": violated.get("per")})
    if _approval_required(tool, pol):
        mode = pol.get("approval")
        ok, reason = False, "no_grant"
        if not mode or mode not in APPROVAL_MODES:
            reason = "no_approval_binding_in_policy"
        elif authority is None:
            reason = "no_authority"
        else:
            # Authority configured: grant or nothing. No string /
            # boolean approver fallback exists on this path.
            try:
                ok, reason = authority.verify_and_consume(
                    approval, tool_name, _args_hash(args), mode,
                    manifest_hash=_manifest_hash(doc))
            except Exception:
                ok, reason = False, "authority_error"
        if not ok:
            if calls_caps:
                rate_state.refund(tool_name, rate_now, calls_caps)
            return refuse("approval_required",
                          f"{tool_name} requires owner approval "
                          f"({mode}) — not run ({reason})",
                          {"approval": mode, "reason": reason})
    if outcome is not None:
        if not isinstance(outcome, dict) or "error" not in outcome \
                or not isinstance(outcome["error"], str):
            return refuse("undeclared_error",
                          f"{tool_name} returned a malformed "
                          "outcome — fail-closed",
                          {"error": repr(outcome)[:80], "ran": True})
        code = outcome["error"]
        declared = declared_errors
        if declared is None or (declared.get("codes")
                                 and code not in declared["codes"]):
            return refuse("undeclared_error",
                          f"{tool_name} returned undeclared error "
                          f"{code!r}; declare it in "
                          "`| err(code|code)` — fail-closed",
                          {"error": code, "ran": True})
        detail = {"code": code, "args_sha256": args_hash, "ran": True}
        if state_hash is not None:
            detail["state_version"] = state_version
            detail["state_sha256"] = state_hash
        if declared.get("on_err") is not None:
            detail["on_err"] = declared["on_err"]
        audit.record("error", tool_name, detail)
        routed = (f"; routed to {declared['on_err']}"
                  if declared.get("on_err") else "")
        return False, f"err:{code}", (
            f"{tool_name} returned structured error {code}{routed} "
            "(simulation; nothing executed)")
    allowed = {"effect": tool["effect"], "args_sha256": args_hash,
               "guards_passed": len(guards)}
    if state_hash is not None:
        # Bind the rehearsal to the exact snapshot it approved
        # against: version + content hash, never the state itself.
        allowed["state_version"] = state_version
        allowed["state_sha256"] = state_hash
    audit.record("allowed", tool_name, allowed)
    return True, "ok", f"{tool_name} would run (simulation; nothing executed)"


def _cli_error(message):
    print(f"error: {message}", file=sys.stderr)
    return 2

def _parse_cli(rest, value_flags, bool_flags):
    """Strict flag parsing: unknown flags, duplicate flags, and
    missing flag values are errors — never silently skipped (a
    mistyped --approve-as must not become an unapproved call that
    looks approved, and --tools-only typo must not drop policy).
    Returns (positionals, {flag: value|True}) or raises ValueError."""
    positionals, flags, i = [], {}, 0
    while i < len(rest):
        arg = rest[i]
        if arg in bool_flags:
            if arg in flags:
                raise ValueError(f"duplicate flag {arg}")
            flags[arg] = True
            i += 1
        elif arg in value_flags:
            if arg in flags:
                raise ValueError(f"duplicate flag {arg}")
            if i + 1 >= len(rest):
                raise ValueError(f"flag {arg} needs a value")
            flags[arg] = rest[i + 1]
            i += 2
        elif arg.startswith("-"):
            raise ValueError(f"unknown flag {arg}")
        else:
            positionals.append(arg)
            i += 1
    return positionals, flags

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__.splitlines()[0])
        print("usage: humc.py compile FILE.hum [--tools-only]")
        print("       humc.py check OLD.hum NEW.hum [--fail-on-escalation]")
        print("       humc.py call FILE.hum TOOL [--approve-as OWNER_ID]")
        print("              [--args JSON]  owner grant minted by authority")
        print("              [--error CODE]  simulate a structured error")
        print("              [--state JSON --state-version N]  snapshot")
        print("              --transport local-asserted  (with --approve-as)")
        print("              --rate ephemeral  (tool declares a calls cap)")
        print("              --audit ephemeral | --audit-key-env VAR")
        print("              defaults are explicit: omission refuses,")
        print("              never silently asserted/ephemeral")
        print("       humc.py verbs   print the verb->effect table")
        return 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "verbs":
            if rest:
                return _cli_error("verbs takes no arguments")
            for effect, verbs in verb_table().items():
                print(f"{effect}: {', '.join(verbs)}")
            print("ambiguous/unlisted lead verbs must declare "
                  "[effect ...]; unknown is not read — a weaker "
                  "lead never masks a stronger verb, and the "
                  "honest downgrade shape is .san + [effect ...] "
                  "+ approval")
            return 0
        if cmd == "compile":
            paths, flags = _parse_cli(rest, set(), {"--tools-only"})
            if len(paths) != 1:
                return _cli_error("compile needs exactly one FILE.hum")
            doc = compile_source(open(paths[0]).read())
            if flags.get("--tools-only"):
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
            paths, flags = _parse_cli(rest, set(),
                                      {"--fail-on-escalation"})
            if len(paths) != 2:
                return _cli_error("check needs OLD.hum and NEW.hum")
            old = compile_source(open(paths[0]).read())
            new = compile_source(open(paths[1]).read())
            summary, details, escalated = diff_manifests(old, new)
            print(summary)
            for d in details:
                print(" ", d)
            return 1 if (flags.get("--fail-on-escalation")
                         and escalated) else 0
        if cmd == "call":
            # No --approved boolean: approval is a grant minted by an
            # OwnerAuthority for the policy owner. --approve-as names
            # the approver identity the (simulating) harness asserts;
            # the policy must DECLARE an owner and it must match —
            # with no owner in policy there is nobody to approve as,
            # and self-approval by naming yourself is refused.
            # Explicit defaults (round-7): transport/rate/audit
            # omission no longer silently selects asserted identity,
            # a fresh rate counter, or an ephemeral audit key.
            # --approve-as requires --transport local-asserted (the
            # CLI has no authenticated transport; naming the
            # assertion is the point), a calls-capped tool requires
            # --rate ephemeral (the counter resets every invocation
            # and cannot enforce the cap across calls), and every
            # call requires --audit ephemeral or --audit-key-env
            # VAR (key from the environment, never argv).
            paths, flags = _parse_cli(
                rest, {"--approve-as", "--args", "--error",
                       "--state", "--state-version", "--transport",
                       "--rate", "--audit", "--audit-key-env"}, set())
            if len(paths) != 2:
                return _cli_error("call needs FILE.hum and TOOL")
            approve_as = flags.get("--approve-as")
            def strict_json(raw, flag):
                # Duplicate keys must not silently reinterpret the
                # call ({"amount":1,"amount":999} approved 999);
                # NaN/Infinity are not JSON and never exact args.
                def no_dupes(pairs):
                    obj = {}
                    for k, v in pairs:
                        if k in obj:
                            raise ValueError(
                                f"{flag} has duplicate key {k!r}")
                        obj[k] = v
                    return obj
                def no_constant(name):
                    raise ValueError(
                        f"{flag} contains non-JSON constant {name}")
                return json.loads(raw, object_pairs_hook=no_dupes,
                                  parse_constant=no_constant)
            args = strict_json(flags["--args"], "--args") \
                if "--args" in flags else {}
            if not isinstance(args, dict):
                return _cli_error("--args must be a JSON object")
            state = strict_json(flags["--state"], "--state") \
                if "--state" in flags else None
            if state is not None and not isinstance(state, dict):
                return _cli_error("--state must be a JSON object")
            outcome = {"error": flags["--error"]} \
                if "--error" in flags else None
            state_version = None
            if "--state-version" in flags:
                raw_version = flags["--state-version"]
                if not re.fullmatch(r"\d{1,19}", raw_version):
                    return _cli_error(
                        "--state-version must be an exact int >= 0")
                state_version = int(raw_version)
            transport = flags.get("--transport")
            if transport is not None and transport != "local-asserted":
                return _cli_error(
                    "--transport: only local-asserted is supported "
                    "by this CLI (no authenticated transport); "
                    f"refusing {transport!r} rather than guessing")
            if approve_as is not None and transport is None:
                print("REFUSED [approval_required] --approve-as "
                      "asserts an identity; declare it explicitly "
                      "with --transport local-asserted — omission "
                      "no longer selects asserted identity")
                return 1
            rate = flags.get("--rate")
            if rate is not None and rate != "ephemeral":
                return _cli_error(
                    "--rate: only ephemeral is supported by this "
                    f"CLI; refusing {rate!r} rather than guessing "
                    "a durable counter it does not have")
            audit_mode = flags.get("--audit")
            audit_key_env = flags.get("--audit-key-env")
            if audit_mode is not None and audit_mode != "ephemeral":
                return _cli_error(
                    "--audit: only ephemeral, or --audit-key-env "
                    f"VAR for a keyed log; refusing {audit_mode!r}")
            if audit_mode is not None and audit_key_env is not None:
                return _cli_error(
                    "--audit ephemeral and --audit-key-env are "
                    "mutually exclusive — declare one audit mode")
            if audit_mode is None and audit_key_env is None:
                return _cli_error(
                    "declare the audit default explicitly: "
                    "--audit ephemeral (key dies with this process; "
                    "printed entries cannot verify later) or "
                    "--audit-key-env VAR (durable keyed log)")
            doc = compile_source(open(paths[0]).read())
            pol = doc.get("policy", {}).get(paths[1])
            if isinstance(pol, dict) and any(
                    isinstance(c, dict) and c.get("kind") == "calls"
                    for c in pol.get("caps") or []) \
                    and rate is None:
                print("REFUSED [cap_exceeded] tool declares a "
                      "calls cap; declare --rate ephemeral to "
                      "acknowledge the counter resets every CLI "
                      "invocation and cannot enforce the cap "
                      "across calls — omission no longer selects "
                      "a fresh counter silently")
                return 1
            if audit_key_env is not None:
                import os
                audit_key = os.environ.get(audit_key_env, "")
                if len(audit_key.encode()) < 16:
                    return _cli_error(
                        f"--audit-key-env {audit_key_env}: env var "
                        "missing or key < 16 bytes — refusing an "
                        "unkeyed audit log")
                audit = AuditLog(key=audit_key.encode())
            else:
                audit = AuditLog()
            authority = grant = None
            if approve_as is not None:
                if not doc.get("owner"):
                    print("REFUSED [approval_required] policy "
                          "declares no owner; --approve-as cannot "
                          "self-approve")
                    return 1
                if approve_as != doc["owner"]:
                    print(f"REFUSED [approval_required] approver "
                          f"{approve_as!r} is not the policy owner")
                    return 1
                authority = OwnerAuthority(doc["owner"])
                try:
                    grant = authority.issue(doc, paths[1], args,
                                            approve_as)
                except ValueError as e:
                    print(f"REFUSED [approval_required] {e}")
                    return 1
            ok, code, msg = simulate_call(
                doc, paths[1], args, audit, approval=grant,
                authority=authority, outcome=outcome, state=state,
                state_version=state_version,
                # No silent fresh counter: a counter exists only
                # when --rate ephemeral was declared. A calls cap
                # without one was refused above; simulate_call
                # also fails closed on a missing counter.
                rate_state=RateCounter() if rate is not None else None)
            print(f"{'OK' if ok else 'REFUSED'} [{code}] {msg}")
            print("defaults: transport="
                  f"{transport or 'none'} rate={rate or 'none'} "
                  "audit="
                  f"{'keyed:' + audit_key_env if audit_key_env else 'ephemeral'} "
                  f"audit_log_id={audit.log_id}")
            for e in audit.entries:
                print("audit:", _canon_json(e))
            return 0 if ok else 1
    except CompileError as e:
        print(f"compile error: {e}", file=sys.stderr)
        return 1
    except RecursionError:
        return _cli_error("input nested too deep")
    except (ValueError, OSError) as e:
        # Bad flags, bad JSON, unreadable file: usage error, no
        # traceback, nothing simulated.
        return _cli_error(str(e))
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
