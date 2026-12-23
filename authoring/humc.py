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
    changes register/effect, and removing one in a diff is a
    privilege escalation;
  * duplicate tools/params, bad bases, bad defaults are errors,
    always with a line number.

Manifests are data, never code. This compiler never executes source.

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
"""
import hashlib
import json
import re
import sys

REGISTERS = (".san", ".kun", ".chan", ".hum")
REGISTER_EFFECT = {".san": "write", ".kun": "read", ".chan": "channel"}
EFFECTS = ("read", "write", "channel")
APPROVAL_MODES = ("exact-args single-use", "exact-args", "each-time")
KNOWN_TYPES = {"string", "integer", "number", "boolean", "array",
               "object", "any"}

# Verb sets mirror hum.py infer_effect (leading verb weighs most).
WRITE_VERBS = {"write", "save", "create", "delete", "send", "publish",
               "deploy", "execute", "update", "remove", "post", "put",
               "set", "add", "mint", "rotate", "revoke", "pay", "move"}
CHANNEL_VERBS = {"listen", "watch", "receive", "subscribe", "stream",
                 "relay", "nurture", "hold", "await", "on"}
READ_VERBS = {"get", "fetch", "read", "list", "search", "inspect",
              "check", "show", "find", "query", "status", "describe"}

_LINE = re.compile(
    r"^(?P<reg>\.san|\.kun|\.chan|\.hum)\s+(?P<name>[\w.-]+)"
    r"(?:\((?P<params>[^)]*)\))?\s*"
    r"(?:->\s*(?P<returns>[\w.\[\]]+))?\s*"
    r"(?:\{(?P<doc>[^}]*)\})?\s*"
    r"(?:\[(?P<clauses>[^\]]*)\])?\s*$")
_AGENT = re.compile(r"^agent\s+(?P<name>[\w.-]+)(?:\s+base\s+(?P<base>\d+|logos))?\s*$")
_DEFAULT_APPROVAL = re.compile(r"^owner\s+approval\s+(?P<mode>.+?)\s*$")
_PARAM = re.compile(
    r"^(?P<name>[A-Za-z_]\w*)\s*(?::\s*(?P<type>[\w.\[\]]+))?"
    r"(?:\s*=\s*(?P<default>.+))?$")
_CAP_MAX = re.compile(r"^cap\s+(?P<param>[A-Za-z_]\w*)\s*<=\s*(?P<max>\d+(?:@\d+)?)$")
_CAP_ENUM = re.compile(r"^cap\s+(?P<param>[A-Za-z_]\w*)\s+in\s+(?P<vals>[\w.|-]+)$")
_CAP_CALLS = re.compile(r"^cap\s+calls\s*<=\s*(?P<max>\d+)/(?P<per>hour|day)$")
# Guard: [guard param], [guard param <op> literal|param],
# [guard param in a|b]. One condition per clause; several guard
# clauses AND together. No or/not/calls — a guard is data.
_GUARD_CMP = re.compile(
    r"^guard\s+(?P<param>[A-Za-z_]\w*)\s*(?P<op><=|>=|==|!=|<|>)\s*"
    r"(?P<rhs>.+?)\s*$")
_GUARD_IN = re.compile(
    r"^guard\s+(?P<param>[A-Za-z_]\w*)\s+in\s+(?P<vals>[\w.|-]+)$")
_GUARD_FLAG = re.compile(r"^guard\s+(?P<param>[A-Za-z_]\w*)$")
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


def infer_effect(name, doc=""):
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)
    words = re.findall(r"[a-z]+", (spaced + " " + doc).lower())
    lead = words[0] if words else ""
    if lead in WRITE_VERBS:
        return "write"
    if lead in CHANNEL_VERBS:
        return "channel"
    if lead in READ_VERBS:
        return "read"
    if any(w in WRITE_VERBS for w in words):
        return "write"
    if any(w in CHANNEL_VERBS for w in words):
        return "channel"
    return "read"


def parse_shadow(raw, line_no):
    """A number as a shadow of the whole: `digits@base` is the value
    whose base-`base` projection is `digits`. The value is invariant;
    the base is only the view it was written in. Plain digits are
    base 10. Returns the invariant integer value."""
    if "@" in raw:
        digits, _, base_s = raw.partition("@")
        if not base_s.isdigit() or not 2 <= int(base_s) <= 36:
            raise CompileError(line_no, f"shadow base must be 2..36: {raw!r}")
        try:
            return int(digits, int(base_s))
        except ValueError:
            raise CompileError(line_no, f"bad shadow literal: {raw!r} "
                               "(digits must exist in that base)")
    return int(raw)


def _parse_default(raw, line_no):
    raw = raw.strip()
    if re.fullmatch(r"[0-9a-z]+@\d+", raw):
        return parse_shadow(raw, line_no)
    if raw in ("true", "false"):
        return raw == "true"
    if raw == "null":
        return None
    if re.fullmatch(r"-?\d+", raw):
        return int(raw)
    if re.fullmatch(r"-?\d+\.\d+", raw):
        return float(raw)
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1]
    raise CompileError(line_no, f"bad default literal: {raw!r} "
                       "(use a number, true/false, null, or \"string\")")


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
        has_default = m.group("default") is not None
        params.append({
            "name": name,
            "type": m.group("type") or "any",
            "required": not has_default,
            "default": _parse_default(m.group("default"), line_no)
                       if has_default else None,
        })
    return params


def _parse_guard(clause, line_no, param_names):
    """Parse one guard clause to a condition dict. Fail-closed:
    unknown params, privilege vocabulary, and anything that is not
    a single plain condition are compile errors."""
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
        if m.group("param") not in param_names:
            raise CompileError(line_no, f"guard names unknown param: "
                               f"{m.group('param')}")
        vals = [v for v in m.group("vals").split("|") if v]
        if not vals:
            raise CompileError(line_no, "empty guard allowlist")
        return {"param": m.group("param"), "op": "in", "values": vals}
    m = _GUARD_CMP.match(clause)
    if m:
        if m.group("param") not in param_names:
            raise CompileError(line_no, f"guard names unknown param: "
                               f"{m.group('param')}")
        rhs = m.group("rhs").strip()
        if rhs in param_names:
            return {"param": m.group("param"), "op": m.group("op"),
                    "other_param": rhs}
        if re.fullmatch(r"[A-Za-z_][\w.-]*", rhs):
            # A bare word that is not a param is a string literal:
            # [guard mode==live]. Quoted strings work too.
            return {"param": m.group("param"), "op": m.group("op"),
                    "value": rhs}
        return {"param": m.group("param"), "op": m.group("op"),
                "value": _parse_default(rhs, line_no)}
    m = _GUARD_FLAG.match(clause)
    if m:
        if m.group("param") not in param_names:
            raise CompileError(line_no, f"guard names unknown param: "
                               f"{m.group('param')}")
        return {"param": m.group("param"), "op": "truthy"}
    raise CompileError(
        line_no, f"malformed guard: {clause!r} (shapes: "
        "[guard flag], [guard amount<=balance], "
        "[guard mode==live], [guard region in home|away])")


def _parse_clauses(raw, line_no, param_names):
    """Return (effect_override, approval_mode, caps, guards)."""
    effect_override, approval, caps, guards = None, None, [], []
    if raw is None:
        return effect_override, approval, caps, guards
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
            if m.group("param") not in param_names:
                raise CompileError(line_no, f"cap names unknown param: "
                                   f"{m.group('param')}")
            caps.append({"kind": "max", "param": m.group("param"),
                         "max": parse_shadow(m.group("max"), line_no)})
        elif _CAP_ENUM.match(clause):
            m = _CAP_ENUM.match(clause)
            if m.group("param") not in param_names:
                raise CompileError(line_no, f"cap names unknown param: "
                                   f"{m.group('param')}")
            vals = [v.strip().strip('"') for v in
                    m.group("vals").split("|") if v.strip()]
            if not vals:
                raise CompileError(line_no, "empty cap allowlist")
            caps.append({"kind": "allowlist", "param": m.group("param"),
                         "values": vals})
        elif clause.startswith("guard ") or clause == "guard":
            guards.append(_parse_guard(clause, line_no, param_names))
        else:
            raise CompileError(line_no, f"unknown clause: {clause!r} "
                               "(known: effect, approval, cap, guard)")
    return effect_override, approval, caps, guards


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
    tools, policy, seen = [], {}, set()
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
        override, approval, caps, guards = _parse_clauses(
            m.group("clauses"), line_no, {p["name"] for p in params})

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
        inferred = infer_effect(name, doc)
        if inferred != declared and override is None:
            raise CompileError(
                line_no, f"register/effect mismatch: {reg} declares "
                f"{declared}, but the name/doc reads as {inferred}. "
                "Rename the tool, fix the register, or declare "
                f"[effect {declared}] if the verbiage misleads")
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
            "returns": ("number" if m.group("returns") == "logos"
                        else m.group("returns") or "any"),
            "doc": doc,
            "rhythm": {},
            "layers": _layers(effect, guards),
        })
        entry = {}
        logos_params = [p["name"] for p in params if p["type"] == "logos"]
        for p in params:
            if p["type"] == "logos":
                p["type"] = "number"
        if logos_params:
            # A logos-typed number accepts a plain integer or a
            # {base, digits} shadow in any base 2..36; the harness
            # decodes losslessly to the invariant value.
            entry["logos_params"] = logos_params
        if approval:
            entry["approval"] = approval
        if caps:
            entry["caps"] = caps
        if guards:
            entry["guards"] = guards
        if entry:
            policy[name] = entry
    if not tools:
        raise CompileError(0, "no tools declared")
    return {
        "hum": "0.2",
        "agent": agent,
        "tools": tools,
        "policy": policy,
    }


def canonical_tools_json(doc):
    """The byte-compatible projection: {tools: [...]} per
    schema/manifest.schema.json, ToolDef key order preserved."""
    return json.dumps({"tools": doc["tools"]}, indent=2) + "\n"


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
        extra = f", approval {pol['approval']}" if "approval" in pol else ""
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
            if "approval" in op and "approval" not in np_:
                escalated = True
            # Removing or weakening a guard widens privilege.
            if len(np_.get("guards", [])) < len(op.get("guards", [])):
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
        blob = json.dumps(entry, sort_keys=True).encode()
        entry["hash"] = hashlib.sha256(blob).hexdigest()
        self._prev = entry["hash"]
        self.entries.append(entry)
        return entry


def _guard_holds(guard, args):
    """True only if the condition provably holds. Missing values,
    type mismatches, and anything unprovable are False — the call
    is refused unless the guard is satisfied, never the reverse."""
    if guard["param"] not in args:
        return False
    left = args[guard["param"]]
    op = guard["op"]
    if op == "truthy":
        return left is True
    if op == "in":
        return str(left) in guard["values"]
    if "other_param" in guard:
        if guard["other_param"] not in args:
            return False
        right = args[guard["other_param"]]
    else:
        right = guard["value"]
    # bool is an int subclass; keep the types honest.
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    try:
        if op == "<=":
            return left <= right
        if op == ">=":
            return left >= right
        if op == "<":
            return left < right
        if op == ">":
            return left > right
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
    except TypeError:
        return False
    return False


def _guard_text(guard):
    if guard["op"] == "truthy":
        return guard["param"]
    if guard["op"] == "in":
        return f"{guard['param']} in {'|'.join(guard['values'])}"
    rhs = guard.get("other_param", guard.get("value"))
    return f"{guard['param']}{guard['op']}{rhs}"


def simulate_call(doc, tool_name, args, approved, audit):
    """Simulate one envelope against a compiled manifest.

    Returns (ok, code, message). Registered tools only; .san writes
    need approval; caps enforced fail-closed. Nothing executes.
    """
    tool = next((t for t in doc["tools"] if t["name"] == tool_name), None)
    args_hash = hashlib.sha256(
        json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]
    if tool is None:
        audit.record("refused", tool_name,
                     {"code": "unknown_tool", "args_sha256": args_hash})
        return False, "unknown_tool", f"no such tool: {tool_name}"
    for p in tool["params"]:
        if p["required"] and p["name"] not in args:
            audit.record("refused", tool_name,
                         {"code": "bad_args", "missing": p["name"]})
            return False, "bad_args", f"missing arg: {p['name']}"
    pol = doc.get("policy", {}).get(tool_name, {})
    # Guards run before caps and before any approval prompt: a call
    # whose condition does not hold never reaches the owner.
    for guard in pol.get("guards", []):
        if not _guard_holds(guard, args):
            audit.record("refused", tool_name,
                         {"code": "guard_failed",
                          "guard": _guard_text(guard),
                          "args_sha256": args_hash, "ran": False})
            return False, "guard_failed", (
                f"{tool_name} refused: guard "
                f"[{_guard_text(guard)}] does not hold — not run")
    for cap in pol.get("caps", []):
        if cap["kind"] == "max" and cap["param"] in args:
            v = args[cap["param"]]
            size = len(v) if isinstance(v, (str, list)) else v
            if isinstance(size, (int, float)) and size > cap["max"]:
                audit.record("refused", tool_name,
                             {"code": "cap_exceeded", "param": cap["param"],
                              "max": cap["max"]})
                return False, "cap_exceeded", (
                    f"{cap['param']} exceeds cap {cap['max']}")
        if cap["kind"] == "allowlist" and cap["param"] in args:
            if str(args[cap["param"]]) not in cap["values"]:
                audit.record("refused", tool_name,
                             {"code": "cap_exceeded", "param": cap["param"]})
                return False, "cap_exceeded", (
                    f"{cap['param']} not in allowlist {cap['values']}")
    if tool["effect"] == "write" and not approved:
        audit.record("refused", tool_name,
                     {"code": "approval_required",
                      "approval": pol.get("approval"),
                      "args_sha256": args_hash,
                      "ran": False})
        return False, "approval_required", (
            f"{tool_name} is a .san write; owner approval "
            f"({pol.get('approval')}) required — not run")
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
        print("       humc.py call FILE.hum TOOL [--approved] [--args JSON]")
        return 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "compile":
            tools_only = "--tools-only" in rest
            path = [a for a in rest if not a.startswith("--")][0]
            doc = compile_source(open(path).read())
            if tools_only:
                sys.stdout.write(canonical_tools_json(doc))
            else:
                print(json.dumps(doc, indent=2))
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
            approved = "--approved" in rest
            args, paths, i = {}, [], 0
            while i < len(rest):
                if rest[i] == "--args":
                    args = json.loads(rest[i + 1])
                    i += 2
                elif rest[i].startswith("--"):
                    i += 1
                else:
                    paths.append(rest[i])
                    i += 1
            doc = compile_source(open(paths[0]).read())
            audit = AuditLog()
            ok, code, msg = simulate_call(doc, paths[1], args, approved,
                                          audit)
            print(f"{'OK' if ok else 'REFUSED'} [{code}] {msg}")
            for e in audit.entries:
                print("audit:", json.dumps(e, sort_keys=True))
            return 0 if ok else 1
    except CompileError as e:
        print(f"compile error: {e}", file=sys.stderr)
        return 1
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
