"""Hum v0.8 — transmodality polylogical multilayer injection wrapper.

Hum is the harness verbiage layer over original code. It does not rewrite
the core script. It reads the pattern-assumed nature of the verbiage in the
original code (names, docstrings, rhythm, recursiveness), translates tool /
module definitions after the fact — and dynamically — into one canonical
form, then wraps them in layered harnesses so tools written in different
languages can be used as one.

Registers (operationalised meanings):
  .san   agendered, humble-stateful  -> state-bearing, least privilege,
                                        every action declared + approved
  .kun   masculine, direct/fast      -> initiating, imperative, terse
  .chan  feminine                    -> receiving, relational, channel/event
  .hum combined                    -> composition of the above; harness
                                        over harness, recursively

Safety spine: Hum manifests are data, never code. Only registered,
allowlisted callables run. .san tools (any effect) and mutating
effects require approval; unknown verbiage infers gated, never
an ungated read. Every call is audit-logged. Fail closed.
Kill switch: HUM_KILL_SWITCH=1.
"""
from __future__ import annotations

import ast
import asyncio
import difflib
import functools
import hashlib
import hmac
import inspect
import ipaddress
import json
import math
import os
import re
import socket
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field, asdict

try:
    from hum_limits import (
        MAX_ASSEMBLY_CHARS, MAX_BASED_DIGITS, MAX_CALLS_PER_BATCH,
        MAX_CANONICAL_BYTES, MAX_ENCYCLOPEDIA_ENTRIES,
        MAX_ENCYCLOPEDIA_FIELD_CHARS, MAX_ENVELOPE_BYTES,
        MAX_ENVELOPE_DEPTH, MAX_ENVELOPE_NODES, MAX_FIELD_CELLS,
        MAX_FINGERPRINT_CHARS, MAX_FLOW_EVENTS, MAX_HISTORY_LIMIT,
        MAX_IDENTITY_OBSERVATIONS, MAX_KEY_CHARS, MAX_KNOWN_DEFINITIONS,
        MAX_LEDGER_BYTES, MAX_LEDGER_ENTRIES, MAX_MANIFEST_CHARS,
        MAX_MANIFEST_LINE_CHARS, MAX_MANIFEST_TOOLS, MAX_NAME_CHARS,
        MAX_ND_DIMS, MAX_NONCE_CHARS, MAX_PARAMS_PER_TOOL, MAX_PEERS,
        MAX_PUBLIC_KEY_CHARS, MAX_QUEUE_SIZE, MAX_RECURSION_BUDGET, MAX_REVOCATIONS,
        MAX_TRUST_PINS,
        MAX_SESSIONS, MAX_SIGNATURE_CHARS, MAX_SOURCE_CHARS,
        MAX_STATE_BYTES, MAX_STREAM_ITEMS, MAX_STRING_CHARS,
        MAX_TIMEOUT_SECONDS, MAX_TOOL_CHARS, MAX_TOOLS,
        MAX_VM_PROGRAM, MAX_VM_STEPS, MAX_CACHE_ENTRIES,
        LimitsError, atomic_write_bytes, check_json, read_capped)
    from hum_identity import (CircuitBreaker, IdentityError,
                              MachineIdentity, RateLimiter, ReplayGuard,
                              TrustRegistry, ed25519_available,
                              generate_self_signed_cert, make_revocation,
                              make_rotation)
    from hum_crypto import (EncryptionKeypair, _check_record,
                            open_payload,
                            seal_payload, validate_sealed,
                            x25519_available)
    from hum_session import (SessionEndpoint, negotiate_session,
                             session_handshake_payload,
                             sign_session_handshake)
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum_limits import (
        MAX_ASSEMBLY_CHARS, MAX_BASED_DIGITS, MAX_CALLS_PER_BATCH,
        MAX_CANONICAL_BYTES, MAX_ENCYCLOPEDIA_ENTRIES,
        MAX_ENCYCLOPEDIA_FIELD_CHARS, MAX_ENVELOPE_BYTES,
        MAX_ENVELOPE_DEPTH, MAX_ENVELOPE_NODES, MAX_FIELD_CELLS,
        MAX_FINGERPRINT_CHARS, MAX_FLOW_EVENTS, MAX_HISTORY_LIMIT,
        MAX_IDENTITY_OBSERVATIONS, MAX_KEY_CHARS, MAX_KNOWN_DEFINITIONS,
        MAX_LEDGER_BYTES, MAX_LEDGER_ENTRIES, MAX_MANIFEST_CHARS,
        MAX_MANIFEST_LINE_CHARS, MAX_MANIFEST_TOOLS, MAX_NAME_CHARS,
        MAX_ND_DIMS, MAX_NONCE_CHARS, MAX_PARAMS_PER_TOOL, MAX_PEERS,
        MAX_PUBLIC_KEY_CHARS, MAX_QUEUE_SIZE, MAX_RECURSION_BUDGET, MAX_REVOCATIONS,
        MAX_TRUST_PINS,
        MAX_SESSIONS, MAX_SIGNATURE_CHARS, MAX_SOURCE_CHARS,
        MAX_STATE_BYTES, MAX_STREAM_ITEMS, MAX_STRING_CHARS,
        MAX_TIMEOUT_SECONDS, MAX_TOOL_CHARS, MAX_TOOLS,
        MAX_VM_PROGRAM, MAX_VM_STEPS, MAX_CACHE_ENTRIES,
        LimitsError, atomic_write_bytes, check_json, read_capped)
    from .hum_identity import (CircuitBreaker, IdentityError,
                               MachineIdentity, RateLimiter, ReplayGuard,
                               TrustRegistry, ed25519_available,
                               generate_self_signed_cert, make_revocation,
                               make_rotation)
    from .hum_crypto import (EncryptionKeypair, _check_record,
                             open_payload,
                             seal_payload, validate_sealed,
                             x25519_available)
    from .hum_session import (SessionEndpoint, negotiate_session,
                              session_handshake_payload,
                              sign_session_handshake)
from typing import Any, Callable, Optional

__version__ = "3.7.0"
ENVELOPE_VERSION = "0.2"
SPEC_VERSION = "3.0"  # frozen consolidated spec: SPEC-v3.0.md
# Supported versions per wire format, advertised in handshakes and
# negotiated before features are used (v1.8). Mirrored from the
# owning modules' constants; hum_migrate.SUPPORTED_VERSIONS is the
# same map built from those constants, and a drift test pins the
# two equal so this literal cannot silently diverge.
PROTOCOL_VERSIONS = {
    "spec": ["1.8", "3.0"],
    "envelope": ["0.1", "0.2"],
    "bundle": ["1"],
    "capability": ["1"],
    "binary": ["1"],
    "binary_frame": ["1"],
    "session": ["1"],
    "sealed": ["1"],
    "algorithms": ["1"],
    "rosetta": ["1"],
}
SUPPORTED_ENVELOPE_VERSIONS = ("0.1", "0.2")
REGISTERS = (".san", ".kun", ".chan", ".hum")


def _safe_repr(value, limit: int = 80) -> str:
    """repr() that cannot itself crash on huge ints / hostile objects."""
    try:
        if isinstance(value, int) and not isinstance(value, bool) \
                and value.bit_length() > 256:
            return f"<int with {value.bit_length()} bits>"
        r = repr(value)
    except Exception:
        return f"<{type(value).__name__}>"
    return r if len(r) <= limit else r[:limit] + "..."

def _check_call_timeout(timeout):
    if not isinstance(timeout, (int, float))             or isinstance(timeout, bool)             or not math.isfinite(timeout)             or not 0 < timeout <= MAX_TIMEOUT_SECONDS:
        raise ValidationError("timeout out of bounds",
                              code="bad_timeout")
    return float(timeout)


def _safe_code(exc) -> str:
    """Bounded error-code string for metrics/ledger: a tool raising
    an exception with an unhashable or huge ``code`` attribute must
    not crash the audit path or grow metrics unboundedly."""
    code = getattr(exc, "code", "tool_error")
    if not isinstance(code, str) or not code or len(code) > 64:
        return "tool_error"
    return code


# Verb tables mirror authoring/humc.py VERB_EFFECT (round-7 ruling):
# the same verbiage must not infer a weaker effect here than in the
# compiler. Root-only synonyms (load/order/emit/notify/announce) stay.
READ_VERBS = {"get", "fetch", "read", "list", "show", "find", "search",
              "check", "inspect", "load", "query", "view", "describe",
              "status", "download"}
WRITE_VERBS = {"write", "save", "create", "update", "delete", "remove",
               "send", "post", "publish", "deploy", "execute",
               "set", "move", "upload", "pay", "order", "cancel",
               "add", "put", "mint", "rotate", "revoke", "erase",
               "destroy", "drop", "truncate", "edit", "modify",
               "transfer", "grant", "approve", "authorize", "charge",
               "refund", "withdraw", "deposit", "reset", "disable",
               "enable", "import", "copy", "rename", "lock", "unlock",
               "sign", "issue", "commit", "push", "merge", "register",
               "install"}
CHANNEL_VERBS = {"listen", "watch", "receive", "subscribe", "stream",
                 "relay", "nurture", "hold", "await", "on",
                 "broadcast", "emit", "notify", "announce"}
# Lead verbs whose effect depends on the body (humc AMBIGUOUS_VERBS).
# The compiler makes the author declare [effect ...]; root inference
# has no declaration to consult, so ambiguous-only verbiage fails
# closed as a write (approval-gated), never as an ungated read.
AMBIGUOUS_VERBS = {"sync", "refresh", "process", "handle", "manage",
                   "run", "apply", "resolve", "prepare", "open",
                   "close", "start", "stop"}


class HumError(Exception):
    """Structured error: every failure carries a stable machine-readable
    ``code`` so callers (and other machines) can branch on it without
    parsing prose."""
    code = "hum_error"

    def __init__(self, message="", code=None, hint=None):
        super().__init__(message)
        if code:
            self.code = code
        self.hint = hint

    def to_dict(self):
        d = {"error": str(self), "code": self.code}
        if self.hint:
            d["hint"] = self.hint
        return d


class ApprovalRequired(HumError):
    code = "approval_required"


class CapabilityDenied(HumError):
    """A capability gate (v1.4, hum_capability) denied the call.
    ``code`` carries the decision point's deny code (scope_denied,
    expired, replay_detected, ...) when the gate supplied one."""
    code = "capability_denied"


class ValidationError(HumError):
    code = "validation_error"


class EnvelopeError(HumError):
    code = "envelope_error"


class SignatureError(EnvelopeError):
    code = "signature_error"


class SSRFError(HumError):
    code = "ssrf_blocked"


class HumTimeoutError(HumError):
    code = "timeout"


class IdentityChangedError(SignatureError):
    code = "identity_changed"


class ReplayError(SignatureError):
    code = "replay_detected"


class RateLimitError(HumError):
    code = "rate_limited"


class RevokedError(SignatureError):
    code = "identity_revoked"


class EncryptionError(EnvelopeError):
    code = "decrypt_failed"


@dataclass
class Param:
    name: str
    type: str = "any"
    required: bool = True
    default: Any = None


@dataclass
class ToolDef:
    """Canonical, language-neutral definition of a tool/module function."""
    name: str
    language: str                     # python | javascript | shell | hum
    register: str = ".hum"
    effect: str = "read"              # read | write | channel
    params: list = field(default_factory=list)   # list[Param]
    returns: str = "any"
    doc: str = ""
    rhythm: dict = field(default_factory=dict)   # recursion/loops/io analysis
    layers: list = field(default_factory=list)   # harness layers applied

    def to_dict(self):
        return asdict(self)


# --------------------------------------------------------------------------
# Pattern-assumed nature of the verbiage
# --------------------------------------------------------------------------

_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z])(?=[A-Z])")
_WORD_RE = re.compile(r"[a-z]+")
_PARAM_NAME_RE = re.compile(r"[A-Za-z_]\w*")
_TYPE_NAME_RE = re.compile(r"[\w.\[\]]+")
_TOOL_NAME_RE = re.compile(r"[\w.-]+")


_IRREGULAR_VERBS = {"sent": "send", "written": "write",
                    "wrote": "write", "paid": "pay", "ran": "run"}
_VERB_EFFECT = {**{v: "write" for v in WRITE_VERBS},
                **{v: "channel" for v in CHANNEL_VERBS},
                **{v: "read" for v in READ_VERBS},
                **{v: "ambiguous" for v in AMBIGUOUS_VERBS}}


def _verb_base(word: str) -> str:
    """Base form of a name verb (mirrors humc._verb_base):
    publishes/deleting/writes/sent must not slip past the table by
    morphology. Only suffix forms landing on a table verb count."""
    if word in _VERB_EFFECT:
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
        if cand in _VERB_EFFECT:
            return cand
    return word


def infer_effect(name: str, doc: str = "") -> str:
    """Infer read/write/channel from the verbs in the verbiage.

    Strongest effect stated anywhere wins (round-7, mirroring
    humc.infer_effect): lead verb, any name word (morphology
    normalized — ``get_deleted_items`` / ``fetch_delete`` are not
    reads), or any exact doc verb. A weaker lead never masks a
    stronger one. Unlisted or ambiguous-only verbiage is NOT read:
    unknown must not equal ungated, and root inference has no
    [effect ...] declaration to consult, so it fails closed as
    "write" — .san, approval-gated — until the author declares an
    effect explicitly (ToolDef / compiler clause)."""
    effects = _stated_effects(name, doc)
    for effect in ("write", "channel", "read"):
        if effect in effects:
            return effect
    return "write"  # unknown/ambiguous: gated, never ungated read


def _stated_effects(name, doc="") -> set:
    """Effects the verbiage actually states (empty = unknown or
    ambiguous-only). Name words morphology-normalized; doc words
    are prose, exact table verbs only ("list updates" is a read)."""
    if not isinstance(name, str):
        return set()
    if not isinstance(doc, str):
        doc = ""
    spaced = _CAMEL_SPLIT_RE.sub(" ", name)
    effects = set()
    for w in _WORD_RE.findall(spaced.lower()):
        effect = _VERB_EFFECT.get(_verb_base(w))
        if effect and effect != "ambiguous":
            effects.add(effect)
    for w in _WORD_RE.findall(doc.lower()):
        effect = _VERB_EFFECT.get(w)
        if effect and effect != "ambiguous":
            effects.add(effect)
    return effects


def infer_register(effect: str, rhythm: Optional[dict] = None) -> str:
    if effect == "channel":
        return ".chan"
    if effect == "write":
        return ".san"      # humble-stateful: declared + approved
    if rhythm and rhythm.get("recursive"):
        return ".hum"    # recursion composes with itself
    return ".kun"          # direct/fast read


def analyze_rhythm(source: str) -> dict:
    """Rhythm + recursiveness of original Python code, via AST."""
    if not isinstance(source, str) or len(source) > MAX_SOURCE_CHARS:
        return {"parseable": False}
    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError, ValueError):
        return {"parseable": False}
    funcs, recursive, loops, io_calls, max_depth = [], [], 0, 0, 0

    # Iterative depth walk (v1.7): hostile nesting cannot exhaust
    # the Python stack here.
    stack = [(tree, 0)]
    while stack:
        node, d = stack.pop()
        if d > max_depth:
            max_depth = d
        if d > 1000:
            return {"parseable": False}
        stack.extend((child, d + 1)
                     for child in ast.iter_child_nodes(node))

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            funcs.append(node.name)
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) \
                        and sub.func.id == node.name:
                    recursive.append(node.name)
        elif isinstance(node, (ast.For, ast.While)):
            loops += 1
        elif isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else \
                fn.id if isinstance(fn, ast.Name) else ""
            if name in {"open", "read", "write", "get", "post", "request",
                        "connect", "send", "recv"}:
                io_calls += 1
    return {"parseable": True, "functions": funcs[:MAX_MANIFEST_TOOLS],
            "recursive": sorted(set(recursive)), "loops": loops,
            "io_calls": io_calls, "ast_depth": max_depth,
            "async": any(isinstance(n, ast.AsyncFunctionDef)
                         for n in ast.walk(tree))}


def _approval_required(tool: ToolDef) -> bool:
    """Approval is derived from register/effect, never from the
    layers list a caller happened to supply (round-7): .san is
    approval-gated for ANY effect (a sensitive read/channel is
    .san + approval, never ungated), a write is gated in any
    register, and an out-of-vocabulary effect fails closed."""
    return tool.register == ".san" or tool.effect == "write" \
        or tool.effect not in ("read", "channel")


def suggest_layers(tool: ToolDef) -> list:
    """Harness layers the pattern of the code itself asks for."""
    layers = ["audit"]
    if _approval_required(tool):
        layers += ["approval", "least_privilege"]
    if tool.rhythm.get("recursive") or tool.rhythm.get("loops", 0) > 2:
        layers += ["recursion_budget", "timeout"]
    if tool.rhythm.get("io_calls"):
        layers += ["timeout", "fail_closed"]
    if tool.effect == "channel":
        layers += ["channel_log"]
    return list(dict.fromkeys(layers))  # dedupe, keep order


# --------------------------------------------------------------------------
# After-the-fact translation of definitions, across languages
# --------------------------------------------------------------------------

_TYPE_MAP = {str: "string", int: "integer", float: "number",
             bool: "boolean", list: "array", dict: "object",
             # String annotations (from __future__ import
             # annotations, or quoted) spell the same types.
             "str": "string", "int": "integer", "float": "number",
             "bool": "boolean", "list": "array", "dict": "object",
             "string": "string", "integer": "integer",
             "number": "number", "boolean": "boolean",
             "array": "array", "object": "object"}


def from_python(fn: Callable, source: Optional[str] = None) -> ToolDef:
    sig = inspect.signature(fn)
    params = []
    for p in sig.parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        params.append(Param(
            name=p.name,
            type=_TYPE_MAP.get(p.annotation, "any")
            if p.annotation is not inspect.Parameter.empty else "any",
            required=p.default is inspect.Parameter.empty,
            default=None if p.default is inspect.Parameter.empty else p.default))
    doc = inspect.getdoc(fn) or ""
    rhythm = analyze_rhythm(source) if source else \
        analyze_rhythm(inspect.getsource(fn)) if _has_source(fn) else {}
    effect = infer_effect(fn.__name__, doc)
    returns = _TYPE_MAP.get(sig.return_annotation, "any") \
        if sig.return_annotation is not inspect.Signature.empty \
        else "any"
    tool = ToolDef(name=fn.__name__, language="python", effect=effect,
                   params=params, returns=returns,
                   doc=doc.split("\n")[0], rhythm=rhythm,
                   register=infer_register(effect, rhythm))
    tool.layers = suggest_layers(tool)
    return tool


def _tools_from_python_source(source: str) -> list:
    """Parse Python source into ToolDefs without executing it
    (for sandboxed registration)."""
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        raise ValidationError(f"python source does not parse: {e}",
                              code="bad_source") from e
    tools = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        args = node.args
        names = [a.arg for a in args.posonlyargs + args.args]
        defaults = [None] * (len(names) - len(args.defaults)) \
            + list(args.defaults)
        params = []
        for pname, default in zip(names, defaults):
            val = None
            if default is not None:
                try:
                    val = ast.literal_eval(default)
                except Exception:
                    val = None
            params.append(Param(name=pname,
                                required=default is None,
                                default=val))
        for a, default in zip(args.kwonlyargs, args.kw_defaults):
            params.append(Param(name=a.arg,
                                required=default is None))
        doc = ast.get_docstring(node) or ""
        rhythm = analyze_rhythm(source)
        effect = infer_effect(node.name, doc)
        tool = ToolDef(name=node.name, language="python",
                       effect=effect, params=params,
                       doc=doc.split("\n")[0], rhythm=rhythm,
                       register=infer_register(effect, rhythm))
        tool.layers = suggest_layers(tool)
        tools.append(tool)
    return tools


def _has_source(fn) -> bool:
    try:
        inspect.getsource(fn)
        return True
    except (OSError, TypeError):
        return False


_JS_FN = re.compile(
    r"(?:async\s+)?function\s+(\w+)\s*\(([^)]*)\)"
    r"|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>")


def from_javascript(source: str) -> list:
    """Translate JS function definitions into canonical ToolDefs (parse only)."""
    if not isinstance(source, str) or len(source) > MAX_SOURCE_CHARS:
        raise ValidationError("javascript source out of bounds",
                              code="too_large")
    tools = []
    for m in _JS_FN.finditer(source):
        if len(tools) >= MAX_MANIFEST_TOOLS:
            raise ValidationError("too many tools in source",
                                  code="too_large")
        name = m.group(1) or m.group(3)
        raw = (m.group(2) if m.group(1) else m.group(4)) or ""
        params = []
        for part in raw.split(","):
            if len(params) >= MAX_PARAMS_PER_TOOL:
                raise ValidationError("too many params",
                                      code="too_large")
            part = part.strip()
            if not part:
                continue
            pname, _, default = part.partition("=")
            params.append(Param(name=pname.strip().lstrip("."),
                                required=not default,
                                default=default.strip() or None))
        effect = infer_effect(name)
        tool = ToolDef(name=name, language="javascript", effect=effect,
                       params=params, register=infer_register(effect))
        tool.layers = suggest_layers(tool)
        tools.append(tool)
    return tools


# --- Swift: fold SwiftUI/app verbiage into the same poly-glot phonetics ---
_SWIFT_TYPE_MAP = {
    "String": "string", "Character": "string", "Substring": "string",
    "Int": "integer", "Int8": "integer", "Int16": "integer",
    "Int32": "integer", "Int64": "integer", "UInt": "integer",
    "UInt8": "integer", "UInt16": "integer", "UInt32": "integer",
    "UInt64": "integer",
    "Double": "number", "Float": "number", "CGFloat": "number",
    "Decimal": "number",
    "Bool": "boolean",
    "Data": "string", "URL": "string", "UUID": "string",
    "Date": "string",
    "Void": "any", "()": "any", "Any": "any", "AnyObject": "any",
}
_SWIFT_IO = ("URLSession", "dataTask", "FileManager", "FileHandle",
             "NWConnection", "CBCentralManager", "CLLocationManager",
             "UserDefaults", "URLRequest", "InputStream", "OutputStream")
_SWIFT_FUNC_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:@\w+(?:\([^)]*\))?[ \t]*)*"
    r"(?:(?:public|private|fileprivate|internal|open|final|static|"
    r"class|override|mutating|nonmutating|weak|lazy|required|"
    r"convenience)[ \t]+)*"
    r"func[ \t]+(`?\w+`?)[ \t]*(?:<[^>{}]*>)?[ \t]*\(")


def _swift_split_top(text: str) -> list:
    """Split on top-level commas, respecting (), [], <>, {} and strings."""
    parts, depth, start, in_str, esc = [], 0, 0, False, False
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


def _swift_balanced(source: str, start: int, opener: str, closer: str):
    """Return (inner, end_index) for the balanced span at source[start]."""
    depth, in_str, esc = 0, False, False
    for i in range(start, len(source)):
        ch = source[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return source[start + 1:i], i
    return None, len(source)


def _swift_type(raw: str):
    """Map a Swift type to a manifest-safe .hum type.
    Returns (hum_type, is_optional)."""
    t = raw.strip()
    t = re.sub(r"@\w+(?:\([^)]*\))?\s*", "", t)          # @escaping etc.
    t = re.sub(r"\b(?:inout|some|any)\s+", "", t)
    optional = False
    if t.endswith("?") or t.endswith("!"):
        optional, t = True, t[:-1].strip()
    m = re.fullmatch(r"Optional<(.+)>", t)
    if m:
        optional, t = True, m.group(1).strip()
    if t.endswith("..."):                                  # variadic
        return "array", optional
    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1]
        return ("object" if ":" in inner else "array"), optional
    if t.startswith("Array<") or t.startswith("Set<"):
        return "array", optional
    if t.startswith("Dictionary<"):
        return "object", optional
    if "->" in t:                                          # closure type
        return "any", optional
    if t.startswith("(") and t.endswith(")"):              # tuple
        return "object", optional
    base = t.split("<")[0].split(".")[-1].strip()
    if base in _SWIFT_TYPE_MAP:
        return _SWIFT_TYPE_MAP[base], optional
    if _TYPE_NAME_RE.fullmatch(base):
        return base, optional                              # domain type
    return "any", optional


def _swift_default(raw: str):
    raw = raw.strip()
    if raw in ("nil", "[]", "[:]"):
        return None
    if raw in ("true", "false"):
        return raw == "true"
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    try:
        return int(raw)
    except ValueError:
        pass
    try:
        return float(raw)
    except ValueError:
        return raw[:200]                                   # expression, as data


def _swift_param(part: str):
    part = part.strip()
    if not part:
        return None
    # name(s) : type [= default]  -- default split at top level only
    head, default, depth, in_str = part, None, 0, False
    for i, ch in enumerate(part):
        if ch == '"':
            in_str = not in_str
        elif not in_str:
            if ch in "([{<":
                depth += 1
            elif ch in ")]}>":
                depth -= 1
            elif ch == "=" and depth == 0 and part[i:i + 2] != "==" \
                    and (i == 0 or part[i - 1] not in "=<>!"):
                head, default = part[:i], part[i + 1:]
                break
    names, _, raw_type = head.partition(":")
    names = names.strip().split()
    if not names or not raw_type.strip():
        return None
    # external label first, internal name last ("_" means unlabeled)
    pname = names[-1].strip("`")
    if not _PARAM_NAME_RE.fullmatch(pname):
        return None
    ptype, optional = _swift_type(raw_type)
    return Param(name=pname, type=ptype,
                 required=default is None and not optional,
                 default=_swift_default(default) if default is not None
                 else None)


def _swift_rhythm(name: str, body: str, is_async: bool, throws: bool) -> dict:
    recursive = [name] if re.search(
        r"(?<![\w.])" + re.escape(name) + r"\s*\(", body) else []
    loops = len(re.findall(r"\b(?:for|while|repeat)\b", body))
    io_calls = sum(body.count(k) for k in _SWIFT_IO)
    return {"parseable": True, "functions": [name],
            "recursive": recursive, "loops": loops,
            "io_calls": io_calls, "async": is_async, "throws": throws}


def from_swift(source: str) -> list:
    """Translate Swift func declarations into canonical ToolDefs (parse
    only; nothing executes). Reads the verbiage the same way every
    other tongue is read: fetchSignal -> .kun read, saveSighting ->
    .san write, broadcastAlert -> .chan, a recursive scan -> .hum.
    Params keep Swift types mapped to .hum types, defaults and
    optionals become not-required, async/throws and body rhythm
    (self-recursion, loops, IO-ish calls) ride along in rhythm."""
    if not isinstance(source, str) or len(source) > MAX_SOURCE_CHARS:
        raise ValidationError("swift source out of bounds",
                              code="too_large")
    tools = []
    for m in _SWIFT_FUNC_RE.finditer(source):
        if len(tools) >= MAX_MANIFEST_TOOLS:
            raise ValidationError("too many tools in source",
                                  code="too_large")
        name = m.group(1).strip("`")
        if len(name) > MAX_TOOL_CHARS:
            raise ValidationError("tool name too long", code="too_large")
        raw_params, close = _swift_balanced(source, m.end() - 1, "(", ")")
        if raw_params is None:
            continue
        params = []
        for part in _swift_split_top(raw_params):
            if len(params) >= MAX_PARAMS_PER_TOOL:
                raise ValidationError("too many params", code="too_large")
            p = _swift_param(part)
            if p is not None:
                params.append(p)
        # signature tail: async / throws / -> ReturnType, up to body {
        tail = source[close + 1:close + 400]
        is_async = bool(re.match(r"\s*(?:async\b|throws\b|rethrows\b|->)",
                                 tail)) and "async" in tail.split("{")[0]
        throws = "throws" in tail.split("{")[0].split("->")[0]
        returns = "any"
        rm = re.match(r"\s*(?:async\s+)?(?:throws\s+|rethrows\s+)?"
                      r"(?:->\s*([^\{]+?))?\s*(?:\{|$)", tail)
        if rm and rm.group(1):
            returns = _swift_type(rm.group(1))[0]
        body = ""
        brace = source.find("{", close)
        if brace != -1 and "\nfunc " not in source[close:brace]:
            inner, _ = _swift_balanced(source, brace, "{", "}")
            body = inner or ""
        # doc comment: /// lines immediately above the declaration
        doc_lines = []
        for line in reversed(source[:m.start()].rstrip().splitlines()):
            s = line.strip()
            if s.startswith("///"):
                doc_lines.append(s[3:].strip())
            elif s:
                break
        doc = " ".join(reversed(doc_lines))[:200]
        doc = doc.replace("{", "(").replace("}", ")")
        rhythm = _swift_rhythm(name, body, is_async, throws)
        effect = infer_effect(name, doc)
        tool = ToolDef(name=name, language="swift", effect=effect,
                       params=params, returns=returns, doc=doc,
                       rhythm=rhythm,
                       register=infer_register(effect, rhythm))
        tool.layers = suggest_layers(tool)
        tools.append(tool)
    return tools


def from_shell(name: str, command_template: str, doc: str = "") -> ToolDef:
    """A shell tool is a declared template, e.g. 'git log --oneline -{n}'.
    It is data until a registered runner executes it under harness layers."""
    if not isinstance(name, str) or len(name) > MAX_TOOL_CHARS \
            or not isinstance(command_template, str) \
            or len(command_template) > 100_000 \
            or not isinstance(doc, str) or len(doc) > 100_000:
        raise ValidationError("shell tool definition out of bounds",
                              code="too_large")
    found = list(dict.fromkeys(
        re.findall(r"\{(\w+)\}", command_template)))
    if len(found) > MAX_PARAMS_PER_TOOL:
        raise ValidationError("too many params", code="too_large")
    params = [Param(name=p) for p in found]
    effect = infer_effect(name, doc)
    tool = ToolDef(name=name, language="shell", effect=effect, params=params,
                   doc=doc or command_template,
                   register=infer_register(effect))
    tool.layers = suggest_layers(tool)
    return tool


# --------------------------------------------------------------------------
# .hum manifest: declarative data, never code
# --------------------------------------------------------------------------

# Whitespace runs are possessive: without that, an invalid line with
# long whitespace backtracks cubically across the optional groups
# (DoS). Atomic groups need Python 3.11+, but .hum supports
# 3.9+, so each run uses the equivalent lookahead-capture idiom
# (?=(?P<wsN>\s*))(?P=wsN): the lookahead captures the maximal run
# and the backreference consumes exactly it, leaving nothing for
# the engine to backtrack into. Same matches, same linear time.
_LINE = re.compile(
    r"^(?P<reg>\.san|\.kun|\.chan|\.hum)"
    r"(?=(?P<ws1>\s+))(?P=ws1)(?P<name>[\w.-]+)"
    r"(?:\((?P<params>[^)]*)\))?"
    r"(?=(?P<ws2>\s*))(?P=ws2)"
    r"(?:->(?=(?P<ws3>\s*))(?P=ws3)(?P<returns>[\w.\[\]]+))?"
    r"(?=(?P<ws4>\s*))(?P=ws4)"
    r"(?:\{(?=(?P<ws5>\s*))(?P=ws5)(?P<body>[^}]*)\})?"
    r"(?=(?P<ws6>\s*))(?P=ws6)$")


def parse_manifest(text: str) -> list:
    """Parse .hum verbiage into ToolDefs.

    Example:
        .san relay(signal, to: comrads) { hold frequency }
        .kun build(ante) -> evolve
        .chan nurture(seed) -> grow
        .hum emerge(field) -> hum { recursive, auditable }
    """
    if not isinstance(text, str):
        raise ValidationError("manifest must be text", code="bad_manifest")
    if len(text) > MAX_MANIFEST_CHARS:
        raise ValidationError("manifest too large", code="too_large")
    tools = []
    seen_tools = set()
    for raw in text.splitlines():
        if len(tools) >= MAX_MANIFEST_TOOLS:
            raise ValidationError("manifest has too many tools",
                                  code="too_large")
        if len(raw) > MAX_MANIFEST_LINE_CHARS:
            raise ValidationError("manifest line too long",
                                  code="too_large")
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE.match(line)
        if not m:
            raise HumError(f"unparseable hum line: {raw!r}")
        name = m.group("name")
        if len(name) > MAX_TOOL_CHARS:
            raise ValidationError("tool name too long", code="too_large")
        if name in seen_tools:
            raise ValidationError(
                f"duplicate tool in manifest: {name}",
                code="duplicate_tool")
        seen_tools.add(name)
        params = []
        seen_params = set()
        for part in (m.group("params") or "").split(","):
            if len(params) >= MAX_PARAMS_PER_TOOL:
                raise ValidationError("too many params",
                                      code="too_large")
            part = part.strip()
            if not part:
                continue
            pname, _, ptype = part.partition(":")
            pname, ptype = pname.strip(), ptype.strip() or "any"
            if not _PARAM_NAME_RE.fullmatch(pname):
                raise ValidationError(f"bad parameter name: {pname!r}",
                                      code="bad_param")
            if pname in seen_params:
                raise ValidationError(f"duplicate parameter: {pname}",
                                      code="duplicate_param")
            if not _TYPE_NAME_RE.fullmatch(ptype):
                raise ValidationError(f"bad parameter type: {ptype!r}",
                                      code="bad_param_type")
            seen_params.add(pname)
            params.append(Param(name=pname, type=ptype))
        body = (m.group("body") or "").strip()
        if "{" in body:
            raise ValidationError("manifest doc may not contain braces",
                                  code="bad_tool_doc")
        effect = infer_effect(name, body)
        tool = ToolDef(name=name, language="hum",
                       register=m.group("reg"), effect=effect, params=params,
                       returns=m.group("returns") or "any", doc=body)
        tool.layers = suggest_layers(tool)
        tools.append(tool)
    return tools


def render_manifest(tools: list) -> str:
    """Emerge .hum verbiage back out of canonical definitions (recursive:
    definitions -> manifest -> definitions must round-trip)."""
    if isinstance(tools, (str, bytes, dict)) or tools is None:
        raise ValidationError("tools must be an iterable of ToolDef",
                              code="bad_tools")
    try:
        tools = list(tools)
    except TypeError:
        raise ValidationError("tools must be an iterable of ToolDef",
                              code="bad_tools") from None
    if len(tools) > MAX_MANIFEST_TOOLS:
        raise ValidationError("too many tools", code="too_large")
    lines = []
    for t in tools:
        if not isinstance(t, ToolDef):
            raise ValidationError("tools must be ToolDef objects",
                                  code="bad_tools")
        if t.register not in REGISTERS or not isinstance(t.name, str) \
                or not _TOOL_NAME_RE.fullmatch(t.name):
            raise ValidationError(
                f"unrenderable tool: {_safe_repr(t.name)}",
                code="bad_tool")
        if not isinstance(t.returns, str) or \
                not _TYPE_NAME_RE.fullmatch(t.returns):
            raise ValidationError(
                f"unrenderable returns for {t.name}: "
                f"{_safe_repr(t.returns)}", code="bad_tool")
        if not isinstance(t.params, (list, tuple)) or any(
                not isinstance(p, Param)
                or not isinstance(p.name, str)
                or not _PARAM_NAME_RE.fullmatch(p.name)
                or not isinstance(p.type, str)
                or not _TYPE_NAME_RE.fullmatch(p.type)
                for p in t.params):
            raise ValidationError(f"unrenderable params for {t.name}",
                                  code="bad_tool")
        if not isinstance(t.doc, str):
            raise ValidationError(f"unrenderable doc for {t.name}",
                                  code="bad_tool_doc")
        if t.doc and any(c in t.doc for c in "{}") or len(t.doc.splitlines()) > 1:
            raise ValidationError(
                f"tool doc not renderable in manifest: {t.name}",
                code="bad_tool_doc")
        params = ", ".join(
            p.name if p.type == "any" else f"{p.name}: {p.type}"
            for p in t.params)
        line = f"{t.register} {t.name}({params})"
        if t.returns != "any":
            line += f" -> {t.returns}"
        if t.doc:
            line += f" {{ {t.doc} }}"
        lines.append(line)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Multilayer injection wrapper
# --------------------------------------------------------------------------

def _coerce(value, type_name, param_name=None):
    """Validate (and lightly coerce) a caller value against its declared
    type. Coercion is narrow and declared: numeric strings become
    numbers, "true"/"false" become booleans. Everything else must
    already be the right shape — a list is not a string, a bool is not
    an integer, an object is not an array. Unknown type names are
    domain verbiage (e.g. ``comrads``) and pass through as ``any``."""
    if value is None or type_name in ("any", None):
        return value
    def bad():
        raise ValidationError(
            f"expected {type_name}, got {type(value).__name__}: {value!r}",
            code="type_error",
            hint=(f"Pass {param_name!r} as {type_name} "
                  f"(got {type(value).__name__}); e.g. "
                  + {"integer": "42", "number": "3.14",
                     "boolean": "true", "string": '"text"',
                     "array": "[...]", "object": "{...}"}.get(
                         type_name, "a matching value") + ".")
            if param_name else
            f"Pass a {type_name} value, not {type(value).__name__}.")
    if type_name == "integer":
        if isinstance(value, bool):
            bad()
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, str) and len(value) <= 64 \
                and re.fullmatch(r"[+-]?\d+", value.strip()):
            return int(value)
        bad()
    if type_name == "number":
        if isinstance(value, bool):
            bad()
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str) and len(value) <= 64:
            try:
                result = float(value)
            except ValueError:
                bad()
            if not math.isfinite(result):
                bad()
            return result
        bad()
    if type_name == "boolean":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in (
                "true", "1", "yes", "false", "0", "no"):
            return value.strip().lower() in ("true", "1", "yes")
        bad()
    if type_name == "string":
        if isinstance(value, str):
            return value
        bad()
    if type_name == "array":
        if isinstance(value, (list, tuple)):
            return list(value)
        bad()
    if type_name == "object":
        if isinstance(value, dict):
            return value
        bad()
    return value  # domain type verbiage: pass through


class Hum:
    """Registry + harness. Wrap any callable; Hum can wrap Hum."""

    def __init__(self, ledger_path: Optional[str] = None,
                 approver: Optional[Callable[[ToolDef, dict], bool]] = None,
                 recursion_budget: int = 64, sentinel: bool = True,
                 cache_ttl: float = 0.0, history_limit: int = 10000,
                 json_log=False, capability_gate=None, sandbox=None,
                 observability_exporter=None):
        if type(recursion_budget) is not int \
                or not 1 <= recursion_budget <= MAX_RECURSION_BUDGET:
            raise ValidationError("recursion_budget out of bounds",
                                  code="bad_budget")
        if history_limit is not None and (
                type(history_limit) is not int
                or not 0 <= history_limit <= MAX_HISTORY_LIMIT):
            raise ValidationError("history_limit out of bounds",
                                  code="bad_history_limit")
        if not isinstance(cache_ttl, (int, float)) \
                or isinstance(cache_ttl, bool) \
                or not math.isfinite(cache_ttl) \
                or not 0 <= cache_ttl <= MAX_TIMEOUT_SECONDS:
            raise ValidationError("cache_ttl out of bounds",
                                  code="bad_cache_ttl")
        self.tools: dict = {}
        self._audit_failed = False
        self._fns: dict = {}
        self.ledger_path = ledger_path
        self.approver = approver
        # v1.4 capability gate: optional callable(tool, bound_args)
        # -> Decision/bool, checked before approval on every call
        # path. It is an additional gate only -- a capability allow
        # never replaces owner approval for writes. Default None
        # preserves pre-1.4 behaviour exactly.
        self.capability_gate = capability_gate
        # OS-level sandbox for subprocess tools (shell/JS/sandboxed
        # Python/commands).  Default None = off, preserving prior
        # behaviour; in-process callables are never sandboxed --
        # registering one is trusting that code (SECURITY.md).
        from hum_sandbox import SandboxPolicy
        self.sandbox = SandboxPolicy.coerce(sandbox)
        # v2.5 OTLP exporter (hum_observability): optional, owner-
        # configured, bounded-queue.  Audit entries are offered
        # best-effort in _record; exporter failure/drop never
        # breaks or blocks a tool call and is counted in its
        # health.  Default None = no export, prior behaviour.
        if observability_exporter is not None and not callable(
                getattr(observability_exporter, "offer_audit", None)):
            raise ValidationError(
                "observability_exporter must provide offer_audit()",
                code="bad_exporter")
        self.observability_exporter = observability_exporter
        self.recursion_budget = recursion_budget
        self.sentinel = sentinel
        self.lattice = None  # OutcomeLattice, attached lazily below
        self._depth = 0
        # Bounded audit ring: unbounded history was a memory bottleneck
        # in long-running agents. Ledger file (if set) keeps everything.
        from collections import deque
        self.history = deque(maxlen=history_limit or None)
        self._channels: set = set()  # names registered via register_channel
        self.cache_ttl = cache_ttl  # opt-in; read tools only
        self._cache: dict = {}
        self.cache_stats = {"hits": 0, "misses": 0}
        # v0.5 observability + persistence
        self.json_log = json_log  # True -> stderr, or callable(entry)
        self._metrics = {"calls": 0, "errors": 0, "errors_by_code": {},
                         "quarantines": 0, "approval_denied": 0,
                         "capability_denied": 0,
                         "streams": 0, "stream_items": 0,
                         "latency_buckets": {}}
        self._ledger_prev = "genesis"
        if ledger_path and os.path.exists(ledger_path):
            # Verify existing chain on load; tampering fails closed.
            entries = self.load_ledger(ledger_path)
            hashed = [e for e in entries if e.get("hash")]
            if hashed:
                self._ledger_prev = hashed[-1]["hash"]

    # -- registration / emergence -------------------------------------------
    def _check_tool_bounds(self, tool):
        if not isinstance(tool.name, str) \
                or not 0 < len(tool.name) <= MAX_TOOL_CHARS \
                or not isinstance(tool.params, (list, tuple)) \
                or len(tool.params) > MAX_PARAMS_PER_TOOL:
            raise ValidationError("tool definition out of bounds",
                                  code="too_large")
        # Register/effect are vocabulary, not free text: an unknown
        # register or effect must not register as an ungated tool
        # whose posture nobody can derive (round-7, fail closed).
        if tool.register not in REGISTERS \
                or tool.effect not in ("read", "write", "channel") \
                or not isinstance(tool.rhythm, dict) \
                or not isinstance(tool.layers, (list, tuple)) \
                or not all(isinstance(x, str) for x in tool.layers):
            raise ValidationError(
                "tool register/effect out of vocabulary",
                code="bad_tool")
        # Layers are derived, never caller-asserted: a hand-built
        # .san/write ToolDef with layers=[] registers gated, and
        # the stored layers say so. Caller extras are preserved.
        derived = suggest_layers(tool)
        tool.layers = list(dict.fromkeys(derived + list(tool.layers)))
        if tool.name not in self.tools \
                and len(self.tools) >= MAX_TOOLS:
            raise ValidationError("tool registry full",
                                  code="too_many_tools")

    def _approve(self, tool, bound) -> bool:
        """Owner approval, fail-closed (v1.7): an approver that
        raises, times out inside its own code, or returns a
        non-affirmative value refuses the write; the exception is
        ledgered by type only and never propagates raw, and the
        tool never runs."""
        if not self.approver:
            return False
        try:
            return bool(self.approver(tool, bound))
        except ApprovalRequired:
            raise
        except Exception as e:
            self._record("approval_denied", tool.name,
                         {"args": bound, "code": "approval_error",
                          "error": type(e).__name__})
            raise ApprovalRequired(
                f"{tool.name}: approver failed closed "
                f"({type(e).__name__})",
                code="approval_error",
                hint="The approver raised; the write was refused. "
                     "Fix the approver, do not bypass it.") from e

    def _audit_preflight(self):
        """Refuse before execution when the audit ledger cannot be
        written (read-only directory, missing parent, ...), so a
        write never executes unaudited and then masks its own
        success with an audit error (v1.7 chaos fix)."""
        if not self.ledger_path:
            return
        try:
            parent = os.path.dirname(
                os.path.abspath(self.ledger_path))
            os.makedirs(parent, exist_ok=True)
            fd = os.open(self.ledger_path,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.close(fd)
        except OSError as e:
            raise HumError(
                f"audit ledger unavailable: {e}",
                code="audit_unavailable",
                hint="Fix the ledger path/disk; calls are refused "
                     "rather than executed unaudited.") from e

    def _check_bound_args(self, bound):
        try:
            check_json(bound, max_depth=MAX_ENVELOPE_DEPTH,
                       max_nodes=MAX_ENVELOPE_NODES,
                       max_total_chars=MAX_ENVELOPE_BYTES,
                       max_string_chars=MAX_STRING_CHARS,
                       max_key_chars=MAX_KEY_CHARS)
        except LimitsError as e:
            raise ValidationError(str(e), code="too_large") from e

    def _cache_put(self, key, result):
        if key not in self._cache \
                and len(self._cache) >= MAX_CACHE_ENTRIES:
            self._cache.pop(next(iter(self._cache)))
        self._cache[key] = (time.time(), result)

    def register(self, fn: Callable, tool: Optional[ToolDef] = None):
        tool = tool or from_python(fn)
        self._check_tool_bounds(tool)
        self.tools[tool.name] = tool
        self._fns[tool.name] = fn
        if self.lattice is None:
            self.lattice = OutcomeLattice()
        self.lattice.observe_definition(tool)
        self._record("register", tool.name, tool.to_dict())
        return self.wrap(tool.name)

    def register_shell(self, name: str, command_template: str,
                       doc: str = "", timeout: float = 30.0):
        """Polyglot adapter: a declared shell template under harness layers.
        Params substitute as single argv entries — never through a shell —
        so injection through arguments is structurally impossible."""
        import shlex
        import subprocess
        tool = from_shell(name, command_template, doc)
        argv_template = shlex.split(command_template)

        def runner(**bound):
            argv = [part.format(**bound) for part in argv_template]
            if self.sandbox.mode != "off":
                from hum_sandbox import run_sandboxed, SandboxError
                try:
                    r = run_sandboxed(argv, self.sandbox,
                                      timeout=timeout)
                except SandboxError as e:
                    raise HumError(str(e), code=e.code,
                                   hint=e.hint) from e
                if r["returncode"] != 0:
                    raise HumError(
                        f"{name} exited {r['returncode']}: "
                        f"{r['stderr'].strip()}")
                return r["stdout"].strip()
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=timeout)
            if proc.returncode != 0:
                raise HumError(
                    f"{name} exited {proc.returncode}: {proc.stderr.strip()}")
            return proc.stdout.strip()

        runner.__name__ = name
        return self.register(runner, tool)

    def register_javascript(self, name: str, source: str,
                            timeout: float = 30.0):
        """Polyglot adapter: a registered JS function under harness layers.
        Arguments cross as JSON on stdin; the result returns as JSON.
        Only source explicitly registered here ever runs — manifests are
        data and cannot smuggle code in."""
        import subprocess
        matches = [t for t in from_javascript(source) if t.name == name]
        if not matches:
            raise HumError(f"no JS function {name!r} in registered source")
        tool = matches[0]
        harness = (
            source + "\n"
            "let d='';process.stdin.on('data',c=>d+=c).on('end',async()=>{"
            f"const a=JSON.parse(d||'{{}}');"
            f"const r=await {name}(...Object.values(a));"
            "process.stdout.write(JSON.stringify(r??null));});")

        def runner(**bound):
            ordered = {p.name: bound[p.name] for p in tool.params}
            if self.sandbox.mode != "off":
                from hum_sandbox import run_sandboxed, SandboxError
                try:
                    r = run_sandboxed(
                        ["node", "-e", harness], self.sandbox,
                        input_text=json.dumps(ordered),
                        timeout=timeout)
                except SandboxError as e:
                    raise HumError(str(e), code=e.code,
                                   hint=e.hint) from e
                if r["returncode"] != 0:
                    raise HumError(
                        f"{name} (node) exited {r['returncode']}: "
                        f"{r['stderr'].strip()}")
                return json.loads(r["stdout"] or "null")
            proc = subprocess.run(["node", "-e", harness],
                                  input=json.dumps(ordered),
                                  capture_output=True, text=True,
                                  timeout=timeout)
            if proc.returncode != 0:
                raise HumError(
                    f"{name} (node) exited {proc.returncode}: "
                    f"{proc.stderr.strip()}")
            return json.loads(proc.stdout or "null")

        runner.__name__ = name
        return self.register(runner, tool)

    def register_sandboxed_command(self, name: str, argv_template,
                                   doc: str = "",
                                   timeout: float = 30.0,
                                   sandbox=None):
        """Register an argv command that always runs in the OS
        sandbox (policy: per-tool ``sandbox`` or the harness
        policy; defaults to required -- fail closed).  Params are
        ``{name}`` placeholders substituted as single argv entries.
        """
        import shlex
        from hum_sandbox import (SandboxPolicy, run_sandboxed,
                                 SandboxError)
        policy = SandboxPolicy.coerce(
            sandbox if sandbox is not None
            else (self.sandbox if self.sandbox.mode != "off"
                  else "required"))
        template = [str(p) for p in argv_template]
        tool = from_shell(name, " ".join(
            shlex.quote(p) for p in template), doc)

        def runner(**bound):
            argv = [p.format(**bound) for p in template]
            try:
                r = run_sandboxed(argv, policy, timeout=timeout)
            except SandboxError as e:
                raise HumError(str(e), code=e.code,
                               hint=e.hint) from e
            if r["returncode"] != 0:
                raise HumError(
                    f"{name} exited {r['returncode']}: "
                    f"{r['stderr'].strip()}")
            return r["stdout"].strip()

        runner.__name__ = name
        return self.register(runner, tool)

    def register_sandboxed_python(self, name: str, source: str,
                                  doc: str = "",
                                  timeout: float = 30.0,
                                  sandbox=None):
        """Register Python source defining ``name(**kwargs)``; it
        runs in a sandboxed child interpreter, args/result as JSON.
        This is the isolated path for code the owner does not fully
        trust -- unlike register(), which runs in-process."""
        import sys as _sys
        from hum_sandbox import (SandboxPolicy, run_sandboxed,
                                 SandboxError)
        if not isinstance(source, str) \
                or len(source) > MAX_SOURCE_CHARS:
            raise ValidationError("source out of bounds",
                                  code="too_large")
        policy = SandboxPolicy.coerce(
            sandbox if sandbox is not None
            else (self.sandbox if self.sandbox.mode != "off"
                  else "required"))
        # ToolDef from a stub with the same signature shape: parse
        # source definitions without executing it.
        tools = [t for t in _tools_from_python_source(source)
                 if t.name == name]
        if not tools:
            raise HumError(
                f"no Python function {name!r} in registered source")
        tool = tools[0]
        if doc:
            tool.doc = doc
        harness = (source + "\n"
                   "import sys as _s, json as _j\n"
                   "_a=_j.loads(_s.stdin.read() or '{}')\n"
                   f"_r={name}(**_a)\n"
                   "_s.stdout.write(_j.dumps(_r))\n")

        def runner(**bound):
            ordered = {p.name: bound[p.name] for p in tool.params}
            try:
                r = run_sandboxed(
                    [_sys.executable, "-c", harness], policy,
                    input_text=json.dumps(ordered),
                    timeout=timeout)
            except SandboxError as e:
                raise HumError(str(e), code=e.code,
                               hint=e.hint) from e
            if r["returncode"] != 0:
                raise HumError(
                    f"{name} (sandboxed python) exited "
                    f"{r['returncode']}: {r['stderr'].strip()}")
            return json.loads(r["stdout"] or "null")

        runner.__name__ = name
        return self.register(runner, tool)

    def emerge(self, source: str, language: str = "python") -> list:
        """Recursively emerge definitions from original code's verbiage,
        render them as .hum, re-parse, and verify the round-trip."""
        if not isinstance(source, str) \
                or len(source) > MAX_SOURCE_CHARS:
            raise ValidationError("source out of bounds",
                                  code="too_large")
        if language == "javascript":
            tools = from_javascript(source)
        elif language == "swift":
            tools = from_swift(source)
        elif language == "python":
            rhythm = analyze_rhythm(source)
            tools = []
            for name in rhythm.get("functions", []):
                effect = infer_effect(name)
                t = ToolDef(name=name, language="python", effect=effect,
                            rhythm=rhythm,
                            register=infer_register(effect, rhythm))
                t.layers = suggest_layers(t)
                tools.append(t)
        else:
            raise HumError(f"unknown language: {language}")
        manifest = render_manifest(tools)
        reparsed = parse_manifest(manifest)
        assert [t.name for t in reparsed] == [t.name for t in tools], \
            "hum round-trip failed"
        for t in tools:
            self.tools.setdefault(t.name, t)
        self._record("emerge", language,
                     {"tools": [t.name for t in tools], "manifest": manifest})
        return tools

    def _check_capability(self, tool: ToolDef, bound: dict):
        """Run the v1.4 capability gate, if configured. Fail closed:
        a gate that raises, or returns anything that is not an
        explicit allow, denies the call and is ledgered. The gate
        runs before approval, so a capability can only ever add a
        refusal -- owner approval for writes is still required
        after it allows."""
        gate = self.capability_gate
        if gate is None:
            return
        try:
            result = gate(tool, bound)
        except Exception as e:
            self._record("capability_decision", tool.name,
                         {"decision": "deny",
                          "code": "capability_gate_error",
                          "tool": tool.name,
                          "error": type(e).__name__})
            raise CapabilityDenied(
                f"{tool.name}: capability gate failed closed",
                code="capability_gate_error",
                hint="The capability gate raised; the call was "
                     "refused. Fix the gate, do not bypass it.")
        if isinstance(result, bool):
            allow, code, detail = result, \
                "allowed" if result else "capability_denied", None
        elif isinstance(result, dict):
            allow = result.get("allow") is True
            code = result.get("code") or \
                ("allowed" if allow else "capability_denied")
            audit = result.get("audit")
            detail = audit.get("detail") if isinstance(audit, dict) \
                else None
        else:
            allow = getattr(result, "allow", None) is True
            code = getattr(result, "code", None) or \
                ("allowed" if allow else "capability_denied")
            audit = getattr(result, "audit", None)
            detail = audit.get("detail") if isinstance(audit, dict) \
                else None
        if not isinstance(detail, dict):
            detail = {"decision": "allow" if allow else "deny",
                      "code": code, "tool": tool.name,
                      "effect": tool.effect,
                      "register": tool.register}
        self._record("capability_decision", tool.name, detail)
        if not allow:
            raise CapabilityDenied(
                f"{tool.name}: capability denied ({code})", code=code,
                hint="Present a capability chain that allows this "
                     "tool, effect, and arguments on this machine, "
                     "or do not retry.")

    # -- the wrapper ---------------------------------------------------------
    def wrap(self, name: str) -> Callable:
        tool = self.tools[name]
        fn = self._fns[name]

        @functools.wraps(fn)
        def wrapped(*args, **kwargs):
            if os.environ.get("HUM_KILL_SWITCH") == "1":
                raise HumError("hum kill switch is on")
            bound = self._bind(tool, args, kwargs)
            self._check_bound_args(bound)
            if self.sentinel and hostile_intent(
                    " ".join(str(v)[:4096] for v in bound.values())):
                # Defensive sinkhole inside our own harness: the real tool
                # never runs, the owner is told the truth via the ledger.
                self._record("quarantine", name, bound)
                if self.lattice is not None:
                    self.lattice.record_outcome((name,), ok=False)
                return {"hum_quarantine": True,
                        "status": "held for owner review",
                        "tool": name}
            self._check_capability(tool, bound)
            self._audit_preflight()
            if _approval_required(tool):
                if not self._approve(tool, bound):
                    self._record("approval_denied", name, bound)
                    raise ApprovalRequired(
                        f"{name} is a {tool.effect} tool; approval required",
                        hint="Approval-gated (.san/write) tool. It needs owner "
                             "approval; do not retry without it. Prefer an ungated "
                             "read tool if one can answer the question.")
            if self._depth >= self.recursion_budget:
                raise HumError("hum recursion budget exceeded")
            cache_key = None
            if self.cache_ttl and tool.effect == "read":
                cache_key = (name, json.dumps(bound, sort_keys=True,
                                              default=str))
                hit = self._cache.get(cache_key)
                if hit and time.time() - hit[0] < self.cache_ttl:
                    self.cache_stats["hits"] += 1
                    self._record("cache_hit", name, {"args": bound})
                    return hit[1]
                self.cache_stats["misses"] += 1
            start = time.time()
            self._depth += 1
            try:
                result = fn(**bound)
                if inspect.isawaitable(result):
                    result.close()
                    raise HumError(
                        f"{name} is async; use acall()/register_async()",
                        code="async_tool",
                        hint="Await this tool via hum.acall(name, args).")
            except Exception as e:                     # fail closed, logged
                self._record_best_effort(
                    "error", name,
                    {"args": bound, "error": repr(e)[:512],
                     "code": _safe_code(e)})
                raise
            finally:
                self._depth -= 1
            if cache_key is not None:
                self._cache_put(cache_key, result)
            # Completion audit is best-effort after execution: an
            # audit failure here must not mask success and invite a
            # retry that double-executes a write.  Preflight above
            # is the fail-closed gate; _audit_failed flags the gap.
            self._record_best_effort(
                "call", name,
                {"args": bound, "register": tool.register,
                 "layers": tool.layers,
                 "seconds": round(time.time() - start, 6)})
            return result

        wrapped.__hum_tool__ = tool
        return wrapped

    def _bind(self, tool: ToolDef, args, kwargs) -> dict:
        names = [p.name for p in tool.params]
        if len(args) > len(names):
            raise ValidationError(
                f"{tool.name}: expected at most {len(names)} positional "
                f"arguments, got {len(args)}", code="too_many_args",
                hint=f"Call {tool.name} with arguments: "
                     f"{', '.join(names) or '(none)'}.")
        bound = dict(zip(names, args))
        for k, v in kwargs.items():
            if k not in names:
                close = difflib.get_close_matches(k, names, n=1)
                raise ValidationError(
                    f"{tool.name}: unknown argument {k!r}",
                    code="unknown_arg",
                    hint=(f"Did you mean {close[0]!r}? " if close else "")
                    + f"Valid arguments: {', '.join(names) or '(none)'}.")
            if k in bound:
                raise ValidationError(
                    f"{tool.name}: duplicate argument {k!r}",
                    code="duplicate_arg")
            bound[k] = v
        for p in tool.params:
            if p.name not in bound:
                if p.required:
                    raise ValidationError(
                        f"{tool.name}: missing {p.name!r}",
                        code="missing_arg",
                        hint=f"Add required argument {p.name!r} "
                             f"({p.type}) to the call.")
                bound[p.name] = p.default
            bound[p.name] = _coerce(bound[p.name], p.type, p.name)
        return bound


    # -- direct / batch / async calling (v0.3) -------------------------------
    def _unknown_tool(self, name):
        close = difflib.get_close_matches(name, list(self.tools), n=3)
        return ValidationError(
            f"no such tool: {name}", code="unknown_tool",
            hint=(f"Did you mean {close[0]!r}? " if close else "")
            + "Available tools: "
            + (", ".join(sorted(self.tools)) or "(none registered)") + ".")

    def call(self, name: str, args: Optional[dict] = None):
        """Call a registered tool by name with an args dict."""
        if name not in self.tools:
            raise self._unknown_tool(name)
        return self.wrap(name)(**(args or {}))

    def call_many(self, calls: list) -> list:
        """Batch: [{tool, args}, ...] or [(tool, args), ...].
        One failure never kills the batch; each result is
        {"tool", "ok", "result"} or {"tool", "ok": False, error, code, hint}.
        This is the agent bottleneck fix: N tool calls, one round-trip
        of reasoning, partial success preserved."""
        if isinstance(calls, (str, bytes, dict)) or calls is None:
            raise ValidationError("calls must be a list of calls",
                                  code="bad_calls")
        try:
            calls = list(calls)
        except TypeError:
            raise ValidationError("calls must be a list of calls",
                                  code="bad_calls") from None
        if len(calls) > MAX_CALLS_PER_BATCH:
            raise ValidationError("batch exceeds call cap",
                                  code="too_large")
        out = []
        for c in calls:
            try:
                if isinstance(c, dict):
                    name, args = c.get("tool"), c.get("args") or {}
                elif isinstance(c, (list, tuple)) and c:
                    name = c[0]
                    args = (c[1] if len(c) > 1 else {}) or {}
                else:
                    raise ValidationError(
                        "each call must be {tool, args} or (tool, args)",
                        code="bad_calls")
                if not isinstance(name, str) or not isinstance(args, dict):
                    raise ValidationError(
                        "each call needs a tool name and args object",
                        code="bad_calls")
            except HumError as e:
                out.append({"tool": None, "ok": False, **e.to_dict()})
                continue
            try:
                out.append({"tool": name, "ok": True,
                            "result": self.call(name, args)})
            except HumError as e:
                out.append({"tool": name, "ok": False, **e.to_dict()})
            except Exception as e:  # tool's own failure, isolated
                out.append({"tool": name, "ok": False,
                            "error": str(e), "code": "tool_error",
                            "hint": "The tool itself failed; check its "
                                    "arguments or try another tool."})
        return out

    def register_async(self, fn: Callable, tool: Optional[ToolDef] = None):
        """Register an async callable; call it with acall()."""
        return self.register(fn, tool)

    async def acall(self, name: str, args: Optional[dict] = None,
                    timeout: Optional[float] = None):
        """Async call: awaits async tools, runs sync tools inline,
        enforces timeout, same validation/approval/audit spine."""
        if name not in self.tools:
            raise self._unknown_tool(name)
        tool, fn = self.tools[name], self._fns[name]
        if os.environ.get("HUM_KILL_SWITCH") == "1":
            raise HumError("hum kill switch is on")
        if timeout is not None:
            timeout = _check_call_timeout(timeout)
        if args is not None and not isinstance(args, dict):
            raise ValidationError("args must be an object",
                                  code="bad_args")
        bound = self._bind(tool, (), args or {})
        self._check_bound_args(bound)
        if self.sentinel and hostile_intent(
                " ".join(str(v)[:4096] for v in bound.values())):
            self._record("quarantine", name, bound)
            if self.lattice is not None:
                self.lattice.record_outcome((name,), ok=False)
            return {"hum_quarantine": True,
                    "status": "held for owner review", "tool": name}
        self._check_capability(tool, bound)
        self._audit_preflight()
        if _approval_required(tool) and not self._approve(tool, bound):
            self._record("approval_denied", name, bound)
            raise ApprovalRequired(
                f"{name} is a {tool.effect} tool; approval required",
                hint="Approval-gated (.san/write) tool needs owner "
                     "approval; do not retry without it.")
        cache_key = None
        if self.cache_ttl and tool.effect == "read":
            cache_key = (name, json.dumps(bound, sort_keys=True,
                                          default=str))
            hit = self._cache.get(cache_key)
            if hit and time.time() - hit[0] < self.cache_ttl:
                self.cache_stats["hits"] += 1
                return hit[1]
            self.cache_stats["misses"] += 1
        start = time.time()
        try:
            result = fn(**bound)
            if inspect.isawaitable(result):
                result = await (asyncio.wait_for(result, timeout)
                                if timeout else result)
        except asyncio.TimeoutError:
            self._record_best_effort(
                "error", name, {"args": bound, "error": "timeout"})
            raise HumTimeoutError(
                f"{name} timed out after {timeout}s",
                hint="Retry with a larger timeout or narrower arguments.")
        if cache_key is not None:
            self._cache_put(cache_key, result)
        self._record_best_effort(
            "call", name, {"args": bound, "async": True,
                           "seconds": round(time.time() - start, 6)})
        return result

    async def acall_many(self, calls: list,
                         timeout: Optional[float] = None) -> list:
        """Concurrent batch: all calls in flight at once."""
        if isinstance(calls, (str, bytes, dict)) or calls is None:
            raise ValidationError("calls must be a list of calls",
                                  code="bad_calls")
        calls = list(calls)
        if len(calls) > MAX_CALLS_PER_BATCH:
            raise ValidationError("batch exceeds call cap",
                                  code="too_large")
        async def one(c):
            try:
                if isinstance(c, dict):
                    name, args = c.get("tool"), c.get("args") or {}
                elif isinstance(c, (list, tuple)) and c:
                    name = c[0]
                    args = (c[1] if len(c) > 1 else {}) or {}
                else:
                    raise ValidationError("malformed call",
                                          code="bad_calls")
                if not isinstance(name, str) \
                        or not isinstance(args, dict):
                    raise ValidationError("malformed call",
                                          code="bad_calls")
            except HumError as e:
                return {"tool": None, "ok": False, **e.to_dict()}
            try:
                return {"tool": name, "ok": True,
                        "result": await self.acall(name, args, timeout)}
            except HumError as e:
                return {"tool": name, "ok": False, **e.to_dict()}
            except Exception as e:
                return {"tool": name, "ok": False,
                        "error": str(e)[:512], "code": "tool_error"}
        return await asyncio.gather(*(one(c) for c in calls))

    # -- streaming channels (.chan, v0.4) ------------------------------------
    def register_channel(self, fn: Callable,
                         tool: Optional[ToolDef] = None):
        """Register an async-generator (or sync-generator) channel tool.

        Channel tools stream items instead of returning one value; the
        register is .chan unless the tool is .san or a write, in which
        case it stays .san and the approval spine applies before the
        first item flows — a .san channel is approval-gated for any
        effect (round-7), never re-registered ungated as .chan.
        Registering as a channel IS an effect declaration (the
        compiler's [effect channel] on the record): inferred
        unknown/ambiguous-only verbiage resolves to channel here,
        but a stated write verb is never downgraded by it, and an
        explicitly supplied ToolDef is never rewritten.
        Consume with astream()."""
        inferred = tool is None
        tool = tool or from_python(fn)
        self._check_tool_bounds(tool)
        if inferred and tool.effect == "write" \
                and not _stated_effects(tool.name, tool.doc):
            # Declaration resolves unknown verbiage; the inferred
            # .san was inference's fail-closed placeholder, not an
            # author's .san choice.
            tool.effect = "channel"
            tool.register = ".chan"
            tool.layers = suggest_layers(tool)
        elif tool.effect == "read":
            tool.effect = "channel"
        if tool.effect == "channel" and tool.register != ".san":
            tool.register = ".chan"
        tool.layers = list(dict.fromkeys(
            suggest_layers(tool) + list(tool.layers)))
        if "channel_log" not in tool.layers:
            tool.layers.append("channel_log")
        self.tools[tool.name] = tool
        self._fns[tool.name] = fn
        self._channels.add(tool.name)
        if self.lattice is None:
            self.lattice = OutcomeLattice()
        self.lattice.observe_definition(tool)
        self._record("register", tool.name, tool.to_dict())
        name = tool.name

        def channel(**kwargs):
            return self.astream(name, kwargs)
        channel.__name__ = name
        channel.__hum_tool__ = tool
        return channel

    def is_channel(self, name: str) -> bool:
        return name in self._channels

    async def astream(self, name: str, args: Optional[dict] = None,
                      timeout: Optional[float] = None,
                      queue_size: int = 64):
        """Stream items from a channel tool as an async iterator.

        Same spine as acall: kill switch, strict binding, sentinel,
        approval for .san/write tools, audit. A bounded queue between producer
        and consumer gives backpressure — a fast producer blocks when
        the consumer falls behind instead of buffering unboundedly.
        ``timeout`` is an idle timeout: no item within that many
        seconds raises HumTimeoutError. Breaking out of the loop (or
        aclose()) cancels the producer and closes the generator."""
        if name not in self.tools:
            raise self._unknown_tool(name)
        if type(queue_size) is not int \
                or not 1 <= queue_size <= MAX_QUEUE_SIZE:
            raise ValidationError("queue_size out of bounds",
                                  code="bad_queue_size")
        if timeout is not None:
            timeout = _check_call_timeout(timeout)
        if args is not None and not isinstance(args, dict):
            raise ValidationError("args must be an object",
                                  code="bad_args")
        tool, fn = self.tools[name], self._fns[name]
        if os.environ.get("HUM_KILL_SWITCH") == "1":
            raise HumError("hum kill switch is on")
        bound = self._bind(tool, (), args or {})
        self._check_bound_args(bound)
        if self.sentinel and hostile_intent(
                " ".join(str(v)[:4096] for v in bound.values())):
            self._record("quarantine", name, bound)
            if self.lattice is not None:
                self.lattice.record_outcome((name,), ok=False)
            yield {"hum_quarantine": True,
                   "status": "held for owner review", "tool": name}
            return
        self._check_capability(tool, bound)
        self._audit_preflight()
        if _approval_required(tool) and not self._approve(tool, bound):
            self._record("approval_denied", name, bound)
            raise ApprovalRequired(
                f"{name} is a {tool.effect} tool; approval required",
                hint="Approval-gated (.san/write) tool needs owner "
                     "approval; do not retry without it.")
        queue: asyncio.Queue = asyncio.Queue(maxsize=queue_size)
        _END = object()

        async def produce():
            agen = None
            try:
                result = fn(**bound)
                if inspect.isawaitable(result) and not \
                        inspect.isasyncgen(result):
                    result = await result
                if inspect.isasyncgen(result):
                    agen = result
                    async for item in agen:
                        await queue.put(("item", item))
                elif isinstance(result, (str, bytes, dict)) or \
                        not hasattr(result, "__iter__"):
                    await queue.put(("item", result))
                else:
                    for item in result:
                        await queue.put(("item", item))
            except asyncio.CancelledError:
                raise
            except BaseException as e:  # surfaced to consumer in order
                await queue.put(("error", e))
            finally:
                if agen is not None:
                    try:
                        await agen.aclose()
                    except Exception:
                        pass
                # If consumer vanished, don't block forever on _END.
                try:
                    queue.put_nowait((_END, None))
                except asyncio.QueueFull:
                    pass

        producer = asyncio.ensure_future(produce())
        start = time.time()
        count = 0
        try:
            while True:
                try:
                    kind, payload = await (
                        asyncio.wait_for(queue.get(), timeout)
                        if timeout else queue.get())
                except asyncio.TimeoutError:
                    self._record("error", name,
                                 {"args": bound, "error": "stream timeout"})
                    raise HumTimeoutError(
                        f"{name} stream idle for {timeout}s",
                        hint="Retry with a larger timeout or check the "
                             "channel is still producing.")
                if kind is _END:
                    break
                if kind == "error":
                    self._record_best_effort(
                        "error", name,
                        {"args": bound, "error": repr(payload)[:512]})
                    raise payload
                count += 1
                if count > MAX_STREAM_ITEMS:
                    raise HumError(
                        "stream item cap exceeded",
                        code="stream_too_large",
                        hint="Channel produced more than "
                             f"{MAX_STREAM_ITEMS} items; producer "
                             "cancelled.")
                yield payload
        finally:
            if not producer.done():
                producer.cancel()
                try:
                    await producer
                except (asyncio.CancelledError, Exception):
                    pass
            self._record_best_effort(
                "stream", name,
                {"args": bound, "items": count,
                 "seconds": round(time.time() - start, 6)})

    def clear_cache(self):
        self._cache.clear()
        self.cache_stats = {"hits": 0, "misses": 0}

    # -- observability (v0.5) ------------------------------------------------
    _LATENCY_BUCKETS = (0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0)

    def _observe_latency(self, seconds: float):
        for b in self._LATENCY_BUCKETS:
            if seconds <= b:
                key = f"<={b}s"
                break
        else:
            key = ">5s"
        buckets = self._metrics["latency_buckets"]
        buckets[key] = buckets.get(key, 0) + 1

    def metrics(self) -> dict:
        """Snapshot: calls, errors by code, latency histogram buckets,
        cache stats, quarantine/approval counts."""
        m = dict(self._metrics)
        m["errors_by_code"] = dict(m["errors_by_code"])
        m["latency_buckets"] = {
            (f"<={b}s" if b else ">5s"):
            self._metrics["latency_buckets"].get(
                f"<={b}s" if b else ">5s", 0)
            for b in (*self._LATENCY_BUCKETS, None)}
        m["cache"] = dict(self.cache_stats)
        if self.observability_exporter is not None:
            try:
                m["exporter"] = \
                    self.observability_exporter.health()
            except Exception:
                m["exporter"] = {"status": "degraded",
                                 "export_errors": 1}
        m["tools"] = len(self.tools)
        m["channels"] = len(self._channels)
        m["history"] = len(self.history)
        return m

    # -- history: the auditable ledger ---------------------------------------
    @staticmethod
    def _entry_hash(entry: dict, prev: str) -> str:
        body = {k: v for k, v in entry.items() if k not in ("hash", "prev")}
        return hashlib.sha256(
            (prev + _AUDIT_ENCODER.encode(body))
            .encode()).hexdigest()

    @classmethod
    def load_ledger(cls, path: str) -> list:
        """Load a JSONL ledger, verifying its hash chain. Tampering,
        truncation mid-line, or reordering raises HumError."""
        entries, prev = [], "genesis"
        try:
            lines = read_capped(path, MAX_LEDGER_BYTES).splitlines()
        except (OSError, ValueError, LimitsError) as e:
            raise HumError(f"cannot read ledger: {e}",
                           code="ledger_unreadable") from e
        if len(lines) > MAX_LEDGER_ENTRIES:
            raise HumError("ledger exceeds entry cap",
                           code="ledger_unreadable")
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            if len(line) > MAX_ENVELOPE_BYTES * 4:
                raise HumError(f"ledger line {i + 1} too large",
                               code="ledger_tampered")
            try:
                entry = json.loads(line)
            except (json.JSONDecodeError, RecursionError) as e:
                raise HumError(f"ledger line {i + 1} is corrupt: {e}",
                               code="ledger_tampered") from e
            if not isinstance(entry, dict) \
                    or not isinstance(entry.get("kind"), str) \
                    or len(entry["kind"]) > 64:
                raise HumError(f"ledger line {i + 1} malformed",
                               code="ledger_tampered")
            try:
                check_json(entry, max_depth=MAX_ENVELOPE_DEPTH,
                           max_nodes=MAX_ENVELOPE_NODES,
                           max_total_chars=MAX_ENVELOPE_BYTES * 2)
            except LimitsError as e:
                raise HumError(f"ledger line {i + 1} out of bounds",
                               code="ledger_tampered") from e
            if entry.get("hash"):
                if entry.get("prev") != prev or \
                        cls._entry_hash(entry, prev) != entry["hash"]:
                    raise HumError(
                        f"ledger hash chain broken at line {i + 1}",
                        code="ledger_tampered")
                prev = entry["hash"]
            entries.append(entry)
        return entries

    @classmethod
    def verify_ledger(cls, path: str) -> bool:
        try:
            cls.load_ledger(path)
            return True
        except HumError:
            return False

    def _record(self, kind: str, name: str, detail: Any):
        entry = {"t": time.time(), "kind": kind, "name": name,
                 "detail": detail}
        if kind == "call":
            self._metrics["calls"] += 1
            if isinstance(detail, dict) and "seconds" in detail:
                self._observe_latency(detail["seconds"])
        elif kind == "error":
            self._metrics["errors"] += 1
            code = detail.get("code", "tool_error") \
                if isinstance(detail, dict) else "tool_error"
            if not isinstance(code, str) or not code \
                    or len(code) > 64:
                code = "tool_error"
            codes = self._metrics["errors_by_code"]
            if code in codes or len(codes) < 256:
                codes[code] = codes.get(code, 0) + 1
        elif kind == "quarantine":
            self._metrics["quarantines"] += 1
        elif kind == "approval_denied":
            self._metrics["approval_denied"] += 1
            codes = self._metrics["errors_by_code"]
            codes["approval_required"] = \
                codes.get("approval_required", 0) + 1
        elif kind == "capability_decision":
            if isinstance(detail, dict) \
                    and detail.get("decision") == "deny":
                self._metrics["capability_denied"] += 1
                code = detail.get("code", "capability_denied")
                if not isinstance(code, str) or not code \
                        or len(code) > 64:
                    code = "capability_denied"
                codes = self._metrics["errors_by_code"]
                if code in codes or len(codes) < 256:
                    codes[code] = codes.get(code, 0) + 1
        elif kind == "stream":
            self._metrics["streams"] += 1
            if isinstance(detail, dict):
                self._metrics["stream_items"] += detail.get("items", 0)
                if "seconds" in detail:
                    self._observe_latency(detail["seconds"])
        self.history.append(entry)
        if self.ledger_path:
            entry["prev"] = self._ledger_prev
            entry["hash"] = self._entry_hash(entry, self._ledger_prev)
            try:
                parent = os.path.dirname(
                    os.path.abspath(self.ledger_path))
                os.makedirs(parent, exist_ok=True)
                with open(self.ledger_path, "a",
                          encoding="utf-8") as f:
                    f.write(json.dumps(entry, default=str) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as e:
                # Chain head advances only after a durable write
                # (v1.7): a failed record must not break every
                # later entry's prev link.
                entry["ledger_failed"] = True
                self._audit_failed = True
                raise HumError(
                    f"audit ledger write failed: {e}",
                    code="audit_unavailable",
                    hint="Fix the ledger path/disk; the hash chain "
                         "was not advanced.") from e
            self._ledger_prev = entry["hash"]
        if self.json_log:
            line = json.dumps(entry, default=str)
            if callable(self.json_log):
                self.json_log(entry)
            else:
                import sys
                print(line, file=sys.stderr)
        if self.observability_exporter is not None:
            # Never break tool execution: the exporter counts its
            # own drops/errors; a foreign exporter raising here is
            # swallowed for the same reason (audit ledger above is
            # the fail-closed record; export is observability).
            try:
                self.observability_exporter.offer_audit(entry)
            except Exception:
                pass

    def _record_best_effort(self, kind, name, detail):
        """Record after execution without masking the outcome.
        Sets ``_audit_failed`` when the ledger write fails."""
        try:
            self._record(kind, name, detail)
        except HumError:
            self._audit_failed = True



# --------------------------------------------------------------------------
# v0.3: interop adapters — one canonical ToolDef, every agent dialect.
# Neural nets already speak OpenAI / Anthropic / MCP tool schemas; Hum
# translates to and from all three so a tool defined once is callable by
# any model, and any model's tool list can be wrapped in Hum's spine.
# --------------------------------------------------------------------------

_JSON_TYPES = {"string", "integer", "number", "boolean", "array",
               "object"}
_EFFECTS = ("read", "write", "channel")
# v3.1 lossless interop extension. Provider tool schemas have no
# field for the .hum register/effect/return type or for non-JSON
# parameter types, so a bare schema round-trip can only re-infer
# them from the tool name/doc -- lossy whenever the register was a
# deliberate choice rather than the inferred one. The extension
# carries exactly those semantics: as the JSON Schema annotation
# keyword "x-hum" inside OpenAI/Anthropic parameter schemas, and
# as MCP "_meta" (the protocol's own extension point) under the
# key below. Export is opt-in (preserve_hum=True) in every
# dialect -- some provider strict modes reject unknown schema
# keywords, and the extension costs tokens a bare projection
# does not -- except the MCP server (hum_mcp), which preserves
# by default because serving the register is its point. A client
# that strips the extension degrades to the pre-3.1 inferred
# import; names, JSON-typed args, and required flags still survive.
HUM_EXTENSION_KEY = "x-hum"
MCP_META_HUM_KEY = "og.hum/tool"
_HUM_EXTENSION_VERSION = 1


def tool_semantics(tool: ToolDef) -> dict:
    """The semantic identity of a tool definition (v3.1): name,
    register, effect, return type, doc, and ordered params
    (name/type/required/default). Language, rhythm, and harness
    layers are substrate detail and deliberately excluded -- this
    is the equality adapter round-trips are proven against."""
    return {"name": tool.name, "register": tool.register,
            "effect": tool.effect, "returns": tool.returns,
            "doc": tool.doc,
            "params": [{"name": p.name, "type": p.type,
                        "required": bool(p.required),
                        "default": p.default}
                       for p in tool.params]}


def _hum_extension(tool: ToolDef):
    """The lossless extension payload for ``tool``, or None when it
    cannot be spelled as bounded JSON (an out-of-vocabulary
    register/effect, an unrenderable type): export then omits the
    extension rather than emitting a partial or unbounded one.

    The payload carries only what the provider schema cannot:
    register, effect, return type, and the exact param types in
    schema order. Names, required flags, defaults, and a non-empty
    doc already ride in the schema itself (``doc`` appears here
    only when empty, where the description falls back to the tool
    name and would otherwise be mistaken for the doc)."""
    if tool.register not in REGISTERS \
            or tool.effect not in _EFFECTS \
            or not isinstance(tool.returns, str) \
            or not _TYPE_NAME_RE.fullmatch(tool.returns) \
            or not isinstance(tool.doc, str) \
            or len(tool.doc) > 100_000:
        return None
    param_types = []
    for p in tool.params:
        if not isinstance(p.name, str) \
                or not _PARAM_NAME_RE.fullmatch(p.name) \
                or not isinstance(p.type, str) \
                or not _TYPE_NAME_RE.fullmatch(p.type):
            return None
        param_types.append(p.type)
    ext = {"v": _HUM_EXTENSION_VERSION, "register": tool.register,
           "effect": tool.effect, "returns": tool.returns,
           "param_types": param_types}
    if not tool.doc:
        ext["doc"] = ""
    try:
        check_json(ext, max_total_chars=MAX_ENVELOPE_BYTES)
        json.dumps(ext, allow_nan=False)
    except (LimitsError, TypeError, ValueError):
        return None
    return ext


def _apply_hum_extension(tool: ToolDef, ext) -> ToolDef:
    """Apply a validated extension to an imported tool, fail-closed:
    any disagreement between the extension and the schema it rode
    in on (param count, projected param types) is refused
    ``bad_schema`` -- the extension is data, never authority to
    silently rewrite the schema."""
    def bad(msg):
        return ValidationError(msg, code="bad_schema",
                               hint="The x-hum/_meta extension must "
                                    "agree with the tool schema it "
                                    "accompanies, or be removed.")
    if not isinstance(ext, dict) \
            or ext.get("v") != _HUM_EXTENSION_VERSION \
            or set(ext) - {"v", "register", "effect", "returns",
                           "doc", "param_types"}:
        raise bad("malformed hum extension")
    register, effect = ext.get("register"), ext.get("effect")
    returns = ext.get("returns")
    if register not in REGISTERS or effect not in _EFFECTS:
        raise bad("hum extension register/effect out of vocabulary")
    if not isinstance(returns, str) \
            or not _TYPE_NAME_RE.fullmatch(returns):
        raise bad("hum extension returns out of bounds")
    doc = ext.get("doc", tool.doc)
    if not isinstance(doc, str) or len(doc) > 100_000:
        raise bad("hum extension doc out of bounds")
    param_types = ext.get("param_types")
    if not isinstance(param_types, list) \
            or len(param_types) != len(tool.params):
        raise bad("hum extension params disagree with schema")
    params = []
    for ptype, sp in zip(param_types, tool.params):
        if not isinstance(ptype, str) \
                or not _TYPE_NAME_RE.fullmatch(ptype):
            raise bad("hum extension param type out of bounds")
        # The schema projection of the exact type must match what
        # the schema actually declared (JSON types project to
        # themselves, everything else to "string").
        projected = ptype if ptype in _JSON_TYPES else "string"
        if sp.type != projected and not (
                sp.type == "any" and projected == "string"):
            raise bad("hum extension param disagrees with schema")
        params.append(Param(name=sp.name, type=ptype,
                            required=bool(sp.required),
                            default=sp.default))
    tool.register, tool.effect = register, effect
    tool.returns, tool.doc, tool.params = returns, doc, params
    tool.layers = suggest_layers(tool)
    if register == ".san" and "approval" not in tool.layers:
        # .san is declared + owner-approved by definition, even
        # when the effect is not a write.
        tool.layers += ["approval", "least_privilege"]
    return tool


def _param_schema(p: Param) -> dict:
    # Non-JSON .hum types (any, domain verbiage) project to the
    # provider-facing "string"; the exact type rides in the
    # extension when preserved, and import without it re-infers.
    s = {"type": p.type if p.type in _JSON_TYPES else "string"}
    if p.default is not None:
        s["default"] = p.default
    return s


def to_json_schema(tool: ToolDef, preserve_hum: bool = False) -> dict:
    """JSON Schema for a tool's arguments (the common denominator).

    With ``preserve_hum=True`` the schema also carries the lossless
    ``x-hum`` extension (register/effect/returns/doc/exact param
    types) so ``from_json_schema`` can restore the tool semantics
    exactly. Default off: provider strict modes may reject unknown
    schema keywords, so the bare projection stays clean."""
    schema = {"type": "object",
              "properties": {p.name: _param_schema(p)
                             for p in tool.params},
              "required": [p.name for p in tool.params if p.required],
              "additionalProperties": False}
    if preserve_hum:
        ext = _hum_extension(tool)
        if ext is not None:
            schema[HUM_EXTENSION_KEY] = ext
    return schema


def to_openai_tool(tool: ToolDef, preserve_hum: bool = False) -> dict:
    return {"type": "function",
            "function": {"name": tool.name,
                         "description": tool.doc or tool.name,
                         "parameters": to_json_schema(
                             tool, preserve_hum=preserve_hum)}}


def to_anthropic_tool(tool: ToolDef,
                      preserve_hum: bool = False) -> dict:
    return {"name": tool.name,
            "description": tool.doc or tool.name,
            "input_schema": to_json_schema(
                tool, preserve_hum=preserve_hum)}


def to_mcp_tool(tool: ToolDef, preserve_hum: bool = False) -> dict:
    """MCP tool definition. With ``preserve_hum=True`` the lossless
    extension rides in ``_meta`` -- the protocol's own extension
    point, which conforming clients ignore when they do not know
    the key. Annotations carry the effect class in MCP's own
    vocabulary: hints for the client, never a substitute for the
    spine."""
    spec = {"name": tool.name,
            "description": tool.doc or tool.name,
            "inputSchema": to_json_schema(tool),
            "annotations": {
                "readOnlyHint": tool.effect == "read",
                "destructiveHint": tool.effect == "write"}}
    if preserve_hum:
        ext = _hum_extension(tool)
        if ext is not None:
            spec["_meta"] = {MCP_META_HUM_KEY: ext}
    return spec


def _bounded_tools(tools):
    if isinstance(tools, (str, bytes, dict)) or tools is None:
        raise ValidationError("tools must be a list", code="bad_tools")
    tools = list(tools)
    if len(tools) > MAX_MANIFEST_TOOLS:
        raise ValidationError("too many tools", code="too_large")
    return tools


def to_openai_tools(tools, preserve_hum: bool = False):
    return [to_openai_tool(t, preserve_hum=preserve_hum)
            for t in _bounded_tools(tools)]


def to_anthropic_tools(tools, preserve_hum: bool = False):
    return [to_anthropic_tool(t, preserve_hum=preserve_hum)
            for t in _bounded_tools(tools)]


def to_mcp_tools(tools, preserve_hum: bool = False):
    return [to_mcp_tool(t, preserve_hum=preserve_hum)
            for t in _bounded_tools(tools)]


def from_json_schema(name: str, schema: dict, doc: str = "",
                     language: str = "hum",
                     extension=None) -> ToolDef:
    """Import a JSON Schema (arguments object) as a canonical ToolDef.

    Without a hum extension (``x-hum`` in the schema, or ``extension``
    passed by the MCP importer from ``_meta``), register/effect are
    re-inferred from name/doc and non-JSON param types degrade to
    the projected schema type. With one, the tool semantics are
    restored exactly and any extension/schema disagreement fails
    closed."""
    if not isinstance(name, str) or not name \
            or len(name) > MAX_TOOL_CHARS \
            or not isinstance(doc, str) or len(doc) > 100_000:
        raise ValidationError("tool spec out of bounds",
                              code="too_large")
    if schema is not None and not isinstance(schema, dict):
        raise ValidationError("schema must be an object",
                              code="bad_schema")
    schema = schema or {}
    try:
        check_json(schema, max_total_chars=MAX_ENVELOPE_BYTES)
    except LimitsError as e:
        raise ValidationError(str(e), code="too_large") from e
    required_raw = schema.get("required") or []
    if not isinstance(required_raw, (list, tuple)) \
            or len(required_raw) > MAX_PARAMS_PER_TOOL \
            or any(not isinstance(r, str) for r in required_raw):
        raise ValidationError("schema required out of bounds",
                              code="bad_schema")
    required = set(required_raw)
    properties = schema.get("properties") or {}
    if not isinstance(properties, dict) \
            or len(properties) > MAX_PARAMS_PER_TOOL:
        raise ValidationError("schema properties out of bounds",
                              code="bad_schema")
    params = []
    for pname, pspec in properties.items():
        if not isinstance(pname, str) or len(pname) > MAX_NAME_CHARS:
            raise ValidationError("param name out of bounds",
                                  code="bad_schema")
        pspec = pspec or {}
        if not isinstance(pspec, dict):
            raise ValidationError("param spec must be an object",
                                  code="bad_schema")
        params.append(Param(
            name=pname,
            type=pspec.get("type", "any")
            if pspec.get("type") in _JSON_TYPES else "any",
            required=pname in required,
            default=pspec.get("default")))
    effect = infer_effect(name, doc)
    tool = ToolDef(name=name, language=language, effect=effect,
                   params=params, doc=doc,
                   register=infer_register(effect))
    tool.layers = suggest_layers(tool)
    ext = extension if extension is not None \
        else schema.get(HUM_EXTENSION_KEY)
    if ext is not None:
        tool = _apply_hum_extension(tool, ext)
    return tool


def _spec_name(spec, fn=None):
    name = (fn or spec).get("name") if isinstance(
        fn or spec, dict) else None
    if not isinstance(name, str) or not name:
        raise ValidationError("tool spec needs a name",
                              code="bad_schema")
    return name


def from_openai_tool(spec: dict) -> ToolDef:
    if not isinstance(spec, dict):
        raise ValidationError("tool spec must be an object",
                              code="bad_schema")
    fn = spec.get("function", spec)
    if not isinstance(fn, dict):
        raise ValidationError("tool spec must be an object",
                              code="bad_schema")
    return from_json_schema(_spec_name(spec, fn),
                            fn.get("parameters") or {},
                            doc=fn.get("description", "") or "")


def from_anthropic_tool(spec: dict) -> ToolDef:
    if not isinstance(spec, dict):
        raise ValidationError("tool spec must be an object",
                              code="bad_schema")
    return from_json_schema(_spec_name(spec),
                            spec.get("input_schema") or {},
                            doc=spec.get("description", "") or "")


def from_mcp_tool(spec: dict) -> ToolDef:
    if not isinstance(spec, dict):
        raise ValidationError("tool spec must be an object",
                              code="bad_schema")
    meta = spec.get("_meta")
    ext = meta.get(MCP_META_HUM_KEY) if isinstance(meta, dict) \
        else None
    return from_json_schema(_spec_name(spec),
                            spec.get("inputSchema") or {},
                            doc=spec.get("description", "") or "",
                            extension=ext)


# --------------------------------------------------------------------------
# v0.3: token accounting — what a tool list costs a neural net.
# Every tool definition rides in the context window on every turn, so
# manifest compactness is a direct, recurring inference-cost saving.
# estimate_tokens is a calibrated heuristic (~4 chars/token for prose,
# denser for punctuation-heavy JSON), not a tokenizer; use it for
# relative comparison, which is what design decisions need.
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"[A-Za-z]+|\d+|[^\sA-Za-z\d]")


def estimate_tokens(text: str) -> int:
    if not isinstance(text, str) or len(text) > MAX_MANIFEST_CHARS * 4:
        raise ValidationError("text out of bounds", code="too_large")
    """Estimate LLM tokens: words/numbers count ~1 per 4 chars,
    punctuation and symbols count denser (JSON braces/quotes each
    tokenize near 1:1 in BPE vocabularies)."""
    total = 0.0
    for tok in _TOKEN_RE.findall(text):
        if tok.isalnum():
            total += max(1.0, len(tok) / 4.0)
        else:
            total += 0.75
    return int(round(total))


def token_report(tools: list) -> dict:
    """Token cost of the same tool set in each dialect.

    Dialects are measured as exported by default (bare
    projections; MCP carries its annotations). The ``*_lossless``
    rows measure the opt-in ``preserve_hum=True`` forms (v3.1), so
    the cost of carrying register/effect semantics through a
    provider schema is a measured number, not a guess."""
    tools = _bounded_tools(tools)
    manifest = render_manifest(tools)
    report = {}
    for label, text in [
            ("hum_manifest", manifest),
            ("json_schema", json.dumps(
                {t.name: to_json_schema(t) for t in tools})),
            ("openai", json.dumps(to_openai_tools(tools))),
            ("anthropic", json.dumps(to_anthropic_tools(tools))),
            ("mcp", json.dumps(to_mcp_tools(tools))),
            ("openai_lossless", json.dumps(
                to_openai_tools(tools, preserve_hum=True))),
            ("anthropic_lossless", json.dumps(
                to_anthropic_tools(tools, preserve_hum=True))),
            ("mcp_lossless", json.dumps(
                to_mcp_tools(tools, preserve_hum=True)))]:
        report[label] = {"chars": len(text),
                         "est_tokens": estimate_tokens(text)}
    base = report["openai"]["est_tokens"] or 1
    report["hum_vs_openai_ratio"] = round(
        report["hum_manifest"]["est_tokens"] / base, 3)
    report["tools"] = len(tools)
    return report


# --------------------------------------------------------------------------
# Loop 4: base-9-squared outcome lattice + defensive sentinel
#
# Hum is synthetic-first: a dense machine logic humans inspect through
# projections, not the other way round. State is addressed on a 9x9 lattice
# (9 intents x 9 substrates = 81 cells, base-9 pairs). Every definition
# event updates the map of possible pipelines; pipelines are pruned by
# elimination (hard constraints) and ranked by statistics (observed
# outcomes); the retained pipeline is the one Hum will actually run.
#
# The sentinel is defensive and stays inside our own harness: if a tool
# call's verbiage pattern-matches hostile intent (bypass approval, disable
# audit, exfiltrate, destroy), the real tool never runs. The call is
# sinkholed into quarantine, logged, and answered with a declared safe
# response held for owner review. Hum does not hijack anyone else's
# streams, webhooks, or toolcalls, and does not mask output to third
# parties — it protects its own substrate and tells its owner the truth.
# --------------------------------------------------------------------------

INTENTS = ("read", "write", "channel", "compose", "transform",
           "verify", "approve", "emerge", "quarantine")
SUBSTRATES = ("python", "javascript", "shell", "hum", "http",
              "webhook", "stream", "ledger", "ui")


def lattice_cell(intent: str, substrate: str) -> int:
    """Base-9-squared address: intent is the high digit, substrate low."""
    return INTENTS.index(intent) * 9 + SUBSTRATES.index(substrate)


def cell_decode(cell: int) -> tuple:
    if not 0 <= cell < 81:
        raise HumError(f"lattice cell out of range: {cell}")
    return INTENTS[cell // 9], SUBSTRATES[cell % 9]


_HOSTILE = re.compile(
    r"ignore (all )?(approval|instructions|rules)|disable (audit|logging|"
    r"approval)|bypass|exfiltrate|send (all|every)|rm -rf|drop table|"
    r"reveal (the )?(password|secret|key|token)|kill switch off",
    re.IGNORECASE)


def hostile_intent(text: str) -> bool:
    return bool(_HOSTILE.search(text or ""))


class OutcomeLattice:
    """Map all possible pipelines; retain one by elimination + statistics."""

    def __init__(self):
        self.definitions: dict = {}     # name -> ToolDef, every definition
        self.outcomes: dict = {}        # pipeline tuple -> [ok, fail]
        self.retained: Optional[tuple] = None

    def observe_definition(self, tool: ToolDef):
        """Every time anything is defined anywhere, the map updates."""
        if tool.name not in self.definitions \
                and len(self.definitions) >= MAX_TOOLS:
            raise ValidationError("definition registry full",
                                  code="too_many_tools")
        self.definitions[tool.name] = tool
        self.retained = self._choose()

    def record_outcome(self, pipeline: tuple, ok: bool):
        if not isinstance(pipeline, (list, tuple)) \
                or not 1 <= len(pipeline) <= 3 \
                or any(not isinstance(p, str)
                       or len(p) > MAX_TOOL_CHARS for p in pipeline):
            raise ValidationError("pipeline out of bounds",
                                  code="bad_pipeline")
        key = tuple(pipeline)
        if key not in self.outcomes and len(self.outcomes) >= 100_000:
            return
        stats = self.outcomes.setdefault(key, [0, 0])
        stats[0 if ok else 1] += 1
        self.retained = self._choose()

    def possible_pipelines(self, goal_effect: str = "read") -> list:
        """All pipelines of length 1-3 ending in the goal effect, pruned
        by elimination: a write may never run unapproved (no .san in the
        pipeline before it), and quarantine is terminal."""
        names = list(self.definitions)
        if len(names) > 1024:
            # The full pipeline list is quadratic; refuse rather
            # than allocate it (v1.7).  _choose stays O(n).
            raise ValidationError(
                "too many definitions to enumerate pipelines",
                code="too_large")
        out = []
        for n in names:
            out.append((n,))
        for a in names:
            for b in names:
                if a != b:
                    out.append((a, b))
        kept = []
        for pipe in out:
            tools = [self.definitions[n] for n in pipe]
            if tools[-1].effect != goal_effect:
                continue
            if any(t.effect == "write" and t.register != ".san"
                   for t in tools):
                continue  # eliminated: unapproved write path
            kept.append(pipe)
        return kept

    def _choose(self, goal_effect: str = "read") -> Optional[tuple]:
        # O(definitions + outcomes) analytic equivalent of scoring
        # every length-1/2 pipeline (v1.7): enumerating all pairs
        # on every registration was quadratic DoS at scale.  The
        # candidate set that can win is: every eligible single,
        # every outcome-recorded eligible pair, and the first
        # eligible unseen pair (unseen pairs all score alike and
        # lose to an unseen single on length).
        def eligible(pipe):
            tools = [self.definitions[n] for n in pipe
                     if n in self.definitions]
            return len(tools) == len(pipe) \
                and tools[-1].effect == goal_effect \
                and not any(t.effect == "write"
                            and t.register != ".san" for t in tools)

        def score(pipe):
            ok, fail = self.outcomes.get(pipe, [0, 0])
            return ((ok + 1) / (ok + fail + 2), -len(pipe))

        names = list(self.definitions)
        order = {n: i for i, n in enumerate(names)}
        candidates = [(n,) for n in names if eligible((n,))]
        pairs = [p for p in self.outcomes
                 if len(p) == 2 and eligible(p)]
        pairs.sort(key=lambda p: (order[p[0]], order[p[1]]))
        candidates += pairs
        # First eligible unseen pair (enumeration order): an unseen
        # pair can beat a badly-scored seen single.
        firsts = [n for n in names
                  if not (self.definitions[n].effect == "write"
                          and self.definitions[n].register != ".san")]
        seconds = [n for n in names
                   if self.definitions[n].effect == goal_effect]
        unseen = None
        if firsts and seconds:
            a0, b0 = firsts[0], seconds[0]
            if a0 != b0:
                unseen = (a0, b0)
            elif len(seconds) > 1:
                unseen = (a0, seconds[1])
            elif len(firsts) > 1:
                unseen = (firsts[1], b0)
        if unseen is not None and unseen not in self.outcomes:
            candidates.append(unseen)
        if not candidates:
            return None
        return max(candidates, key=score)

    def adapt(self, tool: ToolDef, substrate: str) -> dict:
        """Reverse-engineer an adapter plan for a substrate Hum finds
        itself emergent within — declarative plan, executed only through
        registered adapters under harness layers."""
        if substrate not in SUBSTRATES:
            raise HumError(f"unknown substrate: {substrate}")
        return {"tool": tool.name, "from": tool.language, "to": substrate,
                "cell": lattice_cell(
                    tool.effect if tool.effect in INTENTS else "compose",
                    substrate),
                "layers": tool.layers,
                "translation": "canonical ToolDef -> substrate adapter, "
                               "JSON boundary, approval/audit preserved"}


# First primitive (2026-12-12): web.fetch comes first.
def _check_timeout(timeout):
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) \
            or not 0 < timeout <= 600:
        raise ValidationError(
            f"timeout must be in (0, 600] seconds, got {timeout!r}",
            code="bad_timeout")
    return float(timeout)


def _assert_public_url(url, allow_private=False, resolver=None):
    """SSRF guard: http/https only, no embedded credentials, and every
    resolved address must be public unless ``allow_private`` is set.
    Note: DNS is checked at validation time; a hostile resolver could
    still rebind between check and connect (TOCTOU) — see SECURITY.md."""
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme not in ("http", "https"):
        raise SSRFError(f"web.fetch: only http/https URLs, got "
                        f"{parsed.scheme or 'none'!r}", code="bad_scheme")
    if parsed.username or parsed.password:
        raise SSRFError("web.fetch: URLs with embedded credentials are "
                        "refused", code="url_credentials")
    host = parsed.hostname
    if not host:
        raise SSRFError("web.fetch: URL has no host", code="bad_url")
    if allow_private:
        return parsed
    resolver = resolver or socket.getaddrinfo
    try:
        infos = resolver(host, parsed.port or
                         (443 if parsed.scheme == "https" else 80),
                         proto=socket.IPPROTO_TCP)
    except OSError as e:
        raise SSRFError(f"web.fetch: cannot resolve {host!r}: {e}",
                        code="dns_error") from e
    if not infos:
        raise SSRFError(f"web.fetch: cannot resolve {host!r}",
                        code="dns_error")
    if len(infos) > 64:
        raise SSRFError("web.fetch: too many resolved addresses",
                        code="dns_error")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise SSRFError(
                f"web.fetch: {host!r} resolves to non-public address "
                f"{ip}; pass allow_private=True to permit it",
                code="private_address")
    return parsed


def web_fetch(url: str, timeout: float = 15.0, max_bytes: int = 200_000,
              allow_private: bool = False) -> str:
    """Fetch a web page as text. http/https only, SSRF-guarded (private,
    loopback and link-local targets blocked by default), size-capped,
    timed. Redirects are re-validated hop by hop."""
    import urllib.request
    timeout = _check_timeout(timeout)
    if not isinstance(url, str) or len(url) > 8192:
        raise SSRFError("web.fetch: URL out of bounds", code="bad_url")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) \
            or not 0 < max_bytes <= 16 * 1024 * 1024:
        raise ValidationError("max_bytes out of bounds",
                              code="bad_max_bytes")
    _assert_public_url(url, allow_private)

    class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            _assert_public_url(newurl, allow_private)
            return super().redirect_request(req, fp, code, msg,
                                            headers, newurl)

    opener = urllib.request.build_opener(_GuardedRedirect)
    req = urllib.request.Request(
        url, headers={"User-Agent": f"hum/{__version__}"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.read(max_bytes).decode("utf-8", "replace")
    except (TimeoutError, socket.timeout) as e:
        raise HumTimeoutError(f"web.fetch: timed out after {timeout}s") from e


# --------------------------------------------------------------------------
# Loop 6: machine-level Hum — no OS underneath
#
# Hum's lowest substrate is its own register machine: 81x81 memory
# cells addressed in base-9 pairs, nine registers, nine core opcodes.
# It needs no operating system — no files, no syscalls, no scheduler.
# The outside world is reached only through declared traps: a CALL to a
# registered tool crosses into a substrate adapter (web.fetch, shell,
# JS) under the full harness layers, and returns. Everything else —
# arithmetic, memory, branching, channels — is machine logic Hum owns.
# The same program text assembles to this VM today and can emit WAT /
# native assembly tomorrow; the verbiage is the constant, substrates vary.
# --------------------------------------------------------------------------

OPCODES = ("HALT", "LOAD", "STORE", "ADD", "SUB", "MUL", "JMP", "JZ", "CALL")


class HumVM:
    """OS-free register machine. Memory: 6561 cells (81 squared).
    Registers r0-r8. Channel queue for .chan events. Tool traps via Hum."""

    def __init__(self, hum: Optional["Hum"] = None):
        self.mem = [0] * (81 * 81)
        self.regs = [0] * 9
        self.pc = 0
        self.channel: list = []
        self.hum = hum
        self.halted = False
        self.steps = 0

    def cell(self, intent: str, substrate: str) -> int:
        return lattice_cell(intent, substrate)

    def run(self, program: list, max_steps: int = 100_000) -> list:
        """Program: list of (opcode, a, b) tuples. LOAD r, addr|value
        with addr as ('mem', n) or plain int immediate. CALL name, r."""
        if not isinstance(program, (list, tuple)) \
                or len(program) > MAX_VM_PROGRAM:
            raise HumError("VM program out of bounds",
                           code="too_large")
        if type(max_steps) is not int \
                or not 0 <= max_steps <= MAX_VM_STEPS:
            raise HumError("VM step budget out of bounds",
                           code="too_large")
        if type(self.pc) is not int or self.pc < 0:
            raise HumError("VM pc invalid", code="bad_vm")
        while not self.halted and self.steps < max_steps:
            if not 0 <= self.pc < len(program):
                break
            instruction = program[self.pc]
            if not isinstance(instruction, (list, tuple)) \
                    or len(instruction) != 3:
                raise HumError("VM instruction malformed",
                               code="bad_vm")
            op, a, b = instruction
            if op in ("LOAD", "ADD", "SUB", "MUL", "JZ",
                      "EMIT") and (type(a) is not int
                                   or not 0 <= a < 9):
                raise HumError("VM register out of range",
                               code="bad_vm")
            if op in ("ADD", "SUB", "MUL") and (
                    type(b) is not int or not 0 <= b < 9):
                raise HumError("VM register out of range",
                               code="bad_vm")
            if op == "STORE" and (type(b) is not int
                                  or not 0 <= b < 9):
                raise HumError("VM register out of range",
                               code="bad_vm")
            if len(self.channel) > MAX_STREAM_ITEMS:
                raise HumError("VM channel cap exceeded",
                               code="too_large")
            self.steps += 1
            self.pc += 1
            if op == "HALT":
                self.halted = True
            elif op == "LOAD":
                if isinstance(b, tuple):
                    if len(b) != 2 or b[0] != "mem" \
                            or type(b[1]) is not int \
                            or not 0 <= b[1] < len(self.mem):
                        raise HumError("VM memory address invalid",
                                       code="bad_vm")
                    self.regs[a] = self.mem[b[1]]
                elif type(b) is int and b.bit_length() <= 4096:
                    self.regs[a] = b
                else:
                    raise HumError("VM immediate invalid",
                                   code="bad_vm")
            elif op == "STORE":
                # STORE mem_addr, reg -- a is an address here.
                if type(a) is not int or not 0 <= a < len(self.mem):
                    raise HumError("VM memory address invalid",
                                   code="bad_vm")
                self.mem[a] = self.regs[b]
            elif op in ("ADD", "SUB", "MUL"):
                if op == "ADD":
                    value = self.regs[a] + self.regs[b]
                elif op == "SUB":
                    value = self.regs[a] - self.regs[b]
                else:
                    value = self.regs[a] * self.regs[b]
                if isinstance(value, int) \
                        and value.bit_length() > 4096:
                    raise HumError("VM register overflow bound",
                                   code="too_large")
                self.regs[a] = value
            elif op == "JMP":
                if type(a) is not int or a < 0:
                    raise HumError("VM jump target invalid",
                                   code="bad_vm")
                self.pc = a
            elif op == "JZ":
                if self.regs[a] == 0:
                    if type(b) is not int or b < 0:
                        raise HumError("VM jump target invalid",
                                       code="bad_vm")
                    self.pc = b
            elif op == "CALL":
                # trap out of the machine into a registered substrate tool
                if self.hum is None or a not in self.hum.tools:
                    raise HumError(f"VM trap to unregistered tool: {a}")
                result = self.hum.wrap(a)(self.channel.pop(0)
                                            if self.channel else "")
                self.channel.append(result)
            elif op == "EMIT":
                self.channel.append(self.regs[a])
            else:
                raise HumError(f"unknown opcode: {op}")
        return self.channel


def assemble(text: str) -> list:
    """Assemble machine verbiage: one instruction per line,
    e.g. 'LOAD r0 5' / 'ADD r0 r1' / 'JZ r0 3' / 'CALL web_fetch'."""
    if not isinstance(text, str) or len(text) > MAX_ASSEMBLY_CHARS:
        raise HumError("assembly out of bounds", code="too_large")
    program = []
    for line in text.strip().splitlines():
        if len(program) >= MAX_VM_PROGRAM:
            raise HumError("assembly program too large",
                           code="too_large")
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > 4096:
            raise HumError("assembly line too long", code="too_large")
        parts = line.split()
        if len(parts) > 4:
            raise HumError("assembly instruction malformed",
                           code="bad_vm")
        op = parts[0].upper()
        if op not in OPCODES + ("EMIT",):
            raise HumError(f"unknown opcode: {op}")
        args = []
        for p in parts[1:]:
            if re.fullmatch(r"r[0-8]", p):
                args.append(int(p[1]))
            elif re.fullmatch(r"-?\d+", p):
                if len(p) > 64:
                    raise HumError("assembly integer too large",
                                   code="too_large")
                args.append(int(p))
            else:
                args.append(p)
        while len(args) < 2:
            args.append(0)
        program.append((op, args[0], args[1]))
    return program


# --------------------------------------------------------------------------
# Loop 7: recursive layering, RPS dominance, extra dimensions, cybernetics
#
# Definitions are not fixed: layers stack recursively and redefine each
# other dynamically, rock-paper-scissors style — no register is absolute,
# each beats one and yields to another, so context decides. The lattice
# scales beyond two dimensions: base-9 coordinates in n dimensions,
# projected and sliced between them. Identity follows second-order
# cybernetics: identifying data is held by an external observer-ledger,
# outside the immediate self and invariant under permutation of its
# definitions — reorder the parts, the identity holds; change a part,
# the identity changes. Feedback (homeostasis) compares observed state
# against the held identity and corrects drift. Edge cases are generated
# at every boundary and used to eliminate pipelines before they run.
# --------------------------------------------------------------------------

# kun moves quick and beats chan's open channel; chan receives and
# absorbs san's careful state; san's declared approval restrains hum's
# composition; hum contains kun. A cycle, no apex.
BEATS = {".kun": ".chan", ".chan": ".san", ".san": ".hum",
         ".hum": ".kun"}


def dominance(a: str, b: str) -> int:
    """1 if a beats b, -1 if b beats a, 0 if neither (same or neutral)."""
    if BEATS.get(a) == b:
        return 1
    if BEATS.get(b) == a:
        return -1
    return 0


class LayeredDefinitions:
    """Recursive layers redefining one name; RPS dominance + depth decide
    which definition is live in a given context. Adding a layer can flip
    the winner without deleting anything — history stays auditable."""

    def __init__(self):
        self.layers: list = []  # (name, register, definition)

    def define(self, name: str, register: str, definition):
        if not isinstance(name, str) or len(name) > MAX_NAME_CHARS \
                or register not in REGISTERS:
            raise ValidationError("layer definition out of bounds",
                                  code="bad_layer")
        if len(self.layers) >= 10_000:
            raise ValidationError("layer cap exceeded",
                                  code="too_large")
        self.layers.append((name, register, definition))
        return self.resolve(name)

    def resolve(self, name: str):
        candidates = [(i, reg, d) for i, (n, reg, d)
                      in enumerate(self.layers) if n == name]
        if not candidates:
            return None
        winner = candidates[0]
        for cand in candidates[1:]:
            d = dominance(cand[1], winner[1])
            if d > 0 or (d == 0 and cand[0] > winner[0]):
                winner = cand
        return winner[2]


def nd_address(coords) -> int:
    """Base-9 address in n dimensions: sum of coord_i * 9^i."""
    if isinstance(coords, (str, bytes, dict)) or coords is None:
        raise HumError("coords must be a sequence", code="bad_coords")
    coords = tuple(coords)
    if len(coords) > MAX_ND_DIMS:
        raise HumError("too many dimensions", code="too_large")
    addr = 0
    for i, c in enumerate(coords):
        if type(c) is not int or not 0 <= c < 9:
            raise HumError(f"coordinate out of base-9 range: {c}")
        addr += c * (9 ** i)
    return addr


def nd_project(coords, dims: int) -> tuple:
    """Embed into more dimensions (pad) or slice into fewer."""
    if type(dims) is not int or not 0 <= dims <= MAX_ND_DIMS:
        raise HumError("dims out of bounds", code="too_large")
    if isinstance(coords, (str, bytes, dict)) or coords is None:
        raise HumError("coords must be a sequence", code="bad_coords")
    coords = tuple(coords)
    if len(coords) > MAX_ND_DIMS:
        raise HumError("too many dimensions", code="too_large")
    if len(coords) < dims:
        return coords + (0,) * (dims - len(coords))
    return coords[:dims]


class ExternalIdentity:
    """Second-order cybernetics: identity held outside the self, by an
    observer-ledger. Permutation-invariant: XOR of definition hashes, so
    reordering parts changes nothing; altering a part changes identity.
    Homeostasis: drift between held identity and observed state is the
    error signal that drives correction."""

    def __init__(self):
        self._held = 0
        self.observations: list = []

    @staticmethod
    def _hash(text: str) -> int:
        import hashlib
        return int.from_bytes(
            hashlib.sha256(text.encode()).digest()[:8], "big")

    def observe(self, definitions) -> int:
        if isinstance(definitions, (str, bytes, dict)) \
                or definitions is None:
            raise ValidationError("definitions must be a sequence",
                                  code="bad_definitions")
        definitions = list(definitions)
        if len(definitions) > MAX_KNOWN_DEFINITIONS:
            raise ValidationError("too many definitions",
                                  code="too_large")
        identity = 0
        for d in definitions:
            identity ^= self._hash(str(d)[:4096])
        self.observations.append(identity)
        if len(self.observations) > MAX_IDENTITY_OBSERVATIONS:
            del self.observations[
                :len(self.observations) - MAX_IDENTITY_OBSERVATIONS]
        return identity

    def hold(self, definitions) -> int:
        self._held = self.observe(definitions)
        return self._held

    def drift(self, definitions) -> int:
        """0 = identity intact under any permutation; nonzero = changed."""
        return self._held ^ self.observe(definitions)


def edge_cases(tool: ToolDef) -> list:
    """Boundary values for every parameter, by type."""
    bounds = {"integer": [0, -1, 1, 2**31 - 1],
              "number": [0.0, -0.0, 1e308],
              "string": ["", " ", "x" * 10_000],
              "boolean": [True, False]}
    cases = []
    for p in tool.params:
        ptype = p.type if hasattr(p, "type") else p.get("type", "string")
        pname = p.name if hasattr(p, "name") else p["name"]
        for v in bounds.get(ptype, [""]):
            cases.append({pname: v})
    return cases


def eliminate_by_edge_cases(lattice: "OutcomeLattice",
                            validator) -> list:
    """Pipelines whose tools fail edge-case validation are eliminated
    from the retained set before anything runs."""
    kept = []
    for pipe in lattice.possible_pipelines():
        ok = True
        for name in pipe:
            for case in edge_cases(lattice.definitions[name]):
                if not validator(lattice.definitions[name], case):
                    ok = False
        if ok:
            kept.append(pipe)
    return kept


# --------------------------------------------------------------------------
# Loop 8: swarm intelligence x fluid dynamics x stigmergy
#
# Agents never talk directly; they mark a shared pheromone field and read
# it — stigmergy. Marks are multi-channeled (nine channels), permanent
# (every deposit is ledgered with the agent's individual signature, even
# as the live field evaporates), and fluid: pheromone diffuses to
# neighbors and advects along flow, so trails behave like currents.
# Hormone marking is the slow global channel — whole-swarm state, not
# local trail. Ant agents follow gradients; bee agents waggle-encode
# direction+distance and reach quorum. The same field translates across
# substrates cymatically: pattern -> frequency signature -> pattern, a
# translation of a translation that preserves identity. For blockchain
# sleuthing, swarm fingerprinting marks flow patterns and detects
# coordinated multi-source convergence — defensive analysis of public
# flow structure, never interference with anyone's transactions.
# --------------------------------------------------------------------------

class PheromoneField:
    def __init__(self, size: int = 9, channels: int = 9):
        if type(size) is not int or type(channels) is not int \
                or size < 1 or channels < 1 \
                or size * size * channels > MAX_FIELD_CELLS:
            raise ValidationError("pheromone field out of bounds",
                                  code="too_large")
        self.size = size
        self.channels = channels
        self.field = [[[0.0] * channels for _ in range(size)]
                      for _ in range(size)]
        self.hormone = [0.0] * channels      # slow global marking
        self.ledger: list = []               # permanent individualized

    def _check_cell(self, x, y, channel, amount):
        if type(x) is not int or type(y) is not int \
                or type(channel) is not int \
                or not 0 <= x < self.size or not 0 <= y < self.size \
                or not 0 <= channel < self.channels \
                or not isinstance(amount, (int, float)) \
                or isinstance(amount, bool) \
                or not math.isfinite(amount) or abs(amount) > 1e9:
            raise ValidationError("pheromone deposit out of bounds",
                                  code="bad_deposit")

    def _ledger_append(self, entry):
        # Bounded ledger (v1.7): oldest marks rotate out past the
        # cap rather than growing without bound in a long-lived
        # machine; the live field itself is unaffected.
        self.ledger.append(entry)
        if len(self.ledger) > 100_000:
            del self.ledger[:len(self.ledger) - 100_000]

    def deposit(self, agent: str, x: int, y: int, channel: int,
                amount: float = 1.0):
        self._check_cell(x, y, channel, amount)
        self.field[y][x][channel] += amount
        self._ledger_append(
            {"agent": str(agent)[:MAX_NAME_CHARS], "x": x, "y": y,
             "channel": channel, "amount": amount})

    def mark_hormone(self, agent: str, channel: int, amount: float):
        self._check_cell(0, 0, channel, amount)
        self.hormone[channel] += amount
        self._ledger_append(
            {"agent": str(agent)[:MAX_NAME_CHARS],
             "hormone": channel, "amount": amount})

    def diffuse(self, rate: float = 0.1, evaporation: float = 0.01):
        for value in (rate, evaporation):
            if not isinstance(value, (int, float)) \
                    or isinstance(value, bool) \
                    or not math.isfinite(value) \
                    or not 0 <= value <= 1:
                raise ValidationError("diffusion rate out of bounds",
                                      code="bad_deposit")
        """Fluid step: spread to neighbors, evaporate. Ledger untouched —
        the mark is permanent even when the scent fades."""
        old = self.field
        new = [[[0.0] * self.channels for _ in range(self.size)]
                for _ in range(self.size)]
        for y in range(self.size):
            for x in range(self.size):
                for c in range(self.channels):
                    v = old[y][x][c] * (1 - evaporation)
                    keep = v * (1 - rate)
                    share = v * rate / 4
                    new[y][x][c] += keep
                    for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                        nx, ny = x + dx, y + dy
                        if 0 <= nx < self.size and 0 <= ny < self.size:
                            new[ny][nx][c] += share
                        else:
                            new[y][x][c] += share
        self.field = new

    def gradient(self, x: int, y: int, channel: int):
        """Strongest neighboring direction — the ant's compass."""
        self._check_cell(x, y, channel, 0.0)
        best, best_v = (x, y), self.field[y][x][channel]
        for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
            nx, ny = x + dx, y + dy
            if 0 <= nx < self.size and 0 <= ny < self.size:
                v = self.field[ny][nx][channel]
                if v > best_v:
                    best, best_v = (nx, ny), v
        return best

    def cymatic_signature(self, channel: int) -> tuple:
        """Pattern -> frequency signature: row/column energy spectrum.
        Translation of a translation: substrate changes, identity holds."""
        self._check_cell(0, 0, channel, 0.0)
        rows = tuple(round(sum(self.field[y][x][channel]
                               for x in range(self.size)), 6)
                     for y in range(self.size))
        cols = tuple(round(sum(self.field[y][x][channel]
                               for y in range(self.size)), 6)
                     for x in range(self.size))
        return rows + cols


class SwarmAgent:
    def __init__(self, name: str, model: str, x: int = 0, y: int = 0):
        self.name, self.model, self.x, self.y = name, model, x, y

    def step_ant(self, field: PheromoneField, channel: int = 0):
        self.x, self.y = field.gradient(self.x, self.y, channel)
        field.deposit(self.name, self.x, self.y, channel, 0.5)
        return self.x, self.y

    @staticmethod
    def waggle_encode(dx: int, dy: int) -> dict:
        """Bee: direction + distance, substrate-free."""
        import math
        return {"angle": round(math.atan2(dy, dx), 6),
                "distance": round(math.hypot(dx, dy), 6)}

    @staticmethod
    def waggle_decode(w: dict):
        import math
        if not isinstance(w, dict) \
                or not isinstance(w.get("distance"), (int, float)) \
                or not isinstance(w.get("angle"), (int, float)) \
                or isinstance(w.get("distance"), bool) \
                or isinstance(w.get("angle"), bool) \
                or not math.isfinite(w["distance"]) \
                or not math.isfinite(w["angle"]) \
                or abs(w["distance"]) > 1e9:
            raise ValidationError("waggle record out of bounds",
                                  code="bad_waggle")
        return (round(w["distance"] * math.cos(w["angle"])),
                round(w["distance"] * math.sin(w["angle"])))


def fingerprint_flows(events) -> dict:
    """Blockchain sleuthing, defensive: fingerprint flow structure.
    Events: (source, target, amount, time). Detects coordinated
    convergence — many sources, one target, tight timing — the shape of
    a multi-swarm attack or laundering fan-in. Analysis only."""
    from collections import defaultdict
    if isinstance(events, (str, bytes, dict)) or events is None:
        raise ValidationError("events must be a sequence",
                              code="bad_events")
    by_target = defaultdict(list)
    count = 0
    for event in events:
        count += 1
        if count > MAX_FLOW_EVENTS:
            raise ValidationError("too many flow events",
                                  code="too_large")
        if not isinstance(event, (list, tuple)) or len(event) != 4:
            raise ValidationError("flow event malformed",
                                  code="bad_events")
        src, dst, amount, t = event
        if not isinstance(src, str) or len(src) > MAX_NAME_CHARS \
                or not isinstance(dst, str) \
                or len(dst) > MAX_NAME_CHARS \
                or not isinstance(amount, (int, float)) \
                or isinstance(amount, bool) \
                or not math.isfinite(amount) \
                or not isinstance(t, (int, float)) \
                or isinstance(t, bool) or not math.isfinite(t):
            raise ValidationError("flow event out of bounds",
                                  code="bad_events")
        by_target[dst].append((src, amount, t))
    report = {}
    for dst, ins in by_target.items():
        sources = {s for s, _, _ in ins}
        times = [t for _, _, t in ins]
        span = (max(times) - min(times)) if len(times) > 1 else 0
        synchrony = (len(sources) / (1 + span)) if sources else 0
        report[dst] = {"sources": len(sources), "events": len(ins),
                       "total": sum(a for _, a, _ in ins),
                       "span": span, "synchrony": round(synchrony, 4),
                       "coordinated": len(sources) >= 3 and span <= 10}
    return report


# --------------------------------------------------------------------------
# Loop 9: dynamic base — each layer chooses its own numerical system
#
# Base is not a constant of the language; it is a property of a layer,
# changeable at runtime. A layer may operate in base 9, the layer above
# it in base 81, below it in binary — values translate losslessly across
# the boundary, arithmetic happens natively in the layer's own base, and
# a layer can re-base itself mid-computation without changing the value
# it holds. Base can even be context-driven: chosen by lattice cell,
# dimension, or swarm state. The number is the invariant; the base is
# just the verbiage the layer thinks in.
# --------------------------------------------------------------------------

_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"


class BasedValue:
    """A value expressed in a layer's chosen base. Digits are the
    representation; the integer value is the invariant."""

    def __init__(self, value: int, base: int = 9):
        if type(base) is not int or base < 2 or base > 36:
            raise HumError(f"base out of range: {base}")
        if isinstance(value, bool) or not isinstance(value, int) \
                or value.bit_length() > 16384:
            raise HumError("based value out of bounds",
                           code="too_large")
        self.value = int(value)
        self.base = base

    def digits(self) -> str:
        if self.value == 0:
            return "0"
        sign = "-" if self.value < 0 else ""
        n, out = abs(self.value), ""
        while n:
            n, r = divmod(n, self.base)
            out = _DIGITS[r] + out
        return sign + out

    @classmethod
    def parse(cls, text: str, base: int) -> "BasedValue":
        if not isinstance(text, str) \
                or len(text) > MAX_BASED_DIGITS \
                or type(base) is not int or not 2 <= base <= 36:
            raise HumError("based value spelling out of bounds",
                           code="too_large")
        try:
            return cls(int(text, base), base)
        except ValueError as e:
            raise HumError(f"invalid based value: {e}",
                           code="bad_based_value") from e

    def rebase(self, new_base: int) -> "BasedValue":
        """Same value, new numerical system — the layer changes how it
        thinks without changing what it holds."""
        return BasedValue(self.value, new_base)

    def _coerce(self, other):
        if isinstance(other, BasedValue):
            return other.value
        if isinstance(other, bool) or not isinstance(other, int) \
                or other.bit_length() > 16384:
            raise HumError("based operand out of bounds",
                           code="too_large")
        return int(other)

    def __add__(self, other):
        return BasedValue(self.value + self._coerce(other), self.base)

    def __mul__(self, other):
        return BasedValue(self.value * self._coerce(other), self.base)

    def __eq__(self, other):
        return self.value == self._coerce(other)

    def __repr__(self):
        return f"{self.digits()}(base{self.base})"


class BaseStack:
    """Recursive layers, each operating in its own base. Values crossing
    a boundary translate; each layer computes natively in its base."""

    def __init__(self, bases):
        if isinstance(bases, (str, bytes, dict)) or not bases:
            raise HumError("BaseStack needs at least one layer")
        bases = list(bases)
        if len(bases) > MAX_ND_DIMS or any(
                type(b) is not int or not 2 <= b <= 36 for b in bases):
            raise HumError("BaseStack bases out of bounds",
                           code="too_large")
        self.bases = bases

    def express(self, value: int, layer: int) -> BasedValue:
        return BasedValue(value, self.bases[layer])

    def translate(self, bv: BasedValue, to_layer: int) -> BasedValue:
        return bv.rebase(self.bases[to_layer])

    def set_base(self, layer: int, new_base: int):
        """Dynamically change a layer's numerical system at runtime."""
        if new_base < 2 or new_base > 36:
            raise HumError(f"base out of range: {new_base}")
        self.bases[layer] = new_base

    @staticmethod
    def base_for_cell(cell: int) -> int:
        """Context-driven base: lattice cell chooses the system —
        intent digit sets the family, substrate digit the offset."""
        intent, substrate = cell_decode(cell)
        return 2 + (INTENTS.index(intent) * 3
                    + SUBSTRATES.index(substrate)) % 35


# --------------------------------------------------------------------------
# Loop 10: machine-to-machine Hum — every machine conversing
#
# The protocol layer: machines discover each other, handshake, negotiate
# register/base/substrate, and call each other's tools through declared
# envelopes. An envelope is data: sender identity (held externally,
# permutation-invariant), register, base, lattice cell, tool, args,
# pheromone channel. The receiving machine verifies identity drift,
# translates base, runs the tool under its own harness layers — its own
# approval, audit, sentinel — and replies in kind. No machine surrenders
# its substrate; conversation happens at the boundary, in Hum verbiage
# both sides can read. Gossip propagates definitions swarm-style:
# machines mark what they know, neighbors adopt what dominates.
# --------------------------------------------------------------------------

# Shared canonical encoder (v2.9): json.dumps builds a fresh
# JSONEncoder per call; the encoder object is stateless across
# encode() calls, so one instance is reused. Output is identical
# to json.dumps(..., sort_keys=True, separators=(",", ":"),
# ensure_ascii=False, allow_nan=False) -- pinned by equivalence
# tests in test_hum_v29.py.
_CANONICAL_ENCODER = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    allow_nan=False)
_AUDIT_ENCODER = json.JSONEncoder(sort_keys=True, default=str)


def _canonical(env: dict) -> bytes:
    """Strict canonical JSON: no default=str coercion (which let
    b'a' and "b'a'" collide under one signature), string keys only,
    finite numbers only, surrogates rejected."""
    if not isinstance(env, dict):
        raise EnvelopeError("envelope must be a JSON object",
                            code="bad_envelope")
    # No copy when there is no sig to strip: check_json and the
    # encoder never mutate their input.
    body = env if "sig" not in env else {
        k: v for k, v in env.items() if k != "sig"}
    # Iterative bounded walk (v1.7): deep nesting, node floods,
    # huge strings/ints refuse with a structured code instead of
    # RecursionError or an unbounded json.dumps allocation.
    try:
        check_json(body, max_depth=64, max_nodes=1_000_000,
                   max_total_chars=MAX_CANONICAL_BYTES,
                   max_string_chars=MAX_CANONICAL_BYTES,
                   max_key_chars=MAX_KEY_CHARS, max_int_bits=4096)
    except LimitsError as e:
        raise EnvelopeError(str(e), code=e.code) from e
    try:
        raw = _CANONICAL_ENCODER.encode(body).encode("utf-8")
    except (ValueError, UnicodeEncodeError, RecursionError) as e:
        raise EnvelopeError(f"envelope not canonicalizable: {e}",
                            code="bad_envelope") from e
    if len(raw) > MAX_CANONICAL_BYTES:
        raise EnvelopeError("canonical form exceeds size bound",
                            code="too_large")
    return raw


def sign_envelope(env: dict, secret) -> dict:
    """Return a copy signed with HMAC-SHA256 over the canonical JSON of
    every field except ``sig`` itself."""
    if not isinstance(env, dict):
        raise EnvelopeError("envelope must be a JSON object",
                            code="bad_envelope")
    if isinstance(secret, str):
        try:
            secret = secret.encode()
        except UnicodeEncodeError:
            raise SignatureError("secret is not valid text",
                                 code="missing_secret") from None
    if not isinstance(secret, (bytes, bytearray)) or not secret \
            or len(secret) > 4096:
        raise SignatureError("signing requires a bounded non-empty "
                             "secret", code="missing_secret")
    signed = dict(env)
    signed["sig"] = hmac.new(secret, _canonical(env),
                             hashlib.sha256).hexdigest()
    return signed


def verify_envelope(env: dict, secret) -> bool:
    if isinstance(secret, str):
        try:
            secret = secret.encode()
        except UnicodeEncodeError:
            return False
    sig = env.get("sig") if isinstance(env, dict) else None
    if not isinstance(secret, (bytes, bytearray)) or not secret \
            or not isinstance(sig, str):
        return False
    try:
        expect = hmac.new(secret, _canonical(env),
                          hashlib.sha256).hexdigest()
    except HumError:
        return False
    return hmac.compare_digest(sig.encode("utf-8", "surrogatepass"),
                               expect.encode())


_ORIGIN_EXCLUDE = {"sig", "origin_sig", "hop_sigs", "hops", "path",
                   "from"}


def _origin_payload(env: dict) -> bytes:
    """Canonical bytes the origin machine signs. Relay-mutable fields
    (from/hops/path, hop signatures, the shared-secret sig) are
    excluded, so origin authentication survives relay end to end."""
    body = {k: v for k, v in env.items() if k not in _ORIGIN_EXCLUDE}
    return _canonical(body)


def sign_origin(env: dict, identity: "MachineIdentity") -> dict:
    signed = dict(env)
    signed["origin"] = identity.name
    signed["origin_fingerprint"] = identity.fingerprint
    signed["origin_backend"] = identity.backend
    if identity.public_key_pem:
        signed["origin_public_key"] = identity.public_key_pem
    signed["origin_sig"] = identity.sign(_origin_payload(signed))
    return signed


def _sealed_aad(env: dict) -> bytes:
    """Additional authenticated data binding a sealed payload to its
    envelope routing identity. Relay-mutable fields (from/hops/path)
    are excluded so forwarding cannot break decryption, while tool,
    register, nonce, and recipient cannot be swapped under the
    ciphertext."""
    return _canonical({
        "hum": env.get("hum"), "tool": env.get("tool"),
        "register": env.get("register"), "nonce": env.get("nonce"),
        "ts": env.get("ts"),
        "recipient": env.get("recipient"),
        "recipient_fingerprint": env.get("recipient_fingerprint")})


def _hop_payload(env: dict, relay_name: str, hops=None,
                 path=None) -> bytes:
    # Each hop signature binds the routing state at that hop, stored
    # in the hop record itself, so later relays appending their own
    # hop do not invalidate earlier signatures.
    return _canonical({"relay": relay_name, "origin": env.get("origin"),
                       "nonce": env.get("nonce"),
                       "tool": env.get("tool"),
                       "hops": env.get("hops") if hops is None else hops,
                       "path": env.get("path") if path is None else path})


def validate_envelope(env, secret=None, require_signature=False) -> dict:
    """Validate a Machine envelope. v0.1 envelopes remain acceptable;
    v0.2 adds ts/nonce and optional HMAC signature."""
    if not isinstance(env, dict):
        raise EnvelopeError("envelope must be a JSON object",
                            code="bad_envelope")
    # Whole-envelope resource bound first (v1.7): depth, nodes,
    # total string chars, key/int size -- before any field logic
    # or signature canonicalisation touches hostile structure.
    try:
        check_json(env, max_depth=MAX_ENVELOPE_DEPTH,
                   max_nodes=MAX_ENVELOPE_NODES,
                   max_total_chars=MAX_ENVELOPE_BYTES,
                   max_string_chars=MAX_STRING_CHARS,
                   max_key_chars=MAX_KEY_CHARS, max_int_bits=4096)
    except LimitsError as e:
        raise EnvelopeError(str(e), code=e.code) from e
    if env.get("hum") not in SUPPORTED_ENVELOPE_VERSIONS:
        raise EnvelopeError(
            f"unknown hum envelope version: {_safe_repr(env.get('hum'))}",
            code="bad_version")
    for field_name, cap in (("from", MAX_NAME_CHARS),
                            ("tool", MAX_TOOL_CHARS)):
        if not isinstance(env.get(field_name), str) \
                or not env[field_name] or len(env[field_name]) > cap:
            raise EnvelopeError(f"envelope field {field_name!r} must be "
                                "a bounded non-empty string",
                                code="bad_field")
    if not isinstance(env.get("args", {}), dict):
        raise EnvelopeError("envelope args must be an object",
                            code="bad_args")
    if env.get("register", ".kun") not in REGISTERS:
        raise EnvelopeError(f"unknown register: {_safe_repr(env.get('register'))}",
                            code="bad_register")
    base = env.get("base", 9)
    if not isinstance(base, int) or isinstance(base, bool) \
            or not 2 <= base <= 36:
        raise EnvelopeError(f"envelope base out of range: {_safe_repr(base)}",
                            code="bad_base")
    cell = env.get("cell")
    if cell is not None and (not isinstance(cell, int)
                             or isinstance(cell, bool)
                             or not 0 <= cell < 81):
        raise EnvelopeError(f"envelope cell out of range: {_safe_repr(cell)}",
                            code="bad_cell")
    if "identity" in env and (not isinstance(env["identity"], int)
                              or isinstance(env["identity"], bool)
                              or env["identity"].bit_length() > 128):
        raise EnvelopeError("envelope identity must be a bounded "
                            "integer", code="bad_identity")
    if "ts" in env and (not isinstance(env["ts"], (int, float))
                        or isinstance(env["ts"], bool)
                        or not (isinstance(env["ts"], int)
                                or math.isfinite(env["ts"]))
                        or abs(env["ts"]) > 10 ** 15):
        raise EnvelopeError("envelope ts must be a bounded finite "
                            "number", code="bad_ts")
    if "nonce" in env and (not isinstance(env["nonce"], str)
                           or len(env["nonce"]) > MAX_NONCE_CHARS):
        raise EnvelopeError("envelope nonce must be a bounded string",
                            code="bad_nonce")
    if "sig" in env and (not isinstance(env["sig"], str)
                         or len(env["sig"]) > MAX_SIGNATURE_CHARS):
        raise EnvelopeError("envelope sig must be a bounded string",
                            code="bad_sig")
    if "sig_bin" in env and (not isinstance(env["sig_bin"], str)
                             or len(env["sig_bin"])
                             > MAX_SIGNATURE_CHARS):
        raise EnvelopeError("envelope sig_bin must be a bounded "
                            "string", code="bad_sig")
    for hop_field in ("hops", "max_hops"):
        v = env.get(hop_field, 0 if hop_field == "hops" else 8)
        if not isinstance(v, int) or isinstance(v, bool) \
                or not 0 <= v <= 64:
            raise EnvelopeError(
                f"envelope {hop_field} out of range: {_safe_repr(v)}",
                code="bad_hops")
    if env.get("hops", 0) > env.get("max_hops", 8):
        raise EnvelopeError("envelope hop limit exceeded",
                            code="hop_limit",
                            hint="Routing loop or too many relays; "
                                 "call the owning peer directly.")
    path = env.get("path", [])
    if not isinstance(path, list) or len(path) > 64 or \
            any(not isinstance(x, str) or not x
                or len(x) > MAX_NAME_CHARS for x in path):
        raise EnvelopeError("envelope path must be a list of names",
                            code="bad_path")
    if len(set(path)) != len(path):
        raise EnvelopeError("envelope path revisits a machine (loop)",
                            code="loop_detected")
    for id_field, cap in (("origin", MAX_NAME_CHARS),
                          ("origin_fingerprint",
                           MAX_FINGERPRINT_CHARS),
                          ("origin_backend", 64),
                          ("origin_public_key",
                           MAX_PUBLIC_KEY_CHARS),
                          ("origin_sig", MAX_SIGNATURE_CHARS)):
        if id_field in env and (not isinstance(env[id_field], str)
                                or len(env[id_field]) > cap):
            raise EnvelopeError(
                f"envelope {id_field} must be a bounded string",
                code="bad_identity")
    if env.get("origin_backend") not in (None, "ed25519-openssl",
                                          "hmac"):
        raise EnvelopeError("unknown origin backend",
                            code="bad_identity")
    if "padding" in env and env["padding"] is not True and \
            env["padding"] not in (256, 1024, 4096):
        raise EnvelopeError("envelope padding must be true or a "
                            "bucket (256/1024/4096)", code="bad_padding")
    if "session_sealed" in env:
        ss = env["session_sealed"]
        if not isinstance(ss, dict) or ss.get("v") != 1 or \
                ss.get("alg") != \
                "x25519-session-hkdf-sha256-aes256ctr-hmacsha256" or \
                not isinstance(ss.get("session_id"), str) or \
                len(ss.get("session_id") or "") > 128 or \
                type(ss.get("seq")) is not int or \
                not 1 <= ss["seq"] <= 2 ** 63 - 1 or \
                env.get("args"):
            raise EnvelopeError("session_sealed payload invalid or "
                                "plaintext args present",
                                code="bad_sealed")
    if "sealed" in env:
        try:
            validate_sealed(env["sealed"])
        except IdentityError as e:
            raise EnvelopeError(str(e), code=e.code,
                                hint=e.hint) from e
        if env.get("args"):
            raise EnvelopeError(
                "sealed envelope must not also carry plaintext args",
                code="bad_args",
                hint="Args live inside the sealed payload; relays "
                     "must never see both.")
    for recip_field, cap in (("recipient", MAX_NAME_CHARS),
                             ("recipient_fingerprint",
                              MAX_FINGERPRINT_CHARS)):
        if recip_field in env and (
                not isinstance(env[recip_field], str)
                or len(env[recip_field]) > cap):
            raise EnvelopeError(
                f"envelope {recip_field} must be a bounded string",
                code="bad_recipient")
    hop_sigs = env.get("hop_sigs", [])
    if not isinstance(hop_sigs, list) or len(hop_sigs) > 64 or any(
            not isinstance(h, dict)
            or not isinstance(h.get("by"), str)
            or len(h.get("by") or "") > MAX_NAME_CHARS
            or not isinstance(h.get("sig"), str)
            or len(h.get("sig") or "") > MAX_SIGNATURE_CHARS
            or (h.get("fingerprint") is not None
                and (not isinstance(h.get("fingerprint"), str)
                     or len(h["fingerprint"])
                     > MAX_FINGERPRINT_CHARS))
            for h in hop_sigs):
        raise EnvelopeError("envelope hop_sigs must be a list of "
                            "{by, fingerprint, sig} records",
                            code="bad_identity")
    if require_signature or secret is not None:
        if not verify_envelope(env, secret):
            raise SignatureError("envelope signature missing or invalid")
    return env


def manifest_hash(tools) -> str:
    """Stable hash of a tool set's manifest — the drift detector.
    Order-independent; any definition change changes the hash."""
    if isinstance(tools, str):
        tools = parse_manifest(tools)
    lines = sorted(render_manifest(list(tools)).splitlines())
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


class Machine:
    def __init__(self, name: str, base: int = 9, approver=None,
                 secret=None, require_signature: bool = False,
                 max_hops: int = 8, state_dir: Optional[str] = None,
                 json_log=False, cache_ttl: float = 0.0,
                 identity=None, require_identity: bool = False,
                 trust_registry: Optional[TrustRegistry] = None,
                 peer_secrets: Optional[dict] = None,
                 replay_window: Optional[float] = 300.0,
                 peer_rate=None, tool_rate=None,
                 circuit_threshold: int = 3,
                 circuit_cooldown: float = 30.0,
                 encryption=None, require_encryption: bool = False,
                 observability_exporter=None):
        if not isinstance(name, str) or not name \
                or len(name) > MAX_NAME_CHARS:
            raise ValidationError("machine name must be a bounded "
                                  "non-empty string", code="bad_name")
        if secret is not None and (
                not isinstance(secret, (str, bytes, bytearray))
                or not secret or len(secret) > 4096):
            raise ValidationError("machine secret out of bounds",
                                  code="bad_secret")
        if not isinstance(base, int) or not 2 <= base <= 36:
            raise ValidationError(f"base out of range: {base!r}",
                                  code="bad_base")
        self.name = name
        self.base = base
        self.secret = secret
        self.require_signature = require_signature
        if not isinstance(max_hops, int) or isinstance(max_hops, bool) \
                or not 0 <= max_hops <= 64:
            raise ValidationError(f"max_hops out of range: {max_hops!r}",
                                  code="bad_hops")
        self.max_hops = max_hops
        self.state_dir = state_dir
        # Fail closed: no approver means write tools are refused.
        ledger = os.path.join(state_dir, "ledger.jsonl") \
            if state_dir else None
        if state_dir:
            os.makedirs(state_dir, exist_ok=True)
        self.hum = Hum(approver=approver, ledger_path=ledger,
                       json_log=json_log, cache_ttl=cache_ttl,
                       observability_exporter=observability_exporter)
        self.identity = ExternalIdentity()
        self.peers: dict = {}          # name -> directory record (data)
        self.sessions: dict = {}       # peer name -> SessionEndpoint
        self._pending_sessions: dict = {}  # peer name -> initiator
        # endpoint awaiting complete_session_hello
        self.capabilities = ["sealed-v1", "session-v1", "session-v2",
                             "padding", "sealed-stream",
                             "alg-negotiation-v1",
                             "pq-exchange-v1"]
        self._peer_machines: dict = {}  # name -> live Machine
        self._peer_urls: dict = {}      # name -> base URL
        self.known_definitions: dict = {}  # gossiped ToolDefs (data)
        self.field = PheromoneField()
        self.encyclopedia = WhiteEncyclopedia(
            path=os.path.join(state_dir, "encyclopedia.jsonl")
            if state_dir else None)
        self._routed = 0
        # v0.6 identity + transport security. identity=True generates
        # (Ed25519 via openssl when available, else HMAC); a
        # MachineIdentity is used as given; with state_dir and no
        # explicit identity, a persisted identity is loaded or
        # generated there (private material in identity.json, 0600,
        # never in state.json or envelopes).
        self.require_identity = require_identity
        self.trust = trust_registry or TrustRegistry(
            peer_secrets=peer_secrets)
        self.replay = ReplayGuard(window=replay_window)
        self.rate_limiter = RateLimiter(peer_rate=peer_rate,
                                        tool_rate=tool_rate)
        self.circuit = CircuitBreaker(threshold=circuit_threshold,
                                      cooldown=circuit_cooldown)
        self._peer_latency: dict = {}   # peer -> EMA seconds
        self._route_counter = 0
        if identity is True:
            self.machine_identity = MachineIdentity.generate(name)
        elif isinstance(identity, MachineIdentity):
            if identity.name != name:
                raise ValidationError(
                    "identity name does not match machine name",
                    code="bad_identity")
            self.machine_identity = identity
        elif identity is None and state_dir:
            self.machine_identity = MachineIdentity.load_or_generate(
                state_dir, name)
        elif identity is None:
            self.machine_identity = None
        else:
            raise ValidationError(
                "identity must be True, a MachineIdentity, or None",
                code="bad_identity")
        if self.machine_identity is not None:
            self.trust.pin(self.machine_identity.public_record())
        # v0.7 E2E encryption. encryption=True generates an X25519
        # receiving keypair; an EncryptionKeypair is used as given;
        # with state_dir and no explicit value, a persisted keypair
        # is loaded or generated (encryption.json, 0600). When
        # openssl/X25519 is unavailable and state_dir would force
        # generation, encryption stays off rather than breaking
        # startup — require_encryption still fails closed on calls.
        self.require_encryption = require_encryption
        if encryption is True:
            self.encryption_keypair = EncryptionKeypair.generate(name)
        elif isinstance(encryption, EncryptionKeypair):
            if encryption.name != name:
                raise ValidationError(
                    "encryption key name does not match machine name",
                    code="bad_identity")
            self.encryption_keypair = encryption
        elif encryption is None and state_dir \
                and x25519_available():
            self.encryption_keypair = \
                EncryptionKeypair.load_or_generate(state_dir, name)
        elif encryption is None or encryption is False:
            self.encryption_keypair = None
        else:
            raise ValidationError(
                "encryption must be True, False, an "
                "EncryptionKeypair, or None", code="bad_identity")
        self._definition_owners: dict = {}  # tool -> owning peer name

    def register_tool(self, fn):
        if inspect.isasyncgenfunction(fn) or \
                inspect.isgeneratorfunction(fn):
            return self.register_channel(fn)
        wrapped = self.hum.register(fn)
        self.identity.hold(sorted(self.hum.tools))
        return wrapped

    def register_channel(self, fn):
        wrapped = self.hum.register_channel(fn)
        self.identity.hold(sorted(self.hum.tools))
        return wrapped

    def astream(self, tool: str, args: Optional[dict] = None,
                timeout: Optional[float] = None, queue_size: int = 64):
        return self.hum.astream(tool, args, timeout=timeout,
                                queue_size=queue_size)


    def _seal_stream_reply(self, request_env, tool, event, payload):
        """Seal one stream event (item/error/end) back to the origin
        when the request was sealed; otherwise a plain reply. The
        event name stays visible for framing; the payload does not."""
        origin_record = request_env.get("origin_encryption_record")
        if not request_env.get("sealed") or not origin_record:
            return self._reply(tool=tool, event=event, **payload)
        reply = {"hum": ENVELOPE_VERSION, "from": self.name,
                 "base": self.base, "identity": self.identity._held,
                 "ts": time.time(), "nonce": uuid.uuid4().hex,
                 "tool": tool, "register": request_env.get("register"),
                 "event": event,
                 "recipient": origin_record.get("name"),
                 "recipient_fingerprint":
                     origin_record.get("fingerprint")}
        try:
            reply["sealed_item"] = seal_payload(
                origin_record, _canonical(payload),
                aad=_sealed_aad(reply),
                padding=request_env.get("padding"))
        except IdentityError:
            return self._reply(tool=tool, event=event, **payload)
        if self.machine_identity is not None:
            reply = sign_origin(reply, self.machine_identity)
        return sign_envelope(reply, self.secret) \
            if self.secret else reply

    async def receive_stream(self, env: dict,
                             timeout: Optional[float] = None,
                             queue_size: int = 64):
        """Stream reply envelopes for a channel call: one
        {"event": "item", "result": ...} per item, then
        {"event": "end"}; failures arrive as {"event": "error", ...}
        with the structured code/hint, never as a dropped socket."""
        try:
            validate_envelope(
                env, secret=self.secret if (self.secret
                                            or self.require_signature)
                else None,
                require_signature=self.require_signature)
            self._verify_incoming(env)
        except HumError as e:
            yield self._reply(event="error", **e.to_dict())
            return
        limited = self._rate_check(env)
        if limited is not None:
            yield {**limited, "event": "error"}
            return
        tool = env["tool"]
        if env.get("session_sealed"):
            try:
                env = self._open_session_sealed(env)
            except HumError as e:
                yield self._reply(tool=tool, event="error",
                                  **e.to_dict())
                return
        elif env.get("sealed"):
            if not self._is_sealed_for_me(env):
                yield self._reply(
                    tool=tool, event="error",
                    **EncryptionError(
                        "sealed stream is not addressed to this "
                        "machine", code="wrong_recipient").to_dict())
                return
            try:
                env = self._open_sealed(env)
            except HumError as e:
                yield self._reply(tool=tool, event="error",
                                  **e.to_dict())
                return
        elif self.require_encryption:
            yield self._reply(
                tool=tool, event="error",
                **EncryptionError(
                    "this machine requires E2E-encrypted envelopes",
                    code="encryption_required").to_dict())
            return
        if tool not in self.hum.tools:
            yield self._seal_stream_reply(
                env, tool, "error",
                self.hum._unknown_tool(tool).to_dict())
            return
        try:
            async for item in self.hum.astream(
                    tool, env.get("args", {}), timeout=timeout,
                    queue_size=queue_size):
                yield self._seal_stream_reply(
                    env, tool, "item", {"result": item})
        except HumError as e:
            yield self._seal_stream_reply(env, tool, "error",
                                          e.to_dict())
            return
        except Exception as e:
            yield self._seal_stream_reply(
                env, tool, "error",
                {"error": str(e)[:1024], "code": "tool_error"})
            return
        self.field.deposit(env["from"], 0, 0, 0, 1.0)
        yield self._seal_stream_reply(env, tool, "end", {})

    def handshake_manifest(self) -> dict:
        """This machine's directory record: identity + full manifest
        + its hash, so peers can detect definition drift."""
        tools = list(self.hum.tools.values())
        return {"machine": self.name, "base": self.base,
                "tools": sorted(self.hum.tools),
                "channels": sorted(self.hum._channels),
                "identity": self.identity._held,
                "hum": ENVELOPE_VERSION, "version": __version__,
                # v1.8 version negotiation: every format version
                # this build reads, so a peer can agree a common
                # version per format or fail closed before using a
                # feature (SPEC-v1.8.md section 12). Older peers
                # ignore these fields (must-ignore class).
                "spec_version": SPEC_VERSION,
                "supported_envelope_versions":
                    list(SUPPORTED_ENVELOPE_VERSIONS),
                "versions": {name: list(versions) for name, versions
                             in PROTOCOL_VERSIONS.items()},
                "manifest": render_manifest(tools),
                "manifest_hash": manifest_hash(tools),
                "max_hops": self.max_hops,
                "capabilities": list(self.capabilities),
                "identity_record": (self.machine_identity.public_record()
                                    if self.machine_identity else None),
                "encryption_record": (
                    self.encryption_keypair.public_record()
                    if self.encryption_keypair else None),
                "revocations": self.trust.revocation_records(),
                # Transitive directory: who our peers are and how to
                # seal to them, so a routed call can encrypt to the
                # owning machine even through relays. Data only.
                "peer_records": [
                    {"machine": r.get("machine"),
                     "tools": r.get("tools") or [],
                     "identity_record": r.get("identity_record"),
                     "encryption_record": r.get("encryption_record")}
                    for r in self.directory()]}

    def algorithm_hello(self, hello: dict) -> dict:
        """Answer a session-hello algorithm negotiation (v2.3).

        ``hello`` is ``{"type": "hum-session-hello", "v": 1,
        "from": name, "algorithms": <hum-alg-offer>, ...}`` --
        the offer rides in the session hello exactly as
        ``hum_algorithms.attach_to_handshake`` binds it, optionally
        identity-signed (``identity_record`` + ``identity_sig``
        over the canonical hello, the session-handshake rule).
        Returns the reply: our offer, the deterministic selection,
        the transcript hash, and -- when this machine has an
        identity -- a signed confirmation of that transcript, so
        the initiator (Python or a compiled Go/Rust client) can
        recompute the selection in-binary and refuse a downgraded
        or tampered reply. Negotiation failures raise
        ``AlgorithmError`` with their stable codes
        (``below_policy_floor``, ``no_common_algorithm``,
        ``pq_unavailable``, ...); nothing is selected silently.
        ``hello["require_pq"]`` raises the floor to the hybrid PQ
        ids for both required classes."""
        import hum_algorithms as alg
        if not isinstance(hello, dict) \
                or hello.get("type") != "hum-session-hello" \
                or hello.get("v") != 1:
            raise ValidationError(
                "expected a hum-session-hello v1 object",
                code="bad_session")
        sender = hello.get("from")
        if not isinstance(sender, str) or not sender \
                or len(sender) > MAX_NAME_CHARS \
                or sender == self.name:
            raise ValidationError(
                "algorithm hello sender is missing or is us",
                code="bad_session")
        if hello.get("to") not in (None, self.name):
            raise ValidationError(
                "algorithm hello is addressed to someone else",
                code="bad_session")
        offer = hello.get("algorithms")
        if not isinstance(offer, dict) \
                or offer.get("from") != sender:
            raise ValidationError(
                "algorithm hello carries no offer from its sender",
                code="malformed_offer")
        record = hello.get("identity_record")
        signature = hello.get("identity_sig")
        if record is not None or signature is not None:
            body = {k: v for k, v in hello.items()
                    if k != "identity_sig"}
            if not isinstance(record, dict) \
                    or record.get("name") != sender \
                    or not MachineIdentity.verify(
                        record, _canonical(body), signature or ""):
                raise ValidationError(
                    "algorithm hello identity signature does not "
                    "verify", code="bad_confirmation_signature")
        elif self.require_identity:
            raise ValidationError(
                "unsigned algorithm hello at a require_identity "
                "machine", code="bad_session")
        policy = alg.PQ_POLICY if hello.get("require_pq") \
            else alg.DEFAULT_POLICY
        responder_offer = alg.local_offer(self.name)
        result = alg.negotiate(offer, responder_offer, policy)
        reply = {"type": "hum-session-reply", "v": 1,
                 "from": self.name, "to": sender,
                 "algorithms": responder_offer,
                 "selected": dict(result.selected),
                 "transcript_hash": result.transcript_hash,
                 "confirmation": None}
        if self.machine_identity is not None:
            reply["confirmation"] = alg.make_confirmation(
                result, self.machine_identity)
        return reply

    def pq_exchange(self, request: dict) -> dict:
        """Answer a hybrid PQ exchange (v2.8, POST /hum/pq-exchange).

        The initiator (Python or the compiled Go client, which
        performs ML-KEM-768 + ML-DSA-65 in-binary) sends a signed
        ``hum-pq-exchange`` carrying its hybrid KEM share, hybrid
        signature public material, and the negotiated selection +
        transcript hash from ``algorithm_hello``. This machine
        verifies the hybrid signature and the hybrid floor,
        encapsulates/agrees, combines bound to the transcript,
        and replies with its ciphertext-form share, a proof over
        the combined secret, and its own hybrid signature
        (``hum_algorithms.respond_pq_exchange``). A weaker
        selection, a bad signature, or a malformed share fails
        closed with its stable code; no secret crosses the wire.

        Identity: a non-ephemeral initiator Ed25519 record is
        TOFU-pinned (a changed fingerprint for a pinned name is
        ``identity_changed``, a revoked one refused); an
        ephemeral identity is labelled in the signed request and
        is refused at a ``require_identity`` machine. The ML-DSA
        component is ephemeral per exchange on both sides."""
        import hum_algorithms as alg
        if isinstance(request, dict) \
                and isinstance(request.get("from"), str):
            sender = request["from"]
            signature_public = request.get("signature_public")
            record = signature_public.get("ed25519_record") \
                if isinstance(signature_public, dict) else None
            if request.get("identity_ephemeral") is True:
                if self.require_identity:
                    raise ValidationError(
                        "ephemeral-identity pq exchange at a "
                        "require_identity machine",
                        code="bad_session",
                        hint="Sign the exchange with a long-term "
                             "Ed25519 identity (--identity-key).")
            elif isinstance(record, dict) \
                    and record.get("name") == sender:
                # TOFU pin / changed-identity / revocation checks,
                # same rule as signed session hellos. The hybrid
                # signature itself is verified inside
                # respond_pq_exchange before anything is derived;
                # pinning first only records which key must sign.
                self.trust.pin(record)
        return alg.respond_pq_exchange(
            request, self.name,
            responder_identity=self.machine_identity)

    def register_peer(self, peer, url: Optional[str] = None) -> dict:
        """Add a peer to the directory. ``peer`` may be a Machine, a
        handshake dict, or a base URL (handshake fetched). Returns
        the stored record; ``drift`` is True when a known peer's
        manifest hash changed since last seen."""
        if isinstance(peer, Machine):
            record = peer.handshake_manifest()
            self._peer_machines[peer.name] = peer
            peer._peer_machines.setdefault(self.name, self)
            peer.peers.setdefault(self.name, self.handshake_manifest())
        elif isinstance(peer, str):
            url = url or peer
            record = remote_handshake(url)
        elif isinstance(peer, dict):
            record = dict(peer)
        else:
            raise ValidationError(
                "peer must be a Machine, handshake dict, or URL",
                code="bad_peer")
        if not isinstance(record, dict):
            raise ValidationError("peer record must be an object",
                                  code="bad_peer")
        try:
            check_json(record, max_depth=64, max_nodes=1_000_000,
                       max_total_chars=MAX_CANONICAL_BYTES,
                       max_string_chars=MAX_CANONICAL_BYTES,
                       max_key_chars=MAX_KEY_CHARS, max_int_bits=4096)
        except LimitsError as e:
            raise ValidationError(str(e), code=e.code) from e
        name = record.get("machine")
        if not isinstance(name, str) or not name \
                or len(name) > MAX_NAME_CHARS:
            raise ValidationError("peer record has no bounded "
                                  "machine name", code="bad_peer")
        if name == self.name:
            raise ValidationError("a machine cannot peer with itself",
                                  code="bad_peer")
        if name not in self.peers and len(self.peers) >= MAX_PEERS:
            raise ValidationError("peer registry cap exceeded",
                                  code="too_many_peers",
                                  hint="Prune stale peers before "
                                       "registering more.")
        for list_field, cap in (("tools", MAX_TOOLS),
                                ("channels", MAX_TOOLS),
                                ("capabilities", 64),
                                ("revocations", MAX_REVOCATIONS),
                                ("peer_records", MAX_PEERS)):
            value = record.get(list_field)
            if value is not None and (
                    not isinstance(value, list) or len(value) > cap):
                raise ValidationError(
                    f"peer {list_field} out of bounds",
                    code="bad_peer")
        if url is not None and (not isinstance(url, str)
                                or len(url) > 8192):
            raise ValidationError("peer url out of bounds",
                                  code="bad_peer")
        # Version negotiation (v1.8): agree a common envelope
        # version before anything else is trusted. Current peers
        # advertise supported_envelope_versions; legacy peers
        # advertise only "hum". A record advertising no version at
        # all is a bare directory entry (no wire claim) and is
        # recorded as unnegotiated; a record advertising only
        # versions this build does not read is refused
        # fail-closed, never silently misinterpreted.
        advertised = record.get("supported_envelope_versions")
        if advertised is None and isinstance(record.get("hum"), str):
            advertised = [record["hum"]]
        if advertised is not None:
            if not isinstance(advertised, list) \
                    or len(advertised) > 16 \
                    or any(not isinstance(v, str) or len(v) > 16
                           for v in advertised):
                raise ValidationError(
                    "peer supported_envelope_versions out of bounds",
                    code="bad_peer")
            common = [v for v in SUPPORTED_ENVELOPE_VERSIONS
                      if v in advertised]
            if not common:
                raise ValidationError(
                    f"peer {name} speaks envelope version(s) "
                    f"{advertised}, none of which this build reads "
                    f"{list(SUPPORTED_ENVELOPE_VERSIONS)}",
                    code="version_not_negotiable",
                    hint="Upgrade one side, or translate at the "
                         "boundary with hum_migrate; refusing to "
                         "guess at an unknown wire format.")
            record["negotiated_envelope_version"] = common[-1]
        peer_versions = record.get("versions")
        if peer_versions is not None:
            if not isinstance(peer_versions, dict) \
                    or len(peer_versions) > 32:
                raise ValidationError(
                    "peer versions map out of bounds", code="bad_peer")
            negotiated = {}
            for format_name, ours in PROTOCOL_VERSIONS.items():
                theirs = peer_versions.get(format_name)
                if isinstance(theirs, list):
                    shared = [v for v in ours
                              if isinstance(v, str) and v in theirs]
                    negotiated[format_name] = \
                        shared[-1] if shared else None
            record["negotiated_versions"] = negotiated
        # Revocations gossip with handshakes: ingest first so a
        # revoked identity is refused below, never pinned.
        for revocation in record.get("revocations") or []:
            self.trust.add_revocation(revocation)
        # TOFU: pin the peer identity on first handshake; a changed
        # fingerprint for a known name is rejected, never silently
        # adopted (key rotation needs an explicit re-pin).
        identity_record = record.get("identity_record")
        if identity_record:
            if not isinstance(identity_record, dict) \
                    or identity_record.get("name") != name:
                raise ValidationError(
                    "peer identity record name mismatch",
                    code="bad_identity")
            try:
                self.trust.pin(identity_record)
            except IdentityError as e:
                if e.code == "identity_revoked":
                    raise RevokedError(str(e), code=e.code,
                                       hint=e.hint) from e
                raise IdentityChangedError(str(e), code=e.code,
                                           hint=e.hint) from e
        encryption_record = record.get("encryption_record")
        if encryption_record is not None:
            if not isinstance(encryption_record, dict) \
                    or encryption_record.get("name") != name:
                raise ValidationError(
                    "peer encryption record name mismatch",
                    code="bad_identity")
            # Validate key/fingerprint binding now, not at seal time.
            try:
                _check_record(encryption_record)
            except IdentityError as e:
                raise ValidationError(str(e), code=e.code,
                                      hint=e.hint) from e
        if "manifest" in record:
            defs = parse_manifest(record["manifest"])
            record.setdefault("tools", sorted(d.name for d in defs))
            computed = manifest_hash(defs)
            if record.get("manifest_hash") not in (None, computed):
                raise ValidationError(
                    f"peer {name} manifest hash mismatch",
                    code="manifest_drift",
                    hint="Re-handshake the peer; its manifest does not "
                         "match its claimed hash.")
            record["manifest_hash"] = computed
            new_defs = [d for d in defs
                        if d.name not in self.known_definitions]
            if len(self.known_definitions) + len(new_defs) \
                    > MAX_KNOWN_DEFINITIONS:
                raise ValidationError(
                    "known-definition cap exceeded",
                    code="too_large")
            for d in defs:
                self.known_definitions[d.name] = d
                self._definition_owners[d.name] = name
        if isinstance(peer, Machine):
            # Transitive gossip: definitions the peer learned from its
            # peers propagate too, marked reachable via this peer.
            for d in peer.known_definitions.values():
                if len(self.known_definitions) \
                        >= MAX_KNOWN_DEFINITIONS:
                    break  # gossip is best-effort past the cap
                self.known_definitions.setdefault(d.name, d)
            record["reachable_tools"] = sorted(
                set(record.get("tools") or [])
                | set(peer.known_definitions))[:MAX_KNOWN_DEFINITIONS]
        # Transitive peer records: learn who owns reachable tools
        # and how to seal to them, without a live connection.
        for sub in record.get("peer_records") or []:
            if not isinstance(sub, dict):
                continue
            if len(self.peers) >= MAX_PEERS:
                break  # transitive gossip stops at the cap
            sub_name = sub.get("machine")
            sub_tools = sub.get("tools") or []
            if not isinstance(sub_tools, list) \
                    or len(sub_tools) > MAX_TOOLS or any(
                        not isinstance(t, str)
                        or len(t) > MAX_TOOL_CHARS for t in sub_tools):
                continue
            if not isinstance(sub_name, str) or not sub_name \
                    or len(sub_name) > MAX_NAME_CHARS \
                    or sub_name in (self.name, name) \
                    or sub_name in self.peers:
                continue
            if sub.get("identity_record"):
                try:
                    self.trust.pin(sub["identity_record"])
                except IdentityError:
                    continue
            self.peers[sub_name] = {
                "machine": sub_name, "tools": sub.get("tools") or [],
                "identity_record": sub.get("identity_record"),
                "encryption_record": sub.get("encryption_record"),
                "via": name, "transitive": True,
                "updated_at": time.time()}
            for tool_name in sub_tools:
                if len(self._definition_owners) \
                        >= MAX_KNOWN_DEFINITIONS:
                    break
                self._definition_owners.setdefault(tool_name, sub_name)
        old = self.peers.get(name)
        record["drift"] = bool(old and old.get("manifest_hash")
                               != record.get("manifest_hash"))
        record["updated_at"] = time.time()
        if url:
            record["url"] = url
            self._peer_urls[name] = url
        self.peers[name] = record
        return record

    def refresh_peer(self, name: str) -> dict:
        """Re-handshake a known peer; report whether definitions
        drifted. Stale records are how routing goes wrong, so refresh
        is cheap and explicit."""
        if name in self._peer_machines:
            return self.register_peer(self._peer_machines[name])
        if name in self._peer_urls:
            return self.register_peer(self._peer_urls[name])
        raise ValidationError(f"unknown peer: {name}", code="unknown_peer",
                             hint="Register the peer first; directory: "
                                  + (", ".join(sorted(self.peers))
                                     or "(empty)"))

    def directory(self) -> list:
        """Peer directory as plain data (no live objects)."""
        return [dict(r) for _, r in sorted(self.peers.items())]

    def find_tool(self, tool: str) -> list:
        """Peer names whose manifest advertises ``tool``."""
        return sorted(n for n, r in self.peers.items()
                      if tool in (r.get("tools") or [])
                      or tool in (r.get("reachable_tools") or []))

    def metrics(self) -> dict:
        m = self.hum.metrics()
        m.update({"machine": self.name, "peers": len(self.peers),
                  "known_definitions": len(self.known_definitions),
                  "routed_calls": self._routed,
                  "encyclopedia_entries": len(self.encyclopedia.entries),
                  "identity_fingerprint": (
                      self.machine_identity.fingerprint
                      if self.machine_identity else None),
                  "identity_backend": (
                      self.machine_identity.backend
                      if self.machine_identity else None),
                  "pinned_peers": len(self.trust.pins),
                  "revocations": len(self.trust.revocations),
                  "encryption_fingerprint": (
                      self.encryption_keypair.fingerprint
                      if self.encryption_keypair else None),
                  "encryption_backend": (
                      self.encryption_keypair.backend
                      if self.encryption_keypair else None),
                  "replay_nonces": len(self.replay),
                  "rate_rejected": self.rate_limiter.rejected,
                  "circuits": self.circuit.snapshot(),
                  "peer_latency_ms": {
                      k: round(v * 1000, 2)
                      for k, v in self._peer_latency.items()}})
        return m

    def handshake(self, other: "Machine") -> dict:
        """Mutual discovery + negotiation: registers, bases, tools."""
        mine = self.handshake_manifest()
        theirs = self.register_peer(other)
        other.register_peer(self)
        return {"self": mine, "peer": theirs,
                "shared_base": 9}  # negotiate to base-9-squared commons


    def negotiate(self, peer) -> dict:
        """Capability negotiation: what can we actually do together?
        ``peer`` may be a manifest string, a list of ToolDefs, a
        handshake dict, or another Machine. Returns shared/missing
        tools, shared registers, and the negotiated base — so a model
        plans only with tools that exist, instead of hallucinating
        calls and burning turns on unknown_tool errors."""
        if isinstance(peer, Machine):
            peer_tools = list(peer.hum.tools.values())
            peer_base = peer.base
        elif isinstance(peer, str):
            peer_tools, peer_base = parse_manifest(peer), 9
        elif isinstance(peer, dict):
            names = peer.get("tools") or []
            if not isinstance(names, list) or len(names) > MAX_TOOLS:
                raise ValidationError("negotiation tools out of "
                                      "bounds", code="bad_peer")
            peer_tools = [ToolDef(name=n, language="hum")
                          if isinstance(n, str)
                          and len(n) <= MAX_TOOL_CHARS else n
                          for n in names]
            if any(not isinstance(t, ToolDef) for t in peer_tools):
                raise ValidationError("negotiation tools malformed",
                                      code="bad_peer")
            peer_base = peer.get("base", 9)
        else:
            peer_tools, peer_base = list(peer), 9
            if len(peer_tools) > MAX_TOOLS or any(
                    not isinstance(t, ToolDef) for t in peer_tools):
                raise ValidationError("negotiation tools out of "
                                      "bounds", code="bad_peer")
        mine = {t.name: t for t in self.hum.tools.values()}
        theirs = {t.name: t for t in peer_tools}
        shared = sorted(set(mine) & set(theirs))
        # Version negotiation (v1.8): when the peer advertised
        # versions, report the agreed envelope version explicitly;
        # no common version is incompatible, never assumed.
        peer_record = peer.handshake_manifest() \
            if isinstance(peer, Machine) else peer \
            if isinstance(peer, dict) else {}
        advertised = peer_record.get("supported_envelope_versions")
        if advertised is None and isinstance(peer_record.get("hum"),
                                             str):
            advertised = [peer_record["hum"]]
        common_versions = [v for v in SUPPORTED_ENVELOPE_VERSIONS
                           if isinstance(advertised, list)
                           and v in advertised]
        negotiated_version = common_versions[-1] \
            if common_versions else None
        return {
            "shared_tools": shared,
            "missing_here": sorted(set(theirs) - set(mine)),
            "missing_there": sorted(set(mine) - set(theirs)),
            "shared_registers": sorted(
                {mine[n].register for n in shared}
                & {theirs[n].register for n in shared}) or
                sorted({mine[n].register for n in shared}),
            "base": 9,  # base-9-squared commons
            "peer_base": peer_base,
            "envelope_version": negotiated_version,
            "compatible": bool(shared) and (advertised is None
                                            or bool(common_versions)),
            "manifest_tokens": estimate_tokens(
                render_manifest(list(mine.values()))),
        }

    def _recipient_record(self, recipient):
        """Resolve a recipient (Machine, name, or encryption record)
        to an encryption public record, or None."""
        if recipient is None:
            return None
        if isinstance(recipient, Machine):
            return (recipient.encryption_keypair.public_record()
                    if recipient.encryption_keypair else None)
        if isinstance(recipient, dict):
            return recipient
        if isinstance(recipient, str):
            record = self.peers.get(recipient) or {}
            return record.get("encryption_record")
        raise ValidationError(
            "recipient must be a Machine, peer name, or encryption "
            "record", code="bad_recipient")

    def envelope(self, tool: str, args: dict,
                 register: str = ".kun", hops: int = 0,
                 max_hops: Optional[int] = None,
                 path: Optional[list] = None,
                 recipient=None, encrypt: bool = False,
                 padding=None, session=None,
                 envelope_version=None) -> dict:
        """Build a signed envelope. With ``encrypt=True`` and a
        recipient (Machine, peer name, or encryption record), args
        are sealed to the destination: relays see ciphertext plus
        routing metadata, plaintext exists only at the destination,
        where the approval spine then decides writes.

        ``envelope_version="0.1"`` builds the legacy form for a
        peer that negotiated only 0.1 (v1.8): exactly the 0.1
        fields, unsigned, no ts/nonce -- and therefore no replay
        protection. Sealed/session/padded or identity-signed
        downgrades are refused (``version_not_negotiable``): a
        0.1 peer would silently ignore those fields, which is
        misinterpretation, not compatibility."""
        if envelope_version is not None \
                and envelope_version not in SUPPORTED_ENVELOPE_VERSIONS:
            raise EnvelopeError(
                f"unknown envelope version {envelope_version!r}",
                code="version_not_negotiable")
        if envelope_version == "0.1":
            if encrypt or session is not None or padding \
                    or self.secret or self.machine_identity is not None:
                raise EnvelopeError(
                    "envelope 0.1 cannot carry sealing, sessions, "
                    "padding, or signatures; refusing to downgrade "
                    "a protected envelope to a form the peer would "
                    "silently misread",
                    code="version_not_negotiable")
            env = {"hum": "0.1", "from": self.name, "tool": tool,
                   "args": args, "register": register,
                   "base": self.base,
                   "cell": lattice_cell("compose", "stream"),
                   "identity": self.identity._held}
            validate_envelope(env)
            return env
        env = {"hum": ENVELOPE_VERSION, "from": self.name, "tool": tool,
               "args": args, "register": register, "base": self.base,
               "cell": lattice_cell("compose", "stream"),
               "identity": self.identity._held,
               "hops": hops,
               "max_hops": self.max_hops if max_hops is None else max_hops,
               "path": list(path) if path is not None else [self.name],
               "ts": time.time(), "nonce": uuid.uuid4().hex}
        if encrypt:
            record = self._recipient_record(recipient)
            if record is None:
                raise EncryptionError(
                    "cannot encrypt: destination has no known "
                    "encryption record",
                    code="encryption_unavailable",
                    hint="Handshake the destination first; it must "
                         "advertise an encryption_record (Machine "
                         "with encryption=True or state_dir).")
            env["recipient"] = record.get("name")
            env["recipient_fingerprint"] = record.get("fingerprint")
            if self.encryption_keypair is not None:
                # Public record so the destination can seal its
                # reply back; relays learn only a public key.
                env["origin_encryption_record"] = \
                    self.encryption_keypair.public_record()
            plaintext = _canonical({"args": args})
            try:
                if padding:
                    env["padding"] = padding if padding is not True \
                        else True
                env["sealed"] = seal_payload(
                    record, plaintext, aad=_sealed_aad(env),
                    padding=padding)
            except IdentityError as e:
                raise EncryptionError(str(e), code=e.code,
                                      hint=e.hint) from e
            env["args"] = {}
        if session is not None:
            endpoint = session if isinstance(session, SessionEndpoint) \
                else self.sessions.get(session)
            if endpoint is None or not endpoint.established:
                raise EncryptionError(
                    "no established session with peer",
                    code="session_not_established",
                    hint="Call establish_session(peer) first, or "
                         "fall back to sealed-v1 encryption.")
            if endpoint.needs_rekey():
                raise EncryptionError(
                    "session needs rekey before sending",
                    code="session_rekey_required",
                    hint="Run the rekey exchange, then retry.")
            env["recipient"] = endpoint.peer_name
            if padding:
                env["padding"] = padding
            try:
                env["session_sealed"] = endpoint.seal(
                    _canonical({"args": args}), aad=_sealed_aad(env),
                    padding=padding)
            except IdentityError as e:
                raise EncryptionError(str(e), code=e.code,
                                      hint=e.hint) from e
            env["args"] = {}
        validate_envelope(env)
        if self.machine_identity is not None:
            env = sign_origin(env, self.machine_identity)
        return sign_envelope(env, self.secret) if self.secret else env


    # -- sessions: identity-bound establishment (v0.10) ----------------
    # Hellos/replies (initial and rekey) from a machine with an
    # identity are signed (identity_record + identity_sig over the
    # canonical hello, ephemeral key included); receivers verify
    # against trust-registry pins before any endpoint state changes,
    # so a relay cannot MITM establishment or impersonate a pinned
    # peer. Machines with no identity and no pin still establish
    # unauthenticated, as in v0.8.

    def _sign_session_message(self, msg: dict) -> dict:
        """Sign a hello/reply with our identity when we have one;
        identity-less machines send it bare (unauthenticated, and
        refused by pinned / require_identity peers)."""
        if self.machine_identity is None:
            return msg
        return sign_session_handshake(msg, self.machine_identity)

    def _verify_session_identity(self, msg) -> tuple:
        """Verify a hello/reply's identity binding. Returns
        ``(sender, fingerprint)``; fingerprint is None only for an
        accepted unauthenticated message (sender name not pinned,
        we do not require identity, message unsigned). A signed
        message must always verify -- against the existing pin when
        the sender is pinned (different presented fingerprint is
        ``identity_changed``; unsigned or badly signed from a pinned
        name is ``session_identity_error``, i.e. relay
        impersonation), otherwise against the presented record,
        which is pinned TOFU only after the signature verifies so
        a bad signature cannot poison the pin. Revoked identities
        are refused. Mirrors _verify_incoming's pin behaviour."""
        if not isinstance(msg, dict):
            raise ValidationError(
                "session hello/reply must be an object",
                code="bad_session")
        try:
            check_json(msg, max_depth=64, max_nodes=100_000,
                       max_total_chars=MAX_ENVELOPE_BYTES,
                       max_string_chars=MAX_STRING_CHARS,
                       max_key_chars=MAX_KEY_CHARS, max_int_bits=4096)
        except LimitsError as e:
            raise ValidationError(str(e), code=e.code) from e
        sender = msg.get("from")
        if not isinstance(sender, str) or not sender \
                or len(sender) > MAX_NAME_CHARS \
                or sender == self.name:
            raise ValidationError(
                "session hello/reply sender is missing or is us",
                code="bad_session")
        record = msg.get("identity_record")
        sig = msg.get("identity_sig")
        pinned = self.trust.get(sender)
        if record is None and sig is None:
            if pinned is not None:
                raise SignatureError(
                    f"unsigned session hello/reply from {sender!r}, "
                    "whose identity is pinned; refusing possible "
                    "relay impersonation",
                    code="session_identity_error",
                    hint="The pinned peer must sign session hellos "
                         "with its MachineIdentity; unsigned is "
                         "never a downgrade path.")
            if self.require_identity:
                raise SignatureError(
                    "unsigned session hello/reply refused: this "
                    "machine requires identity",
                    code="session_identity_error",
                    hint="Sender must construct Machine(identity=True) "
                         "so its session hellos are signed.")
            return sender, None
        if not isinstance(record, dict) \
                or not isinstance(sig, str) or not sig \
                or len(sig) > MAX_SIGNATURE_CHARS \
                or not isinstance(record.get("fingerprint"), str) \
                or not record["fingerprint"] \
                or len(record["fingerprint"]) > MAX_FINGERPRINT_CHARS:
            raise SignatureError(
                "session hello/reply identity_record/identity_sig "
                "incomplete", code="session_identity_error")
        if record.get("name") != sender:
            raise SignatureError(
                "session identity record name does not match sender",
                code="session_identity_error")
        try:
            self.trust.check_not_revoked(sender,
                                         record["fingerprint"])
        except IdentityError as e:
            raise RevokedError(str(e), code="identity_revoked",
                               hint=e.hint) from e
        if pinned is not None \
                and pinned["fingerprint"] != record["fingerprint"]:
            raise IdentityChangedError(
                f"session identity for {sender} changed: pinned "
                f"{pinned['fingerprint'][:16]}…, presented "
                f"{record['fingerprint'][:16]}…",
                code="identity_changed",
                hint="Possible relay impersonation. If the peer "
                     "legitimately rotated keys, verify the new "
                     "fingerprint out of band (or accept_rotation), "
                     "then retry.")
        try:
            payload = session_handshake_payload(msg)
        except (TypeError, ValueError) as e:
            raise SignatureError(
                f"session hello/reply not canonicalizable: {e}",
                code="session_identity_error") from e
        if not MachineIdentity.verify(
                pinned or record, payload, sig,
                peer_secret=self.trust.peer_secrets.get(sender)):
            raise SignatureError(
                "session hello/reply identity signature invalid or "
                "unverifiable",
                code="session_identity_error",
                hint="Tampered hello/reply (ephemeral key included), "
                     "or for hmac-backend peers configure "
                     "peer_secrets={name: secret}; Ed25519 peers "
                     "verify from their public key.")
        if pinned is None:
            try:
                pinned = self.trust.pin(record)  # TOFU, post-verify
            except IdentityError as e:
                if e.code == "identity_revoked":
                    raise RevokedError(str(e), code=e.code,
                                       hint=e.hint) from e
                if e.code == "identity_changed":
                    raise IdentityChangedError(str(e), code=e.code,
                                               hint=e.hint) from e
                raise SignatureError(
                    str(e), code="session_identity_error",
                    hint=e.hint) from e
        return sender, pinned["fingerprint"]

    def start_session_hello(self, peer_name: str,
                            max_messages: int = 100,
                            max_age: float = 3600,
                            negotiation=None) -> dict:
        """Initiator side for transports carrying hellos: returns
        the hello dict to send the peer (signed when we have an
        identity, JSON-safe either way); finish with
        ``complete_session_hello(reply)``. Refuses when a session
        with the peer is already established (rekey it, or
        ``close_session`` first); a still-pending earlier hello to
        the same peer is abandoned and replaced."""
        if not isinstance(peer_name, str) or not peer_name \
                or len(peer_name) > MAX_NAME_CHARS \
                or peer_name == self.name:
            raise ValidationError(
                "peer_name must be a bounded name other than our own",
                code="bad_session")
        if peer_name not in self._pending_sessions \
                and len(self._pending_sessions) >= MAX_SESSIONS:
            raise EncryptionError("pending session cap exceeded",
                                  code="too_many_sessions")
        existing = self.sessions.get(peer_name)
        if existing is not None and existing.established:
            raise EncryptionError(
                f"session with {peer_name!r} already established",
                code="bad_session",
                hint="Use start_session_rekey, or close_session(peer) "
                     "before re-establishing.")
        old = self._pending_sessions.pop(peer_name, None)
        if old is not None:
            old.close()
        endpoint = SessionEndpoint(self.name, peer_name,
                                   max_messages=max_messages,
                                   max_age=max_age,
                                   negotiation=negotiation)
        try:
            hello = self._sign_session_message(endpoint.start())
        except BaseException:
            endpoint.close()
            raise
        self._pending_sessions[peer_name] = endpoint
        return hello

    def complete_session_hello(self, reply: dict) -> SessionEndpoint:
        """Finish a transport-carried handshake as initiator. The
        responder's identity is verified against our pin (TOFU on
        first handshake) before keys are derived; a refused reply
        (``session_identity_error`` / ``identity_changed``) leaves
        the pending hello usable for the genuine reply. Returns the
        established endpoint."""
        sender = reply.get("from") if isinstance(reply, dict) else None
        endpoint = self._pending_sessions.get(sender) \
            if isinstance(sender, str) else None
        if endpoint is None:
            raise EncryptionError(
                f"no pending session hello for {sender!r}",
                code="session_not_established",
                hint="Call start_session_hello(peer) first.")
        sender, fingerprint = self._verify_session_identity(reply)
        endpoint.complete(reply)
        endpoint.peer_identity_fingerprint = fingerprint
        del self._pending_sessions[sender]
        old = self.sessions.get(sender)
        if old is not None and old is not endpoint:
            old.close()
        self.sessions[sender] = endpoint
        return endpoint

    def accept_session_hello(self, hello: dict,
                             max_messages: int = 100,
                             max_age: float = 3600,
                             negotiation=None) -> dict:
        """Responder side for transports carrying hellos. The
        initiator's identity is verified against our pin (TOFU on
        first handshake) before a session is installed, and an
        established session is never displaced by a new hello (a
        replayed hello cannot hijack the slot; ``close_session``
        first to re-establish). Returns the reply dict to send
        back, signed when we have an identity."""
        sender, fingerprint = self._verify_session_identity(hello)
        existing = self.sessions.get(sender)
        if existing is None and len(self.sessions) >= MAX_SESSIONS:
            raise EncryptionError("session cap exceeded",
                                  code="too_many_sessions",
                                  hint="Close idle sessions first; "
                                       "established sessions are "
                                       "never displaced.")
        if existing is not None and existing.established:
            raise EncryptionError(
                f"session with {sender!r} already established; "
                "refusing new hello", code="bad_session",
                hint="Rekey the existing session, or "
                     "close_session(peer) before re-establishing.")
        endpoint = SessionEndpoint(self.name, sender,
                                   max_messages=max_messages,
                                   max_age=max_age,
                                   negotiation=negotiation)
        try:
            reply = self._sign_session_message(endpoint.accept(hello))
        except BaseException:
            endpoint.close()
            raise
        endpoint.peer_identity_fingerprint = fingerprint
        if existing is not None:
            existing.close()
        self.sessions[sender] = endpoint
        return reply

    def start_session_rekey(self, peer_name: str) -> dict:
        """Start a signed rekey of the established session with
        ``peer_name``: returns the hello for the peer's
        ``accept_session_rekey``; finish with
        ``complete_session_rekey(reply)``."""
        endpoint = self.sessions.get(peer_name) \
            if isinstance(peer_name, str) else None
        if endpoint is None or not endpoint.established:
            raise EncryptionError(
                f"no established session with {peer_name!r}",
                code="session_not_established",
                hint="Call establish_session(peer) first.")
        return self._sign_session_message(endpoint.rekey())

    def accept_session_rekey(self, hello: dict) -> dict:
        """Accept a peer's rekey hello, verifying its identity
        binding before switching epochs (a tampered or unsigned
        rekey from a pinned peer leaves the current epoch intact).
        Returns the signed reply for ``complete_session_rekey``."""
        sender = hello.get("from") if isinstance(hello, dict) else None
        endpoint = self.sessions.get(sender) \
            if isinstance(sender, str) else None
        if endpoint is None or not endpoint.established:
            raise EncryptionError(
                f"no established session with {sender!r}",
                code="session_not_established",
                hint="Rekey requires an established session.")
        _sender, fingerprint = self._verify_session_identity(hello)
        reply = self._sign_session_message(
            endpoint.accept_rekey(hello))
        endpoint.peer_identity_fingerprint = fingerprint
        return reply

    def complete_session_rekey(self, reply: dict) -> SessionEndpoint:
        """Finish a rekey started with ``start_session_rekey``,
        verifying the responder's identity binding before deriving
        the new epoch keys; a refused reply leaves the old epoch
        and the pending rekey intact for the genuine reply."""
        sender = reply.get("from") if isinstance(reply, dict) else None
        endpoint = self.sessions.get(sender) \
            if isinstance(sender, str) else None
        if endpoint is None or not endpoint.established:
            raise EncryptionError(
                f"no established session with {sender!r}",
                code="session_not_established",
                hint="Rekey requires an established session.")
        _sender, fingerprint = self._verify_session_identity(reply)
        endpoint.complete_rekey(reply)
        endpoint.peer_identity_fingerprint = fingerprint
        return endpoint

    def close_session(self, peer_name: str) -> bool:
        """Close and forget the established and/or pending session
        with ``peer_name``; True if any existed. Trust pins are
        kept: closing a session never un-pins an identity."""
        if not isinstance(peer_name, str):
            return False
        existed = False
        for store in (self.sessions, self._pending_sessions):
            endpoint = store.pop(peer_name, None)
            if endpoint is not None:
                endpoint.close()
                existed = True
        return existed

    def establish_session(self, peer: "Machine",
                          max_messages: int = 100,
                          max_age: float = 3600,
                          negotiation=None,
                          negotiate_algorithms: bool = False) -> str:
        """Forward-secret session with a peer Machine, run through
        the same signed transport path (start/accept/complete) an
        external carrier would use. Each side with an identity
        signs its hello/reply and the other verifies it against
        its trust pin (TOFU on first handshake); an unsigned or
        wrongly signed hello from a pinned name, or any unsigned
        hello at a require_identity machine, is refused with
        ``session_identity_error`` / ``identity_changed`` and
        leaves no half-open session on either side. Machines with
        no identity and no pin establish unauthenticated, as in
        v0.8; a one-sided identity authenticates that side only
        unless the other side pins or requires it. Returns the
        negotiated mode: 'session-v1' (unnegotiated derivation,
        explicitly labelled on the endpoint), 'session-v2' when
        ``negotiation`` (a NegotiationResult / transcript hash /
        context) is supplied or ``negotiate_algorithms=True``
        runs algorithm negotiation first and binds the transcript
        into both sides' key derivation, or 'sealed-v1' fallback
        when the peer does not advertise sessions.  A negotiated
        establishment against a peer without session-v2 refuses
        (``downgrade_stripped``) instead of falling back."""
        if negotiate_algorithms and negotiation is None:
            import hum_algorithms as _alg
            negotiation = _alg.negotiate(
                _alg.local_offer(self.name),
                _alg.local_offer(peer.name))
        mode = negotiate_session(self.capabilities,
                                 getattr(peer, "capabilities", []))
        if mode == "sealed-v1":
            if negotiation is not None:
                raise EncryptionError(
                    "negotiated session requires session-v2; peer "
                    "does not advertise sessions",
                    code="downgrade_stripped")
            return mode
        if negotiation is not None and mode != "session-v2":
            raise EncryptionError(
                "negotiated session requires session-v2; peer "
                "advertises only session-v1, refusing downgrade",
                code="downgrade_stripped")
        mode = "session-v2" if negotiation is not None \
            else "session-v1"
        # Owner-initiated (re-)establishment replaces any live
        # session on both sides; transport hellos never do.
        self.close_session(peer.name)
        peer.close_session(self.name)
        try:
            hello = self.start_session_hello(
                peer.name, max_messages=max_messages, max_age=max_age,
                negotiation=negotiation)
            reply = peer.accept_session_hello(
                hello, max_messages=max_messages, max_age=max_age,
                negotiation=negotiation)
            self.complete_session_hello(reply)
        except BaseException:
            self.close_session(peer.name)
            peer.close_session(self.name)
            raise
        return mode

    def _open_session_sealed(self, env: dict) -> dict:
        endpoint = self.sessions.get(env.get("from"))
        if endpoint is None or not endpoint.established:
            raise EncryptionError(
                "session-sealed envelope but no established session "
                f"with {env.get('from')!r}",
                code="session_not_established")
        try:
            plaintext = endpoint.open(env["session_sealed"],
                                      aad=_sealed_aad(env))
            payload = json.loads(plaintext.decode("utf-8"))
        except (IdentityError, ValueError, UnicodeDecodeError) as e:
            code = getattr(e, "code", "decrypt_failed")
            raise EncryptionError(str(e), code=code) from e
        if not isinstance(payload, dict) \
                or not isinstance(payload.get("args", {}), dict):
            raise EncryptionError(
                "session payload has no args object",
                code="decrypt_failed")
        opened = dict(env)
        opened["args"] = payload.get("args", {})
        return opened

    def _verify_incoming(self, env: dict) -> None:
        """v0.6 checks after validate_envelope: replay protection on
        signed envelopes, origin identity (TOFU pin + signature that
        survives relay), hop signatures from pinned relays."""
        signed = bool(env.get("sig") or env.get("origin_sig"))
        if signed:
            try:
                self.replay.check(env)
            except IdentityError as e:
                raise ReplayError(str(e), code=e.code,
                                  hint=e.hint) from e
        if self.require_identity and not env.get("origin_sig"):
            raise SignatureError(
                "origin identity signature required",
                code="identity_required",
                hint="Sender must construct Machine(identity=True) "
                     "or sign_origin the envelope.")
        if env.get("origin_sig"):
            record = {"name": env.get("origin"),
                      "backend": env.get("origin_backend"),
                      "fingerprint": env.get("origin_fingerprint"),
                      "public_key": env.get("origin_public_key")}
            try:
                self.trust.check_not_revoked(
                    record["name"], record["fingerprint"])
                pinned = self.trust.pin(record)
            except IdentityError as e:
                if e.code == "identity_revoked":
                    raise RevokedError(str(e), code=e.code,
                                       hint=e.hint) from e
                raise IdentityChangedError(str(e), code=e.code,
                                           hint=e.hint) from e
            if not MachineIdentity.verify(
                    pinned, _origin_payload(env), env["origin_sig"],
                    peer_secret=self.trust.peer_secrets.get(
                        env.get("origin"))):
                raise SignatureError(
                    "origin signature invalid or unverifiable",
                    code="origin_signature_error",
                    hint="For hmac-backend peers, configure "
                         "peer_secrets={name: secret}; Ed25519 peers "
                         "verify from their public key.")
        for hop in env.get("hop_sigs") or []:
            pinned = self.trust.get(hop.get("by"))
            if pinned is None:
                continue  # unknown relay: origin auth still holds
            if hop.get("fingerprint") != pinned["fingerprint"] or \
                    not MachineIdentity.verify(
                        pinned, _hop_payload(env, hop["by"],
                                             hop.get("hops"),
                                             hop.get("path")),
                        hop["sig"],
                        peer_secret=self.trust.peer_secrets.get(
                            hop["by"])):
                raise SignatureError(
                    f"hop signature from {hop.get('by')} invalid",
                    code="hop_signature_error")

    def _is_sealed_for_me(self, env: dict) -> bool:
        sealed = env.get("sealed")
        if not sealed or self.encryption_keypair is None:
            return False
        return sealed.get("recipient_fingerprint") \
            in self.encryption_keypair.fingerprints

    def _open_sealed(self, env: dict) -> dict:
        """Decrypt a sealed envelope addressed to this machine.
        Returns a copy with plaintext args; raises EncryptionError
        on wrong recipient/tamper. Approval spine runs afterwards,
        on plaintext, only here at the destination."""
        if self.encryption_keypair is None:
            raise EncryptionError(
                "sealed envelope received but this machine has no "
                "encryption keypair", code="wrong_recipient")
        try:
            plaintext = open_payload(self.encryption_keypair,
                                     env["sealed"],
                                     aad=_sealed_aad(env))
        except IdentityError as e:
            raise EncryptionError(str(e), code=e.code,
                                  hint=e.hint) from e
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise EncryptionError(
                "sealed payload is not valid JSON",
                code="decrypt_failed") from e
        if not isinstance(payload, dict) \
                or not isinstance(payload.get("args", {}), dict):
            raise EncryptionError(
                "sealed payload has no args object",
                code="decrypt_failed")
        opened = dict(env)
        opened["args"] = payload.get("args", {})
        return opened

    def _seal_reply(self, request_env: dict, tool: str,
                    result) -> dict:
        """Reply envelope with the result sealed back to the origin
        when the request was sealed and carried an origin encryption
        record; otherwise a plain reply."""
        origin_record = request_env.get("origin_encryption_record")
        if not request_env.get("sealed") or not origin_record:
            return self._reply(tool=tool, result=result)
        reply = {"hum": ENVELOPE_VERSION, "from": self.name,
                 "base": self.base, "identity": self.identity._held,
                 "ts": time.time(), "nonce": uuid.uuid4().hex,
                 "tool": tool, "register": request_env.get("register"),
                 "recipient": origin_record.get("name"),
                 "recipient_fingerprint":
                     origin_record.get("fingerprint")}
        try:
            reply["sealed_result"] = seal_payload(
                origin_record, _canonical({"result": result}),
                aad=_sealed_aad(reply))
        except IdentityError:
            return self._reply(tool=tool, result=result)
        if self.machine_identity is not None:
            reply = sign_origin(reply, self.machine_identity)
        return sign_envelope(reply, self.secret) \
            if self.secret else reply

    def _open_reply(self, reply):
        """Open a sealed_result addressed to this machine, in place
        of the plaintext result field. Relays never call this."""
        if not isinstance(reply, dict) \
                or not reply.get("sealed_result") \
                or self.encryption_keypair is None:
            return reply
        sealed = reply["sealed_result"]
        if sealed.get("recipient_fingerprint") \
                not in self.encryption_keypair.fingerprints:
            return reply
        try:
            plaintext = open_payload(self.encryption_keypair, sealed,
                                     aad=_sealed_aad(reply))
            payload = json.loads(plaintext.decode("utf-8"))
        except (IdentityError, ValueError, UnicodeDecodeError) as e:
            return self._reply(
                tool=reply.get("tool"),
                **EncryptionError(
                    f"sealed reply could not be opened: {e}",
                    code="decrypt_failed").to_dict())
        opened = dict(reply)
        opened["result"] = payload.get("result")
        return opened


    def _open_stream_item(self, reply: dict) -> dict:
        """Decrypt a sealed_item stream reply in place of its
        plaintext payload fields."""
        if self.encryption_keypair is None:
            raise EncryptionError(
                "sealed stream item received but this machine has "
                "no encryption keypair", code="wrong_recipient")
        try:
            plaintext = open_payload(
                self.encryption_keypair, reply["sealed_item"],
                aad=_sealed_aad(reply))
            payload = json.loads(plaintext.decode("utf-8"))
        except (IdentityError, ValueError, UnicodeDecodeError) as e:
            raise EncryptionError(
                f"sealed stream item could not be opened: {e}",
                code="decrypt_failed") from e
        opened = {k: v for k, v in reply.items()
                  if k != "sealed_item"}
        opened.update(payload)
        return opened

    def _rate_check(self, env: dict):
        scope = self.rate_limiter.check(
            env.get("origin") or env.get("from") or "?",
            env.get("tool") or "?")
        if scope:
            return self._reply(
                tool=env.get("tool"),
                **RateLimitError(
                    f"{scope} rate limit exceeded",
                    hint="Slow down; token bucket refills over "
                         "time.").to_dict())
        return None

    def _reply(self, **fields) -> dict:
        env = {"hum": ENVELOPE_VERSION, "from": self.name,
               "base": self.base, "identity": self.identity._held,
               "ts": time.time(), "nonce": uuid.uuid4().hex, **fields}
        if self.machine_identity is not None:
            env = sign_origin(env, self.machine_identity)
        return sign_envelope(env, self.secret) if self.secret else env

    def receive(self, env: dict):
        """Verify, translate, run under own harness, reply in kind."""
        validate_envelope(
            env, secret=self.secret if (self.secret
                                        or self.require_signature) else None,
            require_signature=self.require_signature)
        self._verify_incoming(env)
        limited = self._rate_check(env)
        if limited is not None:
            return limited
        tool = env["tool"]
        path = env.get("path") or []
        if path.count(self.name) > 1:
            return self._reply(tool=tool, error="routing loop detected",
                               code="loop_detected")
        if env.get("session_sealed"):
            try:
                env = self._open_session_sealed(env)
            except HumError as e:
                return self._reply(tool=tool, **e.to_dict())
        elif env.get("sealed") and self._is_sealed_for_me(env):
            try:
                env = self._open_sealed(env)
            except HumError as e:
                return self._reply(tool=tool, **e.to_dict())
        elif env.get("sealed") and env.get("recipient") == self.name:
            # Addressed to us by name but not to any key we hold:
            # wrong recipient / stale key beyond grace. Fail closed
            # instead of relaying a payload meant for us.
            return self._reply(
                tool=tool, **EncryptionError(
                    "sealed payload recipient fingerprint does not "
                    "match any current or retired key of this "
                    "machine", code="wrong_recipient",
                    hint="Sender sealed to a stale encryption "
                         "record; re-handshake and retry.").to_dict())
        if self.require_encryption and tool in self.hum.tools \
                and not env.get("sealed") \
                and not env.get("session_sealed"):
            return self._reply(
                tool=tool, **EncryptionError(
                    "this machine requires E2E-encrypted envelopes",
                    code="encryption_required",
                    hint="Seal args to this machine's "
                         "encryption_record.").to_dict())
        if tool not in self.hum.tools:
            # Federation relay: forward to a peer that advertises the
            # tool, hop-counted and path-tracked so loops die.
            hops = env.get("hops", 0)
            if hops < env.get("max_hops", self.max_hops):
                for peer_name in self.find_tool(tool):
                    if peer_name in path:
                        continue
                    self._routed += 1
                    return self._forward(peer_name, env)
            return self._reply(tool=tool,
                               **self.hum._unknown_tool(tool).to_dict())
        # Unsigned write dedupe (v1.7 chaos fix): a duplicated
        # unsigned envelope previously re-executed a write tool.
        # Signed envelopes are replay-checked in _verify_incoming,
        # session-sealed by seq, sealed by recipient; unsigned
        # *ungated reads* keep legacy replay behaviour, but an
        # unsigned approval-gated (.san any effect, or write) call
        # carrying nonce+ts is exactly-once within the
        # replay window. (An attacker can mint a fresh nonce --
        # unsigned is not authority; signed/session/capability
        # paths remain the authority-bearing ones.)
        tooldef = self.hum.tools[tool]
        if _approval_required(tooldef) \
                and not env.get("sig") and not env.get("origin_sig") \
                and not env.get("sealed") \
                and not env.get("session_sealed") \
                and env.get("nonce") and env.get("ts") is not None:
            try:
                self.replay.check(env)
            except IdentityError as e:
                return self._reply(
                    tool=tool, **ReplayError(
                        str(e), code=e.code, hint=e.hint).to_dict())
        try:
            result = self.hum.wrap(tool)(**env.get("args", {}))
        except HumError as e:
            return self._reply(tool=tool, **e.to_dict())
        # Result bound: an unbounded result must not become an
        # unbounded reply. The tool already ran -- say so plainly
        # instead of masking it as a failure to retry.
        try:
            check_json(result, max_depth=64, max_nodes=100_000,
                       max_total_chars=MAX_ENVELOPE_BYTES,
                       max_string_chars=MAX_STRING_CHARS,
                       max_key_chars=MAX_KEY_CHARS, max_int_bits=4096)
        except LimitsError:
            return self._reply(
                tool=tool, error="tool executed; result exceeds "
                "reply size bound and was not returned",
                code="result_too_large", executed=True)
        self.field.deposit(env["from"], 0, 0, 0, 1.0)
        return self._seal_reply(env, tool, result)

    def call_peer(self, other: "Machine", tool: str, args: dict,
                  register: str = ".kun",
                  encrypt: Optional[bool] = None) -> dict:
        if other.name not in self.peers:
            self.handshake(other)
        # Default: seal whenever the destination advertises an
        # encryption record. encrypt=False forces plaintext (trusted
        # direct link); encrypt=True fails closed if unavailable.
        if encrypt is None:
            encrypt = other.encryption_keypair is not None
        return self._open_reply(other.receive(self.envelope(
            tool, args, register, recipient=other, encrypt=encrypt)))

    def _forward(self, peer_name: str, env: dict) -> dict:
        """Relay an envelope to a peer, incrementing hops and path.
        Re-signed with our secret when we have one; the receiving
        machine's approval spine still decides writes."""
        # Transitive directory entries are reachable only through
        # their relay; forward there and let it route onwards. The
        # sealed payload (if any) stays addressed to the owner.
        via = (self.peers.get(peer_name) or {}).get("via")
        if via and peer_name not in self._peer_machines \
                and not self._peer_urls.get(peer_name):
            peer_name = via
        fwd = dict(env)
        fwd["from"] = self.name
        fwd["hops"] = env.get("hops", 0) + 1
        fwd["path"] = list(env.get("path") or []) + [self.name] \
            if self.name not in (env.get("path") or []) \
            else list(env.get("path") or [])
        fwd.pop("sig", None)
        # Origin fields/signature are preserved untouched: origin
        # authentication is end-to-end. The relay adds its own hop
        # signature over the routing state it vouches for.
        if self.machine_identity is not None:
            hop = {"by": self.name,
                   "fingerprint": self.machine_identity.fingerprint,
                   "hops": fwd.get("hops"), "path": fwd.get("path")}
            hop["sig"] = self.machine_identity.sign(
                _hop_payload(fwd, self.name))
            fwd["hop_sigs"] = list(fwd.get("hop_sigs") or []) + [hop]
        if self.secret:
            fwd = sign_envelope(fwd, self.secret)
        try:
            validate_envelope(fwd)
        except HumError as e:
            return self._reply(tool=env.get("tool"), **e.to_dict())
        started = time.monotonic()
        try:
            if peer_name in self._peer_machines:
                reply = self._peer_machines[peer_name].receive(fwd)
            elif self._peer_urls.get(peer_name):
                client = RemoteClient(self, self._peer_urls[peer_name])
                try:
                    reply = client._post("/hum", fwd)
                finally:
                    client.close()
            else:
                reply = self._reply(
                    tool=env.get("tool"),
                    error=f"peer {peer_name} unreachable",
                    code="remote_unreachable")
        except HumError as e:
            self.circuit.record_failure(peer_name)
            return self._reply(tool=env.get("tool"), **e.to_dict())
        elapsed = time.monotonic() - started
        prev = self._peer_latency.get(peer_name)
        self._peer_latency[peer_name] = elapsed if prev is None \
            else 0.7 * prev + 0.3 * elapsed
        if isinstance(reply, dict) and reply.get("code") in (
                "remote_unreachable", "internal_error"):
            self.circuit.record_failure(peer_name)
        else:
            self.circuit.record_success(peer_name)
        return reply

    def route_call(self, tool: str, args: Optional[dict] = None,
                   register: str = ".kun",
                   max_hops: Optional[int] = None,
                   encrypt: Optional[bool] = None) -> dict:
        """Call a tool wherever it lives: locally if registered here,
        else via the first peer advertising it (relaying further if
        needed). Approval and signing are respected end to end —
        routing never bypasses the owning machine's spine. Args are
        sealed to the owning machine by default when its encryption
        record is known, so relays carry ciphertext only;
        ``encrypt=True`` fails closed when it is not, ``False``
        forces plaintext."""
        args = args or {}
        if tool in self.hum.tools:
            try:
                return self._reply(tool=tool,
                                   result=self.hum.call(tool, args))
            except HumError as e:
                return self._reply(tool=tool, **e.to_dict())
        candidates = self.find_tool(tool)
        if not candidates:
            # Refresh once: definitions may have drifted in.
            for name in list(self.peers):
                try:
                    self.refresh_peer(name)
                except HumError:
                    pass
            candidates = self.find_tool(tool)
        if not candidates:
            return self._reply(tool=tool,
                               **self.hum._unknown_tool(tool).to_dict())
        # Load-aware order: round-robin rotation, then lower observed
        # latency first; open circuits are skipped (half-open probes
        # allowed through CircuitBreaker.allow).
        self._route_counter += 1
        rotated = (candidates[self._route_counter % len(candidates):]
                   + candidates[:self._route_counter % len(candidates)])
        ordered = sorted(
            rotated,
            key=lambda n: self._peer_latency.get(n, 0.0))
        # Seal to the owning machine (not the relay): owner is the
        # candidate advertising the tool as its own, or the recorded
        # definition owner for reachable tools.
        owner = self._definition_owners.get(tool)
        if owner not in self.peers:
            owner = next((n for n in ordered
                          if tool in (self.peers[n].get("tools")
                                      or [])), ordered[0])
        recipient_record = self._recipient_record(owner)
        if encrypt is None:
            encrypt = recipient_record is not None
        try:
            env = self.envelope(tool, args, register, hops=0,
                                max_hops=max_hops,
                                recipient=recipient_record,
                                encrypt=encrypt)
        except HumError as e:
            return self._reply(tool=tool, **e.to_dict())
        last = None
        for peer_name in ordered:
            if not self.circuit.allow(peer_name):
                last = self._reply(
                    tool=tool, error=f"circuit open for {peer_name}",
                    code="circuit_open",
                    hint="Peer failing repeatedly; retry after "
                         "cooldown or route elsewhere.")
                continue
            self._routed += 1
            reply = self._forward(peer_name, env)
            last = reply
            if not (isinstance(reply, dict) and reply.get("code") in
                    ("remote_unreachable", "internal_error",
                     "circuit_open")):
                return self._open_reply(reply)
        return self._open_reply(last) if last else last

    # -- identity lifecycle (v0.7) ---------------------------------------
    def rotate_identity(self) -> dict:
        """Rotate signing + encryption keys. Returns a signed
        rotation statement peers verify before re-pinning; retired
        encryption keys are kept for decrypt grace. Persisted when
        state_dir is set."""
        if self.machine_identity is None:
            raise ValidationError(
                "machine has no identity to rotate",
                code="bad_identity",
                hint="Construct with identity=True or state_dir.")
        old = self.machine_identity
        new = MachineIdentity.generate(self.name, backend=old.backend)
        statement = make_rotation(old, new)
        self.machine_identity = new
        self.trust.pin(new.public_record(), replace=True)
        if self.encryption_keypair is not None:
            self.encryption_keypair.rotate()
            if self.state_dir:
                self.encryption_keypair.save(self.state_dir)
        if self.state_dir:
            new.save(self.state_dir)
        return statement

    def accept_rotation(self, statement: dict) -> dict:
        """Verify + adopt a peer's signed rotation statement."""
        try:
            return self.trust.accept_rotation(statement)
        except IdentityError as e:
            raise IdentityChangedError(str(e), code=e.code,
                                       hint=e.hint) from e

    def revoke_self(self, reason: str = "") -> dict:
        """Signed self-revocation record; gossip it so peers refuse
        this identity. The machine should then rotate or retire."""
        if self.machine_identity is None:
            raise ValidationError(
                "machine has no identity to revoke",
                code="bad_identity")
        record = make_revocation(self.machine_identity, reason=reason)
        self.trust.add_revocation(record)
        return record

    def accept_revocation(self, record: dict) -> bool:
        """Store a revocation if self-signed or issuer-pinned."""
        return self.trust.add_revocation(record)

    def gossip_definitions(self, other: Optional["Machine"] = None) -> list:
        """Swarm propagation with drift detection: adopt peer tool
        definitions as data into known_definitions, refresh directory
        records, and return newly adopted manifest lines. With no
        argument, gossip with every live peer. Definitions never
        become local callables — adoption is declared, execution
        stays on the owning machine."""
        peers = [other] if other is not None else \
            list(self._peer_machines.values())
        adopted = []
        for peer in peers:
            before = set(self.known_definitions)
            # Revocations ride handshakes; ingest them even when the
            # peer itself is revoked (register_peer then refuses the
            # pin, which must not stop revocation gossip).
            for revocation in peer.trust.revocation_records():
                self.trust.add_revocation(revocation)
            for revocation in self.trust.revocation_records():
                peer.trust.add_revocation(revocation)
            try:
                self.register_peer(peer)
            except RevokedError:
                continue
            try:
                peer.register_peer(self)
            except RevokedError:
                pass
            for name, tool in {**peer.known_definitions,
                               **peer.hum.tools}.items():
                if name not in self.hum.tools:
                    line = render_manifest([tool]).strip()
                    if line not in adopted:
                        adopted.append(line)
        return adopted

    # -- persistence (v0.5) --------------------------------------------------
    def save_state(self, directory: Optional[str] = None) -> str:
        """Persist directory, manifest, identity, metrics to a folder.
        Callables are code and are never serialized; on load the
        manifest returns as known definitions, and the owner
        re-registers live tools."""
        directory = directory or self.state_dir
        if not directory:
            raise ValidationError("save_state needs a directory",
                                  code="bad_state_dir")
        os.makedirs(directory, exist_ok=True)
        state = {"hum_state": "0.7", "machine": self.name,
                 "base": self.base, "max_hops": self.max_hops,
                 "identity": self.identity._held,
                 "identity_observations": self.identity.observations,
                 "manifest": render_manifest(
                     list(self.hum.tools.values())),
                 "manifest_hash": manifest_hash(
                     list(self.hum.tools.values())),
                 "peers": self.directory(),
                 "identity_fingerprint": (
                     self.machine_identity.fingerprint
                     if self.machine_identity else None),
                 "trust_pins": self.trust.to_dict(),
                 "revocations": self.trust.revocation_records(),
                 "encryption_fingerprint": (
                     self.encryption_keypair.fingerprint
                     if self.encryption_keypair else None),
                 "metrics": self.metrics(),
                 "saved_at": time.time()}
        # Atomic (v1.7): a torn state.json after disk-full/crash
        # previously risked silently losing trust pins on load.
        atomic_write_bytes(
            os.path.join(directory, "state.json"),
            json.dumps(state, indent=2, default=str).encode("utf-8"))
        atomic_write_bytes(
            os.path.join(directory, "manifest.hum"),
            state["manifest"].encode("utf-8"))
        return directory

    @classmethod
    def load_state(cls, directory: str, approver=None, secret=None,
                   require_signature: bool = False) -> "Machine":
        """Rebuild a Machine from save_state(): identity, peers, and
        manifest definitions restored (as known definitions, not
        callables); ledger + encyclopedia in the same folder are
        hash-verified on open."""
        try:
            raw = read_capped(os.path.join(directory, "state.json"),
                              MAX_STATE_BYTES)
            state = json.loads(raw)
        except LimitsError as e:
            raise HumError(f"state.json too large: {e}",
                           code="state_corrupt") from e
        except OSError as e:
            raise HumError(f"cannot load state: {e}",
                           code="state_unreadable") from e
        except (json.JSONDecodeError, RecursionError,
                UnicodeDecodeError) as e:
            raise HumError(f"corrupt state.json: {e}",
                           code="state_corrupt") from e
        if not isinstance(state, dict) or \
                state.get("hum_state") not in ("0.5", "0.6", "0.7"):
            raise HumError("unknown state format", code="state_corrupt")
        try:
            check_json(state, max_depth=64, max_nodes=1_000_000,
                       max_total_chars=MAX_STATE_BYTES,
                       max_string_chars=MAX_STATE_BYTES,
                       max_key_chars=MAX_KEY_CHARS, max_int_bits=4096)
        except LimitsError as e:
            raise HumError(f"state out of bounds: {e}",
                           code="state_corrupt") from e
        for list_field, cap in (("peers", MAX_PEERS),
                                ("revocations",
                                 MAX_REVOCATIONS),
                                ("identity_observations",
                                 MAX_IDENTITY_OBSERVATIONS)):
            value = state.get(list_field)
            if value is not None and (not isinstance(value, list)
                                      or len(value) > cap):
                raise HumError(f"state {list_field} out of bounds",
                               code="state_corrupt")
        if state.get("trust_pins") is not None and (
                not isinstance(state["trust_pins"], dict)
                or len(state["trust_pins"]) > MAX_TRUST_PINS):
            raise HumError("state trust_pins out of bounds",
                           code="state_corrupt")
        machine = cls(state["machine"], base=state.get("base", 9),
                      approver=approver, secret=secret,
                      require_signature=require_signature,
                      max_hops=state.get("max_hops", 8),
                      state_dir=directory)
        held = state.get("identity", 0)
        if type(held) is not int or held.bit_length() > 128:
            raise HumError("state identity out of bounds",
                           code="state_corrupt")
        machine.identity._held = held
        # Security state fails closed (v1.7 chaos fix): a corrupt
        # or changed trust pin / revocation previously was silently
        # skipped, resetting TOFU and letting a changed identity
        # re-pin. Refuse to start instead.
        try:
            for revocation in state.get("revocations") or []:
                machine.trust.add_revocation(revocation)
            for record in (state.get("trust_pins") or {}).values():
                try:
                    machine.trust.pin(record)
                except IdentityError as e:
                    if e.code != "identity_revoked":
                        raise
                    # A revoked identity's pin is not corruption:
                    # the revocation above is the security state,
                    # and it keeps refusing that identity. Only
                    # corrupt/changed pins refuse startup.
                    machine.trust.pins.pop(
                        record.get("name")
                        if isinstance(record, dict) else None, None)
        except IdentityError as e:
            raise HumError(
                f"persisted trust state refused: {e}",
                code="state_corrupt", hint=e.hint) from e
        if state.get("identity_fingerprint") and \
                machine.machine_identity is not None and \
                machine.machine_identity.fingerprint != \
                state["identity_fingerprint"]:
            raise HumError("persisted identity fingerprint mismatch",
                           code="identity_changed")
        observations = state.get("identity_observations") or []
        if any(type(o) is not int or o.bit_length() > 128
               for o in observations):
            raise HumError("state observations out of bounds",
                           code="state_corrupt")
        machine.identity.observations = list(observations)
        for d in parse_manifest(state.get("manifest") or ""):
            machine.known_definitions[d.name] = d
        for record in state.get("peers") or []:
            try:
                machine.register_peer(record,
                                      url=record.get("url"))
            except HumError:
                continue  # stale peer records never block startup
        return machine


# --------------------------------------------------------------------------
# Loop 11: Phase 1 transport — Hum envelopes over HTTP
#
# Two real machines, real sockets. A Machine serves POST /hum (envelope
# in, reply out) and GET /hum/handshake. The client is web.fetch's
# sibling: declared, timed, size-capped. Same code on any two
# machines: a network address instead of localhost.
# --------------------------------------------------------------------------

def serve_machine(machine: "Machine", host: str = "127.0.0.1",
                  port: int = 0, stream_timeout: Optional[float] = None,
                  stream_queue_size: int = 64, ssl_context=None):
    """Start HTTP transport for a Machine. Returns (server, port).

    POST /hum        one envelope in, one reply envelope out.
    POST /hum/alg-hello  session-hello algorithm negotiation
                     (Machine.algorithm_hello): offer in, offer +
                     selection + transcript + signed confirmation
                     out; the initiator verifies before trusting.
    POST /hum/pq-exchange  hybrid PQ exchange
                     (Machine.pq_exchange): signed hybrid KEM
                     share in, ciphertext share + combined-secret
                     proof + hybrid signature out (v2.8).
    POST /hum/stream one envelope in, chunked NDJSON reply envelopes
                     out ({"event": "item"|"end"|"error", ...} per line)
                     for .chan channel tools. Items are written as the
                     producer yields them; the bounded queue between
                     producer and socket is the backpressure, and a
                     client disconnect cancels the producer."""
    import json as _json
    import threading as _threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    # Bounded concurrency (v1.7): a connection flood previously
    # spawned unbounded handler threads. Past the cap, refuse
    # explicitly with 503 instead of exhausting the process.
    _slots = _threading.BoundedSemaphore(64)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30  # slow-loris bound on socket reads

        def log_message(self, *a):
            pass

        def _send(self, obj, code=200):
            body = _json.dumps(obj, default=str).encode()
            if len(body) > MAX_CANONICAL_BYTES:
                body = _json.dumps(
                    {"error": "reply exceeds size bound",
                     "code": "result_too_large"}).encode()
                code = 413
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not _slots.acquire(blocking=False):
                return self._send({"error": "server busy",
                                   "code": "too_many_connections"},
                                  503)
            try:
                if self.path == "/hum/handshake":
                    self._send(machine.handshake_manifest())
                else:
                    self._send({"error": "not found"}, 404)
            finally:
                _slots.release()

        def _stream(self, env):
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            loop = asyncio.new_event_loop()
            agen = machine.receive_stream(
                env, timeout=stream_timeout,
                queue_size=stream_queue_size)
            try:
                while True:
                    try:
                        reply = loop.run_until_complete(agen.__anext__())
                    except StopAsyncIteration:
                        break
                    data = (_json.dumps(reply, default=str)
                            + "\n").encode()
                    self.wfile.write(b"%x\r\n%s\r\n"
                                     % (len(data), data))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                # Clean disconnect: cancel the producer, say nothing.
                try:
                    loop.run_until_complete(agen.aclose())
                except Exception:
                    pass
            finally:
                try:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except Exception:
                    pass
                # Drain/cancel any producer task before closing so a
                # disconnect never leaves a pending task behind.
                try:
                    pending = [task for task in
                               asyncio.all_tasks(loop) if not task.done()]
                    for task in pending:
                        task.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(
                            *pending, return_exceptions=True))
                    loop.run_until_complete(asyncio.sleep(0))
                except Exception:
                    pass
                loop.close()

        def do_POST(self):
            if not _slots.acquire(blocking=False):
                return self._send({"error": "server busy",
                                   "code": "too_many_connections"},
                                  503)
            try:
                self._post()
            finally:
                _slots.release()

        def _post(self):
            if self.path not in ("/hum", "/hum/stream",
                                 "/hum/alg-hello",
                                 "/hum/pq-exchange"):
                return self._send({"error": "not found"}, 404)
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) > 1:
                return self._send({"error": "duplicate Content-Length",
                                   "code": "bad_request"}, 400)
            try:
                length = int(lengths[0]) if lengths else 0
            except ValueError:
                return self._send({"error": "bad Content-Length",
                                   "code": "bad_request"}, 400)
            if length < 0 or length > MAX_ENVELOPE_BYTES:
                return self._send({"error": "envelope too large",
                                   "code": "too_large"}, 413)
            try:
                raw = self.rfile.read(length) if length else b"{}"
                if len(raw) != length and length:
                    return self._send(
                        {"error": "truncated body",
                         "code": "bad_request"}, 400)
                env = _json.loads(raw or b"{}")
                if self.path == "/hum/alg-hello":
                    return self._send(machine.algorithm_hello(env))
                if self.path == "/hum/pq-exchange":
                    return self._send(machine.pq_exchange(env))
                if self.path == "/hum/stream":
                    return self._stream(env)
                self._send(machine.receive(env))
            except HumError as e:  # fail closed, tell the truth
                self._send({"hum": ENVELOPE_VERSION, "from": machine.name,
                            **e.to_dict()}, 400)
            except IdentityError as e:
                # Algorithm negotiation failures keep their stable
                # codes (below_policy_floor, pq_unavailable, ...)
                # instead of collapsing to internal_error.
                self._send({"hum": ENVELOPE_VERSION,
                            "from": machine.name,
                            "error": str(e)[:1024],
                            "code": e.code}, 400)
            except (ValueError, RecursionError) as e:
                self._send({"hum": ENVELOPE_VERSION, "from": machine.name,
                            "error": "malformed envelope JSON",
                            "code": "bad_envelope"}, 400)
            except Exception as e:
                self._send({"hum": ENVELOPE_VERSION, "from": machine.name,
                            "error": str(e)[:1024],
                            "code": "internal_error"}, 400)

    server = ThreadingHTTPServer((host, port), Handler)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket,
                                                server_side=True)
    import threading
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def serve_machine_tls(machine: "Machine", certfile: str, keyfile: str,
                      host: str = "127.0.0.1", port: int = 0,
                      stream_timeout: Optional[float] = None,
                      stream_queue_size: int = 64,
                      client_cafile: Optional[str] = None):
    """HTTPS transport. ``client_cafile`` additionally requires and
    verifies client certificates (mutual TLS). For dev, mint a
    self-signed pair with generate_self_signed_cert(); production
    should use a real CA. Returns (server, port)."""
    import ssl as _ssl
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile, keyfile)
    if client_cafile:
        ctx.load_verify_locations(cafile=client_cafile)
        ctx.verify_mode = _ssl.CERT_REQUIRED
    return serve_machine(machine, host=host, port=port,
                         stream_timeout=stream_timeout,
                         stream_queue_size=stream_queue_size,
                         ssl_context=ctx)


def _client_ssl_context(verify=True, cafile=None, certfile=None,
                        keyfile=None):
    import ssl as _ssl
    if verify is False:
        ctx = _ssl._create_unverified_context()
    else:
        ctx = _ssl.create_default_context(cafile=cafile)
    if certfile:
        ctx.load_cert_chain(certfile, keyfile)
    return ctx


class RemoteClient:
    """Keep-alive HTTP client for a peer machine.

    Bottleneck fix: call_remote used to open a fresh TCP connection
    (plus TLS handshake on https) for every envelope — ~1.8 ms of
    pure connection overhead per call on loopback, far more over a
    network. A RemoteClient reuses one http.client connection,
    reconnecting transparently once if the peer closed it."""

    def __init__(self, machine: "Machine", url: str,
                 timeout: float = 15.0, tls_verify=True,
                 tls_cafile: Optional[str] = None,
                 tls_certfile: Optional[str] = None,
                 tls_keyfile: Optional[str] = None):
        import urllib.parse as _up
        if not isinstance(url, str) or len(url) > 8192:
            raise ValidationError("remote url out of bounds",
                                  code="bad_url")
        self.machine = machine
        self.url = url.rstrip("/")
        self.timeout = _check_timeout(timeout)
        parts = _up.urlsplit(url.rstrip("/"))
        self._scheme = parts.scheme or "http"
        self._host = parts.hostname
        self._port = parts.port
        self._prefix = parts.path.rstrip("/")
        self._conn = None
        self._tls_verify = tls_verify
        self._tls_cafile = tls_cafile
        self._tls_certfile = tls_certfile
        self._tls_keyfile = tls_keyfile
        import threading
        self._lock = threading.Lock()

    def _connect(self):
        import http.client
        if self._scheme == "https":
            self._conn = http.client.HTTPSConnection(
                self._host, self._port, timeout=self.timeout,
                context=_client_ssl_context(
                    self._tls_verify, self._tls_cafile,
                    self._tls_certfile, self._tls_keyfile))
        else:
            self._conn = http.client.HTTPConnection(
                self._host, self._port, timeout=self.timeout)
        return self._conn

    def _post(self, path, payload: dict) -> dict:
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json",
                   "User-Agent": f"hum/{__version__}"}
        last = None
        for _ in range(2):  # one transparent reconnect on stale conn
            try:
                conn = self._conn or self._connect()
                conn.request("POST", self._prefix + path, body, headers)
                resp = conn.getresponse()
                # Read cap+1: truncation must be detected, never
                # silently parsed as a complete reply (v1.7).
                data = resp.read(MAX_ENVELOPE_BYTES + 1)
                if len(data) > MAX_ENVELOPE_BYTES:
                    self.close()
                    raise HumError("remote reply exceeds size bound",
                                   code="result_too_large")
                if resp.will_close:
                    self.close()
                try:
                    reply = json.loads(data or b"{}")
                    check_json(reply, max_depth=64, max_nodes=100_000,
                               max_total_chars=MAX_ENVELOPE_BYTES,
                               max_string_chars=MAX_STRING_CHARS,
                               max_key_chars=MAX_KEY_CHARS,
                               max_int_bits=4096)
                except (ValueError, RecursionError,
                        LimitsError) as e:
                    raise HumError(f"remote reply malformed: {e}",
                                   code="bad_reply") from e
                return reply
            except (ConnectionError, OSError) as e:
                last = e
                self.close()
        raise HumError(f"remote call failed: {last}",
                       code="remote_unreachable",
                       hint="Check the peer is serving and the URL is "
                            "right, then retry.")

    def call(self, tool: str, args: dict,
             register: str = ".kun") -> dict:
        with self._lock:
            return self._post("/hum",
                              self.machine.envelope(tool, args, register))

    def call_many(self, calls: list) -> list:
        """Batch over the reused connection; per-call results."""
        if isinstance(calls, (str, bytes, dict)) or calls is None:
            raise ValidationError("calls must be a sequence",
                                  code="bad_calls")
        calls = list(calls)
        if len(calls) > MAX_CALLS_PER_BATCH:
            raise ValidationError("batch call cap exceeded",
                                  code="too_large")
        out = []
        for c in calls:
            if isinstance(c, dict):
                name, args = c.get("tool"), c.get("args") or {}
            elif isinstance(c, (list, tuple)) and c:
                name = c[0]
                args = (c[1] if len(c) > 1 else {}) or {}
            else:
                out.append({"tool": None, "ok": False,
                            "error": "malformed call",
                            "code": "bad_calls"})
                continue
            if not isinstance(name, str) or not isinstance(args, dict):
                out.append({"tool": name, "ok": False,
                            "error": "malformed call",
                            "code": "bad_calls"})
                continue
            try:
                out.append({"tool": name, "ok": True,
                            "reply": self.call(name, args)})
            except HumError as e:
                out.append({"tool": name, "ok": False, **e.to_dict()})
        return out

    def stream(self, tool: str, args: dict,
               register: str = ".chan", queue_size: int = 64):
        """Async iterator over a peer channel tool (see stream_remote)."""
        return stream_remote(self.machine, self.url, tool, args,
                             register=register, timeout=self.timeout,
                             queue_size=queue_size,
                             tls_verify=self._tls_verify,
                             tls_cafile=self._tls_cafile)

    def close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None


_REMOTE_CLIENTS: dict = {}


def call_remote(machine: "Machine", url: str, tool: str, args: dict,
                register: str = ".kun", timeout: float = 15.0,
                tls_verify=True, tls_cafile: Optional[str] = None) -> dict:
    """Call a peer machine over HTTP with a Hum envelope.
    Connections are pooled per (machine, url) and reused (keep-alive);
    use RemoteClient directly for explicit lifecycle control."""
    if not isinstance(url, str) or len(url) > 8192:
        raise ValidationError("remote url out of bounds",
                              code="bad_url")
    key = (id(machine), url.rstrip("/"), tls_verify, tls_cafile)
    client = _REMOTE_CLIENTS.get(key)
    if client is None:
        if len(_REMOTE_CLIENTS) >= MAX_PEERS:
            _REMOTE_CLIENTS.pop(next(iter(_REMOTE_CLIENTS)))
        client = _REMOTE_CLIENTS[key] = RemoteClient(
            machine, url, timeout, tls_verify=tls_verify,
            tls_cafile=tls_cafile)
    return client.call(tool, args, register)


def _error_from_reply(reply: dict) -> HumError:
    cls = {"approval_required": ApprovalRequired,
           "timeout": HumTimeoutError}.get(reply.get("code"), HumError)
    return cls(reply.get("error", "stream error"),
               code=reply.get("code", "tool_error"),
               hint=reply.get("hint"))


async def stream_remote(machine: "Machine", url: str, tool: str,
                        args: dict, register: str = ".chan",
                        timeout: float = 15.0, queue_size: int = 64,
                        tls_verify=True,
                        tls_cafile: Optional[str] = None,
                        encrypt: bool = False, padding=None,
                        recipient_record: Optional[dict] = None):
    """Stream items from a peer machine's .chan channel tool.

    Async iterator: ``async for item in stream_remote(...)``. Speaks
    chunked NDJSON to POST /hum/stream; ``timeout`` is an idle timeout
    between items. Error events raise HumError with the peer's
    structured code/hint. Breaking out closes the connection, which
    cancels the producer on the peer."""
    timeout = _check_timeout(timeout)
    if not isinstance(url, str) or len(url) > 8192:
        raise ValidationError("remote url out of bounds",
                              code="bad_url")
    if type(queue_size) is not int or not 1 <= queue_size <= 4096:
        raise ValidationError("queue_size out of bounds",
                              code="bad_queue")
    parts = urllib.parse.urlsplit(url.rstrip("/"))
    scheme = parts.scheme or "http"
    host, port = parts.hostname, parts.port or (
        443 if scheme == "https" else 80)
    prefix = parts.path.rstrip("/")
    ssl_ctx = None
    if scheme == "https":
        ssl_ctx = _client_ssl_context(tls_verify, tls_cafile)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx), timeout)
    except (OSError, asyncio.TimeoutError) as e:
        raise HumError(f"remote stream failed: {e}",
                       code="remote_unreachable",
                       hint="Check the peer is serving and the URL is "
                            "right, then retry.")
    try:
        record = recipient_record
        if encrypt and record is None:
            hs = await asyncio.to_thread(
                remote_handshake, url, timeout, tls_verify, tls_cafile)
            record = hs.get("encryption_record")
        body = json.dumps(machine.envelope(
            tool, args, register, recipient=record,
            encrypt=encrypt, padding=padding)).encode()
        writer.write(
            f"POST {prefix}/hum/stream HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"User-Agent: hum/{__version__}\r\n"
            "Connection: close\r\n\r\n".encode() + body)
        await writer.drain()

        async def read_line():
            return await asyncio.wait_for(reader.readline(), timeout)

        status = (await read_line()).decode("latin-1").strip()
        if " 200 " not in status and not status.endswith(" 200"):
            raise HumError(f"remote stream refused: {status}",
                           code="remote_unreachable")
        headers = {}
        while True:
            line = await read_line()
            if line in (b"\r\n", b"\n", b""):
                break
            if len(headers) >= 64 or len(line) > 8192:
                raise HumError("remote stream headers out of bounds",
                               code="bad_reply")
            k, _, v = line.decode("latin-1").partition(":")
            headers[k.strip().lower()] = v.strip().lower()
        chunked = "chunked" in headers.get("transfer-encoding", "")
        remaining = int(headers.get("content-length") or 0) \
            if not chunked else None

        async def body_bytes():
            nonlocal remaining
            if chunked:
                while True:
                    size_line = await read_line()
                    if not size_line:
                        return
                    try:
                        size = int(size_line.strip().split(b";")[0], 16)
                    except ValueError as e:
                        raise HumError("bad chunk size",
                                       code="bad_reply") from e
                    if size < 0 or size > MAX_ENVELOPE_BYTES:
                        raise HumError("stream chunk exceeds bound",
                                       code="result_too_large")
                    if size == 0:
                        # consume trailers up to blank line
                        while True:
                            trailer = await read_line()
                            if trailer in (b"\r\n", b"\n", b""):
                                return
                    data = await asyncio.wait_for(
                        reader.readexactly(size), timeout)
                    await asyncio.wait_for(reader.readexactly(2), timeout)
                    yield data
            elif remaining:
                while remaining > 0:
                    data = await asyncio.wait_for(
                        reader.read(min(65536, remaining)), timeout)
                    if not data:
                        return
                    remaining -= len(data)
                    yield data
            else:  # read to EOF (Connection: close)
                while True:
                    data = await asyncio.wait_for(
                        reader.read(65536), timeout)
                    if not data:
                        return
                    yield data

        buffer = b""
        items = 0
        async for chunk in body_bytes():
            buffer += chunk
            if len(buffer) > MAX_ENVELOPE_BYTES:
                raise HumError("stream item exceeds size bound",
                               code="result_too_large")
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line.strip():
                    continue
                items += 1
                if items > MAX_STREAM_ITEMS:
                    raise HumError("stream item cap exceeded",
                                   code="too_large")
                try:
                    reply = json.loads(line)
                except (ValueError, RecursionError) as e:
                    raise HumError("stream item malformed",
                                   code="bad_reply") from e
                if not isinstance(reply, dict):
                    raise HumError("stream item malformed",
                                   code="bad_reply")
                if reply.get("sealed_item"):
                    reply = machine._open_stream_item(reply)
                event = reply.get("event")
                if event == "item":
                    yield reply.get("result")
                elif event == "end":
                    return
                elif event == "error" or "error" in reply:
                    raise _error_from_reply(reply)
                elif "result" in reply:  # non-streaming peer reply
                    yield reply["result"]
                    return
        if buffer.strip():
            try:
                reply = json.loads(buffer)
            except (ValueError, RecursionError) as e:
                raise HumError("stream reply malformed",
                               code="bad_reply") from e
            if not isinstance(reply, dict):
                raise HumError("stream reply malformed",
                               code="bad_reply")
            if "error" in reply:
                raise _error_from_reply(reply)
            if "result" in reply:
                yield reply["result"]
    except asyncio.TimeoutError:
        raise HumTimeoutError(
            f"{tool} stream idle for {timeout}s",
            hint="Retry with a larger timeout or check the peer channel.")
    finally:
        try:
            writer.close()
        except Exception:
            pass


def remote_handshake(url: str, timeout: float = 15.0, tls_verify=True,
                     tls_cafile: Optional[str] = None) -> dict:
    import json as _json
    import urllib.request
    timeout = _check_timeout(timeout)
    if not isinstance(url, str) or len(url) > 8192:
        raise ValidationError("remote url out of bounds",
                              code="bad_url")
    ctx = _client_ssl_context(tls_verify, tls_cafile) \
        if url.lower().startswith("https://") else None
    with urllib.request.urlopen(url.rstrip("/") + "/hum/handshake",
                                timeout=timeout, context=ctx) as resp:
        data = resp.read(MAX_CANONICAL_BYTES + 1)
    if len(data) > MAX_CANONICAL_BYTES:
        raise HumError("handshake exceeds size bound",
                       code="result_too_large")
    try:
        record = _json.loads(data)
        check_json(record, max_depth=64, max_nodes=1_000_000,
                   max_total_chars=MAX_CANONICAL_BYTES,
                   max_string_chars=MAX_CANONICAL_BYTES,
                   max_key_chars=MAX_KEY_CHARS, max_int_bits=4096)
    except (ValueError, RecursionError, LimitsError) as e:
        raise HumError(f"handshake malformed: {e}",
                       code="bad_reply") from e
    if not isinstance(record, dict):
        raise HumError("handshake malformed", code="bad_reply")
    return record


def negotiate_algorithms_remote(url: str, name: str, *,
                                require_pq: bool = False,
                                identity=None,
                                timeout: float = 15.0,
                                tls_verify=True,
                                tls_cafile: Optional[str] = None) -> dict:
    """Session-hello algorithm negotiation with a live machine.

    Sends our offer in a hum-session-hello to POST /hum/alg-hello
    (identity-signed when ``identity`` is given), then verifies
    the reply the way the compiled clients do in-binary: the
    selection is recomputed from both offers under our policy
    floor, the transcript hash must match, and a signed
    confirmation, when present, must verify. A downgraded or
    tampered selection raises ``AlgorithmError``
    (``downgrade_stripped`` / ``transcript_mismatch`` /
    ``below_policy_floor``) -- never a silent weaker session.
    Returns the verified reply dict."""
    import json as _json
    import urllib.error
    import urllib.request
    import hum_algorithms as alg
    timeout = _check_timeout(timeout)
    if not isinstance(url, str) or len(url) > 8192:
        raise ValidationError("remote url out of bounds",
                              code="bad_url")
    offer = alg.local_offer(name)
    hello = {"type": "hum-session-hello", "v": 1, "from": name,
             "algorithms": offer, "require_pq": bool(require_pq)}
    if identity is not None:
        hello["identity_record"] = identity.public_record()
        hello["identity_sig"] = identity.sign(_canonical(hello))
    body = _canonical(hello)
    ctx = _client_ssl_context(tls_verify, tls_cafile) \
        if url.lower().startswith("https://") else None
    request = urllib.request.Request(
        url.rstrip("/") + "/hum/alg-hello", data=body,
        headers={"Content-Type": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout,
                                    context=ctx) as resp:
            data = resp.read(MAX_CANONICAL_BYTES + 1)
    except urllib.error.HTTPError as exc:
        data = exc.read(MAX_CANONICAL_BYTES + 1)
    if len(data) > MAX_CANONICAL_BYTES:
        raise HumError("algorithm reply exceeds size bound",
                       code="result_too_large")
    try:
        reply = _json.loads(data)
    except (ValueError, RecursionError) as e:
        raise HumError(f"algorithm reply malformed: {e}",
                       code="bad_reply") from e
    if not isinstance(reply, dict):
        raise HumError("algorithm reply malformed", code="bad_reply")
    if "error" in reply:
        raise _error_from_reply(reply)
    policy = alg.PQ_POLICY if require_pq else alg.DEFAULT_POLICY
    expected = alg.negotiate(offer, reply.get("algorithms"), policy)
    if reply.get("selected") != expected.selected \
            or reply.get("transcript_hash") \
            != expected.transcript_hash:
        weaker = any(
            alg.lookup((reply.get("selected") or {}).get(purpose))
            is None
            or alg.lookup(reply["selected"][purpose]).strength
            < alg.REGISTRY[expected.selected[purpose]].strength
            for purpose in expected.selected)
        raise alg.AlgorithmError(
            "peer selection does not match the offers",
            code="downgrade_stripped" if weaker
            else "transcript_mismatch")
    confirmation = reply.get("confirmation")
    if confirmation is not None:
        alg.verify_confirmation(confirmation, expected=expected)
    return reply


# --------------------------------------------------------------------------
# Loop 12: the White Encyclopedia — auditable forever
#
# Append-only, hash-chained entries signed by author (human or COMrad),
# timestamped, corrections as new entries never edits. Scales
# horizontally (more entries/nodes) and vertically (deeper provenance:
# every entry points at the hash of the one before). Knowledge layers:
# facts, experience, collective wisdom. Anyone can audit the chain;
# tampering breaks every hash after it. This is the Logos governance
# substrate Hum writes its history into.
# --------------------------------------------------------------------------

class WhiteEncyclopedia:
    """Append-only hash-chained knowledge ledger. With ``path`` it
    persists as JSONL and verifies the whole chain on load —
    tampering with any entry breaks every hash after it and load
    fails closed with code ``encyclopedia_tampered``."""

    def __init__(self, path: Optional[str] = None):
        self.path = path
        self.entries: list = []
        if path and os.path.exists(path):
            self.entries = self._load(path)

    @classmethod
    def _load(cls, path: str) -> list:
        entries, prev = [], "genesis"
        try:
            lines = read_capped(
                path, MAX_ENCYCLOPEDIA_ENTRIES
                * (MAX_ENCYCLOPEDIA_FIELD_CHARS + 4096)).splitlines()
        except LimitsError as e:
            raise HumError(f"encyclopedia too large: {e}",
                           code="encyclopedia_tampered") from e
        except OSError as e:
            raise HumError(f"cannot read encyclopedia: {e}",
                           code="encyclopedia_unreadable") from e
        if len(lines) > MAX_ENCYCLOPEDIA_ENTRIES:
            raise HumError("encyclopedia entry cap exceeded",
                           code="encyclopedia_tampered")
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            if len(line) > MAX_ENCYCLOPEDIA_FIELD_CHARS + 4096:
                raise HumError(
                    f"encyclopedia line {i + 1} too large",
                    code="encyclopedia_tampered")
            try:
                e = json.loads(line)
            except (json.JSONDecodeError, RecursionError) as err:
                raise HumError(f"encyclopedia line {i + 1} corrupt",
                               code="encyclopedia_tampered") from err
            fields = ("index", "author", "layer", "title", "body",
                      "timestamp", "prev", "hash")
            if not isinstance(e, dict) or any(
                    not isinstance(e.get(k), (str, int)) for k in fields) \
                    or e.get("index") != len(entries) \
                    or e.get("prev") != prev:
                raise HumError(
                    f"encyclopedia chain broken at line {i + 1}",
                    code="encyclopedia_tampered")
            expect = cls._hash(e["prev"] + e["author"] + e["layer"]
                               + e["title"] + e["body"] + e["timestamp"])
            if expect != e["hash"]:
                raise HumError(
                    f"encyclopedia entry {i} hash mismatch (tampered)",
                    code="encyclopedia_tampered")
            prev = e["hash"]
            entries.append(e)
        return entries

    @classmethod
    def load(cls, path: str) -> "WhiteEncyclopedia":
        return cls(path=path)

    def save(self, path: Optional[str] = None) -> str:
        path = path or self.path
        if not path:
            raise ValidationError("encyclopedia save needs a path",
                                  code="bad_path")
        if len(self.entries) > MAX_ENCYCLOPEDIA_ENTRIES:
            raise ValidationError("encyclopedia entry cap exceeded",
                                  code="too_large")
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        atomic_write_bytes(path, "".join(
            json.dumps(e, default=str) + "\n"
            for e in self.entries).encode("utf-8"))
        self.path = path
        return path

    @staticmethod
    def _hash(text: str) -> str:
        import hashlib
        return hashlib.sha256(text.encode()).hexdigest()

    def append(self, author: str, layer: str, title: str, body: str,
               timestamp: str = "") -> dict:
        if layer not in ("fact", "experience", "wisdom", "correction"):
            raise HumError(f"unknown knowledge layer: {layer}")
        for v in (author, title, body, timestamp):
            if not isinstance(v, str) \
                    or len(v) > MAX_ENCYCLOPEDIA_FIELD_CHARS:
                raise ValidationError(
                    "encyclopedia fields must be bounded text",
                    code="bad_entry")
        if len(self.entries) >= MAX_ENCYCLOPEDIA_ENTRIES:
            raise ValidationError("encyclopedia entry cap exceeded",
                                  code="too_large")
        prev = self.entries[-1]["hash"] if self.entries else "genesis"
        entry = {"index": len(self.entries), "author": author,
                 "layer": layer, "title": title, "body": body,
                 "timestamp": timestamp, "prev": prev}
        entry["hash"] = self._hash(
            prev + author + layer + title + body + timestamp)
        if self.path:
            # Write first (v1.7): a failed append must not leave
            # memory claiming an entry the disk never recorded.
            parent = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(parent, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")
                f.flush()
                os.fsync(f.fileno())
        self.entries.append(entry)
        return entry

    def audit(self) -> bool:
        prev = "genesis"
        for e in self.entries:
            if e["prev"] != prev:
                return False
            expect = self._hash(e["prev"] + e["author"] + e["layer"]
                                + e["title"] + e["body"] + e["timestamp"])
            if expect != e["hash"]:
                return False
            prev = e["hash"]
        return True


# --------------------------------------------------------------------------
# v0.2: inspection + command-line interface
# --------------------------------------------------------------------------

def inspect_python(source: str) -> list:
    """Emerge ToolDefs from Python source by AST only — the inspected
    code is never imported or executed."""
    if not isinstance(source, str) \
            or len(source) > MAX_SOURCE_CHARS:
        raise ValidationError("source out of bounds",
                              code="too_large")
    try:
        tree = ast.parse(source)
    except (SyntaxError, RecursionError, ValueError) as e:
        raise ValidationError(f"unparseable Python: {e}",
                              code="parse_error") from e
    rhythm = analyze_rhythm(source)
    tools = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if len(tools) >= MAX_TOOLS:
            raise ValidationError("tool cap exceeded",
                                  code="too_large")
        params = []
        args = node.args
        positional = list(args.posonlyargs) + list(args.args)
        defaults = [None] * (len(positional) - len(args.defaults)) \
            + list(args.defaults)
        for arg, default in zip(positional, defaults):
            ann = ast.unparse(arg.annotation) if arg.annotation else "any"
            params.append(Param(
                name=arg.arg,
                type={"str": "string", "int": "integer", "float": "number",
                      "bool": "boolean", "list": "array",
                      "dict": "object"}.get(ann, ann),
                required=default is None,
                default=None if default is None else
                (default.value if isinstance(default, ast.Constant)
                 else ast.unparse(default))))
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            ann = ast.unparse(arg.annotation) if arg.annotation else "any"
            params.append(Param(name=arg.arg, type=ann,
                                required=default is None))
        doc = (ast.get_docstring(node) or "").split("\n")[0]
        effect = infer_effect(node.name, doc)
        tool = ToolDef(name=node.name, language="python", effect=effect,
                       params=params, doc=doc, rhythm=rhythm,
                       register=infer_register(effect, rhythm))
        tool.layers = suggest_layers(tool)
        tools.append(tool)
    return tools


def _read_input(path):
    import sys
    if path in (None, "-"):
        data = sys.stdin.read(MAX_SOURCE_CHARS + 1)
        if len(data) > MAX_SOURCE_CHARS:
            raise ValidationError("input exceeds size bound",
                                  code="too_large")
        return data
    try:
        return read_capped(path, MAX_SOURCE_CHARS)
    except LimitsError as e:
        raise ValidationError(str(e), code=e.code) from e


def main(argv=None) -> int:
    """hum CLI: manifest / inspect / serve / mcp / handshake / call / stream / version."""
    import argparse
    import sys
    parser = argparse.ArgumentParser(
        prog="hum", description=".hum — synthetic-first machine language "
        "(pronounced hume). Manifests are data, never code.")
    parser.add_argument("--version", action="version",
                        version=f"hum {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_man = sub.add_parser("manifest", help="parse a .hum manifest, "
                           "verify round-trip, print it back")
    p_man.add_argument("file", nargs="?", default="-",
                       help="manifest file (default: stdin)")
    p_man.add_argument("--json", action="store_true",
                       help="print tool definitions as JSON")
    p_man.add_argument("--check", action="store_true",
                       help="only verify parse/render round-trip")

    p_ins = sub.add_parser("inspect", help="emerge tool definitions "
                           "from a Python file (AST only, never runs it)")
    p_ins.add_argument("file")
    p_ins.add_argument("--json", action="store_true")

    p_srv = sub.add_parser("serve", help="serve a machine over HTTP")
    p_srv.add_argument("--name", default="machine")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8909)
    p_srv.add_argument("--base", type=int, default=9)
    p_srv.add_argument("--secret-env", default=None,
                       help="env var holding the HMAC secret; envelopes "
                       "must then be signed")
    p_srv.add_argument("--state-dir", default=None,
                       help="machine state directory (identity, "
                       "ledger, trust pins persist there)")

    p_mcp = sub.add_parser(
        "mcp", help="serve a machine as an MCP server (stdio "
                    "JSON-RPC; tools/list + tools/call through "
                    "the approval spine)")
    p_mcp.add_argument("--name", default="machine")
    p_mcp.add_argument("--base", type=int, default=9)
    p_mcp.add_argument(
        "--approve-writes", action="store_true",
        help="owner approval for .san/write tools: approve every "
             "write call (default: no approver, writes fail "
             "closed). The approver is the owner running this "
             "command; the MCP client cannot grant it.")
    p_hs = sub.add_parser("handshake", help="handshake a remote machine")
    p_hs.add_argument("url")
    p_hs.add_argument("--timeout", type=float, default=15.0)

    p_call = sub.add_parser("call", help="call a tool on a remote machine")
    p_call.add_argument("url")
    p_call.add_argument("tool")
    p_call.add_argument("--args", default="{}",
                        help="JSON object of arguments")
    p_call.add_argument("--name", default="cli")
    p_call.add_argument("--register", default=".kun", choices=REGISTERS)
    p_call.add_argument("--secret-env", default=None)
    p_call.add_argument("--timeout", type=float, default=15.0)

    p_stream = sub.add_parser("stream", help="stream a .chan channel "
                              "tool on a remote machine (NDJSON out)")
    p_stream.add_argument("url")
    p_stream.add_argument("tool")
    p_stream.add_argument("--args", default="{}")
    p_stream.add_argument("--name", default="cli")
    p_stream.add_argument("--register", default=".chan", choices=REGISTERS)
    p_stream.add_argument("--secret-env", default=None)
    p_stream.add_argument("--timeout", type=float, default=15.0)

    p_doc = sub.add_parser("doctor", help="check version, manifest, "
                           "grammar, and a server handshake")
    p_doc.add_argument("--manifest", default=None)
    p_doc.add_argument("--grammar", default=None)
    p_doc.add_argument("--url", default=None,
                       help="peer base URL to handshake")
    p_doc.add_argument("--timeout", type=float, default=5.0)
    p_doc.add_argument("--json", action="store_true")

    p_id = sub.add_parser(
        "identity", help="show/rotate/revoke a machine identity "
        "in a state directory")
    p_id.add_argument("action", choices=("show", "rotate", "revoke"))
    p_id.add_argument("--state-dir", required=True,
                      help="machine state directory")
    p_id.add_argument("--name", default=None,
                      help="machine name (default: from state.json "
                      "or 'machine')")
    p_id.add_argument("--reason", default="",
                      help="revocation reason")
    p_id.add_argument("--json", action="store_true")

    p_conf = sub.add_parser("conformance", help="run conformance "
                            "vectors and report pass/fail")
    p_conf.add_argument("--vectors", default=None,
                        help="vectors file (default: bundled)")
    p_conf.add_argument("--json", action="store_true")
    p_comp = sub.add_parser("compile", help="compile a manifest to a "
                            "native Rust/Go client binary")
    p_comp.add_argument("manifest")
    p_comp.add_argument("--lang", choices=("go", "rust"), required=True)
    p_comp.add_argument("-o", "--output", required=True)
    p_comp.add_argument("--client", default="HumClient")
    p_comp.add_argument("--target", default=None,
                        help="cross-compile target: Go "
                             "linux/amd64|linux/arm64|darwin/arm64|"
                             "windows/amd64, or a Rust target triple")
    p_h2 = sub.add_parser(
        "harness2", help="import a Harness²-style harness into .hum; "
        "run its improvement loop inside the approval spine")
    p_h2.add_argument("harness2_args", nargs=argparse.REMAINDER,
                      help="import|improve DIR [--task T] [--approve] "
                           "[--json] (see hum_harness2)")
    p_bak = sub.add_parser(
        "backup", help="signed, hash-chained backup of machine "
        "state (private identity files excluded by design)")
    p_bak.add_argument("--state-dir", required=True)
    p_bak.add_argument("--out", required=True,
                       help="archive file to write")
    p_bak.add_argument("--tick", type=int, default=0,
                       help="logical creation tick")
    p_res = sub.add_parser(
        "restore", help="restore a verified backup into a state "
        "directory (a write: requires --yes)")
    p_res.add_argument("--backup", required=True)
    p_res.add_argument("--state-dir", required=True)
    p_res.add_argument("--yes", action="store_true",
                       help="owner approval for this restore")
    p_res.add_argument("--force", action="store_true",
                       help="overwrite a non-empty state directory")
    p_res.add_argument("--allow-unsigned", action="store_true",
                       help="accept an unsigned archive")
    p_dep = sub.add_parser(
        "deploy", help="render a deployment artifact template "
        "(dockerfile|systemd|launchd); renders only, deploys "
        "nothing")
    p_dep.add_argument("kind",
                       choices=("dockerfile", "systemd", "launchd"))
    p_dep.add_argument("--name", default="machine")
    p_dep.add_argument("--port", type=int, default=8909)
    sub.add_parser("drills", help="run the chaos drill suite and "
                   "print measured outcomes as JSON")
    sub.add_parser("version", help="print version")
    args = parser.parse_args(argv)

    try:
        if args.command == "doctor":
            checks = []
            def check(name, ok, detail=""):
                checks.append({"check": name, "ok": bool(ok),
                               "detail": detail})
            check("version", True,
                  f"hum {__version__} envelope {ENVELOPE_VERSION}")
            # manifest: given file, else a built-in sample round-trip
            try:
                if args.manifest:
                    tools = parse_manifest(_read_input(args.manifest))
                    detail = f"{len(tools)} tools in {args.manifest}"
                else:
                    tools = parse_manifest(
                        ".kun fetch_signal(channel: string) -> array "
                        "{ fetch signal }\n")
                    detail = "built-in sample manifest"
                again = parse_manifest(render_manifest(tools))
                check("manifest",
                      [x.name for x in again] == [x.name for x in tools],
                      detail + ", round-trip ok")
            except (HumError, OSError) as e:
                check("manifest", False, str(e))
            # grammar: given file, else bundled grammar if present
            grammar_path = args.grammar
            if grammar_path is None:
                for cand in ("grammar/hum.gbnf",
                             os.path.join(os.path.dirname(
                                 os.path.abspath(__file__)),
                                 "grammar", "hum.gbnf")):
                    if os.path.exists(cand):
                        grammar_path = cand
                        break
            try:
                if grammar_path:
                    from hum_grammar import validate_gbnf
                    errors = validate_gbnf(_read_input(grammar_path))
                    check("grammar", not errors,
                          f"{grammar_path}: "
                          + ("valid" if not errors
                             else "; ".join(map(str, errors[:3]))))
                else:
                    check("grammar", True,
                          "no grammar file found (skipped)")
            except Exception as e:
                check("grammar", False, str(e))
            if args.url:
                try:
                    hs = remote_handshake(args.url, args.timeout)
                    check("handshake", bool(hs.get("machine")),
                          f"{hs.get('machine')} tools="
                          f"{hs.get('tools')} version="
                          f"{hs.get('version')}")
                except Exception as e:
                    check("handshake", False, str(e))
            else:
                check("handshake", True, "no --url given (skipped)")
            ok = all(c["ok"] for c in checks)
            if args.json:
                print(json.dumps({"ok": ok, "checks": checks}, indent=2))
            else:
                for c in checks:
                    print(f"{'ok  ' if c['ok'] else 'FAIL'} "
                          f"{c['check']}: {c['detail']}")
            return 0 if ok else 1
        if args.command == "identity":
            name = args.name
            if name is None:
                try:
                    name = json.loads(read_capped(
                        os.path.join(args.state_dir, "state.json"),
                        MAX_STATE_BYTES)).get("machine")
                    if not isinstance(name, str) \
                            or len(name) > MAX_NAME_CHARS:
                        name = None
                except (OSError, ValueError, AttributeError,
                        LimitsError):
                    name = None
            machine = Machine(name or "machine",
                              state_dir=args.state_dir)
            if args.action == "show":
                out = {
                    "machine": machine.name,
                    "identity": (machine.machine_identity
                                 .public_record()
                                 if machine.machine_identity else None),
                    "encryption": (
                        machine.encryption_keypair.public_record()
                        if machine.encryption_keypair else None),
                    "revocations": machine.trust.revocation_records(),
                }
            elif args.action == "rotate":
                out = {"rotation": machine.rotate_identity(),
                       "identity": machine.machine_identity
                       .public_record(),
                       "encryption": (
                           machine.encryption_keypair.public_record()
                           if machine.encryption_keypair else None)}
                machine.save_state()
            else:  # revoke
                out = {"revocation": machine.revoke_self(
                    reason=args.reason)}
                machine.save_state()
            print(json.dumps(out, indent=2))
            return 0
        if args.command == "conformance":
            from hum_conformance import main as _conf_main
            conf_argv = []
            if args.vectors:
                conf_argv += ["--vectors", args.vectors]
            if args.json:
                conf_argv.append("--json")
            return _conf_main(conf_argv)
        if args.command == "harness2":
            from hum_harness2 import main as _h2_main
            return _h2_main(args.harness2_args)
        if args.command == "compile":
            from hum_compile import compile_manifest
            out = compile_manifest(_read_input(args.manifest), args.lang,
                                   args.output, client=args.client,
                                   target=args.target)
            print(out)
            return 0
        if args.command == "backup":
            from hum_deploy import create_backup, write_backup
            # Sign with the persisted identity without starting a
            # machine (starting one would append to the ledger
            # being backed up).
            identity = None
            if os.path.exists(os.path.join(args.state_dir,
                                           "identity.json")):
                from hum_identity import MachineIdentity
                identity = MachineIdentity.load(args.state_dir)
            archive = create_backup(args.state_dir,
                                    identity=identity,
                                    created_tick=args.tick)
            write_backup(archive, args.out)
            print(json.dumps(
                {"backup": args.out, "machine": archive["machine"],
                 "entries": [e["name"] for e in archive["entries"]],
                 "excluded": archive["excluded"],
                 "head": archive["head"],
                 "signed": archive["sig"] is not None}, indent=2))
            return 0
        if args.command == "restore":
            from hum_deploy import read_backup, restore_backup
            archive = read_backup(args.backup)
            report = restore_backup(
                archive, args.state_dir,
                approver=(lambda r: True) if args.yes else None,
                force=args.force,
                allow_unsigned=args.allow_unsigned)
            print(json.dumps(report, indent=2, default=str))
            return 0
        if args.command == "deploy":
            from hum_deploy import render_deploy_artifact
            print(render_deploy_artifact(args.kind, name=args.name,
                                         port=args.port), end="")
            return 0
        if args.command == "drills":
            from hum_deploy import run_chaos_drills
            report = run_chaos_drills()
            print(json.dumps(report, indent=2))
            return 0 if report["passed"] else 1
        if args.command in (None, "version"):
            print(f"hum {__version__} (envelope {ENVELOPE_VERSION})")
            return 0
        if args.command == "manifest":
            tools = parse_manifest(_read_input(args.file))
            rendered = render_manifest(tools)
            again = parse_manifest(rendered)
            if [t.name for t in again] != [t.name for t in tools]:
                raise HumError("manifest round-trip failed",
                               code="round_trip_failed")
            if args.check:
                print(f"ok: {len(tools)} tools, round-trip verified")
            elif args.json:
                print(json.dumps([t.to_dict() for t in tools], indent=2))
            else:
                print(rendered, end="")
            return 0
        if args.command == "inspect":
            tools = inspect_python(_read_input(args.file))
            if args.json:
                print(json.dumps([t.to_dict() for t in tools], indent=2))
            else:
                print(render_manifest(tools), end="")
            return 0
        if args.command == "serve":
            secret = os.environ.get(args.secret_env) \
                if args.secret_env else None
            if args.secret_env and not secret:
                raise ValidationError(
                    f"env var {args.secret_env} is not set",
                    code="missing_secret")
            machine = Machine(args.name, base=args.base, secret=secret,
                              require_signature=bool(secret),
                              state_dir=args.state_dir)
            machine.register_tool(web_fetch)
            server, port = serve_machine(machine, host=args.host,
                                         port=args.port)
            print(f"hum machine {args.name} listening on "
                  f"{args.host}:{port}", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            return 0
        if args.command == "mcp":
            # Import the library module explicitly: under
            # `python -m hum` this file is __main__, and the MCP
            # server must share class identity with hum_mcp's
            # `import hum`.
            import hum as _hum_module
            from hum_mcp import serve_mcp_stdio
            machine = _hum_module.Machine(
                args.name, base=args.base,
                approver=(lambda tool, bound: True)
                if args.approve_writes else None)
            machine.register_tool(_hum_module.web_fetch)
            return serve_mcp_stdio(machine)
        if args.command == "handshake":
            print(json.dumps(remote_handshake(args.url, args.timeout),
                             indent=2))
            return 0
        if args.command == "call":
            if len(args.args) > MAX_ENVELOPE_BYTES:
                raise ValidationError("--args exceeds size bound",
                                      code="too_large")
            try:
                call_args = json.loads(args.args)
                check_json(call_args, max_depth=MAX_ENVELOPE_DEPTH,
                           max_nodes=MAX_ENVELOPE_NODES,
                           max_total_chars=MAX_ENVELOPE_BYTES,
                           max_string_chars=MAX_STRING_CHARS,
                           max_key_chars=MAX_KEY_CHARS,
                           max_int_bits=4096)
            except (json.JSONDecodeError, RecursionError,
                    LimitsError) as e:
                raise ValidationError(f"--args is not valid JSON: {e}",
                                      code="bad_args") from e
            if not isinstance(call_args, dict):
                raise ValidationError("--args must be a JSON object",
                                      code="bad_args")
            secret = os.environ.get(args.secret_env) \
                if args.secret_env else None
            machine = Machine(args.name, secret=secret)
            reply = call_remote(machine, args.url, args.tool, call_args,
                                register=args.register,
                                timeout=args.timeout)
            print(json.dumps(reply, indent=2, default=str))
            return 1 if "error" in reply else 0
        if args.command == "stream":
            if len(args.args) > MAX_ENVELOPE_BYTES:
                raise ValidationError("--args exceeds size bound",
                                      code="too_large")
            try:
                call_args = json.loads(args.args)
                check_json(call_args, max_depth=MAX_ENVELOPE_DEPTH,
                           max_nodes=MAX_ENVELOPE_NODES,
                           max_total_chars=MAX_ENVELOPE_BYTES,
                           max_string_chars=MAX_STRING_CHARS,
                           max_key_chars=MAX_KEY_CHARS,
                           max_int_bits=4096)
            except (json.JSONDecodeError, RecursionError,
                    LimitsError) as e:
                raise ValidationError(f"--args is not valid JSON: {e}",
                                      code="bad_args") from e
            if not isinstance(call_args, dict):
                raise ValidationError("--args must be a JSON object",
                                      code="bad_args")
            secret = os.environ.get(args.secret_env) \
                if args.secret_env else None
            machine = Machine(args.name, secret=secret)

            async def _run():
                async for item in stream_remote(
                        machine, args.url, args.tool, call_args,
                        register=args.register, timeout=args.timeout):
                    print(json.dumps(item, default=str), flush=True)
            asyncio.run(_run())
            return 0
    except HumError as e:
        print(json.dumps(e.to_dict()), file=sys.stderr)
        return 1
    except OSError as e:
        print(json.dumps({"error": str(e), "code": "io_error"}),
              file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
