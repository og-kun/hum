"""Attenuable capability tokens + policy decision point for .hum (v1.4).

A capability token is a signed, canonical-JSON statement that a named
subject may invoke tools in a named scope, with named effects, on one
named audience machine, under a closed vocabulary of caveats, until a
logical-clock deadline. A subject may *delegate* a child token to
another subject, but delegation can only ever narrow authority:
scope, effects, registers, caveats, expiry, use budget, and remaining
delegation depth are all checked to be subsets / tightenings of the
parent, both when the child is minted (``delegate`` refuses widening)
and again when a chain is verified (a rogue delegator who signs a
widened child anyway is caught by the policy decision point).

Design rules, in line with the constitutional spine:

- Manifests are data; tokens are data. Nothing here executes token
  content. Scope patterns are exact names or one trailing namespace
  wildcard (``sensors.*``) -- never a regex, never evaluated.
- Owner-approved writes remain mandatory. A capability is an
  *additional* gate in front of a registered tool; it never replaces
  the harness approver. See ``CapabilityGate`` and SPEC-v1.4.
- Fail closed, deny by default. Unknown versions, fields, caveats,
  effects, or registers deny. Malformed input to ``authorize`` always
  produces a deny decision, never an exception and never an allow.
- No wall-clock authority. Expiry is a logical-clock deadline the
  caller supplies (``logical_now``); ``wall_hint`` may ride along for
  humans and is never read for a decision.
- No hand-rolled crypto. Signatures reuse
  ``hum_identity.MachineIdentity`` (Ed25519 via OpenSSL when
  available, HMAC-SHA256 pairwise otherwise -- the HMAC backend is
  weaker: verifying needs the issuer's secret, shared out of band,
  exactly as with origin signatures). Hashes are SHA-256 (hashlib)
  over the same strict canonical JSON the envelope layer signs.
- Audited. Every decision carries an audit record in the shape the
  harness ledger already uses (``{t, kind, name, detail}``), with the
  request identified by hash, never by raw argument values.

Honest limits (full list in SPEC-v1.4-capability.md): use-count and
proof-nonce replay protection are only as strong as the
``UseTracker`` the decision point shares -- a tracker that is not
shared across processes, or not persisted across restarts, cannot
remember uses or nonces it never saw. Revocation is only as current
as the revocation list handed to the decision point; distribution /
gossip of capability revocations is not provided. HMAC-backend
identities make tokens pairwise-verifiable only.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

try:
    from hum_identity import MachineIdentity, fingerprint_of
    from hum_limits import (
        MAX_CAPABILITY_REVOCATIONS, MAX_TRACKER_ID_CHARS,
        MAX_TRACKER_NONCE_PARTS, MAX_TRACKER_NONCE_PART_CHARS,
        LimitsError, check_json)
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum_identity import MachineIdentity, fingerprint_of
    from .hum_limits import (
        MAX_CAPABILITY_REVOCATIONS, MAX_TRACKER_ID_CHARS,
        MAX_TRACKER_NONCE_PARTS, MAX_TRACKER_NONCE_PART_CHARS,
        LimitsError, check_json)

CAPABILITY_VERSION = "1"

# Mirrored from hum.py (EFFECTS is ToolDef.effect's vocabulary,
# REGISTERS is hum.REGISTERS). Mirrored, not imported, so this module
# stays standalone like hum_rosetta and hum.py's gate hook can stay
# duck-typed with no import cycle. A test pins the mirror.
EFFECTS = ("read", "write", "channel")
REGISTERS = (".san", ".kun", ".chan", ".hum")
IDENTITY_BACKENDS = ("ed25519-openssl", "hmac")

# Resource caps: hostile input must not allocate unboundedly.
MAX_CHAIN = 17               # root + at most MAX_DEPTH delegations
MAX_DEPTH = 16
MAX_SCOPE_PATTERNS = 64
MAX_CAVEATS = 64
MAX_ENUM_VALUES = 64
MAX_NAME_LEN = 128
MAX_TOOL_LEN = 128
MAX_TOKEN_BYTES = 65_536
MAX_ARGS_BYTES = 65_536
MAX_ARGS_DEPTH = 32
MAX_ARGS_NODES = 4096
MAX_LOGICAL = 10 ** 15
MAX_USES = 10 ** 12
MAX_TRACKER_ENTRIES = 100_000
MAX_CANONICAL_NODES = 100_000
MAX_CANONICAL_CHARS = 1_000_000
MAX_TRUSTED_ROOTS = 4096

_TOKEN_FIELDS = frozenset({
    "hum_capability", "token_id", "issuer", "subject", "audience",
    "scope", "effects", "registers", "caveats", "parent",
    "wall_hint", "sig",
})
_IDENTITY_FIELDS = frozenset({"name", "backend", "fingerprint",
                              "public_key"})
_AUDIENCE_FIELDS = frozenset({"name", "fingerprint"})
_PARENT_FIELDS = frozenset({"token_id", "hash"})

# Closed caveat vocabulary. Anything else fails closed
# (unknown_caveat). Singleton kinds appear at most once per token;
# arg kinds at most once per (kind, arg). See SPEC-v1.4 section 4.
_SINGLETON_CAVEATS = ("expires_logical", "not_before_logical",
                      "max_uses", "max_depth", "request_hash")
_ARG_CAVEATS = ("arg_min", "arg_max", "arg_prefix", "arg_enum",
                "arg_max_len")
CAVEAT_KINDS = _SINGLETON_CAVEATS + _ARG_CAVEATS

_TOKEN_ID_RE = re.compile(r"^[0-9a-f]{32,64}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
# Tool names and scope segments are ASCII only, by design: no Unicode
# normalisation is ever applied, so homoglyph / fullwidth / zero-width
# lookalikes are simply invalid names, never aliases of a real tool.
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ARG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_SIGN_DOMAIN = b"hum-capability-v1\0"
_TOKEN_HASH_DOMAIN = b"hum-capability-token-v1\0"
_REQUEST_DOMAIN = b"hum-capability-request-v1\0"
_POP_DOMAIN = b"hum-capability-pop-v1\0"
_REVOKE_DOMAIN = b"hum-capability-revocation-v1\0"


class CapabilityError(Exception):
    """Structured capability failure: stable machine-readable ``code``
    (the same codes ``authorize`` returns in deny decisions)."""
    code = "capability_error"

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


def _bad(message, code="malformed_token", hint=None):
    raise CapabilityError(message, code=code, hint=hint)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_number(v):
    return (_is_int(v) or isinstance(v, float)) \
        and not isinstance(v, bool) \
        and (not isinstance(v, float) or math.isfinite(v)) \
        and (not _is_int(v) or v.bit_length() <= 512)


# Shared canonical encoder (v2.9), identical output to the
# json.dumps call it replaces; see hum._CANONICAL_ENCODER.
_CANONICAL_ENCODER = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    allow_nan=False)


def canonical_bytes(obj) -> bytes:
    """Strict canonical JSON, same rules as ``hum._canonical``:
    string keys only, finite numbers only, surrogates rejected, no
    ``default=str`` coercion. Unlike the envelope form this does NOT
    strip a top-level ``sig`` -- token hashes bind the signature."""
    # Iterative + node/total-char bounded (v1.7): a huge string or
    # node flood refuses before json.dumps allocates for it.
    try:
        check_json(obj, max_depth=MAX_ARGS_DEPTH + 8,
                   max_nodes=MAX_CANONICAL_NODES,
                   max_total_chars=MAX_CANONICAL_CHARS,
                   max_string_chars=MAX_CANONICAL_CHARS,
                   max_key_chars=4096, max_int_bits=512)
    except LimitsError as e:
        _bad(str(e), code="malformed_token")
    try:
        return _CANONICAL_ENCODER.encode(obj).encode("utf-8")
    except (ValueError, UnicodeEncodeError) as e:
        _bad(f"value is not canonicalizable: {e}")


def _signing_payload(token: dict) -> bytes:
    body = {k: v for k, v in token.items() if k != "sig"}
    return _SIGN_DOMAIN + canonical_bytes(body)


def token_hash(token: dict) -> str:
    """SHA-256 of the canonical token *including* its signature.
    A child's ``parent.hash`` is this value for its parent, so the
    chain binds the exact parent bytes that were presented."""
    return hashlib.sha256(
        _TOKEN_HASH_DOMAIN + canonical_bytes(token)).hexdigest()


# ---------------------------------------------------------------------------
# Names, scope patterns
# ---------------------------------------------------------------------------

def _is_machine_name(v):
    return isinstance(v, str) and 0 < len(v) <= MAX_NAME_LEN \
        and v == v.strip() and "\x00" not in v \
        and all(ord(c) >= 32 and ord(c) != 127 for c in v)


def is_tool_name(v) -> bool:
    """A tool name is dot-joined ASCII segments, e.g.
    ``fetch_signal`` or ``sensors.temperature.read``."""
    return isinstance(v, str) and 0 < len(v) <= MAX_TOOL_LEN \
        and all(_SEGMENT_RE.match(seg) for seg in v.split("."))


def is_scope_pattern(v) -> bool:
    """Scope pattern grammar (no regex, ever):
    ``*``            -- every tool (root-issued only in practice;
                        attenuation can narrow it, never create it)
    ``name``         -- exactly that tool
    ``prefix.*``     -- tools under a namespace: the tool name must
                        start with ``prefix.`` and have a non-empty
                        remainder (nested namespaces included)."""
    if v == "*":
        return True
    if not isinstance(v, str) or not v or len(v) > MAX_TOOL_LEN:
        return False
    if v.endswith(".*"):
        return is_tool_name(v[:-2])
    return is_tool_name(v)


def scope_matches(pattern: str, tool: str) -> bool:
    if not is_scope_pattern(pattern) or not is_tool_name(tool):
        return False
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-1]          # keep the dot: "sensors."
        return tool.startswith(prefix) and len(tool) > len(prefix)
    return pattern == tool


def pattern_covers(parent: str, child: str) -> bool:
    """True when every tool ``child`` matches is also matched by
    ``parent`` -- the subset relation attenuation relies on."""
    if not is_scope_pattern(parent) or not is_scope_pattern(child):
        return False
    if parent == "*":
        return True
    if child == "*":
        return False
    if parent.endswith(".*"):
        prefix = parent[:-1]           # "sensors."
        if child.endswith(".*"):
            return (child[:-1]).startswith(prefix)
        return scope_matches(parent, child)
    return parent == child


# ---------------------------------------------------------------------------
# Identity / audience records
# ---------------------------------------------------------------------------

def _identity_record(value, what="identity"):
    """Normalise a MachineIdentity or public record dict to the
    canonical record shape. Raises CapabilityError on bad input."""
    if isinstance(value, MachineIdentity):
        value = value.public_record()
    if not isinstance(value, dict) or set(value) != _IDENTITY_FIELDS:
        _bad(f"{what} record must have exactly name/backend/"
             f"fingerprint/public_key", code="bad_identity_record")
    name, backend = value["name"], value["backend"]
    fingerprint, public_key = value["fingerprint"], value["public_key"]
    if not _is_machine_name(name):
        _bad(f"{what} name is invalid", code="bad_identity_record")
    if backend not in IDENTITY_BACKENDS:
        _bad(f"{what} backend is unknown", code="bad_identity_record")
    if not isinstance(fingerprint, str) or not _HASH_RE.match(fingerprint):
        _bad(f"{what} fingerprint must be 64 lowercase hex",
             code="bad_identity_record")
    if backend == "ed25519-openssl":
        if not isinstance(public_key, str) or not public_key \
                or len(public_key) > 8192:
            _bad(f"{what} public_key missing for ed25519-openssl",
                 code="bad_identity_record")
        if fingerprint_of(backend, public_key.encode()) != fingerprint:
            _bad(f"{what} public_key does not match its fingerprint",
                 code="bad_identity_record")
    elif public_key is not None:
        _bad(f"{what} public_key must be null for hmac",
             code="bad_identity_record")
    return {"name": name, "backend": backend,
            "fingerprint": fingerprint, "public_key": public_key}


def _audience_record(value):
    """Audience: the one machine where the token is valid. Accepts a
    MachineIdentity, a public record, or ``{name, fingerprint}``.
    The fingerprint is mandatory -- a name alone is re-targetable."""
    if isinstance(value, MachineIdentity):
        value = {"name": value.name, "fingerprint": value.fingerprint}
    if isinstance(value, dict) and set(value) == _IDENTITY_FIELDS:
        value = {"name": value["name"],
                 "fingerprint": value["fingerprint"]}
    if not isinstance(value, dict) or set(value) != _AUDIENCE_FIELDS:
        _bad("audience must be {name, fingerprint}",
             code="bad_audience")
    if not _is_machine_name(value["name"]) \
            or not isinstance(value["fingerprint"], str) \
            or not _HASH_RE.match(value["fingerprint"]):
        _bad("audience name/fingerprint is invalid",
             code="bad_audience")
    return {"name": value["name"], "fingerprint": value["fingerprint"]}


# ---------------------------------------------------------------------------
# Caveats
# ---------------------------------------------------------------------------

def _scalar_ok(v):
    return v is None or isinstance(v, bool) \
        or (isinstance(v, str) and len(v) <= 256) \
        or _is_number(v)


def _validate_caveat(caveat):
    if not isinstance(caveat, dict) \
            or not isinstance(caveat.get("kind"), str):
        _bad("caveat must be an object with a kind",
             code="malformed_caveat")
    kind = caveat["kind"]
    if kind not in CAVEAT_KINDS:
        _bad(f"unknown caveat kind: {kind!r}", code="unknown_caveat",
             hint="Unknown caveats fail closed; a newer caveat "
                  "vocabulary needs a newer capability version.")
    if kind in _SINGLETON_CAVEATS:
        if set(caveat) != {"kind", "value"}:
            _bad(f"caveat {kind} must have exactly kind/value",
                 code="malformed_caveat")
    else:
        if set(caveat) != {"kind", "arg", "value"}:
            _bad(f"caveat {kind} must have exactly kind/arg/value",
                 code="malformed_caveat")
        if not isinstance(caveat["arg"], str) \
                or not _ARG_NAME_RE.match(caveat["arg"]) \
                or len(caveat["arg"]) > 64:
            _bad(f"caveat {kind} arg name is invalid",
                 code="malformed_caveat")
    value = caveat["value"]
    if kind in ("expires_logical", "not_before_logical"):
        if not _is_int(value) or not 0 <= value <= MAX_LOGICAL:
            _bad(f"caveat {kind} value must be a logical tick",
                 code="malformed_caveat")
    elif kind == "max_depth":
        if not _is_int(value) or not 0 <= value <= MAX_DEPTH:
            _bad("caveat max_depth out of range",
                 code="malformed_caveat")
    elif kind == "max_uses":
        if not _is_int(value) or not 1 <= value <= MAX_USES:
            _bad("caveat max_uses out of range",
                 code="malformed_caveat")
    elif kind == "request_hash":
        if not isinstance(value, str) or not _HASH_RE.match(value):
            _bad("caveat request_hash must be 64 lowercase hex",
                 code="malformed_caveat")
    elif kind in ("arg_min", "arg_max"):
        if not _is_number(value) or abs(value) > 10 ** 15:
            _bad(f"caveat {kind} value must be a finite number",
                 code="malformed_caveat")
    elif kind == "arg_prefix":
        if not isinstance(value, str) or len(value) > 256:
            _bad("caveat arg_prefix value must be a short string",
                 code="malformed_caveat")
    elif kind == "arg_max_len":
        if not _is_int(value) or not 0 <= value <= 1_000_000:
            _bad("caveat arg_max_len out of range",
                 code="malformed_caveat")
    elif kind == "arg_enum":
        if not isinstance(value, list) \
                or not 1 <= len(value) <= MAX_ENUM_VALUES \
                or not all(_scalar_ok(v) for v in value):
            _bad("caveat arg_enum value must be 1..64 scalars",
                 code="malformed_caveat")
        seen = []
        for v in value:
            if any(_scalar_equal(v, s) for s in seen):
                _bad("caveat arg_enum has duplicate values",
                     code="malformed_caveat")
            seen.append(v)
    return caveat


def _scalar_equal(a, b) -> bool:
    """Type-strict scalar equality: ``True`` never equals ``1``,
    ``"1"`` never equals ``1``; int/float compare by value when both
    are finite numbers (JSON has one number type). NaN equals
    nothing, including itself."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_number(a) and _is_number(b):
        return a == b
    if type(a) is not type(b):
        return False
    return a == b


def _caveat_key(caveat):
    return (caveat["kind"], caveat.get("arg") or "")


def _normalise_caveats(caveats, *, _copy=True):
    """Validate + sort caveats into canonical order; reject
    duplicates. ``expires_logical`` and ``max_depth`` are mandatory
    in a finished token (issue/delegate materialise them), so a
    token can never be silently unbounded in time or depth."""
    if not isinstance(caveats, (list, tuple)) \
            or len(caveats) > MAX_CAVEATS:
        _bad("caveats must be a list of at most "
             f"{MAX_CAVEATS}", code="malformed_caveat")
    out, seen = [], set()
    for caveat in caveats:
        # _copy=False is the validate_token path (v2.9): caveat
        # dicts are only read there and the sorted result is a
        # fresh list, so neither the token's list order nor its
        # caveats are mutated; minting paths keep the deepcopy
        # isolation they had.
        if _copy:
            caveat = copy.deepcopy(caveat)
        _validate_caveat(caveat)
        key = _caveat_key(caveat)
        if key in seen:
            _bad(f"duplicate caveat {key}", code="malformed_caveat")
        seen.add(key)
        out.append(caveat)
    kinds = {c["kind"] for c in out}
    for required in ("expires_logical", "max_depth"):
        if required not in kinds:
            _bad(f"token caveats must include {required}",
                 code="malformed_caveat")
    by_kind = {c["kind"]: c["value"] for c in out
               if c["kind"] in _SINGLETON_CAVEATS}
    if by_kind.get("not_before_logical", 0) > by_kind["expires_logical"]:
        _bad("not_before_logical is after expires_logical",
             code="malformed_caveat")
    out.sort(key=_caveat_key)
    return out


def _caveat_map(token):
    return {_caveat_key(c): c for c in token["caveats"]}


def _singleton(token, kind, default=None):
    for c in token["caveats"]:
        if c["kind"] == kind:
            return c["value"]
    return default


# ---------------------------------------------------------------------------
# Token validation (structure only; signatures/trust are verify_chain)
# ---------------------------------------------------------------------------

def _normalise_choice_list(values, allowed, what):
    if not isinstance(values, (list, tuple)) or not values \
            or len(values) > len(allowed) \
            or any(v not in allowed for v in values) \
            or len(set(values)) != len(values):
        _bad(f"{what} must be a non-empty subset of {allowed}",
             code="malformed_token")
    return [v for v in allowed if v in values]


def _normalise_scope(scope):
    if isinstance(scope, str):
        scope = [scope]
    if not isinstance(scope, (list, tuple)) or not scope \
            or len(scope) > MAX_SCOPE_PATTERNS \
            or not all(is_scope_pattern(p) for p in scope) \
            or len(set(scope)) != len(scope):
        _bad("scope must be 1..64 unique scope patterns",
             code="malformed_token")
    return sorted(scope)


def validate_token(token) -> dict:
    """Strict structural validation. Raises CapabilityError with a
    stable code; returns the token unchanged on success. Unknown
    fields/versions/caveats fail closed. Lists must already be in
    canonical order (issue/delegate emit them so), which makes the
    signed form unique."""
    if not isinstance(token, dict):
        _bad("token must be a JSON object")
    if set(token) != _TOKEN_FIELDS:
        _bad(f"token fields must be exactly {sorted(_TOKEN_FIELDS)}")
    if token["hum_capability"] != CAPABILITY_VERSION:
        _bad(f"unknown capability version: "
             f"{token['hum_capability']!r}", code="bad_token_version")
    if not isinstance(token["token_id"], str) \
            or not _TOKEN_ID_RE.match(token["token_id"]):
        _bad("token_id must be 32..64 lowercase hex")
    _identity_record(token["issuer"], "issuer")
    _identity_record(token["subject"], "subject")
    _audience_record(token["audience"])
    if token["scope"] != _normalise_scope(token["scope"]):
        _bad("scope is not in canonical form")
    if token["effects"] != _normalise_choice_list(
            token["effects"], EFFECTS, "effects"):
        _bad("effects are not in canonical form")
    if token["registers"] != _normalise_choice_list(
            token["registers"], REGISTERS, "registers"):
        _bad("registers are not in canonical form")
    if token["caveats"] != _normalise_caveats(token["caveats"],
                                              _copy=False):
        _bad("caveats are not in canonical form")
    parent = token["parent"]
    if parent is not None:
        if not isinstance(parent, dict) \
                or set(parent) != _PARENT_FIELDS \
                or not isinstance(parent["token_id"], str) \
                or not _TOKEN_ID_RE.match(parent["token_id"]) \
                or not isinstance(parent["hash"], str) \
                or not _HASH_RE.match(parent["hash"]):
            _bad("parent must be null or {token_id, hash}")
    wall_hint = token["wall_hint"]
    if wall_hint is not None and (not _is_number(wall_hint)
                                  or wall_hint < 0):
        _bad("wall_hint must be null or a non-negative number")
    if not isinstance(token["sig"], str) \
            or not 0 < len(token["sig"]) <= 8192:
        _bad("sig must be a non-empty string")
    if len(canonical_bytes(token)) > MAX_TOKEN_BYTES:
        _bad("token exceeds size cap", code="token_too_large")
    return token


# ---------------------------------------------------------------------------
# Issuing and delegation (attenuation)
# ---------------------------------------------------------------------------

def _build_caveats(extra, expires_logical, max_depth, max_uses,
                   not_before_logical):
    """Merge convenience singletons with caller-supplied caveats.
    Supplying the same singleton both ways is an error, never a
    silent override."""
    if extra is not None and (
            not isinstance(extra, (list, tuple))
            or len(extra) > MAX_CAVEATS):
        _bad("too many caveats", code="malformed_caveat")
    caveats = [copy.deepcopy(c) for c in (extra or ())]
    supplied = {c.get("kind") for c in caveats if isinstance(c, dict)}
    for kind, value in (("expires_logical", expires_logical),
                        ("max_depth", max_depth),
                        ("max_uses", max_uses),
                        ("not_before_logical", not_before_logical)):
        if value is not None:
            if kind in supplied:
                _bad(f"caveat {kind} supplied twice",
                     code="malformed_caveat")
            caveats.append({"kind": kind, "value": value})
    return _normalise_caveats(caveats)


def _mint(issuer_identity, subject, audience, scope, effects,
          registers, caveats, parent, wall_hint, token_id):
    if not isinstance(issuer_identity, MachineIdentity):
        _bad("issuer must be a MachineIdentity", code="bad_issuer")
    if token_id is None:
        token_id = secrets.token_hex(16)
    token = {
        "hum_capability": CAPABILITY_VERSION,
        "token_id": token_id,
        "issuer": issuer_identity.public_record(),
        "subject": _identity_record(subject, "subject"),
        "audience": _audience_record(audience),
        "scope": _normalise_scope(scope),
        "effects": _normalise_choice_list(effects, EFFECTS, "effects"),
        "registers": _normalise_choice_list(registers, REGISTERS,
                                            "registers"),
        "caveats": caveats,
        "parent": parent,
        "wall_hint": wall_hint,
        "sig": "pending",
    }
    validate_token(token)
    token["sig"] = issuer_identity.sign(_signing_payload(token))
    validate_token(token)
    return token


def issue(issuer_identity, subject, audience, scope, effects,
          expires_logical, registers=REGISTERS, caveats=(),
          max_uses=None, max_depth=0, not_before_logical=None,
          wall_hint=None, token_id=None) -> dict:
    """Mint a root capability token signed by ``issuer_identity``.

    ``subject`` is the holder (MachineIdentity or public record);
    ``audience`` is the one machine where the token is valid
    (MachineIdentity, public record, or {name, fingerprint});
    ``scope`` is a pattern or list of patterns; ``effects`` a subset
    of ("read", "write", "channel"); ``expires_logical`` is the last
    logical tick at which the token is valid (inclusive).
    ``max_depth`` is how many further delegations the subject may
    make (default 0: the subject may use, not delegate).
    ``wall_hint`` is carried for humans and never consulted.
    """
    return _mint(issuer_identity, subject, audience, scope, effects,
                 registers,
                 _build_caveats(caveats, expires_logical, max_depth,
                                max_uses, not_before_logical),
                 None, wall_hint, token_id)


def _arg_caveat_implied(parent_caveat, child_caveat) -> bool:
    """Same-kind implication only. Cross-kind implication (an enum
    that happens to imply a bound) is deliberately not recognised:
    delegation must retain the parent's caveat kinds, tightened."""
    if child_caveat is None:
        return False
    pv, cv = parent_caveat["value"], child_caveat["value"]
    kind = parent_caveat["kind"]
    if kind == "arg_max":
        return cv <= pv
    if kind == "arg_min":
        return cv >= pv
    if kind == "arg_prefix":
        return cv.startswith(pv)
    if kind == "arg_max_len":
        return cv <= pv
    if kind == "arg_enum":
        return all(any(_scalar_equal(c, p) for p in pv) for c in cv)
    return False


def check_attenuation(parent: dict, child: dict) -> None:
    """Raise CapabilityError (a ``widening_*`` code) unless ``child``
    is a provable narrowing of ``parent`` in every dimension.
    Both tokens must already be structurally valid. Audience is
    equality, not narrowing: a token cannot be re-targeted."""
    if child["audience"] != parent["audience"]:
        _bad("child audience differs from parent audience",
             code="audience_changed")
    for pattern in child["scope"]:
        if not any(pattern_covers(p, pattern)
                   for p in parent["scope"]):
            _bad(f"child scope {pattern!r} exceeds parent scope",
                 code="widening_scope")
    if not set(child["effects"]) <= set(parent["effects"]):
        _bad("child effects exceed parent effects",
             code="widening_effect")
    if not set(child["registers"]) <= set(parent["registers"]):
        _bad("child registers exceed parent registers",
             code="widening_register")
    if _singleton(child, "expires_logical") \
            > _singleton(parent, "expires_logical"):
        _bad("child expiry is later than parent expiry",
             code="widening_expiry")
    if _singleton(child, "not_before_logical", 0) \
            < _singleton(parent, "not_before_logical", 0):
        _bad("child not_before is earlier than parent not_before",
             code="widening_not_before")
    if _singleton(child, "max_depth") \
            > _singleton(parent, "max_depth") - 1:
        _bad("child delegation depth does not decrease",
             code="widening_depth")
    parent_uses = _singleton(parent, "max_uses")
    child_uses = _singleton(child, "max_uses")
    if parent_uses is not None \
            and (child_uses is None or child_uses > parent_uses):
        _bad("child use budget exceeds parent use budget",
             code="widening_uses")
    parent_rh = _singleton(parent, "request_hash")
    if parent_rh is not None \
            and _singleton(child, "request_hash") != parent_rh:
        _bad("child drops or changes the parent request_hash caveat",
             code="widening_caveat")
    child_map = _caveat_map(child)
    for caveat in parent["caveats"]:
        if caveat["kind"] in _ARG_CAVEATS and not _arg_caveat_implied(
                caveat, child_map.get(_caveat_key(caveat))):
            _bad(f"child drops or loosens parent caveat "
                 f"{_caveat_key(caveat)}", code="widening_caveat")


def delegate(parent_token, delegator_identity, subject, scope=None,
             effects=None, registers=None, caveats=None,
             expires_logical=None, max_uses=None, max_depth=None,
             not_before_logical=None, wall_hint=None, token_id=None,
             peer_secrets=None) -> dict:
    """Mint a child token delegating (a narrowing of) ``parent_token``
    from its subject (``delegator_identity``) to a new ``subject``.

    Every narrowing argument left as None inherits the parent's
    value, except ``max_depth``, which defaults to parent-1.
    ``caveats``, when given, replaces the parent's arg/request
    caveats (singletons may also be carried there); attenuation is
    then checked in full, so a replacement that drops or loosens a
    parent constraint is refused with a ``widening_*`` code.
    Audience always inherits -- there is no parameter to change it.

    The parent signature is verified when verification is possible
    (Ed25519 always; HMAC when ``peer_secrets`` supplies the parent
    issuer's secret). A definitively bad parent signature refuses
    delegation; an unverifiable HMAC parent still delegates, because
    the policy decision point re-verifies the whole chain and will
    deny there -- delegation-time checks are about narrowing, and
    they run regardless of parent authenticity.
    """
    validate_token(parent_token)
    if not isinstance(delegator_identity, MachineIdentity):
        _bad("delegator must be a MachineIdentity", code="bad_issuer")
    if delegator_identity.public_record() != parent_token["subject"]:
        _bad("delegator is not the parent token's subject",
             code="subject_mismatch",
             hint="Only the subject named in a token may delegate it.")
    parent_depth = _singleton(parent_token, "max_depth")
    if parent_depth < 1:
        _bad("parent token allows no further delegation",
             code="depth_exhausted")
    secret = _peer_secret(peer_secrets, parent_token["issuer"])
    if parent_token["issuer"]["backend"] == "ed25519-openssl" \
            or secret is not None:
        if not MachineIdentity.verify(
                parent_token["issuer"],
                _signing_payload(parent_token),
                parent_token["sig"], peer_secret=secret):
            _bad("parent token signature does not verify",
                 code="bad_signature")
    if caveats is None:
        child_caveats = [copy.deepcopy(c)
                         for c in parent_token["caveats"]]
        # Replace singletons the caller explicitly overrode, and
        # always step the depth down unless told a smaller value.
        overrides = {"expires_logical": expires_logical,
                     "max_uses": max_uses,
                     "not_before_logical": not_before_logical,
                     "max_depth": (parent_depth - 1
                                   if max_depth is None else max_depth)}
        child_caveats = [c for c in child_caveats
                         if overrides.get(c["kind"]) is None]
        child_caveats += [{"kind": k, "value": v}
                          for k, v in overrides.items()
                          if v is not None]
        child_caveats = _normalise_caveats(child_caveats)
    else:
        # Arg/request caveats are replaced (attenuation then refuses
        # any drop/loosening); singleton caveats inherit the parent
        # value unless overridden by kwarg or carried in the list.
        supplied = {c.get("kind") for c in caveats
                    if isinstance(c, dict)}
        child_caveats = _build_caveats(
            caveats,
            _singleton(parent_token, "expires_logical")
            if expires_logical is None else expires_logical,
            parent_depth - 1 if max_depth is None else max_depth,
            max_uses if max_uses is not None
            or "max_uses" in supplied
            else _singleton(parent_token, "max_uses"),
            not_before_logical if not_before_logical is not None
            or "not_before_logical" in supplied
            else _singleton(parent_token, "not_before_logical"))
    child = _mint(
        delegator_identity, subject, parent_token["audience"],
        parent_token["scope"] if scope is None else scope,
        parent_token["effects"] if effects is None else effects,
        parent_token["registers"] if registers is None else registers,
        child_caveats,
        {"token_id": parent_token["token_id"],
         "hash": token_hash(parent_token)},
        parent_token["wall_hint"] if wall_hint is None else wall_hint,
        token_id)
    check_attenuation(parent_token, child)
    return child


def _peer_secret(peer_secrets, record):
    if not isinstance(peer_secrets, dict):
        return None
    if record["fingerprint"] in peer_secrets:
        return peer_secrets[record["fingerprint"]]
    return peer_secrets.get(record["name"])


def _trusted_root_set(trusted_roots):
    """Normalise trusted roots to {(name-or-None, fingerprint)}.
    Accepts fingerprints, {name, fingerprint} dicts, public records,
    or MachineIdentity objects. Anything else is ignored, which can
    only shrink trust (deny), never widen it."""
    out = set()
    if trusted_roots is None:
        return out
    if isinstance(trusted_roots, (str, dict, MachineIdentity)):
        trusted_roots = [trusted_roots]
    if isinstance(trusted_roots, (list, tuple)) \
            and len(trusted_roots) > MAX_TRUSTED_ROOTS:
        return out  # oversized trust config denies, never widens
    try:
        items = list(trusted_roots)
    except TypeError:
        return out
    if len(items) > MAX_TRUSTED_ROOTS:
        return out
    for item in items:
        if isinstance(item, MachineIdentity):
            out.add((item.name, item.fingerprint))
        elif isinstance(item, str) and _HASH_RE.match(item):
            out.add((None, item))
        elif isinstance(item, dict) \
                and isinstance(item.get("fingerprint"), str) \
                and _HASH_RE.match(item["fingerprint"]):
            name = item.get("name")
            out.add((name if _is_machine_name(name) else None,
                     item["fingerprint"]))
    return out


def verify_chain(chain, trusted_roots, peer_secrets=None) -> dict:
    """Verify a delegation chain (root first, leaf last) and return
    the leaf token. Raises CapabilityError with a deny code on any
    failure: structure, linkage, identity continuity, signatures,
    root trust, attenuation. Request-specific checks (audience,
    expiry, scope, caveats, proof, uses) are ``authorize``'s job."""
    if not isinstance(chain, (list, tuple)) or not chain:
        _bad("chain must be a non-empty list of tokens",
             code="malformed_chain")
    if len(chain) > MAX_CHAIN:
        _bad("chain exceeds maximum length", code="chain_too_long")
    for token in chain:
        validate_token(token)
    if chain[0]["parent"] is not None:
        _bad("root token must have no parent", code="broken_chain")
    seen_ids = set()
    for i, token in enumerate(chain):
        if token["token_id"] in seen_ids:
            _bad("duplicate token_id in chain", code="duplicate_token")
        seen_ids.add(token["token_id"])
        if i:
            parent = chain[i - 1]
            link = token["parent"]
            if link is None \
                    or link["token_id"] != parent["token_id"] \
                    or link["hash"] != token_hash(parent):
                _bad("parent hash linkage is broken",
                     code="broken_chain")
            if token["issuer"] != parent["subject"]:
                _bad("child issuer is not the parent subject",
                     code="broken_chain")
    for token in chain:
        if not MachineIdentity.verify(
                token["issuer"], _signing_payload(token),
                token["sig"],
                peer_secret=_peer_secret(peer_secrets,
                                         token["issuer"])):
            _bad("token signature does not verify",
                 code="bad_signature",
                 hint="HMAC-backend issuers need peer_secrets; "
                      "Ed25519 issuers verify from the public key.")
    roots = _trusted_root_set(trusted_roots)
    root_issuer = chain[0]["issuer"]
    if not any(fp == root_issuer["fingerprint"]
               and (name is None or name == root_issuer["name"])
               for name, fp in roots):
        _bad("root issuer is not a trusted root",
             code="untrusted_root")
    for parent, child in zip(chain, chain[1:]):
        check_attenuation(parent, child)
    return chain[-1]


# ---------------------------------------------------------------------------
# Use-count + proof-nonce tracking (replay / exhaustion state)
# ---------------------------------------------------------------------------

class UseTracker:
    """Atomic use-count and proof-nonce ledger for one decision
    point. ``try_consume`` checks every limit and the nonce, then
    records all of them or none of them, under one lock -- so two
    concurrent presentations of a max_uses=1 token cannot both win,
    and a proof nonce cannot be replayed.

    Uses are counted for *every* token in the presented chain that
    carries ``max_uses``, not just the leaf: a parent budget bounds
    the total spent through all its delegations, as seen by this
    tracker. The honest limit is in that last phrase -- trackers
    that are not shared (across processes) or not persisted (across
    restarts) cannot see each other's consumption. ``to_dict`` /
    ``from_dict`` let the owner persist it; sharing it safely across
    processes is the owner's store to provide. When the tracker is
    full it refuses new entries (``tracker_full``) rather than
    evicting, because eviction would re-enable replay.
    """

    def __init__(self, max_entries=MAX_TRACKER_ENTRIES):
        if not _is_int(max_entries) \
                or not 1 <= max_entries <= MAX_TRACKER_ENTRIES:
            _bad("max_entries out of bounds", code="bad_tracker")
        self.max_entries = max_entries
        self._uses: dict = {}
        self._nonces: set = set()
        self._lock = threading.Lock()

    def uses(self, token_id) -> int:
        with self._lock:
            return self._uses.get(token_id, 0)

    def nonce_seen(self, nonce_key) -> bool:
        with self._lock:
            return nonce_key in self._nonces

    def peek(self, limits: dict, nonce_key=None):
        """(ok, code) without recording anything."""
        with self._lock:
            return self._check_locked(limits, nonce_key)

    def _check_locked(self, limits, nonce_key):
        if not isinstance(limits, dict) or len(limits) > MAX_CHAIN \
                or any(not isinstance(t, str)
                       or len(t) > MAX_TRACKER_ID_CHARS
                       or not _is_int(limit)
                       or not 1 <= limit <= MAX_USES
                       for t, limit in limits.items()) \
                or (nonce_key is not None and (
                    not isinstance(nonce_key, tuple)
                    or not 1 <= len(nonce_key) <= MAX_TRACKER_NONCE_PARTS
                    or any(not isinstance(p, str)
                           or len(p) > MAX_TRACKER_NONCE_PART_CHARS
                           for p in nonce_key))):
            return False, "bad_tracker"
        if nonce_key is not None and nonce_key in self._nonces:
            return False, "replay_detected"
        for token_id, limit in limits.items():
            if self._uses.get(token_id, 0) >= limit:
                return False, "uses_exhausted"
        new_entries = sum(1 for t in limits if t not in self._uses) \
            + (1 if nonce_key is not None else 0)
        if len(self._uses) + len(self._nonces) + new_entries \
                > self.max_entries:
            return False, "tracker_full"
        return True, "allowed"

    def try_consume(self, limits: dict, nonce_key=None):
        """Atomically record one use of each limited token plus the
        proof nonce. Returns (True, "allowed") or (False, code)."""
        with self._lock:
            ok, code = self._check_locked(limits, nonce_key)
            if not ok:
                return False, code
            for token_id in limits:
                self._uses[token_id] = self._uses.get(token_id, 0) + 1
            if nonce_key is not None:
                self._nonces.add(nonce_key)
            return True, "allowed"

    def to_dict(self) -> dict:
        with self._lock:
            return {"uses": dict(self._uses),
                    "nonces": sorted(list(k) for k in self._nonces)}

    @classmethod
    def from_dict(cls, data, max_entries=MAX_TRACKER_ENTRIES):
        tracker = cls(max_entries=max_entries)
        # Strict (v1.7): exact shape, bounded ids/nonces/counts, no
        # duplicates -- corrupt replay state refuses, never resets.
        if not isinstance(data, dict) \
                or set(data) != {"uses", "nonces"} \
                or not isinstance(data.get("uses"), dict) \
                or not isinstance(data.get("nonces"), list) \
                or len(data["uses"]) > tracker.max_entries \
                or len(data["nonces"]) > tracker.max_entries:
            _bad("tracker state is malformed", code="bad_tracker")
        for token_id, count in data["uses"].items():
            if not isinstance(token_id, str) \
                    or not _TOKEN_ID_RE.match(token_id) \
                    or not _is_int(count) \
                    or not 0 <= count <= MAX_USES:
                _bad("tracker state is malformed", code="bad_tracker")
            tracker._uses[token_id] = count
        for key in data["nonces"]:
            if not isinstance(key, list) \
                    or not 1 <= len(key) <= MAX_TRACKER_NONCE_PARTS \
                    or not all(isinstance(p, str)
                               and len(p)
                               <= MAX_TRACKER_NONCE_PART_CHARS
                               for p in key) \
                    or tuple(key) in tracker._nonces:
                _bad("tracker state is malformed", code="bad_tracker")
            tracker._nonces.add(tuple(key))
        if len(tracker._uses) + len(tracker._nonces) \
                > tracker.max_entries:
            _bad("tracker state exceeds capacity", code="bad_tracker")
        return tracker


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------

def make_token_revocation(identity, token_id, reason="") -> dict:
    """Signed statement revoking one token id. It takes effect at a
    decision point only if the signer is that token's issuer or a
    trusted root there (see CapabilityRevocations.check), so a
    bystander cannot revoke other machines' tokens."""
    if not isinstance(identity, MachineIdentity):
        _bad("revocation signer must be a MachineIdentity",
             code="bad_issuer")
    if not isinstance(token_id, str) \
            or not _TOKEN_ID_RE.match(token_id):
        _bad("token_id is invalid", code="malformed_revocation")
    record = {"type": "capability-revocation", "v": 1,
              "token_id": token_id, "reason": str(reason)[:256],
              "issuer": identity.public_record()}
    record["sig"] = identity.sign(
        _REVOKE_DOMAIN + canonical_bytes(record))
    return record


class CapabilityRevocations:
    """Revocation list interface for the decision point.

    Three sources, strongest first: locally revoked token ids and
    identity fingerprints (the owner's own list, unconditional);
    signed token-revocation records (effective only from the token's
    issuer or a trusted root); and, via ``authorize``'s
    ``trust_registry`` context, the existing ``hum_identity``
    revocation records (identity_revoked). Distribution is the
    owner's problem, honestly: a decision point can only enforce
    revocations it has been given, so a stale list means stale
    decisions until it is refreshed."""

    def __init__(self):
        self._token_ids: set = set()
        self._fingerprints: set = set()
        self._signed: dict = {}   # token_id -> {signer fingerprints}

    def revoke_token_id(self, token_id):
        if not isinstance(token_id, str) \
                or not _TOKEN_ID_RE.match(token_id):
            _bad("token_id is invalid", code="malformed_revocation")
        if len(self._token_ids) >= MAX_CAPABILITY_REVOCATIONS \
                and token_id not in self._token_ids:
            _bad("revocation list full", code="revocation_full")
        self._token_ids.add(token_id)
        return self

    def revoke_fingerprint(self, fingerprint):
        if not isinstance(fingerprint, str) \
                or not _HASH_RE.match(fingerprint):
            _bad("fingerprint is invalid",
                 code="malformed_revocation")
        if len(self._fingerprints) >= MAX_CAPABILITY_REVOCATIONS \
                and fingerprint not in self._fingerprints:
            _bad("revocation list full", code="revocation_full")
        self._fingerprints.add(fingerprint)
        return self

    def add_signed(self, record, peer_secrets=None) -> bool:
        """Store a signed token revocation if its signature verifies.
        Returns False (stores nothing) otherwise."""
        if not isinstance(record, dict) \
                or set(record) != {"type", "v", "token_id", "reason",
                                   "issuer", "sig"} \
                or record.get("type") != "capability-revocation" \
                or record.get("v") != 1 \
                or not isinstance(record.get("token_id"), str) \
                or not _TOKEN_ID_RE.match(record["token_id"]) \
                or not isinstance(record.get("reason"), str) \
                or len(record["reason"]) > 256 \
                or not isinstance(record.get("sig"), str) \
                or not 0 < len(record["sig"]) <= 8192 \
                or len(self._signed) >= MAX_CAPABILITY_REVOCATIONS:
            return False
        try:
            issuer = _identity_record(record.get("issuer"), "issuer")
        except CapabilityError:
            return False
        body = {k: v for k, v in record.items() if k != "sig"}
        try:
            payload = _REVOKE_DOMAIN + canonical_bytes(body)
        except CapabilityError:
            return False
        if not MachineIdentity.verify(
                issuer, payload, record["sig"],
                peer_secret=_peer_secret(peer_secrets, issuer)):
            return False
        self._signed.setdefault(record["token_id"], set()).add(
            issuer["fingerprint"])
        return True

    def check(self, chain, trusted_root_fingerprints=()):
        """Deny code if any token in the chain is revoked, else None."""
        trusted = set(trusted_root_fingerprints)
        for token in chain:
            if token["token_id"] in self._token_ids:
                return "revoked"
            if token["issuer"]["fingerprint"] in self._fingerprints \
                    or token["subject"]["fingerprint"] \
                    in self._fingerprints:
                return "revoked"
            signers = self._signed.get(token["token_id"], set())
            if token["issuer"]["fingerprint"] in signers \
                    or signers & trusted:
                return "revoked"
        return None


# ---------------------------------------------------------------------------
# Requests, request hash, proof of possession
# ---------------------------------------------------------------------------

def _check_args(args):
    """Args must be a JSON object within size/depth/node caps.
    Raises CapabilityError(bad_request); authorize turns it into a
    deny. Iterative walk: hostile nesting cannot exhaust the stack."""
    if not isinstance(args, dict):
        _bad("request args must be an object", code="bad_request")
    nodes, stack = 0, [(args, 0)]
    while stack:
        value, depth = stack.pop()
        nodes += 1
        if nodes > MAX_ARGS_NODES or depth > MAX_ARGS_DEPTH:
            _bad("request args exceed size caps", code="bad_request")
        if isinstance(value, dict):
            for k, v in value.items():
                if not isinstance(k, str) or len(k) > 256:
                    _bad("request arg names must be short strings",
                         code="bad_request")
                stack.append((v, depth + 1))
        elif isinstance(value, list):
            stack.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            _bad("request args must be finite numbers",
                 code="bad_request")
        elif _is_int(value) and value.bit_length() > 512:
            _bad("request arg integer too large", code="bad_request")
        elif value is not None and not isinstance(
                value, (str, int, float, bool)):
            _bad("request args must be JSON data", code="bad_request")
        elif isinstance(value, str) and len(value) > 65_536:
            _bad("request arg string too large", code="bad_request")
    try:
        size = len(canonical_bytes(args))
    except CapabilityError:
        _bad("request args are not canonicalizable",
             code="bad_request")
    if size > MAX_ARGS_BYTES:
        _bad("request args exceed size cap", code="bad_request")


def _request_parts(request):
    """Validate a request dict, return its normalised parts.
    Request: {tool, effect, register, args, audience, presenter?,
    proof?}. The audience is where execution would happen; the
    presenter, when given, is who claims to hold the token."""
    if not isinstance(request, dict):
        _bad("request must be an object", code="bad_request")
    tool, effect, register = (request.get("tool"),
                              request.get("effect"),
                              request.get("register"))
    if not is_tool_name(tool):
        _bad("request tool name is invalid", code="bad_request")
    if effect not in EFFECTS:
        _bad("request effect is unknown", code="bad_request")
    if register not in REGISTERS:
        _bad("request register is unknown", code="bad_request")
    args = request.get("args", {})
    _check_args(args)
    audience = _audience_record(request.get("audience"))
    presenter = request.get("presenter")
    if presenter is not None:
        if isinstance(presenter, MachineIdentity):
            presenter = {"name": presenter.name,
                         "fingerprint": presenter.fingerprint}
        elif isinstance(presenter, dict) \
                and set(presenter) == _IDENTITY_FIELDS:
            presenter = {"name": presenter["name"],
                         "fingerprint": presenter["fingerprint"]}
        if not isinstance(presenter, dict) \
                or set(presenter) != _AUDIENCE_FIELDS \
                or not _is_machine_name(presenter["name"]) \
                or not isinstance(presenter["fingerprint"], str) \
                or not _HASH_RE.match(presenter["fingerprint"]):
            _bad("request presenter is invalid", code="bad_request")
    return tool, effect, register, args, audience, presenter


def request_hash(request) -> str:
    """Hash binding a token (via the request_hash caveat) and a proof
    to one exact request: audience, tool, effect, register, args.
    Presenter/proof/logical time are deliberately excluded -- they
    are who/when, not what."""
    tool, effect, register, args, audience, _ = _request_parts(request)
    body = {"audience": audience, "tool": tool, "effect": effect,
            "register": register, "args": args}
    digest = hashlib.sha256(
        _REQUEST_DOMAIN + canonical_bytes(body)).hexdigest()
    return digest


def _pop_payload(leaf, req_hash, nonce, logical_now):
    body = {"type": "hum-capability-proof", "v": 1,
            "token_id": leaf["token_id"],
            "token_hash": token_hash(leaf),
            "audience": leaf["audience"],
            "request_hash": req_hash, "nonce": nonce,
            "logical_now": logical_now}
    return _POP_DOMAIN + canonical_bytes(body)


def make_proof(subject_identity, chain_or_leaf, request, logical_now,
               nonce=None) -> dict:
    """Proof of possession: the leaf subject signs the exact request
    hash, audience, leaf token, a fresh nonce, and the logical tick.
    A stolen token without the subject's key cannot produce this; a
    captured proof cannot be re-targeted to another request,
    audience, or token, and its nonce is single-use at the tracker."""
    if isinstance(chain_or_leaf, (list, tuple)):
        if not chain_or_leaf:
            _bad("chain must be non-empty", code="malformed_chain")
        leaf = chain_or_leaf[-1]
    else:
        leaf = chain_or_leaf
    validate_token(leaf)
    if not isinstance(subject_identity, MachineIdentity) \
            or subject_identity.public_record() != leaf["subject"]:
        _bad("proof signer is not the leaf subject",
             code="subject_mismatch")
    if not _is_int(logical_now) or not 0 <= logical_now <= MAX_LOGICAL:
        _bad("logical_now must be a logical tick", code="bad_request")
    if nonce is None:
        nonce = secrets.token_hex(16)
    if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
        _bad("proof nonce must be 16..128 characters",
             code="bad_request")
    payload = _pop_payload(leaf, request_hash(request), nonce,
                           logical_now)
    return {"nonce": nonce,
            "signature": subject_identity.sign(payload)}


# ---------------------------------------------------------------------------
# Policy decision point
# ---------------------------------------------------------------------------

@dataclass
class Decision:
    """One policy decision. ``code`` is "allowed" or a deny code
    from the registry in SPEC-v1.4 section 6. ``audit`` is a ledger
    entry in the harness shape {t, kind, name, detail}; detail names
    the request by hash, never by raw argument values."""
    allow: bool
    code: str
    reason: str = ""
    audit: dict = field(default_factory=dict)
    consumed: bool = False

    def to_dict(self):
        return {"allow": self.allow, "code": self.code,
                "reason": self.reason, "consumed": self.consumed,
                "audit": self.audit}


def _audit_entry(allow, code, tool, effect, register, chain,
                 req_hash, logical_now, consumed):
    leaf = chain[-1] if chain else None
    root = chain[0] if chain else None
    detail = {
        "decision": "allow" if allow else "deny",
        "code": code,
        "tool": tool if is_tool_name(tool) else None,
        "effect": effect if effect in EFFECTS else None,
        "register": register if register in REGISTERS else None,
        "audience": leaf["audience"] if leaf else None,
        "subject": ({"name": leaf["subject"]["name"],
                     "fingerprint": leaf["subject"]["fingerprint"]}
                    if leaf else None),
        "root_issuer_fingerprint":
            root["issuer"]["fingerprint"] if root else None,
        "chain_token_ids": [t["token_id"] for t in chain]
        if chain else [],
        "leaf_token_id": leaf["token_id"] if leaf else None,
        "request_hash": req_hash,
        "logical_now": logical_now if _is_int(logical_now) else None,
        "consumed": bool(consumed),
    }
    return {"t": time.time(), "kind": "capability_decision",
            "name": detail["tool"] or "capability", "detail": detail}


def _check_arg_caveats(leaf, args, req_hash):
    for caveat in leaf["caveats"]:
        kind = caveat["kind"]
        if kind == "request_hash":
            if caveat["value"] != req_hash:
                _bad("request does not match the request_hash caveat",
                     code="caveat_violation")
            continue
        if kind not in _ARG_CAVEATS:
            continue
        arg, value = caveat["arg"], caveat["value"]
        if arg not in args:
            _bad(f"caveat {kind} constrains absent arg {arg!r}",
                 code="caveat_violation",
                 hint="Bind optional arguments to their defaults "
                      "before the capability check.")
        actual = args[arg]
        if kind in ("arg_min", "arg_max"):
            # bool is not a number here, NaN/inf never reach this
            # point (_check_args), strings never coerce.
            if not _is_number(actual):
                _bad(f"arg {arg!r} is not a number",
                     code="caveat_violation")
            if kind == "arg_max" and actual > value:
                _bad(f"arg {arg!r} exceeds its bound",
                     code="caveat_violation")
            if kind == "arg_min" and actual < value:
                _bad(f"arg {arg!r} is below its bound",
                     code="caveat_violation")
        elif kind == "arg_prefix":
            # Exact codepoint prefix; no Unicode normalisation, so
            # lookalike prefixes do not satisfy the caveat.
            if not isinstance(actual, str) \
                    or not actual.startswith(value):
                _bad(f"arg {arg!r} lacks the required prefix",
                     code="caveat_violation")
        elif kind == "arg_max_len":
            if not isinstance(actual, (str, list, dict)) \
                    or len(actual) > value:
                _bad(f"arg {arg!r} exceeds its length bound",
                     code="caveat_violation")
        elif kind == "arg_enum":
            if not any(_scalar_equal(actual, v) for v in value):
                _bad(f"arg {arg!r} is outside its enum",
                     code="caveat_violation")


def authorize(chain, request, context=None) -> Decision:
    """The policy decision point. Deny by default; never raises on
    hostile input -- every failure is a deny Decision with a code.

    ``context`` keys: ``logical_now`` (required int tick; wall time
    is never consulted), ``trusted_roots`` (required, see
    verify_chain), ``peer_secrets`` (name/fingerprint -> secret, for
    HMAC-backend issuers/subjects), ``revocations``
    (CapabilityRevocations), ``trust_registry`` (hum_identity
    TrustRegistry, for identity revocations), ``tracker``
    (UseTracker), ``require_pop`` (default True), ``consume``
    (default True: record use/nonce atomically on allow;
    False is a dry-run check that records nothing and therefore
    cannot by itself prevent replay or double-spend).

    Check order (SPEC-v1.4 section 6): structure/linkage/signatures/
    root trust/attenuation, revocation, request shape, audience,
    presenter, logical expiry window, scope/effect/register,
    caveats, proof of possession, then use/nonce consumption last
    and only on allow -- a denied request spends nothing.
    """
    context = context if isinstance(context, dict) else {}
    logical_now = context.get("logical_now")
    tool = request.get("tool") if isinstance(request, dict) else None
    effect = request.get("effect") if isinstance(request, dict) \
        else None
    register = request.get("register") if isinstance(request, dict) \
        else None
    parsed_chain, req_hash, consumed = None, None, False
    try:
        leaf = verify_chain(chain, context.get("trusted_roots"),
                            peer_secrets=context.get("peer_secrets"))
        parsed_chain = list(chain)
        roots = _trusted_root_set(context.get("trusted_roots"))
        revocations = context.get("revocations")
        if revocations is not None:
            code = revocations.check(
                parsed_chain, [fp for _, fp in roots])
            if code:
                _bad("a token in the chain is revoked", code=code)
        registry = context.get("trust_registry")
        if registry is not None:
            for token in parsed_chain:
                for record in (token["issuer"], token["subject"]):
                    if registry.is_revoked(
                            fingerprint=record["fingerprint"]):
                        _bad("an identity in the chain is revoked",
                             code="identity_revoked")
        if not _is_int(logical_now) \
                or not 0 <= logical_now <= MAX_LOGICAL:
            _bad("context logical_now is required (logical ticks, "
                 "never wall time)", code="missing_logical_clock")
        tool, effect, register, args, audience, presenter = \
            _request_parts(request)
        if audience != leaf["audience"]:
            _bad("request audience is not the token audience",
                 code="audience_mismatch")
        if presenter is not None and (
                presenter["name"] != leaf["subject"]["name"]
                or presenter["fingerprint"]
                != leaf["subject"]["fingerprint"]):
            _bad("presenter is not the leaf subject",
                 code="subject_mismatch")
        if logical_now < _singleton(leaf, "not_before_logical", 0):
            _bad("token is not yet valid at this logical tick",
                 code="not_yet_valid")
        if logical_now > _singleton(leaf, "expires_logical"):
            _bad("token expired at its logical deadline",
                 code="expired")
        if not any(scope_matches(p, tool) for p in leaf["scope"]):
            _bad("tool is outside the token scope",
                 code="scope_denied")
        if effect not in leaf["effects"]:
            _bad("effect is outside the token effects",
                 code="effect_denied")
        if register not in leaf["registers"]:
            _bad("register is outside the token registers",
                 code="register_denied")
        req_hash = request_hash(request)
        _check_arg_caveats(leaf, args, req_hash)
        require_pop = context.get("require_pop", True)
        consume = context.get("consume", True)
        tracker = context.get("tracker")
        nonce_key = None
        if require_pop:
            proof = request.get("proof")
            if not isinstance(proof, dict) \
                    or not isinstance(proof.get("nonce"), str) \
                    or not 16 <= len(proof["nonce"]) <= 128 \
                    or not isinstance(proof.get("signature"), str) \
                    or not proof["signature"]:
                _bad("proof of possession is required",
                     code="proof_required")
            payload = _pop_payload(leaf, req_hash, proof["nonce"],
                                   logical_now)
            if not MachineIdentity.verify(
                    leaf["subject"], payload, proof["signature"],
                    peer_secret=_peer_secret(
                        context.get("peer_secrets"), leaf["subject"])):
                _bad("proof of possession does not verify",
                     code="proof_invalid")
            nonce_key = (leaf["subject"]["fingerprint"],
                         leaf["audience"]["fingerprint"],
                         proof["nonce"])
        limits = {}
        for token in parsed_chain:
            max_uses = _singleton(token, "max_uses")
            if max_uses is not None:
                limits[token["token_id"]] = max_uses
        if consume and tracker is None and (limits or nonce_key):
            _bad("a UseTracker is required to enforce max_uses / "
                 "proof-nonce replay", code="tracker_required")
        if tracker is not None and (limits or nonce_key):
            if consume:
                ok, code = tracker.try_consume(limits, nonce_key)
                consumed = ok
            else:
                ok, code = tracker.peek(limits, nonce_key)
            if not ok:
                _bad("use budget or proof nonce refused", code=code)
        audit = _audit_entry(True, "allowed", tool, effect, register,
                             parsed_chain, req_hash, logical_now,
                             consumed)
        return Decision(True, "allowed", "capability allows request",
                        audit, consumed)
    except CapabilityError as e:
        audit = _audit_entry(False, e.code, tool, effect, register,
                             parsed_chain, req_hash, logical_now,
                             False)
        return Decision(False, e.code, str(e), audit, False)
    except Exception as e:  # fail closed, never crash on hostile data
        audit = _audit_entry(False, "capability_internal_error", tool,
                             effect, register, parsed_chain, req_hash,
                             logical_now, False)
        return Decision(False, "capability_internal_error",
                        f"{type(e).__name__}: {e}", audit, False)


class PolicyDecisionPoint:
    """Stateful convenience wrapper: holds trusted roots, peer
    secrets, revocations, trust registry, and a UseTracker (created
    in-memory when not supplied -- persist/share it via the tracker
    argument if decisions must survive restarts or span processes).
    """

    def __init__(self, trusted_roots, peer_secrets=None,
                 revocations=None, trust_registry=None, tracker=None,
                 require_pop=True):
        self.trusted_roots = trusted_roots
        self.peer_secrets = peer_secrets
        self.revocations = revocations
        self.trust_registry = trust_registry
        self.tracker = tracker if tracker is not None else UseTracker()
        self.require_pop = require_pop

    def authorize(self, chain, request, logical_now,
                  consume=True) -> Decision:
        return authorize(chain, request, {
            "logical_now": logical_now,
            "trusted_roots": self.trusted_roots,
            "peer_secrets": self.peer_secrets,
            "revocations": self.revocations,
            "trust_registry": self.trust_registry,
            "tracker": self.tracker,
            "require_pop": self.require_pop,
            "consume": consume,
        })

    def gate(self, chain, audience, subject_identity=None,
             logical_now=0):
        return CapabilityGate(self, chain, audience,
                              subject_identity=subject_identity,
                              logical_now=logical_now)


class CapabilityGate:
    """Adapter for the harness hook: ``Hum(capability_gate=gate)``.

    Callable as ``gate(tool, bound_args) -> Decision`` where ``tool``
    is a hum ToolDef (duck-typed: name/effect/register). It builds
    the request from the exact bound arguments, signs a fresh proof
    with ``subject_identity`` when held, and asks the decision point.
    ``logical_now`` is an int tick or a zero-argument callable
    returning one (the owner's logical clock; never wall time).

    The gate is an additional check in front of owner approval, not
    a replacement: the harness still requires its approver for write
    tools after the gate allows. Without ``subject_identity`` and
    with proof required, every call denies ``proof_required`` --
    the receiving machine cannot forge the holder's proof, which is
    the point; wire the gate where the presented proof can be
    supplied, or hold the subject identity on the calling side.
    """

    def __init__(self, pdp, chain, audience, subject_identity=None,
                 logical_now=0):
        self.pdp = pdp
        self.chain = chain
        self.audience = _audience_record(audience)
        self.subject_identity = subject_identity
        self.logical_now = logical_now

    def _now(self):
        return self.logical_now() if callable(self.logical_now) \
            else self.logical_now

    def __call__(self, tool, bound_args) -> Decision:
        now = self._now()
        request = {"tool": getattr(tool, "name", None),
                   "effect": getattr(tool, "effect", None),
                   "register": getattr(tool, "register", None),
                   "args": dict(bound_args or {}),
                   "audience": self.audience}
        if self.subject_identity is not None:
            request["presenter"] = {
                "name": self.subject_identity.name,
                "fingerprint": self.subject_identity.fingerprint}
            try:
                request["proof"] = make_proof(
                    self.subject_identity, self.chain, request, now)
            except CapabilityError:
                pass    # authorize denies with the precise code
        return self.pdp.authorize(self.chain, request, now)


__all__ = [
    "CAPABILITY_VERSION", "EFFECTS", "REGISTERS", "CAVEAT_KINDS",
    "MAX_CHAIN", "MAX_DEPTH", "CapabilityError", "Decision",
    "UseTracker", "CapabilityRevocations", "PolicyDecisionPoint",
    "CapabilityGate", "canonical_bytes", "token_hash", "is_tool_name",
    "is_scope_pattern", "scope_matches", "pattern_covers",
    "validate_token", "issue", "delegate", "check_attenuation",
    "verify_chain", "request_hash", "make_proof",
    "make_token_revocation", "authorize",
]
