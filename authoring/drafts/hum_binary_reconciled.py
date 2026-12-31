"""Binary v2 RECONCILED with SPEC-v1.6 (draft, not a spec).

The earlier v2 draft renumbered core tags (bool=0x01 with payload,
int=0x02, string=0x04...) — that silently breaks every v1 value.
Reconciliation: core tags are EXACTLY v1, forever:
  0x00 null  0x01 false  0x02 true  0x03 int(zigzag i128)
  0x04 float(binary64 BE, finite, -0.0 refused)
  0x05 string  0x06 bytes  0x07 list  0x08 dict(raw sorted keys)
New v2 tags claim v1-reserved space only:
  0x09 decimal  0x0A time  0x0B duration  0x0C schema-bound
  0x0D error    0x0E extension(critical flag)
A v1 decoder refuses 0x09+ (binary_bad_tag) — fail-closed, never
misread. decode_v1() here enforces that recursively: a v2 tag
nested anywhere inside a list/dict is refused, not just at top.
Caps per SPEC-v1.6 §7: 16MiB total, depth 64, 1M nodes.
Framing: "HUMB" + version byte (0x01 v1, 0x02 v2) + uvarint len.
The HUM\\0/varint-flags draft frame is superseded by this.
Signing domain: ".hum/binary-canonical/v{version}" || 0x00 ||
frame(v, version) — the version byte is inside the signed bytes, so a
payload can never be transplanted across versions/domains, and a v2
value cannot be signed under the v1 domain at all (refused, recursive).
Bounds are enforced on BOTH sides: encode refuses oversize/deep/many-
node/non-finite/out-of-range values before producing bytes; decode
refuses the same plus non-minimal/overlong varints and any length
prefix that exceeds the remaining buffer. Schema-bound values verify
against an expected (manifest_hash, tool, version) at decode time via
decode(..., expect_schema=(hash, tool, version)) — a schema-bound
payload for a different manifest/tool/version is schema_mismatch,
never silently accepted. Round-6: header identity is not payload
validation. decode(..., schema=<tool schema>) and
decode_for_execution() additionally validate payload semantics
(params/types/declared errors) against the authenticated schema;
plain decode() without schema= is identity-only, NOT execution-safe.
Round-5: exact value types only (a str/int/list subclass with lying
methods is not a canonical value); tool names are identifiers
[a-z][a-z0-9_]* (no control-char/homoglyph tool identities); private
extension ids >= 0x8000 are never critical, known or not; encode
spends from the size budget as it goes, so an oversize value refuses
before it is materialized, and there are no caller-supplied
depth/counter parameters to bypass the caps with.
© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, math, re, struct
from dataclasses import dataclass

__all__ = ["Refuse", "Decimal", "Time", "Duration", "SchemaBound",
           "ErrorValue", "Extension", "encode", "decode", "decode_v1",
           "frame", "unframe", "signing_bytes", "hash_value",
           "manifest_hash", "verify_schema_bound", "validate_payload",
           "schema_from_doc", "decode_for_execution", "MAX_SIZE",
           "MAX_DEPTH", "MAX_NODES", "I128_MIN", "I128_MAX"]

class Refuse(ValueError):
    def __init__(self, code, msg=""):
        super().__init__(msg or code); self.code = code

MAX_SIZE, MAX_DEPTH, MAX_NODES = 16_777_216, 64, 1_000_000
I128_MIN, I128_MAX = -(1 << 127), (1 << 127) - 1
MAX_EXT_ID = (1 << 64) - 1
PRIVATE_EXT_MIN = 0x8000  # private/experimental ids: never critical
MAX_SCHEMA_VERSION = (1 << 32) - 1
MAX_TOOL_LEN = 256
_TOOL_RE = re.compile(r"[a-z][a-z0-9_]*")
_ERROR_RE = re.compile(r"[a-z][a-z0-9_]*")

def _int_field(value, what):
    """Exact int fields only: bool/float/NaN/inf/int-subclass are not
    integers here."""
    if type(value) is not int:
        raise Refuse("binary_type", f"{what} must be an exact integer")
    return value

def _check_tool_name(tool):
    if type(tool) is not str or len(tool) > MAX_TOOL_LEN \
            or not _TOOL_RE.fullmatch(tool):
        raise Refuse("schema_mismatch", "bad schema tool name")
    return tool

@dataclass(frozen=True)
class Decimal: coeff: int; scale: int
@dataclass(frozen=True)
class Time: unix_nanos: int; offset_minutes: int = 0
@dataclass(frozen=True)
class Duration: nanos: int
@dataclass(frozen=True)
class SchemaBound: manifest_hash: bytes; tool: str; version: int; payload: object
@dataclass(frozen=True)
class ErrorValue: code: str; detail: object = None
@dataclass(frozen=True)
class Extension: ext_id: int; critical: bool; payload: bytes

def _varint(n):
    if n < 0: raise Refuse("binary_noncanonical", "negative varint")
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n: return bytes(out)
def _zig(n): return _varint(2 * n if n >= 0 else -2 * n - 1)
def _unzig(u): return (u >> 1) ^ -(u & 1)
def _lp(b): return _varint(len(b)) + b

def _canon_decimal(v):
    _int_field(v.coeff, "decimal coeff"); _int_field(v.scale, "decimal scale")
    if not I128_MIN <= v.coeff <= I128_MAX:
        raise Refuse("binary_int_range", "decimal coeff out of i128")
    if not -30 <= v.scale <= 30:
        raise Refuse("decimal_inexact", "scale out of range")
    if v.coeff == 0 and v.scale != 0:
        raise Refuse("binary_noncanonical", "decimal zero must be scale 0")
    if v.coeff != 0 and v.coeff % 10 == 0:
        raise Refuse("binary_noncanonical", "decimal trailing zero")

def encode(v):
    """Canonical bytes for an exact-typed value, or Refuse.

    No caller-supplied depth/counter/budget: caps are not negotiable.
    The size budget is spent fragment by fragment, so a value whose
    encoding would exceed MAX_SIZE refuses before the oversize byte
    string is materialized (a list repeating one 1MiB chunk 100 times
    must not join 100MiB to learn it is too large)."""
    return _encode(v, 0, [0], [MAX_SIZE])

def _spend(budget, n):
    if n > budget[0]:
        raise Refuse("binary_too_large", "size cap")
    budget[0] -= n

def _encode(v, depth, counter, budget):
    counter[0] += 1
    if counter[0] > MAX_NODES: raise Refuse("binary_too_large", "node cap")
    if depth > MAX_DEPTH: raise Refuse("binary_too_deep")
    if v is None: _spend(budget, 1); return b"\x00"
    if v is False: _spend(budget, 1); return b"\x01"
    if v is True: _spend(budget, 1); return b"\x02"
    if type(v) is int:
        if not I128_MIN <= v <= I128_MAX:
            raise Refuse("binary_int_range")
        out = b"\x03" + _zig(v); _spend(budget, len(out)); return out
    if type(v) is float:
        if not math.isfinite(v): raise Refuse("binary_float", "NaN/inf refused")
        if v == 0.0 and math.copysign(1.0, v) < 0:
            raise Refuse("binary_noncanonical", "-0.0 refused")
        _spend(budget, 9); return b"\x04" + struct.pack(">d", v)
    if type(v) is str:
        # utf-8 bytes >= char count: refuse before copying a huge str.
        if len(v) > budget[0]: raise Refuse("binary_too_large")
        try: b = v.encode("utf-8", "strict")
        except UnicodeEncodeError: raise Refuse("binary_bad_utf8")
        out = b"\x05" + _lp(b); _spend(budget, len(out)); return out
    if type(v) in (bytes, bytearray):
        _spend(budget, 1 + len(_varint(len(v))) + len(v))
        return b"\x06" + _lp(bytes(v))
    if type(v) is list:
        if len(v) > MAX_NODES: raise Refuse("binary_too_large")
        items = list(v)  # snapshot: header count must match parts
        header = b"\x07" + _varint(len(items)); _spend(budget, len(header))
        parts = [header]
        for x in items:
            parts.append(_encode(x, depth + 1, counter, budget))
        return b"".join(parts)
    if type(v) is dict:
        if len(v) > MAX_NODES: raise Refuse("binary_too_large")
        items = []
        for k in v:
            if type(k) is not str: raise Refuse("binary_type", "dict key")
            if len(k) > budget[0]: raise Refuse("binary_too_large")
            try: kb = k.encode("utf-8", "strict")
            except UnicodeEncodeError: raise Refuse("binary_bad_utf8")
            # Spend key bytes as copied, not after every key is held.
            _spend(budget, len(_varint(len(kb))) + len(kb))
            items.append((kb, v[k]))
        items.sort(key=lambda kv: kv[0])
        header = b"\x08" + _varint(len(items)); _spend(budget, len(header))
        parts = [header]
        for kb, x in items:
            parts.append(_lp(kb))
            parts.append(_encode(x, depth + 1, counter, budget))
        return b"".join(parts)
    if type(v) is Decimal:
        _canon_decimal(v)
        out = b"\x09" + _zig(v.scale) + _zig(v.coeff)
        _spend(budget, len(out)); return out
    if type(v) is Time:
        _int_field(v.unix_nanos, "time nanos")
        _int_field(v.offset_minutes, "time offset")
        if not -840 <= v.offset_minutes <= 840:
            raise Refuse("binary_noncanonical", "offset out of range")
        if not I128_MIN <= v.unix_nanos <= I128_MAX:
            raise Refuse("binary_int_range")
        out = b"\x0a" + _zig(v.unix_nanos) + _zig(v.offset_minutes)
        _spend(budget, len(out)); return out
    if type(v) is Duration:
        _int_field(v.nanos, "duration nanos")
        if not I128_MIN <= v.nanos <= I128_MAX:
            raise Refuse("binary_int_range", "duration out of i128")
        out = b"\x0b" + _zig(v.nanos); _spend(budget, len(out)); return out
    if type(v) is SchemaBound:
        if type(v.manifest_hash) not in (bytes, bytearray) \
                or len(v.manifest_hash) != 32:
            raise Refuse("schema_mismatch", "manifest hash must be 32 bytes")
        _check_tool_name(v.tool)
        _int_field(v.version, "schema version")
        if not 1 <= v.version <= MAX_SCHEMA_VERSION:
            raise Refuse("schema_mismatch", "schema version out of range")
        header = (b"\x0c" + bytes(v.manifest_hash)
                  + _lp(v.tool.encode("ascii")) + _varint(v.version))
        _spend(budget, len(header))
        return header + _encode(v.payload, depth + 1, counter, budget)
    if type(v) is ErrorValue:
        if type(v.code) is not str or len(v.code) > 128 \
                or not _ERROR_RE.fullmatch(v.code):
            raise Refuse("binary_noncanonical", "bad error code")
        header = b"\x0d" + _lp(v.code.encode("ascii"))
        _spend(budget, len(header))
        return header + _encode(v.detail, depth + 1, counter, budget)
    if type(v) is Extension:
        _int_field(v.ext_id, "extension id")
        if not 0 <= v.ext_id <= MAX_EXT_ID:
            raise Refuse("binary_int_range", "extension id out of range")
        if type(v.critical) is not bool:
            raise Refuse("binary_type", "extension critical must be bool")
        if v.critical and v.ext_id >= PRIVATE_EXT_MIN:
            raise Refuse("unknown_critical_extension",
                         "private extension ids are never critical")
        if type(v.payload) not in (bytes, bytearray):
            raise Refuse("binary_type", "extension payload must be bytes")
        header = (b"\x0e" + _varint(v.ext_id)
                  + bytes([1 if v.critical else 0])
                  + _varint(len(v.payload)))
        _spend(budget, len(header) + len(v.payload))
        return header + bytes(v.payload)
    raise Refuse("binary_type", f"unencodable {type(v).__name__}")

class _R:
    def __init__(self, b): self.b, self.i, self.nodes = b, 0, 0
    def byte(self):
        if self.i >= len(self.b): raise Refuse("binary_truncated")
        x = self.b[self.i]; self.i += 1; return x
    def take(self, n):
        if n < 0 or self.i + n > len(self.b):
            raise Refuse("binary_truncated")
        x = self.b[self.i:self.i + n]; self.i += n; return x
    def varint(self):
        start, result, shift = self.i, 0, 0
        while True:
            b = self.byte(); result |= (b & 0x7F) << shift; shift += 7
            if not b & 0x80: break
            if shift > 140: raise Refuse("binary_noncanonical", "varint long")
        if result > (1 << 128) - 1:
            raise Refuse("binary_noncanonical", "varint exceeds u128")
        if _varint(result) != self.b[start:self.i]:
            raise Refuse("binary_noncanonical", "non-minimal varint")
        return result
    def zig(self): return _unzig(self.varint())
    def lp(self):
        n = self.varint()
        if n > len(self.b) - self.i: raise Refuse("binary_truncated")
        return self.take(n)
    def utf8(self):
        try: return self.lp().decode("utf-8", "strict")
        except UnicodeDecodeError: raise Refuse("binary_bad_utf8")

def _decode(r, version, known_ext, depth):
    if depth > MAX_DEPTH: raise Refuse("binary_too_deep")
    r.nodes += 1
    if r.nodes > MAX_NODES: raise Refuse("binary_too_large", "node cap")
    tag = r.byte()
    if version == 1 and tag >= 0x09:
        raise Refuse("binary_bad_tag", f"v2 tag {tag:#x} in v1 value")
    if tag == 0x00: return None
    if tag == 0x01: return False
    if tag == 0x02: return True
    if tag == 0x03:
        v = r.zig()
        if not I128_MIN <= v <= I128_MAX: raise Refuse("binary_int_range")
        return v
    if tag == 0x04:
        raw = r.take(8)
        v = struct.unpack(">d", raw)[0]
        if not math.isfinite(v): raise Refuse("binary_float")
        if raw == b"\x80" + b"\x00" * 7:
            raise Refuse("binary_noncanonical", "-0.0")
        return v
    if tag == 0x05: return r.utf8()
    if tag == 0x06: return r.lp()
    if tag == 0x07:
        n = r.varint()
        if n > MAX_NODES or n > len(r.b) - r.i:
            raise Refuse("binary_truncated", "list count exceeds bytes")
        return [_decode(r, version, known_ext, depth + 1)
                for _ in range(n)]
    if tag == 0x08:
        n = r.varint()
        if n > MAX_NODES or 2 * n > len(r.b) - r.i:
            raise Refuse("binary_truncated", "dict count exceeds bytes")
        d, prev = {}, None
        for _ in range(n):
            kb = r.lp()
            if prev is not None and kb <= prev:
                raise Refuse("binary_noncanonical", "keys unsorted/dup")
            prev = kb
            try: k = kb.decode("utf-8", "strict")
            except UnicodeDecodeError: raise Refuse("binary_bad_utf8")
            d[k] = _decode(r, version, known_ext, depth + 1)
        return d
    if tag == 0x09:
        scale, coeff = r.zig(), r.zig()
        v = Decimal(coeff, scale); _canon_decimal(v); return v
    if tag == 0x0A:
        v = Time(r.zig(), r.zig()); encode(v); return v
    if tag == 0x0B:
        v = Duration(r.zig()); encode(v); return v
    if tag == 0x0C:
        h = r.take(32); tool = r.utf8(); ver = r.varint()
        _check_tool_name(tool)
        if not 1 <= ver <= MAX_SCHEMA_VERSION:
            raise Refuse("schema_mismatch", "schema version bounds")
        return SchemaBound(h, tool, ver,
                           _decode(r, version, known_ext, depth + 1))
    if tag == 0x0D:
        code = r.utf8()
        if len(code) > 128 or not _ERROR_RE.fullmatch(code):
            raise Refuse("binary_noncanonical", "bad error code")
        return ErrorValue(code, _decode(r, version, known_ext, depth + 1))
    if tag == 0x0E:
        ext_id = r.varint()
        if ext_id > MAX_EXT_ID:
            raise Refuse("binary_int_range", "extension id out of range")
        crit = r.byte()
        if crit not in (0, 1): raise Refuse("binary_noncanonical")
        payload = r.lp()
        if crit and ext_id >= PRIVATE_EXT_MIN:
            raise Refuse("unknown_critical_extension",
                         "private extension ids are never critical")
        if ext_id not in known_ext and crit:
            raise Refuse("unknown_critical_extension", str(ext_id))
        return Extension(ext_id, bool(crit), payload)
    raise Refuse("binary_bad_tag", hex(tag))

def manifest_hash(canonical_manifest_bytes):
    if type(canonical_manifest_bytes) not in (bytes, bytearray):
        raise Refuse("schema_mismatch", "manifest bytes required")
    return hashlib.sha256(bytes(canonical_manifest_bytes)).digest()

def _check_version(version):
    """Frame/decode version is an exact int 1|2. True == 1 and
    1.0 == 1 must not alias a version (signing domain included)."""
    if type(version) is not int or version not in (1, 2):
        raise Refuse("unsupported_version",
                     f"version must be exact int 1 or 2, "
                     f"got {type(version).__name__}")
    return version

def _check_max_size(max_size):
    if type(max_size) is not int or max_size < 0:
        raise Refuse("binary_too_large", "bad max_size")
    return max_size

def _check_known_extensions(known_extensions):
    if isinstance(known_extensions, (str, bytes, bytearray)) \
            or known_extensions is None:
        raise Refuse("binary_type", "known_extensions must be an "
                     "iterable of exact int extension ids")
    try:
        items = list(known_extensions)
    except TypeError:
        raise Refuse("binary_type", "known_extensions must be iterable")
    for ext_id in items:
        _int_field(ext_id, "known extension id")
        if not 0 <= ext_id <= MAX_EXT_ID:
            raise Refuse("binary_int_range", "known extension id range")
    return set(items)

def _check_schema_expect(expect, what="expect_schema"):
    """Validate one (manifest_hash, tool, version) expectation
    strictly; malformed expectations refuse schema_mismatch instead
    of crashing on unpack/bytes() or aliasing True == version 1."""
    if type(expect) not in (tuple, list) or len(expect) != 3:
        raise Refuse("schema_mismatch",
                     f"{what} must be (manifest_hash, tool, version)")
    manifest_hash_bytes, tool, version = expect
    if type(manifest_hash_bytes) not in (bytes, bytearray) \
            or len(manifest_hash_bytes) != 32:
        raise Refuse("schema_mismatch",
                     f"{what} manifest_hash must be 32 bytes")
    _check_tool_name(tool)
    if type(version) is not int \
            or not 1 <= version <= MAX_SCHEMA_VERSION:
        raise Refuse("schema_mismatch",
                     f"{what} version must be exact int in range")
    return (bytes(manifest_hash_bytes), tool, version)

def _check_known_schemas(known_schemas, expect_schema):
    known = []
    if known_schemas is not None:
        if isinstance(known_schemas, (str, bytes, bytearray, dict)):
            raise Refuse("schema_mismatch",
                         "known_schemas must be a list of "
                         "(manifest_hash, tool, version)")
        try:
            items = list(known_schemas)
        except TypeError:
            raise Refuse("schema_mismatch",
                         "known_schemas must be iterable")
        known = [_check_schema_expect(item, "known_schemas entry")
                 for item in items]
    if expect_schema is not None:
        known.append(_check_schema_expect(expect_schema))
    return known

def verify_schema_bound(value, manifest_hash_bytes, tool, version):
    """True only if value is SchemaBound for exactly this manifest
    hash, tool, and schema version. Anything else — including a
    malformed expectation (bool/float version, str hash) — is a
    mismatch, never a crash and never an == alias."""
    try:
        exp_hash, exp_tool, exp_version = _check_schema_expect(
            (manifest_hash_bytes, tool, version))
    except Refuse:
        return False
    return (type(value) is SchemaBound
            and type(value.manifest_hash) in (bytes, bytearray)
            and bytes(value.manifest_hash) == exp_hash
            and type(value.tool) is str and value.tool == exp_tool
            and type(value.version) is int
            and value.version == exp_version)

def _schema_bounds(value, out):
    if type(value) is SchemaBound:
        out.append(value)
        _schema_bounds(value.payload, out)
    elif type(value) is list:
        for x in value: _schema_bounds(x, out)
    elif type(value) is dict:
        for x in value.values(): _schema_bounds(x, out)
    elif type(value) is ErrorValue:
        _schema_bounds(value.detail, out)
    return out

def decode(data, version=2, known_extensions=(), max_size=MAX_SIZE,
           expect_schema=None, known_schemas=None, schema=None,
           schema_kind="call"):
    _check_version(version)
    if type(data) not in (bytes, bytearray):
        raise Refuse("binary_type", "decode input must be bytes")
    data = bytes(data)
    _check_max_size(max_size)
    known_ext = _check_known_extensions(known_extensions)
    # Expectations are validated even when the payload turns out not
    # to be schema-bound: a malformed expectation is a caller bug
    # that must refuse, not silently pass.
    known = _check_known_schemas(known_schemas, expect_schema)
    if len(data) > min(max_size, MAX_SIZE):
        raise Refuse("binary_too_large")
    if not data: raise Refuse("binary_truncated", "empty")
    r = _R(data)
    v = _decode(r, version, known_ext, 0)
    if r.i != len(data): raise Refuse("binary_trailing")
    if encode(v) != data:
        raise Refuse("binary_noncanonical", "re-encode differs")
    # Schema binding is required, not decorative: every SchemaBound
    # anywhere in the value must match expect_schema (top-level) or
    # an entry of known_schemas. An unknown manifest/tool/version —
    # or no expectation supplied at all — refuses schema_mismatch.
    bounds = _schema_bounds(v, [])
    if bounds:
        if not known:
            raise Refuse("schema_mismatch",
                         "schema-bound value with no expected schema "
                         "— unknown manifest refused")
        for bound in bounds:
            if not any(verify_schema_bound(bound, h, t, ver)
                       for h, t, ver in known):
                raise Refuse("schema_mismatch",
                             "schema-bound value for unknown "
                             "(manifest_hash, tool, version)")
    if expect_schema is not None:
        exp_hash, exp_tool, exp_version = _check_schema_expect(
            expect_schema)
        if not verify_schema_bound(v, exp_hash, exp_tool, exp_version):
            raise Refuse("schema_mismatch",
                         "schema-bound value does not match expected "
                         "(manifest_hash, tool, version)")
    if schema is not None:
        validate_payload(schema,
                         v.payload if type(v) is SchemaBound else v,
                         schema_kind)
    return v

def decode_v1(data, **kw): return decode(data, version=1, **kw)

def frame(value, version=2, expect_schema=None, schema=None,
          schema_kind="call"):
    _check_version(version)  # bool/float/str versions refuse, no alias
    if expect_schema is not None:
        exp = _check_schema_expect(expect_schema)
        if not verify_schema_bound(value, *exp):
            raise Refuse("schema_mismatch",
                         "producer-side schema expectation failed "
                         "— refusing to frame/sign unknown schema")
    if schema is not None:
        validate_payload(schema,
                         value.payload if type(value) is SchemaBound
                         else value, schema_kind)
    payload = encode(value)
    if version == 1:
        decode_v1(payload)  # refuse v2 tags anywhere, recursively
    return b"HUMB" + bytes([version]) + _varint(len(payload)) + payload

def unframe(data, known_extensions=(), max_size=MAX_SIZE,
            expect_schema=None, known_schemas=None):
    if type(data) not in (bytes, bytearray):
        raise Refuse("binary_type", "frame input must be bytes")
    data = bytes(data)
    _check_max_size(max_size)
    _check_known_extensions(known_extensions)
    _check_known_schemas(known_schemas, expect_schema)
    if len(data) > min(max_size, MAX_SIZE) + 16:
        raise Refuse("binary_too_large", "frame size cap")
    if not data.startswith(b"HUMB"):
        raise Refuse("bad_binary_frame", "magic")
    if len(data) < 6: raise Refuse("bad_binary_frame", "short")
    version = data[4]
    if version not in (1, 2): raise Refuse("unsupported_version")
    r = _R(data[5:]); length = r.varint()
    payload = data[5 + r.i:]
    if length > len(payload):
        raise Refuse("bad_binary_frame", "length: truncated")
    if length < len(payload):
        raise Refuse("bad_binary_frame", "length: trailing bytes")
    return version, decode(payload, version=version,
                           known_extensions=known_extensions,
                           max_size=max_size, expect_schema=expect_schema,
                           known_schemas=known_schemas)

def signing_bytes(value, version=2, expect_schema=None, schema=None,
                  schema_kind="call"):
    """Domain-separated signing bytes. frame() refuses v2 tags under
    v1 (recursively) and unknown versions, so the domain can never
    claim a version the payload does not satisfy."""
    _check_version(version)
    return (f".hum/binary-canonical/v{version}".encode() + b"\x00"
            + frame(value, version=version,
                    expect_schema=expect_schema, schema=schema,
                    schema_kind=schema_kind))
def hash_value(value, version=2, expect_schema=None, schema=None,
               schema_kind="call"):
    return hashlib.sha256(signing_bytes(
        value, version, expect_schema=expect_schema, schema=schema,
        schema_kind=schema_kind)).hexdigest()

# --- Semantic schema validation (round 6) ---
# Header identity (manifest_hash, tool, version) is NOT payload
# validation: the hash is a public identifier, not a MAC, and any
# payload rides under a correct header. Execution-boundary code
# MUST validate semantics against the authenticated tool schema:
# decode(..., schema=schema) / decode_for_execution(...) refuse
# wrong/missing/unknown params, wrong types, undeclared errors.
# Plain decode() without schema= is identity-only and is NOT
# execution-safe; that limitation is stated, not implied away.
_PARAM_TYPES = ("string", "integer", "number", "boolean", "array",
                "object", "any", "logos", "decimal")

def _plain_data(v, depth=0):
    if depth > MAX_DEPTH:
        raise Refuse("binary_too_deep", "payload nested too deep")
    t = type(v)
    if v is None or t in (bool, int, str, bytes, Decimal, Time,
                          Duration):
        if t is float:
            pass
        return
    if t is float:
        if not math.isfinite(v):
            raise Refuse("non_finite", "non-finite float in payload")
        return
    if t is list:
        for x in v: _plain_data(x, depth + 1)
        return
    if t is dict:
        for k, x in v.items():
            if type(k) is not str:
                raise Refuse("bad_args", "payload keys must be strings")
            _plain_data(x, depth + 1)
        return
    raise Refuse("schema_mismatch",
                 f"nested {t.__name__} is not plain payload data "
                 "(schema-bound/extension/error values do not ride "
                 "inside a validated payload)")

def _type_fits(v, type_name, what):
    t = type(v)
    ok = {
        "any": True,
        "integer": t is int,
        "boolean": t is bool,
        "string": t is str,
        "array": t is list,
        "object": t is dict,
        "number": t is int or t is Decimal
                  or (t is float and math.isfinite(v)),
        "logos": t is int or t is Decimal,
        "decimal": t is int or t is Decimal,
    }.get(type_name)
    if ok is None:
        raise Refuse("bad_policy", f"unknown param type {type_name!r}")
    if not ok:
        raise Refuse("bad_args",
                     f"{what}: value does not fit type {type_name} "
                     "(exact types; bool is not integer, float is "
                     "not logos/decimal)")

def _schema_parts(schema):
    if type(schema) is not dict:
        raise Refuse("bad_policy", "schema must be a tool dict")
    params = schema.get("params")
    if type(params) is not list:
        raise Refuse("bad_policy", "schema params must be a list")
    seen = set()
    for p in params:
        if type(p) is not dict or type(p.get("name")) is not str \
                or p.get("type") not in _PARAM_TYPES \
                or type(p.get("required")) is not bool:
            raise Refuse("bad_policy", "malformed schema param")
        if p["name"] in seen:
            raise Refuse("bad_policy", "duplicate schema param")
        seen.add(p["name"])
    returns = schema.get("returns")
    if returns is not None and type(returns) is not str:
        raise Refuse("bad_policy", "schema returns must be a string")
    errors = schema.get("errors")
    codes, declared = [], False
    if type(errors) is dict:
        declared = errors.get("declared", True) is True
        codes = errors.get("codes") or []
        if type(codes) is not list or any(
                type(c) is not str or not _ERROR_RE.fullmatch(c)
                for c in codes):
            raise Refuse("bad_policy", "malformed schema error codes")
    elif returns and "| err" in returns:
        declared = True
        inner = returns.split("| err", 1)[1].strip()
        if inner.startswith("(") and inner.endswith(")"):
            codes = [c.strip() for c in inner[1:-1].split("|")
                     if c.strip()]
    return params, returns, declared, codes

def validate_payload(schema, payload, kind="call"):
    """Validate a decoded payload against an authenticated tool
    schema. kind="call": payload is the args object — exactly the
    declared params, required present, unknown refused, exact
    types. kind="result": payload is the return value, or an
    ErrorValue whose code must be declared (bare `| err` allows
    any non-reserved code; no union refuses every error).
    Returns payload or raises Refuse. Nested SchemaBound /
    Extension / ErrorValue inside payload data always refuse."""
    params, returns, declared, codes = _schema_parts(schema)
    if kind == "call":
        if type(payload) is not dict:
            raise Refuse("bad_args", "call payload must be an "
                                     "args object")
        names = {p["name"] for p in params}
        unknown = set(payload) - names
        if unknown:
            raise Refuse("bad_args",
                         f"unknown param(s) {sorted(unknown)}")
        for p in params:
            if p["name"] not in payload:
                if p["required"]:
                    raise Refuse("bad_args",
                                 f"missing required param "
                                 f"{p['name']}")
                continue
            _plain_data(payload[p["name"]])
            _type_fits(payload[p["name"]], p["type"],
                       f"param {p['name']}")
        return payload
    if kind == "result":
        if type(payload) is ErrorValue:
            if not declared:
                raise Refuse("undeclared_error",
                             "error result but tool declares no "
                             "error union")
            if codes and payload.code not in codes:
                raise Refuse("undeclared_error",
                             f"error {payload.code!r} not in "
                             f"declared union {codes}")
            if payload.code == "ok" or not _ERROR_RE.fullmatch(
                    payload.code or ""):
                raise Refuse("undeclared_error", "bad error code")
            _plain_data(payload.detail)
            return payload
        _plain_data(payload)
        base = (returns or "any").split("|")[0].strip() or "any"
        _type_fits(payload, base, "return value")
        return payload
    raise Refuse("bad_args", f"unknown payload kind {kind!r}")

def schema_from_doc(doc, tool_name):
    """Authenticated schema for one tool from a compiled doc:
    params/returns from the tool, error union from policy."""
    if type(doc) is not dict or type(doc.get("tools")) is not list:
        raise Refuse("bad_policy", "doc must be a compiled dict")
    matches = [t for t in doc["tools"]
               if type(t) is dict and t.get("name") == tool_name]
    if len(matches) != 1:
        raise Refuse("unknown_tool", f"tool {tool_name!r} not "
                                     "uniquely in doc")
    tool = matches[0]
    pol = (doc.get("policy") or {}).get(tool_name) or {}
    return {"params": tool.get("params") or [],
            "returns": tool.get("returns"),
            "errors": pol.get("errors")}

def decode_for_execution(data, schema, kind="call", *, expect_schema=None,
                         **kw):
    """Require a top-level SchemaBound matching the exact expected
    (manifest_hash, tool, version), then validate its payload.

    The trusted harness must obtain both expect_schema and schema
    from the same authenticated manifest/tool/version, not from
    peer data. A registry of known schemas is not an expectation
    for this particular call. Omission or bare values refuse with
    schema_mismatch; generic decode() remains available for data.
    This validates identity and payload, not authorization to run.
    """
    expected = _check_schema_expect(expect_schema)
    # decode's exact expectation already refuses an unbound top-level
    # value, including when known_schemas contains other identities.
    v = decode(data, expect_schema=expected, **kw)
    validate_payload(schema, v.payload, kind)
    return v
