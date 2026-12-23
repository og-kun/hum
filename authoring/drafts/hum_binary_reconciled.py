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
never silently accepted.
© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, math, re, struct
from dataclasses import dataclass

class Refuse(ValueError):
    def __init__(self, code, msg=""):
        super().__init__(msg or code); self.code = code

MAX_SIZE, MAX_DEPTH, MAX_NODES = 16_777_216, 64, 1_000_000
I128_MIN, I128_MAX = -(1 << 127), (1 << 127) - 1
MAX_EXT_ID = (1 << 64) - 1
MAX_SCHEMA_VERSION = (1 << 32) - 1
MAX_TOOL_LEN = 256

def _int_field(value, what):
    """Exact int fields only: bool/float/NaN/inf are not integers here."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise Refuse("binary_type", f"{what} must be an exact integer")
    return value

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

def encode(v, _depth=0, _counter=None):
    if _counter is None: _counter = [0]
    _counter[0] += 1
    if _counter[0] > MAX_NODES: raise Refuse("binary_too_large", "node cap")
    if _depth > MAX_DEPTH: raise Refuse("binary_too_deep")
    out = _encode(v, _depth, _counter)
    if _depth == 0 and len(out) > MAX_SIZE:
        raise Refuse("binary_too_large", "size cap")
    return out

def _encode(v, _depth, _counter):
    if v is None: return b"\x00"
    if v is False: return b"\x01"
    if v is True: return b"\x02"
    if isinstance(v, int):
        if not I128_MIN <= v <= I128_MAX:
            raise Refuse("binary_int_range")
        return b"\x03" + _zig(v)
    if isinstance(v, float):
        if not math.isfinite(v): raise Refuse("binary_float", "NaN/inf refused")
        if v == 0.0 and math.copysign(1.0, v) < 0:
            raise Refuse("binary_noncanonical", "-0.0 refused")
        return b"\x04" + struct.pack(">d", v)
    if isinstance(v, str):
        try: b = v.encode("utf-8", "strict")
        except UnicodeEncodeError: raise Refuse("binary_bad_utf8")
        if len(b) > MAX_SIZE: raise Refuse("binary_too_large")
        return b"\x05" + _lp(b)
    if isinstance(v, (bytes, bytearray)):
        if len(v) > MAX_SIZE: raise Refuse("binary_too_large")
        return b"\x06" + _lp(bytes(v))
    if isinstance(v, list):
        if len(v) > MAX_NODES: raise Refuse("binary_too_large")
        return b"\x07" + _varint(len(v)) + b"".join(
            encode(x, _depth + 1, _counter) for x in v)
    if isinstance(v, dict):
        if len(v) > MAX_NODES: raise Refuse("binary_too_large")
        items = []
        for k in v:
            if not isinstance(k, str): raise Refuse("binary_type", "dict key")
            try: kb = k.encode("utf-8", "strict")
            except UnicodeEncodeError: raise Refuse("binary_bad_utf8")
            items.append((kb, v[k]))
        items.sort(key=lambda kv: kv[0])
        return b"\x08" + _varint(len(items)) + b"".join(
            _lp(kb) + encode(x, _depth + 1, _counter) for kb, x in items)
    if isinstance(v, Decimal):
        _canon_decimal(v)
        return b"\x09" + _zig(v.scale) + _zig(v.coeff)
    if isinstance(v, Time):
        _int_field(v.unix_nanos, "time nanos")
        _int_field(v.offset_minutes, "time offset")
        if not -840 <= v.offset_minutes <= 840:
            raise Refuse("binary_noncanonical", "offset out of range")
        if not I128_MIN <= v.unix_nanos <= I128_MAX:
            raise Refuse("binary_int_range")
        return b"\x0a" + _zig(v.unix_nanos) + _zig(v.offset_minutes)
    if isinstance(v, Duration):
        _int_field(v.nanos, "duration nanos")
        if not I128_MIN <= v.nanos <= I128_MAX:
            raise Refuse("binary_int_range", "duration out of i128")
        return b"\x0b" + _zig(v.nanos)
    if isinstance(v, SchemaBound):
        if not isinstance(v.manifest_hash, (bytes, bytearray)) \
                or len(v.manifest_hash) != 32:
            raise Refuse("schema_mismatch", "manifest hash must be 32 bytes")
        if not isinstance(v.tool, str) or not v.tool:
            raise Refuse("schema_mismatch", "bad schema tool name")
        try:
            tool_bytes = v.tool.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise Refuse("binary_bad_utf8", "schema tool name")
        if len(tool_bytes) > MAX_TOOL_LEN:
            raise Refuse("schema_mismatch", "bad schema tool name")
        _int_field(v.version, "schema version")
        if not 1 <= v.version <= MAX_SCHEMA_VERSION:
            raise Refuse("schema_mismatch", "schema version out of range")
        return (b"\x0c" + bytes(v.manifest_hash) + _lp(tool_bytes)
                + _varint(v.version) + encode(v.payload, _depth + 1, _counter))
    if isinstance(v, ErrorValue):
        if not isinstance(v.code, str) or len(v.code) > 128 \
                or not re.fullmatch(r"[a-z][a-z0-9_]*", v.code):
            raise Refuse("binary_noncanonical", "bad error code")
        return b"\x0d" + _lp(v.code.encode()) + encode(v.detail, _depth + 1, _counter)
    if isinstance(v, Extension):
        _int_field(v.ext_id, "extension id")
        if not 0 <= v.ext_id <= MAX_EXT_ID:
            raise Refuse("binary_int_range", "extension id out of range")
        if not isinstance(v.critical, bool):
            raise Refuse("binary_type", "extension critical must be bool")
        if not isinstance(v.payload, (bytes, bytearray)):
            raise Refuse("binary_type", "extension payload must be bytes")
        if len(v.payload) > MAX_SIZE: raise Refuse("binary_too_large")
        return (b"\x0e" + _varint(v.ext_id)
                + bytes([1 if v.critical else 0]) + _lp(bytes(v.payload)))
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
        if not tool or len(tool.encode("utf-8")) > MAX_TOOL_LEN \
                or not 1 <= ver <= MAX_SCHEMA_VERSION:
            raise Refuse("schema_mismatch", "schema tool/version bounds")
        return SchemaBound(h, tool, ver,
                           _decode(r, version, known_ext, depth + 1))
    if tag == 0x0D:
        code = r.utf8()
        if not re.fullmatch(r"[a-z][a-z0-9_]*", code):
            raise Refuse("binary_noncanonical", "bad error code")
        return ErrorValue(code, _decode(r, version, known_ext, depth + 1))
    if tag == 0x0E:
        ext_id = r.varint()
        if ext_id > MAX_EXT_ID:
            raise Refuse("binary_int_range", "extension id out of range")
        crit = r.byte()
        if crit not in (0, 1): raise Refuse("binary_noncanonical")
        payload = r.lp()
        if ext_id not in known_ext and crit:
            raise Refuse("unknown_critical_extension", str(ext_id))
        return Extension(ext_id, bool(crit), payload)
    raise Refuse("binary_bad_tag", hex(tag))

def manifest_hash(canonical_manifest_bytes):
    if not isinstance(canonical_manifest_bytes, (bytes, bytearray)):
        raise Refuse("schema_mismatch", "manifest bytes required")
    return hashlib.sha256(bytes(canonical_manifest_bytes)).digest()

def _check_version(version):
    """Frame/decode version is an exact int 1|2. True == 1 and
    1.0 == 1 must not alias a version (signing domain included)."""
    if isinstance(version, bool) or not isinstance(version, int) \
            or version not in (1, 2):
        raise Refuse("unsupported_version",
                     f"version must be exact int 1 or 2, "
                     f"got {type(version).__name__}")
    return version

def _check_max_size(max_size):
    if isinstance(max_size, bool) or not isinstance(max_size, int) \
            or max_size < 0:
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
    if not isinstance(expect, (tuple, list)) or len(expect) != 3:
        raise Refuse("schema_mismatch",
                     f"{what} must be (manifest_hash, tool, version)")
    manifest_hash_bytes, tool, version = expect
    if not isinstance(manifest_hash_bytes, (bytes, bytearray)) \
            or len(manifest_hash_bytes) != 32:
        raise Refuse("schema_mismatch",
                     f"{what} manifest_hash must be 32 bytes")
    if not isinstance(tool, str) or not tool:
        raise Refuse("schema_mismatch", f"{what} tool must be a name")
    try:
        tool_len = len(tool.encode("utf-8", "strict"))
    except UnicodeEncodeError:
        raise Refuse("schema_mismatch", f"{what} tool is not utf-8")
    if tool_len > MAX_TOOL_LEN:
        raise Refuse("schema_mismatch", f"{what} tool too long")
    if isinstance(version, bool) or not isinstance(version, int) \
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
    return (isinstance(value, SchemaBound)
            and isinstance(value.manifest_hash, (bytes, bytearray))
            and bytes(value.manifest_hash) == exp_hash
            and type(value.tool) is str and value.tool == exp_tool
            and isinstance(value.version, int)
            and not isinstance(value.version, bool)
            and value.version == exp_version)

def _schema_bounds(value, out):
    if isinstance(value, SchemaBound):
        out.append(value)
        _schema_bounds(value.payload, out)
    elif isinstance(value, list):
        for x in value: _schema_bounds(x, out)
    elif isinstance(value, dict):
        for x in value.values(): _schema_bounds(x, out)
    elif isinstance(value, ErrorValue):
        _schema_bounds(value.detail, out)
    return out

def decode(data, version=2, known_extensions=(), max_size=MAX_SIZE,
           expect_schema=None, known_schemas=None):
    _check_version(version)
    if not isinstance(data, (bytes, bytearray)):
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
    return v

def decode_v1(data, **kw): return decode(data, version=1, **kw)

def frame(value, version=2):
    _check_version(version)  # bool/float/str versions refuse, no alias
    payload = encode(value)
    if version == 1:
        decode_v1(payload)  # refuse v2 tags anywhere, recursively
    return b"HUMB" + bytes([version]) + _varint(len(payload)) + payload

def unframe(data, known_extensions=(), max_size=MAX_SIZE,
            expect_schema=None, known_schemas=None):
    if not isinstance(data, (bytes, bytearray)):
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

def signing_bytes(value, version=2):
    """Domain-separated signing bytes. frame() refuses v2 tags under
    v1 (recursively) and unknown versions, so the domain can never
    claim a version the payload does not satisfy."""
    _check_version(version)
    return (f".hum/binary-canonical/v{version}".encode() + b"\x00"
            + frame(value, version=version))
def hash_value(value, version=2):
    return hashlib.sha256(signing_bytes(value, version)).hexdigest()
