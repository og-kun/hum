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
Signing domain: ".hum/binary-canonical/v2" || 0x00 || encode(v);
v1 values signed under v1 domain stay v1 — domains never mix.
© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, math, re, struct
from dataclasses import dataclass

class Refuse(ValueError):
    def __init__(self, code, msg=""):
        super().__init__(msg or code); self.code = code

MAX_SIZE, MAX_DEPTH, MAX_NODES = 16_777_216, 64, 1_000_000
I128_MIN, I128_MAX = -(1 << 127), (1 << 127) - 1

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
    if not -30 <= v.scale <= 30:
        raise Refuse("decimal_inexact", "scale out of range")
    if v.coeff == 0 and v.scale != 0:
        raise Refuse("binary_noncanonical", "decimal zero must be scale 0")
    if v.coeff != 0 and v.coeff % 10 == 0:
        raise Refuse("binary_noncanonical", "decimal trailing zero")

def encode(v, _depth=0):
    if _depth > MAX_DEPTH: raise Refuse("binary_too_deep")
    if v is None: return b"\x00"
    if v is False: return b"\x01"
    if v is True: return b"\x02"
    if isinstance(v, int):
        if not I128_MIN <= v <= I128_MAX:
            raise Refuse("binary_int_range")
        return b"\x03" + _zig(v)
    if isinstance(v, float):
        if not math.isfinite(v): raise Refuse("binary_float")
        if v == 0.0: v = 0.0  # normalize -0.0
        return b"\x04" + struct.pack(">d", v)
    if isinstance(v, str):
        try: b = v.encode("utf-8", "strict")
        except UnicodeEncodeError: raise Refuse("binary_bad_utf8")
        return b"\x05" + _lp(b)
    if isinstance(v, (bytes, bytearray)):
        return b"\x06" + _lp(bytes(v))
    if isinstance(v, list):
        if len(v) > MAX_NODES: raise Refuse("binary_too_large")
        return b"\x07" + _varint(len(v)) + b"".join(
            encode(x, _depth + 1) for x in v)
    if isinstance(v, dict):
        items = []
        for k in v:
            if not isinstance(k, str): raise Refuse("binary_type", "dict key")
            items.append((k.encode("utf-8"), v[k]))
        items.sort(key=lambda kv: kv[0])
        return b"\x08" + _varint(len(items)) + b"".join(
            _lp(kb) + encode(x, _depth + 1) for kb, x in items)
    if isinstance(v, Decimal):
        _canon_decimal(v)
        return b"\x09" + _zig(v.scale) + _zig(v.coeff)
    if isinstance(v, Time):
        if not -840 <= v.offset_minutes <= 840:
            raise Refuse("binary_noncanonical", "offset out of range")
        if not I128_MIN <= v.unix_nanos <= I128_MAX:
            raise Refuse("binary_int_range")
        return b"\x0a" + _zig(v.unix_nanos) + _zig(v.offset_minutes)
    if isinstance(v, Duration):
        return b"\x0b" + _zig(v.nanos)
    if isinstance(v, SchemaBound):
        if len(v.manifest_hash) != 32:
            raise Refuse("schema_mismatch", "manifest hash must be 32 bytes")
        return (b"\x0c" + v.manifest_hash + _lp(v.tool.encode())
                + _varint(v.version) + encode(v.payload, _depth + 1))
    if isinstance(v, ErrorValue):
        if not re.fullmatch(r"[a-z][a-z0-9_]*", v.code):
            raise Refuse("binary_noncanonical", "bad error code")
        return b"\x0d" + _lp(v.code.encode()) + encode(v.detail, _depth + 1)
    if isinstance(v, Extension):
        return (b"\x0e" + _varint(v.ext_id)
                + bytes([1 if v.critical else 0]) + _lp(v.payload))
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
    if tag == 0x0B: return Duration(r.zig())
    if tag == 0x0C:
        h = r.take(32); tool = r.utf8(); ver = r.varint()
        return SchemaBound(h, tool, ver,
                           _decode(r, version, known_ext, depth + 1))
    if tag == 0x0D:
        code = r.utf8()
        if not re.fullmatch(r"[a-z][a-z0-9_]*", code):
            raise Refuse("binary_noncanonical", "bad error code")
        return ErrorValue(code, _decode(r, version, known_ext, depth + 1))
    if tag == 0x0E:
        ext_id = r.varint(); crit = r.byte()
        if crit not in (0, 1): raise Refuse("binary_noncanonical")
        payload = r.lp()
        if ext_id not in known_ext and crit:
            raise Refuse("unknown_critical_extension", str(ext_id))
        return Extension(ext_id, bool(crit), payload)
    raise Refuse("binary_bad_tag", hex(tag))

def decode(data, version=2, known_extensions=(), max_size=MAX_SIZE):
    if version not in (1, 2): raise Refuse("unsupported_version")
    if len(data) > min(max_size, MAX_SIZE):
        raise Refuse("binary_too_large")
    if not data: raise Refuse("binary_truncated", "empty")
    r = _R(data)
    v = _decode(r, version, set(known_extensions), 0)
    if r.i != len(data): raise Refuse("binary_trailing")
    if encode(v) != data:
        raise Refuse("binary_noncanonical", "re-encode differs")
    return v

def decode_v1(data, **kw): return decode(data, version=1, **kw)

def frame(value, version=2):
    payload = encode(value)
    if version == 1:
        decode_v1(payload)  # refuse v2 tags anywhere, recursively
    elif version != 2:
        raise Refuse("unsupported_version")
    return b"HUMB" + bytes([version]) + _varint(len(payload)) + payload

def unframe(data, known_extensions=()):
    if not data.startswith(b"HUMB"):
        raise Refuse("bad_binary_frame", "magic")
    if len(data) < 6: raise Refuse("bad_binary_frame", "short")
    version = data[4]
    if version not in (1, 2): raise Refuse("unsupported_version")
    r = _R(data[5:]); length = r.varint()
    payload = data[5 + r.i:]
    if length != len(payload): raise Refuse("bad_binary_frame", "length")
    return version, decode(payload, version=version,
                           known_extensions=known_extensions)

def signing_bytes(value, version=2):
    return f".hum/binary-canonical/v{version}".encode() + b"\x00" + encode(value)
def hash_value(value, version=2):
    return hashlib.sha256(signing_bytes(value, version)).hexdigest()
