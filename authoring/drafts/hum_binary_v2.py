"""DRAFT — Binary v2 draft codec (not a spec, not merged): decimal, time, schema-bound, error, extension.

Canonical: one value, one byte string. Tags continue v1 (0x00-0x08 core).
 0x09 decimal   scale:i8 zigzag-varint, coeff:zigzag-varint (value=coeff*10^-scale, coeff%10!=0 unless 0, scale -30..30)
 0x0A time      unix-nanos:zigzag-varint (i128 range), offset-minutes:zigzag-varint (-840..840, display only)
 0x0B duration  nanos:zigzag-varint
 0x0C schema    hash:32B sha256(manifest canonical), tool:len-prefixed utf8, version:varint, payload:value
 0x0D error     code:len-prefixed utf8 [a-z][a-z0-9_]*, detail:value (null allowed)
 0x0E extension id:varint (registry), critical:0/1, payload:len-prefixed bytes
Unknown extension: critical=1 refuse, critical=0 skip-and-preserve-opaque.
"""
import hashlib, re
from dataclasses import dataclass

class Refuse(ValueError): pass

def _varint(n):
    if n < 0: raise Refuse("negative varint")
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n: return bytes(out)
def _zig(n): return _varint((n << 1) ^ (n >> 63) if -(1 << 63) <= n < (1 << 63) else (abs(n) * 2 - (1 if n < 0 else 0)))
def _unzig(u): return (u >> 1) ^ -(u & 1)
def _lp(b): return _varint(len(b)) + b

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

def encode(v):
    if v is None: return b"\x00"
    if v is True: return b"\x01\x01"
    if v is False: return b"\x01\x00"
    if isinstance(v, int): return b"\x02" + _zig(v)
    if isinstance(v, str): return b"\x04" + _lp(v.encode())
    if isinstance(v, bytes): return b"\x05" + _lp(v)
    if isinstance(v, list): return b"\x06" + _varint(len(v)) + b"".join(encode(x) for x in v)
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: kv[0].encode())
        return b"\x07" + _varint(len(items)) + b"".join(encode(k) + encode(x) for k, x in items)
    if isinstance(v, Decimal):
        if not -30 <= v.scale <= 30: raise Refuse("decimal scale out of range")
        if v.coeff != 0 and v.coeff % 10 == 0: raise Refuse("non-canonical decimal: trailing zero")
        if v.coeff == 0 and v.scale != 0: raise Refuse("non-canonical decimal zero")
        return b"\x09" + _zig(v.scale) + _zig(v.coeff)
    if isinstance(v, Time):
        if not -840 <= v.offset_minutes <= 840: raise Refuse("offset out of range")
        return b"\x0a" + _zig(v.unix_nanos) + _zig(v.offset_minutes)
    if isinstance(v, Duration): return b"\x0b" + _zig(v.nanos)
    if isinstance(v, SchemaBound):
        if len(v.manifest_hash) != 32: raise Refuse("manifest hash must be 32 bytes")
        return b"\x0c" + v.manifest_hash + _lp(v.tool.encode()) + _varint(v.version) + encode(v.payload)
    if isinstance(v, ErrorValue):
        if not re.fullmatch(r"[a-z][a-z0-9_]*", v.code): raise Refuse("bad error code")
        return b"\x0d" + _lp(v.code.encode()) + encode(v.detail)
    if isinstance(v, Extension):
        return b"\x0e" + _varint(v.ext_id) + bytes([1 if v.critical else 0]) + _lp(v.payload)
    raise Refuse(f"unencodable {type(v).__name__}")

class _R:
    def __init__(self, b): self.b, self.i = b, 0
    def byte(self):
        if self.i >= len(self.b): raise Refuse("truncated")
        x = self.b[self.i]; self.i += 1; return x
    def take(self, n):
        if self.i + n > len(self.b): raise Refuse("truncated")
        x = self.b[self.i:self.i+n]; self.i += n; return x
    def varint(self):
        start, result, shift = self.i, 0, 0
        while True:
            b = self.byte(); result |= (b & 0x7F) << shift; shift += 7
            if not b & 0x80: break
            if shift > 140: raise Refuse("varint too long")
        if _varint(result) != self.b[start:self.i]: raise Refuse("non-canonical varint")
        return result
    def zig(self): return _unzig(self.varint())
    def lp(self): return self.take(self.varint())

def decode(data, known_extensions=()):
    r = _R(data); v = _decode(r, set(known_extensions))
    if r.i != len(data): raise Refuse("trailing bytes")
    if encode(v) != data: raise Refuse("non-canonical encoding")
    return v

def _decode(r, known):
    tag = r.byte()
    if tag == 0x00: return None
    if tag == 0x01:
        b = r.byte()
        if b not in (0, 1): raise Refuse("bad bool")
        return bool(b)
    if tag == 0x02: return r.zig()
    if tag == 0x04: return r.lp().decode("utf-8", "strict")
    if tag == 0x05: return r.lp()
    if tag == 0x06: return [_decode(r, known) for _ in range(r.varint())]
    if tag == 0x07:
        d, prev = {}, None
        for _ in range(r.varint()):
            k = _decode(r, known)
            if not isinstance(k, str): raise Refuse("dict key not string")
            if prev is not None and k.encode() <= prev: raise Refuse("dict keys unsorted/duplicate")
            prev = k.encode(); d[k] = _decode(r, known)
        return d
    if tag == 0x09:
        scale, coeff = r.zig(), r.zig()
        v = Decimal(coeff, scale); encode(v); return v
    if tag == 0x0A:
        v = Time(r.zig(), r.zig()); encode(v); return v
    if tag == 0x0B: return Duration(r.zig())
    if tag == 0x0C:
        h = r.take(32); tool = r.lp().decode(); ver = r.varint()
        return SchemaBound(h, tool, ver, _decode(r, known))
    if tag == 0x0D:
        code = r.lp().decode(); v = ErrorValue(code, _decode(r, known)); encode(v); return v
    if tag == 0x0E:
        ext_id, crit, payload = r.varint(), r.byte(), r.lp()
        if crit not in (0, 1): raise Refuse("bad critical flag")
        if ext_id not in known and crit: raise Refuse(f"unknown critical extension {ext_id}")
        return Extension(ext_id, bool(crit), payload)
    raise Refuse(f"reserved/unknown tag 0x{tag:02x}")

def manifest_hash(canonical_manifest_bytes): return hashlib.sha256(canonical_manifest_bytes).digest()
