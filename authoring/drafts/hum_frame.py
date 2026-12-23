"""Binary framing draft: magic + version + flags + length + payload.

Frame: MAGIC(4B "HUM\\x00") | version:varint | flags:varint |
       payload_len:varint | payload (one canonical v2 value)
All integers unsigned LEB128 varint (little-endian 7-bit groups);
signed values zigzag inside payload. No fixed-width endian fields
except MAGIC and hash bytes, which are byte strings.
Flags: bit0 = critical-unknown-extension-present semantics inherited
from payload; unknown flag bits: bit1..7 reserved-critical (refuse),
bit8+ reserved-noncritical (preserve, ignore). Signing domain:
"hum-frame-v2\\x00" + frame bytes (separate from v1/JSON domains).
V1 compat: a buffer NOT starting with MAGIC is a v1 bare value; v2-only
tags (0x09-0x0E) in a v1 buffer are refused schema_mismatch, never
silently upgraded. A v2 peer receiving v1 must label it version=1.
"""
from hum_binary_v2 import encode, decode, Refuse, _varint

MAGIC = b"HUM\x00"
SUPPORTED = (1, 2)
MAX_PAYLOAD = 1 << 20
SIGN_DOMAIN = b"hum-frame-v2\x00"

class FrameRefuse(Refuse):
    def __init__(self, code, msg=""): super().__init__(msg or code); self.code = code

def frame(value, version=2, flags=0):
    if version not in SUPPORTED: raise FrameRefuse("unsupported_version")
    if flags & 0xFE: raise FrameRefuse("unknown_critical_extension", "reserved critical flag")
    payload = encode(value)
    if version == 1:
        if payload and payload[0] >= 0x09:
            raise FrameRefuse("schema_mismatch", "v2 tag in v1 frame")
        return payload  # v1 is bare, no magic — that is the compat rule
    if len(payload) > MAX_PAYLOAD: raise FrameRefuse("frame_oversize")
    return MAGIC + _varint(version) + _varint(flags) + _varint(len(payload)) + payload

def _read_varint(b, i):
    start, result, shift = i, 0, 0
    while True:
        if i >= len(b): raise FrameRefuse("frame_truncated")
        x = b[i]; i += 1; result |= (x & 0x7F) << shift; shift += 7
        if not x & 0x80: break
        if shift > 63: raise FrameRefuse("non_canonical", "varint too long")
    if _varint(result) != b[start:i]: raise FrameRefuse("non_canonical", "varint")
    return result, i

def unframe(data, known_extensions=(), max_payload=MAX_PAYLOAD):
    """Return (version, flags, value). Fail-closed on every defect."""
    if not data.startswith(MAGIC):
        # v1 bare value; refuse v2 tags rather than guessing.
        if data and data[0] >= 0x09:
            raise FrameRefuse("schema_mismatch", "v2 tag without v2 frame")
        try: return 1, 0, decode(data, known_extensions)
        except Refuse as e: raise FrameRefuse("non_canonical", str(e))
    i = len(MAGIC)
    version, i = _read_varint(data, i)
    if version not in SUPPORTED or version == 1:
        raise FrameRefuse("unsupported_version", f"version {version}")
    flags, i = _read_varint(data, i)
    if flags & 0xFE: raise FrameRefuse("unknown_critical_extension", "reserved critical flag")
    length, i = _read_varint(data, i)
    if length > max_payload: raise FrameRefuse("frame_oversize")
    payload = data[i:i + length]
    if len(payload) < length: raise FrameRefuse("frame_truncated")
    if i + length != len(data): raise FrameRefuse("non_canonical", "trailing bytes")
    try: value = decode(payload, known_extensions)
    except Refuse as e:
        code = "unknown_critical_extension" if "unknown critical" in str(e) else "non_canonical"
        raise FrameRefuse(code, str(e))
    return version, flags, value

def signing_bytes(frame_bytes): return SIGN_DOMAIN + frame_bytes
