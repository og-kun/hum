"""Binary framing (draft) — ONE frame format, reconciled.

The earlier draft frame (magic "HUM\\0" + varint version/flags/length,
signing domain "hum-frame-v2\\0") is SUPERSEDED by the reconciled
frame in hum_binary_reconciled: "HUMB" + version byte + uvarint len.
Two frame formats / two signing domains for the same payload was the
defect; this module is now a thin, strict wrapper over the reconciled
codec so there is exactly one wire format and one signing domain
(".hum/binary-canonical/v{version}\\0" || frame bytes).

Compat rule kept: a buffer NOT starting with "HUMB" is a v1 bare
value, labeled version 1, and v2-only tags (0x09-0x0E) anywhere inside
it refuse schema_mismatch — never silently upgraded. Flags: the
reconciled frame has no flags field; nonzero flags refuse
unknown_critical_extension rather than being dropped.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hum_binary_reconciled as _B
from hum_binary_reconciled import Refuse

MAGIC = b"HUMB"
SUPPORTED = (1, 2)
MAX_PAYLOAD = _B.MAX_SIZE
SIGN_DOMAIN = b".hum/binary-canonical/v2\x00"

class FrameRefuse(Refuse):
    def __init__(self, code, msg=""):
        super().__init__(code, msg or code)

def frame(value, version=2, flags=0):
    if type(version) is not int or version not in SUPPORTED:
        raise FrameRefuse("unsupported_version")
    if type(flags) is not int:
        raise FrameRefuse("binary_type",
                          "flags must be exact int 0")
    if flags:
        raise FrameRefuse("unknown_critical_extension",
                          "reconciled frame has no flags field")
    try:
        return _B.frame(value, version=version)
    except Refuse as e:
        if version == 1 and e.code == "binary_bad_tag":
            raise FrameRefuse("schema_mismatch", "v2 tag in v1 frame")
        raise FrameRefuse(e.code, str(e))

def unframe(data, known_extensions=(), max_payload=MAX_PAYLOAD,
            expect_schema=None, known_schemas=None):
    """Return (version, flags, value). flags is always 0 (no such
    field); kept in the tuple so callers cannot invent flag semantics.
    Fail-closed on every defect."""
    if type(data) not in (bytes, bytearray):
        raise FrameRefuse("binary_type", "frame input must be bytes")
    data = bytes(data)
    if type(max_payload) is not int or max_payload < 0:
        raise FrameRefuse("frame_oversize", "bad max_payload")
    if not data.startswith(MAGIC):
        # v1 bare value; refuse v2 tags rather than guessing.
        if len(data) > max_payload:
            raise FrameRefuse("frame_oversize")
        try:
            return 1, 0, _B.decode_v1(
                data, known_extensions=known_extensions,
                max_size=max_payload, expect_schema=expect_schema,
                known_schemas=known_schemas)
        except Refuse as e:
            code = {"binary_bad_tag": "schema_mismatch",
                    "binary_truncated": "frame_truncated",
                    "binary_too_large": "frame_oversize"}.get(
                        e.code, e.code)
            raise FrameRefuse(code, str(e))
    try:
        version, value = _B.unframe(
            data, known_extensions=known_extensions,
            max_size=max_payload, expect_schema=expect_schema,
                known_schemas=known_schemas)
    except Refuse as e:
        code = {"bad_binary_frame": "non_canonical",
                "binary_truncated": "frame_truncated",
                "binary_too_large": "frame_oversize"}.get(e.code, e.code)
        # Length-field mismatch / short header reads as truncated.
        if e.code == "bad_binary_frame" and \
                ("truncated" in str(e) or "short" in str(e)):
            code = "frame_truncated"
        raise FrameRefuse(code, str(e))
    return version, 0, value

def signing_bytes(frame_bytes, known_extensions=(),
                  max_payload=MAX_PAYLOAD, expect_schema=None,
                  known_schemas=None):
    """Signing bytes for an already-framed value: the frame is parsed
    and re-framed canonically first, so non-canonical or mis-versioned
    bytes can never be signed under this domain. A schema-bound frame
    needs its expectation here too — signing must not become the
    path that skips manifest verification."""
    version, _flags, value = unframe(
        frame_bytes, known_extensions=known_extensions,
        max_payload=max_payload, expect_schema=expect_schema,
        known_schemas=known_schemas)
    return _B.signing_bytes(value, version=version)
