"""Canonical binary encoding for .hum v1.6 (SPEC-v1.6-binary.md).

Until v1.5 the only canonical byte form in .hum was canonical JSON
text (``hum._canonical``): correct for signing, but verbose on
constrained or interplanetary links, unable to carry raw bytes
without base64 inflation, and -- for floats -- dependent on the
host language's decimal formatting. This module adds a second,
additive canonical form: a compact, deterministic, self-delimiting
binary encoding of the .hum data model whose bytes are identical
in every conforming implementation (Python here; Go, TypeScript,
and Rust reference implementations under ``sdk/``).

Design decisions (normative in SPEC-v1.6-binary.md):

- **One value, one byte string.** Every type has exactly one tag
  and exactly one encoding. Dict keys are sorted by their UTF-8
  bytes; varints are minimal-length LEB128; there are no optional
  fields, no padding, and no alternate spellings. The decoder is
  strict: overlong varints, duplicate or unsorted keys, trailing
  bytes, invalid UTF-8, unknown tags, and over-cap inputs are all
  refused with a structured :class:`BinaryError`. Nothing is
  repaired, guessed, or silently coerced.
- **Integers are bounded to signed 128-bit**
  (``-2**127 .. 2**127 - 1``), zigzag-varint encoded. Arbitrary
  precision was rejected deliberately: a bound every substrate can
  hold exactly (Python ``int`` checked, Go ``math/big`` or manual
  128-bit, TypeScript ``BigInt``, Rust ``i128``, C ``__int128``)
  beats a range only some machines can represent, and 128 bits
  covers counters, timestamps, 64-bit ids, and 128-bit ids with
  room to spare. Out-of-range integers fail closed on encode and
  on decode; larger magnitudes travel as ``bytes``/``string`` at
  the application layer, or under a future reserved tag.
- **Floats are pinned to IEEE 754 binary64**, 8 bytes big-endian,
  exactly the bit pattern. NaN and the infinities are refused on
  encode and on decode (they have no canonical payload and no
  place in a signed envelope); ``-0.0`` normalises to ``+0.0`` on
  encode and the ``-0.0`` bit pattern is refused on decode as
  non-canonical. A float is never an integer: ``1.0`` and ``1``
  encode differently and decode to different types. Subnormals
  and every other finite pattern round-trip bit-exactly.
- **Strings are UTF-8, unnormalised.** Combining sequences,
  astral-plane characters, and a leading U+FEFF are preserved
  byte-for-byte; no Unicode normalisation is applied in either
  direction (normalisation would make distinct strings collide
  under one signature). Lone surrogates cannot be encoded and
  surrogate/overlong UTF-8 cannot be decoded.
- **Bytes are a first-class type**, distinct from string: ``b"a"``
  and ``"a"`` never collide (the ambiguity canonical JSON had to
  refuse outright).
- **Caps fail closed.** Encoded size, nesting depth, node count,
  and per-container item count are capped (see ``MAX_*``); the
  decoder checks every length/count against the bytes actually
  remaining *before* allocating or recursing, so hostile input
  cannot force unbounded allocation, deep recursion, or a hang.
- **Domain separation.** Hashing/signing over the binary form
  always covers ``DOMAIN_PREFIX + encode(value)`` -- a prefix the
  canonical-JSON form never carries -- so a signature made over
  one canonical form can never verify over the other. Existing
  JSON wire formats, signatures, bundle ids, and sealed payloads
  are untouched; binary carriage is opt-in via the adapters here.

Manifests remain data, registered tools only, writes owner
approved, identity outside self: this module only encodes and
decodes values. It executes nothing.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import struct

try:
    from hum import HumError
except ImportError:  # pragma: no cover - package-relative import
    from .hum import HumError

BINARY_VERSION = 1

# Tags. 0x09..0xFF are reserved; a decoder must refuse them, so a
# future version can claim a tag without ambiguity.
TAG_NULL = 0x00
TAG_FALSE = 0x01
TAG_TRUE = 0x02
TAG_INT = 0x03
TAG_FLOAT = 0x04
TAG_STRING = 0x05
TAG_BYTES = 0x06
TAG_LIST = 0x07
TAG_DICT = 0x08

# Integer range: signed 128-bit, inclusive.
INT_MIN = -(2 ** 127)
INT_MAX = 2 ** 127 - 1

# Resource caps. These are part of the format: a conforming
# decoder refuses anything beyond them, and a conforming encoder
# never emits anything beyond them. Callers may lower (never
# raise) the size/depth/node caps per call.
MAX_ENCODED_BYTES = 16_777_216        # 16 MiB total encoded form
MAX_DEPTH = 64                        # nested containers
MAX_NODES = 1_000_000                 # values, keys excluded
MAX_ITEMS = 1_000_000                 # items/entries per container
MAX_KEY_BYTES = 1_048_576             # one dict key, UTF-8 bytes

# Optional transport framing for constrained links: magic, version,
# uvarint payload length, payload. Framing is carriage, not part
# of the canonical form; hashes/signatures never cover it.
FRAME_MAGIC = b"HUMB"
FRAME_VERSION = 1

# Domain-separation prefix for every hash/signature over the
# binary canonical form. Canonical JSON carries no prefix, so the
# two signing domains are disjoint by construction.
DOMAIN_PREFIX = b".hum/binary-canonical/v1\x00"

# Field name for an HMAC over the binary canonical form of an
# envelope, parallel to ``sig`` (which covers canonical JSON).
SIG_BINARY_FIELD = "sig_bin"

ERROR_CODES = (
    "bad_binary",            # generic malformed binary value
    "binary_type",           # value outside the data model
    "binary_int_range",      # integer outside signed 128-bit
    "binary_float",          # NaN / infinity / -0.0 pattern
    "binary_bad_utf8",       # invalid UTF-8 or lone surrogate
    "binary_bad_tag",        # reserved/unknown tag byte
    "binary_noncanonical",   # overlong varint, unsorted/dup keys
    "binary_truncated",      # input ends mid-value
    "binary_trailing",       # bytes after the top-level value
    "binary_too_large",      # size/node/item/key cap exceeded
    "binary_too_deep",       # nesting depth cap exceeded
    "bad_binary_frame",      # framing magic/version/length wrong
)

_SAFE_JSON_INT = 2 ** 53 - 1
_NOTATION_TAGS = ("$int", "$float_bits", "$bytes", "$dict")


class BinaryError(HumError):
    """Binary encoding/decoding failure with a stable code.

    Subclasses ``hum.HumError`` so existing ``except HumError``
    handlers keep working; ``code`` is the branchable part and is
    always one of :data:`ERROR_CODES`.
    """

    code = "bad_binary"


def _fail(message, code):
    raise BinaryError(message, code=code)


def _check_caps(max_bytes, max_depth, max_nodes):
    for name, value, hard in (
            ("max_bytes", max_bytes, MAX_ENCODED_BYTES),
            ("max_depth", max_depth, MAX_DEPTH),
            ("max_nodes", max_nodes, MAX_NODES)):
        if not isinstance(value, int) or isinstance(value, bool) \
                or not 1 <= value <= hard:
            _fail(f"{name} must be an int in 1..{hard}",
                  "binary_too_large")


# ---------------------------------------------------------------------------
# Varints: unsigned LEB128, minimal length only.
# ---------------------------------------------------------------------------

def _encode_uvarint(value: int) -> bytes:
    if value < 0x80:
        return bytes((value,))
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _append_uvarint(out: bytearray, value: int) -> None:
    """Append minimal LEB128 in place (v2.9 hot path: avoids a
    temporary bytes object per varint; bytes emitted are
    identical to _encode_uvarint)."""
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)


def _uvarint_len(value: int) -> int:
    length = 1
    while value >= 0x80:
        value >>= 7
        length += 1
    return length


# ---------------------------------------------------------------------------
# Encoder
# ---------------------------------------------------------------------------

class _Encoder:
    def __init__(self, max_bytes, max_depth, max_nodes):
        self.out = bytearray()
        self.max_bytes = max_bytes
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.nodes = 0

    def emit(self, chunk: bytes):
        self.out += chunk
        if len(self.out) > self.max_bytes:
            _fail("encoded form exceeds size cap", "binary_too_large")

    def encode(self, value, depth):
        # v2.9: appends directly to self.out (no per-chunk emit()
        # call or bytes([tag]) allocation) and checks the size
        # cap after each value, exactly where emit() checked it
        # after each chunk -- same bytes, same refusals, same cap
        # enforcement point per value.
        self.nodes += 1
        if self.nodes > self.max_nodes:
            _fail("value exceeds node cap", "binary_too_large")
        out = self.out
        kind = type(value)
        if value is None:
            out.append(TAG_NULL)
        elif value is True:
            out.append(TAG_TRUE)
        elif value is False:
            out.append(TAG_FALSE)
        elif kind is int or isinstance(value, int):
            if isinstance(value, bool):  # pragma: no cover
                _fail("boolean outside data model", "binary_type")
            if not INT_MIN <= value <= INT_MAX:
                _fail("integer outside signed 128-bit range",
                      "binary_int_range")
            zigzag = (value << 1) if value >= 0 else ((-value << 1) - 1)
            out.append(TAG_INT)
            _append_uvarint(out, zigzag)
        elif kind is float or isinstance(value, float):
            if math.isnan(value) or math.isinf(value):
                _fail("NaN and infinities have no canonical binary "
                      "form", "binary_float")
            if value == 0.0:
                value = 0.0  # normalise -0.0 to +0.0
            out.append(TAG_FLOAT)
            out += struct.pack(">d", value)
        elif kind is str or isinstance(value, str):
            if len(value) > self.max_bytes:
                _fail("string exceeds size cap", "binary_too_large")
            try:
                raw = value.encode("utf-8")
            except UnicodeEncodeError:
                _fail("string contains a lone surrogate",
                      "binary_bad_utf8")
            out.append(TAG_STRING)
            _append_uvarint(out, len(raw))
            out += raw
        elif kind is bytes or isinstance(value, bytes):
            if len(value) > self.max_bytes:
                _fail("bytes exceed size cap", "binary_too_large")
            out.append(TAG_BYTES)
            _append_uvarint(out, len(value))
            out += value
        elif kind is list or isinstance(value, list):
            if depth >= self.max_depth:
                _fail("nesting exceeds depth cap", "binary_too_deep")
            if len(value) > MAX_ITEMS:
                _fail("list exceeds item cap", "binary_too_large")
            out.append(TAG_LIST)
            _append_uvarint(out, len(value))
            if len(out) > self.max_bytes:
                _fail("encoded form exceeds size cap",
                      "binary_too_large")
            for item in value:
                self.encode(item, depth + 1)
            return
        elif kind is dict or isinstance(value, dict):
            if depth >= self.max_depth:
                _fail("nesting exceeds depth cap", "binary_too_deep")
            if len(value) > MAX_ITEMS:
                _fail("dict exceeds item cap", "binary_too_large")
            entries = []
            for key, item in value.items():
                if not isinstance(key, str):
                    _fail("dict keys must be strings", "binary_type")
                if len(key) > MAX_KEY_BYTES:
                    _fail("dict key exceeds size cap",
                          "binary_too_large")
                try:
                    raw_key = key.encode("utf-8")
                except UnicodeEncodeError:
                    _fail("dict key contains a lone surrogate",
                          "binary_bad_utf8")
                if len(raw_key) > MAX_KEY_BYTES:
                    _fail("dict key exceeds size cap",
                          "binary_too_large")
                entries.append((raw_key, item))
            entries.sort(key=lambda entry: entry[0])
            out.append(TAG_DICT)
            _append_uvarint(out, len(entries))
            if len(out) > self.max_bytes:
                _fail("encoded form exceeds size cap",
                      "binary_too_large")
            for raw_key, item in entries:
                _append_uvarint(out, len(raw_key))
                out += raw_key
                if len(out) > self.max_bytes:
                    _fail("encoded form exceeds size cap",
                          "binary_too_large")
                self.encode(item, depth + 1)
            return
        else:
            _fail(f"value outside the .hum binary data model: "
                  f"{type(value).__name__} (tuples, bytearray, sets "
                  f"and objects are refused; use list/bytes/dict)",
                  "binary_type")
        if len(out) > self.max_bytes:
            _fail("encoded form exceeds size cap", "binary_too_large")

def encode(value, *, max_bytes=MAX_ENCODED_BYTES,
           max_depth=MAX_DEPTH, max_nodes=MAX_NODES) -> bytes:
    """Encode ``value`` to its canonical binary form.

    ``value`` must be in the data model: ``None``, ``bool``,
    ``int`` (signed 128-bit), finite ``float``, ``str``, ``bytes``,
    ``list``, or ``dict`` with string keys, nested to at most
    ``max_depth`` containers. Anything else raises
    :class:`BinaryError`; nothing is coerced.
    """
    _check_caps(max_bytes, max_depth, max_nodes)
    encoder = _Encoder(max_bytes, max_depth, max_nodes)
    encoder.encode(value, 0)
    return bytes(encoder.out)


# ---------------------------------------------------------------------------
# Decoder (strict: canonical encodings only)
# ---------------------------------------------------------------------------

class _Decoder:
    def __init__(self, data, max_depth, max_nodes):
        self.data = data
        self.pos = 0
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.nodes = 0

    @property
    def remaining(self):
        return len(self.data) - self.pos

    def read_uvarint(self, *, limit, what):
        """Read a minimal LEB128 uvarint whose value must be
        ``<= limit``. At most 19 bytes (128 bits + slack checked
        against ``limit``); a 20th byte, a non-minimal spelling, or
        an over-limit value is refused before any allocation."""
        start = self.pos
        # Fast path (v2.9): one-byte varint, the common case for
        # lengths/counts/small ints. Minimal by construction;
        # limit check identical to the general path.
        if start < len(self.data):
            first = self.data[start]
            if first < 0x80:
                if first > limit:
                    _fail(f"{what} exceeds its cap",
                          "binary_too_large")
                self.pos = start + 1
                return first
        value = 0
        shift = 0
        for _ in range(19):
            if self.pos >= len(self.data):
                _fail(f"truncated {what}", "binary_truncated")
            byte = self.data[self.pos]
            self.pos += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                if self.pos - start != _uvarint_len(value):
                    _fail(f"non-minimal varint for {what}",
                          "binary_noncanonical")
                if value > limit:
                    _fail(f"{what} exceeds its cap",
                          "binary_too_large")
                return value
        _fail(f"varint for {what} is overlong",
              "binary_noncanonical")

    def read_bytes(self, length, what):
        if length > self.remaining:
            _fail(f"truncated {what}", "binary_truncated")
        raw = self.data[self.pos:self.pos + length]
        self.pos += length
        return raw

    def read_string(self, length, what):
        raw = self.read_bytes(length, what)
        try:
            # Strict UTF-8: overlong forms, encoded surrogates,
            # and code points above U+10FFFF are all refused.
            return raw.decode("utf-8"), raw
        except UnicodeDecodeError:
            _fail(f"{what} is not valid UTF-8", "binary_bad_utf8")

    def decode(self, depth):
        self.nodes += 1
        if self.nodes > self.max_nodes:
            _fail("value exceeds node cap", "binary_too_large")
        if self.pos >= len(self.data):
            _fail("truncated value", "binary_truncated")
        tag = self.data[self.pos]
        self.pos += 1
        if tag == TAG_NULL:
            return None
        if tag == TAG_FALSE:
            return False
        if tag == TAG_TRUE:
            return True
        if tag == TAG_INT:
            zigzag = self.read_uvarint(limit=2 ** 128 - 1,
                                        what="integer")
            if zigzag & 1:
                return -((zigzag + 1) >> 1)
            return zigzag >> 1
        if tag == TAG_FLOAT:
            raw = self.read_bytes(8, "float")
            bits = int.from_bytes(raw, "big")
            exponent = (bits >> 52) & 0x7FF
            if exponent == 0x7FF:
                _fail("NaN/infinity float pattern refused",
                      "binary_float")
            if bits == 0x8000_0000_0000_0000:
                _fail("-0.0 is not canonical; +0.0 is the only zero",
                      "binary_noncanonical")
            return struct.unpack(">d", raw)[0]
        if tag == TAG_STRING:
            length = self.read_uvarint(limit=MAX_ENCODED_BYTES,
                                        what="string length")
            text, _ = self.read_string(length, "string")
            return text
        if tag == TAG_BYTES:
            length = self.read_uvarint(limit=MAX_ENCODED_BYTES,
                                        what="bytes length")
            return bytes(self.read_bytes(length, "bytes"))
        if tag == TAG_LIST:
            if depth >= self.max_depth:
                _fail("nesting exceeds depth cap", "binary_too_deep")
            count = self.read_uvarint(limit=MAX_ITEMS,
                                       what="list count")
            # Every item is at least one byte; a count larger than
            # the remaining input is truncated by construction.
            # Refuse before looping/allocating.
            if count > self.remaining:
                _fail("truncated list", "binary_truncated")
            return [self.decode(depth + 1) for _ in range(count)]
        if tag == TAG_DICT:
            if depth >= self.max_depth:
                _fail("nesting exceeds depth cap", "binary_too_deep")
            count = self.read_uvarint(limit=MAX_ITEMS,
                                       what="dict count")
            # Every entry is at least two bytes (key length + value
            # tag, with an empty key).
            if count > self.remaining // 2 and count > 0:
                _fail("truncated dict", "binary_truncated")
            result = {}
            previous_key = None
            for _ in range(count):
                key_len = self.read_uvarint(limit=MAX_KEY_BYTES,
                                             what="key length")
                key, raw_key = self.read_string(key_len, "dict key")
                if previous_key is not None \
                        and raw_key <= previous_key:
                    _fail("dict keys must be strictly increasing "
                          "by UTF-8 bytes (duplicate or unsorted "
                          "key)", "binary_noncanonical")
                previous_key = raw_key
                result[key] = self.decode(depth + 1)
            return result
        _fail(f"unknown/reserved tag 0x{tag:02x}", "binary_bad_tag")


def decode(data, *, max_bytes=MAX_ENCODED_BYTES,
           max_depth=MAX_DEPTH, max_nodes=MAX_NODES):
    """Decode canonical binary ``data`` to a value, strictly.

    Refuses (with :class:`BinaryError`) trailing bytes, truncated
    or non-canonical encodings, invalid UTF-8, reserved tags, and
    anything over the caps. ``data`` must be ``bytes`` (a
    ``bytearray``/``memoryview`` is copied first only if the caller
    converts it; this function does not guess).
    """
    _check_caps(max_bytes, max_depth, max_nodes)
    if not isinstance(data, (bytes, bytearray)):
        _fail(f"decode requires bytes, got {type(data).__name__}",
              "binary_type")
    if len(data) > max_bytes:
        _fail("encoded form exceeds size cap", "binary_too_large")
    if not data:
        _fail("empty input is not a value", "binary_truncated")
    decoder = _Decoder(data if type(data) is bytes else bytes(data),
                       max_depth, max_nodes)
    value = decoder.decode(0)
    if decoder.pos != len(decoder.data):
        _fail("trailing bytes after top-level value",
              "binary_trailing")
    return value


def is_canonical(data) -> bool:
    """True iff ``data`` is exactly the canonical encoding of some
    value (strict decode, then byte-identical re-encode)."""
    try:
        return encode(decode(data)) == bytes(data)
    except (BinaryError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Framing (optional carriage for constrained links)
# ---------------------------------------------------------------------------

def encode_framed(value, **caps) -> bytes:
    """``FRAME_MAGIC + version + uvarint(len) + encode(value)``."""
    payload = encode(value, **caps)
    return (FRAME_MAGIC + bytes([FRAME_VERSION])
            + _encode_uvarint(len(payload)) + payload)


def decode_framed(data, **caps):
    """Inverse of :func:`encode_framed`; strict about magic,
    version, declared length, and trailing bytes."""
    if not isinstance(data, (bytes, bytearray)):
        _fail(f"decode_framed requires bytes, got "
              f"{type(data).__name__}", "binary_type")
    data = bytes(data)
    header = len(FRAME_MAGIC) + 1
    if len(data) < header + 1 or data[:len(FRAME_MAGIC)] != FRAME_MAGIC:
        _fail("missing HUMB frame magic", "bad_binary_frame")
    if data[len(FRAME_MAGIC)] != FRAME_VERSION:
        _fail(f"unknown frame version {data[len(FRAME_MAGIC)]}",
              "bad_binary_frame")
    probe = _Decoder(data, MAX_DEPTH, MAX_NODES)
    probe.pos = header
    try:
        length = probe.read_uvarint(limit=MAX_ENCODED_BYTES,
                                     what="frame length")
    except BinaryError as exc:
        raise BinaryError(str(exc), code="bad_binary_frame") from exc
    if probe.remaining != length:
        _fail("frame length does not match remaining bytes",
              "bad_binary_frame")
    return decode(data[probe.pos:], **caps)


# ---------------------------------------------------------------------------
# Domain-separated hashing / signing, and envelope/bundle adapters.
# Existing JSON canonical signatures are untouched and disjoint.
# ---------------------------------------------------------------------------

def signing_bytes(value) -> bytes:
    """The exact bytes a hash/signature over the binary canonical
    form covers: ``DOMAIN_PREFIX + encode(value)``."""
    return DOMAIN_PREFIX + encode(value)


def hash_value(value) -> str:
    """SHA-256 hex of :func:`signing_bytes` (domain-separated from
    every canonical-JSON hash in .hum)."""
    return hashlib.sha256(signing_bytes(value)).hexdigest()


def _secret_bytes(secret):
    if isinstance(secret, str):
        try:
            secret = secret.encode("utf-8")
        except UnicodeEncodeError:
            _fail("secret is not valid text", "bad_binary")
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        _fail("signing requires a non-empty secret", "bad_binary")
    return bytes(secret)


def sign_value_hmac(value, secret) -> str:
    """HMAC-SHA256 hex over :func:`signing_bytes`. Uses only
    ``hashlib``/``hmac`` from the standard library."""
    return hmac.new(_secret_bytes(secret), signing_bytes(value),
                    hashlib.sha256).hexdigest()


def verify_value_hmac(value, secret, signature) -> bool:
    """Constant-time check of :func:`sign_value_hmac`. A signature
    made over canonical JSON never verifies here, and vice versa,
    because the covered bytes differ by the domain prefix."""
    if not isinstance(signature, str):
        return False
    try:
        expected = sign_value_hmac(value, secret)
    except BinaryError:
        return False
    return hmac.compare_digest(
        signature.encode("utf-8", "surrogatepass"),
        expected.encode())


def envelope_to_binary(envelope: dict, *, framed=False) -> bytes:
    """Adapter: envelope dict -> binary canonical bytes (optionally
    framed). Additive only; the JSON envelope wire format and its
    ``sig`` are unchanged. A binary-carried envelope may hold
    ``bytes`` values JSON cannot; receivers must still run the
    usual envelope validation on the decoded dict."""
    if not isinstance(envelope, dict):
        _fail("envelope must be an object", "binary_type")
    return encode_framed(envelope) if framed else encode(envelope)


def binary_to_envelope(data, *, framed=False) -> dict:
    """Adapter: binary canonical bytes -> envelope dict. Refuses a
    top-level value that is not an object."""
    value = decode_framed(data) if framed else decode(data)
    if not isinstance(value, dict):
        _fail("binary envelope is not an object", "binary_type")
    return value


def sign_envelope_binary(envelope: dict, secret) -> dict:
    """Return a copy carrying ``sig_bin``: HMAC-SHA256 over the
    domain-separated binary canonical form of every field except
    ``sig_bin`` itself (``sig``, if present, is covered as data).
    Parallel to ``hum.sign_envelope``; the two signatures live in
    disjoint domains and cannot be substituted for each other."""
    if not isinstance(envelope, dict):
        _fail("envelope must be an object", "binary_type")
    body = {k: v for k, v in envelope.items()
            if k != SIG_BINARY_FIELD}
    signed = dict(envelope)
    signed[SIG_BINARY_FIELD] = sign_value_hmac(body, secret)
    return signed


def verify_envelope_binary(envelope, secret) -> bool:
    """Check ``sig_bin`` (see :func:`sign_envelope_binary`)."""
    if not isinstance(envelope, dict):
        return False
    signature = envelope.get(SIG_BINARY_FIELD)
    body = {k: v for k, v in envelope.items()
            if k != SIG_BINARY_FIELD}
    try:
        return verify_value_hmac(body, secret, signature)
    except BinaryError:
        return False


def bundle_to_binary(bundle: dict, *, framed=False) -> bytes:
    """Adapter: bundle dict -> binary canonical bytes. The bundle
    format, its JSON-canonical ``bundle_id``, and payload-size
    accounting are unchanged; this is carriage only. The wire
    integration point for a future bundle format revision is a
    ``payload_encoding: "hum-binary-v1"`` field naming this form
    -- deliberately not added to format "1", whose validators
    refuse unknown fields."""
    if not isinstance(bundle, dict):
        _fail("bundle must be an object", "binary_type")
    return encode_framed(bundle) if framed else encode(bundle)


def binary_to_bundle(data, *, framed=False) -> dict:
    """Adapter: binary canonical bytes -> bundle dict (validate
    with ``hum_bundle.validate_bundle`` as usual)."""
    value = decode_framed(data) if framed else decode(data)
    if not isinstance(value, dict):
        _fail("binary bundle is not an object", "binary_type")
    return value


def bundle_core_hash_binary(bundle: dict) -> str:
    """Domain-separated SHA-256 of a bundle's immutable core in
    binary canonical form. Distinct from ``hum_bundle.bundle_id_of``
    (canonical JSON) by construction; the two ids must never be
    interchanged."""
    try:
        import hum_bundle
    except ImportError:  # pragma: no cover
        from . import hum_bundle
    core = {k: bundle[k] for k in hum_bundle._CORE_FIELDS}
    return hash_value(core)


# ---------------------------------------------------------------------------
# JSON notation for binary values (test vectors / JSON carriage).
# Plain JSON for null/bool/safe-int/string/list/dict; tagged
# single-key objects for the values JSON cannot spell exactly.
# This notation is NOT a wire format and is never signed.
# ---------------------------------------------------------------------------

def to_json_notation(value):
    """Lossless JSON-able spelling of a binary-model value.

    ``bytes`` -> ``{"$bytes": hex}``; ``float`` ->
    ``{"$float_bits": 16-hex}`` (exact bits, so -0.0 is spelled
    before normalisation is visible); integers outside the JSON
    safe range -> ``{"$int": decimal}``; a dict that would collide
    with a tag -> ``{"$dict": [[key, value], ...]}`` sorted by key
    bytes. Raises :class:`BinaryError` for values outside the
    model (via the same checks as :func:`encode`).
    """
    encode(value)  # validate model/caps/range exactly once
    return _to_notation(value)


def _to_notation(value):
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        if -_SAFE_JSON_INT <= value <= _SAFE_JSON_INT:
            return value
        return {"$int": str(value)}
    if isinstance(value, float):
        if value == 0.0:
            value = 0.0
        return {"$float_bits": struct.pack(">d", value).hex()}
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if isinstance(value, list):
        return [_to_notation(item) for item in value]
    # dict
    if any(key in _NOTATION_TAGS for key in value):
        pairs = sorted(value.items(),
                       key=lambda kv: kv[0].encode("utf-8"))
        return {"$dict": [[k, _to_notation(v)] for k, v in pairs]}
    return {k: _to_notation(v) for k, v in value.items()}


def from_json_notation(notation):
    """Inverse of :func:`to_json_notation`, strict: plain JSON
    floats are refused (spell floats as ``$float_bits`` so no
    decimal rounding can creep in), plain ints must be in the
    JSON safe range (spell larger as ``$int``), tagged forms must
    be exact, and the result must encode canonically."""
    value = _from_notation(notation, 0)
    encode(value)  # range/caps/float rules, one place
    return value


def _from_notation(notation, depth):
    if depth > MAX_DEPTH:
        _fail("notation nesting exceeds depth cap", "binary_too_deep")
    if isinstance(notation, str):
        if len(notation) > MAX_ENCODED_BYTES:
            _fail("notation string exceeds size cap",
                  "binary_too_large")
        return notation
    if notation is None or isinstance(notation, bool):
        return notation
    if isinstance(notation, int):
        if not -_SAFE_JSON_INT <= notation <= _SAFE_JSON_INT:
            _fail("plain notation int outside JSON safe range; "
                  "use $int", "binary_int_range")
        return notation
    if isinstance(notation, float):
        _fail("plain notation floats are refused; use $float_bits",
              "binary_float")
    if isinstance(notation, list):
        if len(notation) > MAX_ITEMS:
            _fail("notation list exceeds item cap", "binary_too_large")
        return [_from_notation(item, depth + 1) for item in notation]
    if isinstance(notation, dict):
        if len(notation) > MAX_ITEMS:
            _fail("notation dict exceeds item cap", "binary_too_large")
        if len(notation) == 1:
            (tag, payload), = notation.items()
            if tag == "$int":
                if not isinstance(payload, str) or not payload \
                        or len(payload) > 40 \
                        or not payload.lstrip("-").isdigit() \
                        or payload in ("-", "-0") \
                        or (len(payload.lstrip("-")) > 1
                            and payload.lstrip("-")[0] == "0"):
                    _fail("malformed $int notation", "bad_binary")
                return int(payload)
            if tag == "$float_bits":
                if not isinstance(payload, str) \
                        or len(payload) != 16:
                    _fail("malformed $float_bits notation",
                          "bad_binary")
                try:
                    raw = bytes.fromhex(payload)
                except ValueError:
                    _fail("malformed $float_bits notation",
                          "bad_binary")
                return struct.unpack(">d", raw)[0]
            if tag == "$bytes":
                if not isinstance(payload, str) \
                        or len(payload) > 2 * MAX_ENCODED_BYTES \
                        or len(payload) % 2:
                    _fail("malformed $bytes notation", "bad_binary")
                try:
                    return bytes.fromhex(payload)
                except ValueError:
                    _fail("malformed $bytes notation", "bad_binary")
            if tag == "$dict":
                if not isinstance(payload, list) \
                        or len(payload) > MAX_ITEMS:
                    _fail("malformed $dict notation", "bad_binary")
                result = {}
                for pair in payload:
                    if not isinstance(pair, list) or len(pair) != 2 \
                            or not isinstance(pair[0], str):
                        _fail("malformed $dict notation",
                              "bad_binary")
                    if pair[0] in result:
                        _fail("duplicate key in $dict notation",
                              "binary_noncanonical")
                    result[pair[0]] = _from_notation(pair[1],
                                                      depth + 1)
                return result
        if not all(isinstance(k, str) for k in notation):
            _fail("notation keys must be strings", "binary_type")
        return {k: _from_notation(v, depth + 1)
                for k, v in notation.items()}
    _fail(f"notation value outside the model: "
          f"{type(notation).__name__}", "binary_type")
