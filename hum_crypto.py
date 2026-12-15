"""End-to-end payload encryption for .hum v0.7.

Crypto path, honestly: Python's stdlib has no X25519/AES and the
``cryptography`` package is not a .hum dependency. When an ``openssl``
binary is available, key agreement is real X25519 through OpenSSL's
own CLI and bulk encryption is AES-256-CTR through ``openssl enc``.
``openssl enc`` refuses AEAD ciphers, so authenticity is the standard
encrypt-then-MAC composition: HKDF-SHA256 (RFC 5869, built on stdlib
HMAC) derives independent encryption and MAC keys from the X25519
shared secret, and HMAC-SHA256 covers AAD || IV || ciphertext. No
primitive is implemented here; HKDF/EtM are standard compositions of
HMAC, and every step is verified before plaintext is released.

Construction (sealed payload v1):
  ephemeral X25519 keypair (fresh per payload -> forward secrecy
  against later sender compromise; recipient static-key compromise
  still exposes past payloads, documented in docs/E2E.md)
  shared  = X25519(ephemeral_private, recipient_public)
  salt    = SHA256(ephemeral_public_pem || recipient_public_pem)
  keys    = HKDF-SHA256(shared, salt, info="hum-e2e-v1", 64 bytes)
  ct      = AES-256-CTR(enc_key, random IV, plaintext)
  tag     = HMAC-SHA256(mac_key, AAD || IV || ct)

Without openssl, sealing/opening raise ``crypto_unavailable`` rather
than pretending. There is no symmetric fallback for E2E: a shared
secret the relay might also hold is not end-to-end.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import queue
import secrets
import shutil
import subprocess
import tempfile
import threading

try:
    from hum_identity import IdentityError, fingerprint_of
    from hum_limits import (
        MAX_AAD_BYTES, MAX_FINGERPRINT_CHARS, MAX_KEY_FILE_BYTES,
        MAX_NAME_CHARS, MAX_PADDING_BYTES, MAX_PUBLIC_KEY_CHARS,
        MAX_SEALED_CIPHERTEXT_BYTES, MAX_SEALED_PLAINTEXT_BYTES,
        LimitsError, atomic_write_bytes, read_capped)
except ImportError:  # pragma: no cover
    from .hum_identity import IdentityError, fingerprint_of
    from .hum_limits import (
        MAX_AAD_BYTES, MAX_FINGERPRINT_CHARS, MAX_KEY_FILE_BYTES,
        MAX_NAME_CHARS, MAX_PADDING_BYTES, MAX_PUBLIC_KEY_CHARS,
        MAX_SEALED_CIPHERTEXT_BYTES, MAX_SEALED_PLAINTEXT_BYTES,
        LimitsError, atomic_write_bytes, read_capped)

MAX_RETIRED_KEYS = 16
# Base64 expands 3 bytes to 4 chars; refuse on encoded length
# before decoding (declared size >> actual never allocates).
MAX_CIPHERTEXT_B64_CHARS = (MAX_SEALED_CIPHERTEXT_BYTES // 3 + 1) * 4

SEALED_VERSION = 1
PADDING_BUCKETS = (256, 1024, 4096)
SEALED_ALG = "x25519-hkdf-sha256-aes256ctr-hmacsha256"
_ENCRYPTION_BACKEND = "x25519-openssl"
_INFO = b"hum-e2e-v1"

_OPENSSL = None
_X25519 = None


def _openssl() -> str:
    global _OPENSSL
    if _OPENSSL is None:
        _OPENSSL = shutil.which("openssl") or ""
    return _OPENSSL


def x25519_available() -> bool:
    global _X25519
    if _X25519 is None:
        exe = _openssl()
        if not exe:
            _X25519 = False
        else:
            try:
                out = subprocess.run(
                    [exe, "list", "-public-key-algorithms"],
                    capture_output=True, text=True, timeout=5)
                _X25519 = "X25519" in (out.stdout + out.stderr).upper()
            except (OSError, subprocess.SubprocessError):
                _X25519 = False
    return _X25519


def _run(args, data: bytes = b"") -> bytes:
    exe = _openssl()
    if not exe:
        raise IdentityError(
            "openssl binary not available; E2E encryption needs it",
            code="crypto_unavailable",
            hint="Install openssl >= 1.1.1, or send unsealed only "
                 "where relays are trusted.")
    proc = subprocess.run([exe] + args, input=data, capture_output=True,
                          timeout=10)
    if proc.returncode != 0:
        raise IdentityError(
            "openssl failed: "
            + proc.stderr.decode("utf-8", "replace")[:200],
            code="crypto_unavailable")
    return proc.stdout


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes,
                 length: int) -> bytes:
    """RFC 5869 HKDF over stdlib HMAC-SHA256."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _aes256ctr(key: bytes, iv: bytes, data: bytes) -> bytes:
    return _run(["enc", "-aes-256-ctr", "-K", key.hex(),
                 "-iv", iv.hex(), "-nopad"], data)


def _derive(private_pem: bytes, peer_public_pem: str) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        key = os.path.join(td, "key.pem")
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, private_pem)
        finally:
            os.close(fd)
        peer = os.path.join(td, "peer.pem")
        with open(peer, "w", encoding="utf-8") as f:
            f.write(peer_public_pem)
        return _run(["pkeyutl", "-derive", "-inkey", key,
                     "-peerkey", peer])


def _generate_keypair() -> tuple:
    if not x25519_available():
        raise IdentityError(
            "X25519 requested but openssl with X25519 support was "
            "not found", code="crypto_unavailable",
            hint="Install openssl >= 1.1.1 for E2E encryption.")
    private_pem = _run(["genpkey", "-algorithm", "X25519"])
    public_pem = _run(["pkey", "-pubout"], private_pem).decode()
    return private_pem, public_pem


class _EphemeralPool:
    """Pre-generated single-use ephemeral keypairs. Key generation
    is two openssl subprocesses; pooling moves that cost off the
    seal critical path without ever reusing an ephemeral key. A
    background thread refills to ``size``; when the pool is empty
    (cold start, burst), sealing generates synchronously."""

    def __init__(self, size: int = 8):
        if type(size) is not int or not 1 <= size <= 64:
            raise IdentityError("ephemeral pool size out of bounds",
                                code="bad_crypto")
        self.size = size
        self._pool: "queue.Queue" = queue.Queue(maxsize=size)
        self._started = False
        self._lock = threading.Lock()

    def _refill(self):
        while True:
            try:
                pair = _generate_keypair()
            except IdentityError:
                return
            self._pool.put(pair)  # blocks when full: backpressure

    def get(self) -> tuple:
        if not self._started:
            with self._lock:
                if not self._started:
                    self._started = True
                    threading.Thread(target=self._refill,
                                     daemon=True,
                                     name="hum-ephemeral-pool").start()
        try:
            return self._pool.get_nowait()
        except queue.Empty:
            return _generate_keypair()


_EPHEMERAL_POOL = _EphemeralPool()


class EncryptionKeypair:
    """One machine's X25519 receiving key, plus retired predecessors.

    Rotation generates a fresh keypair and keeps up to ``keep``
    previous private keys so payloads sealed to the old fingerprint
    still open during the grace period. New payloads always seal to
    the current fingerprint."""

    def __init__(self, name: str, private_pem: bytes, public_pem: str,
                 previous: list = None):
        if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME_CHARS \
                or not isinstance(private_pem, (bytes, bytearray)) \
                or not 0 < len(private_pem) <= MAX_KEY_FILE_BYTES \
                or not isinstance(public_pem, str) \
                or not 0 < len(public_pem) <= MAX_PUBLIC_KEY_CHARS \
                or (previous is not None
                    and (not isinstance(previous, (list, tuple))
                         or len(previous) > MAX_RETIRED_KEYS)):
            raise IdentityError("encryption keypair out of bounds",
                                code="bad_identity")
        self.name = name
        self.backend = _ENCRYPTION_BACKEND
        self._private = private_pem
        self.public_key_pem = public_pem
        self.fingerprint = fingerprint_of(self.backend,
                                          public_pem.encode())
        # previous: list of (private_pem, public_pem), newest first
        self._previous = list(previous or [])

    @classmethod
    def generate(cls, name: str) -> "EncryptionKeypair":
        private_pem, public_pem = _generate_keypair()
        return cls(name, private_pem, public_pem)

    def public_record(self) -> dict:
        return {"name": self.name, "backend": self.backend,
                "fingerprint": self.fingerprint,
                "public_key": self.public_key_pem}

    @property
    def fingerprints(self) -> list:
        return [self.fingerprint] + [
            fingerprint_of(self.backend, pub.encode())
            for _priv, pub in self._previous]

    def rotate(self, keep: int = 3) -> dict:
        """Fresh keypair; old key retained for decrypt grace.
        Returns the new public record."""
        if type(keep) is not int or not 0 <= keep <= MAX_RETIRED_KEYS:
            raise IdentityError("keep out of bounds",
                                code="bad_identity")
        self._previous = ([(self._private, self.public_key_pem)]
                          + self._previous)[:keep]
        self._private, self.public_key_pem = _generate_keypair()
        self.fingerprint = fingerprint_of(
            self.backend, self.public_key_pem.encode())
        return self.public_record()

    def _private_for(self, fingerprint: str):
        if fingerprint == self.fingerprint:
            return self._private, self.public_key_pem
        for priv, pub in self._previous:
            if fingerprint_of(self.backend, pub.encode()) == fingerprint:
                return priv, pub
        return None

    # -- persistence (private material 0600, never in state.json) -----
    def save(self, directory: str) -> str:
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "encryption.json")
        record = {
            "name": self.name, "backend": self.backend,
            "fingerprint": self.fingerprint,
            "public_key": self.public_key_pem,
            "private_material_b64":
                base64.b64encode(self._private).decode(),
            "previous": [
                {"public_key": pub,
                 "private_material_b64":
                     base64.b64encode(priv).decode()}
                for priv, pub in self._previous],
        }
        atomic_write_bytes(path, json.dumps(record, indent=2).encode(),
                           mode=0o600)
        return path

    @classmethod
    def load(cls, directory: str) -> "EncryptionKeypair":
        path = os.path.join(directory, "encryption.json")
        try:
            record = json.loads(read_capped(path, MAX_KEY_FILE_BYTES))
            if not isinstance(record, dict) \
                    or not isinstance(record.get("previous") or [],
                                      list) \
                    or len(record.get("previous") or []) \
                    > MAX_RETIRED_KEYS:
                raise ValueError("encryption record malformed")
            previous = [
                (base64.b64decode(p["private_material_b64"],
                                  validate=True),
                 p["public_key"])
                for p in record.get("previous") or []]
            kp = cls(record["name"],
                     base64.b64decode(
                         record["private_material_b64"], validate=True),
                     record["public_key"], previous=previous)
        except IdentityError:
            raise
        except (OSError, ValueError, KeyError, TypeError,
                LimitsError) as e:
            raise IdentityError(
                f"stored encryption key unreadable/corrupt: {e}",
                code="identity_corrupt") from e
        if kp.fingerprint != record.get("fingerprint"):
            raise IdentityError(
                "stored encryption key fingerprint mismatch",
                code="identity_corrupt")
        return kp

    @classmethod
    def load_or_generate(cls, directory: str,
                         name: str) -> "EncryptionKeypair":
        if os.path.exists(os.path.join(directory, "encryption.json")):
            kp = cls.load(directory)
            if kp.name != name:
                raise IdentityError(
                    f"stored encryption key is for {kp.name!r}, "
                    f"not {name!r}", code="identity_changed")
            return kp
        kp = cls.generate(name)
        kp.save(directory)
        return kp

    def open(self, sealed: dict, aad: bytes = b"") -> bytes:
        return open_payload(self, sealed, aad=aad)


def _check_record(record) -> None:
    if not isinstance(record, dict) \
            or record.get("backend") != _ENCRYPTION_BACKEND \
            or not isinstance(record.get("name"), str) \
            or not 0 < len(record["name"]) <= MAX_NAME_CHARS \
            or not isinstance(record.get("fingerprint"), str) \
            or not 0 < len(record["fingerprint"]) \
            <= MAX_FINGERPRINT_CHARS \
            or not isinstance(record.get("public_key"), str) \
            or not record.get("public_key") \
            or len(record["public_key"]) > MAX_PUBLIC_KEY_CHARS \
            or fingerprint_of(_ENCRYPTION_BACKEND,
                              record["public_key"].encode()) \
            != record.get("fingerprint"):
        raise IdentityError(
            "recipient encryption record is incomplete or its key "
            "does not match its fingerprint",
            code="bad_recipient",
            hint="Handshake the destination machine and seal to the "
                 "encryption_record it advertises.")



def _pad_plaintext(plaintext: bytes, padding) -> tuple:
    """Frame + zero-pad to a bucket. Returns (padded, bucket_size).
    padding: None/False = no padding (raw, v0.7 wire); True = smallest
    bucket that fits, else next 4096 multiple; int = exact bucket."""
    if padding is None or padding is False:
        return bytes(plaintext), 0
    if len(plaintext) > MAX_SEALED_PLAINTEXT_BYTES:
        raise IdentityError("plaintext exceeds size bound",
                            code="too_large")
    framed = len(plaintext).to_bytes(4, "big") + bytes(plaintext)
    if padding is True:
        size = next((b for b in PADDING_BUCKETS if b >= len(framed)),
                    ((len(framed) + 4095) // 4096) * 4096)
    elif isinstance(padding, int) and padding in PADDING_BUCKETS:
        size = padding
        if len(framed) > size:
            raise IdentityError(
                f"payload of {len(plaintext)} bytes does not fit "
                f"padding bucket {size}", code="bad_padding",
                hint="Use padding=True or a larger bucket.")
    else:
        raise IdentityError(
            f"padding must be True or one of {PADDING_BUCKETS}",
            code="bad_padding")
    return framed + b"\x00" * (size - len(framed)), size


def _unpad_plaintext(padded: bytes) -> bytes:
    if len(padded) < 4:
        raise IdentityError("padded payload too short",
                            code="decrypt_failed")
    n = int.from_bytes(padded[:4], "big")
    if 4 + n > len(padded) or any(padded[4 + n:]):
        raise IdentityError("padded payload framing invalid",
                            code="decrypt_failed")
    return padded[4:4 + n]


def seal_payload(recipient_record: dict, plaintext: bytes,
                 aad: bytes = b"", padding=None) -> dict:
    """Seal ``plaintext`` to a recipient's public record. Relays
    carrying the result see only ciphertext plus routing metadata."""
    _check_record(recipient_record)
    if not isinstance(plaintext, (bytes, bytearray)) \
            or len(plaintext) > MAX_SEALED_PLAINTEXT_BYTES:
        raise IdentityError("plaintext must be bounded bytes",
                            code="bad_payload")
    if not isinstance(aad, (bytes, bytearray)) \
            or len(aad) > MAX_AAD_BYTES:
        raise IdentityError("aad must be bounded bytes",
                            code="bad_payload")
    aad = bytes(aad)
    ephemeral_private, ephemeral_public = _EPHEMERAL_POOL.get()
    shared = _derive(ephemeral_private, recipient_record["public_key"])
    if len(shared) != 32 or not any(shared):
        raise IdentityError("key agreement produced a weak secret",
                            code="crypto_unavailable")
    salt = hashlib.sha256(
        ephemeral_public.encode()
        + recipient_record["public_key"].encode()).digest()
    keys = _hkdf_sha256(shared, salt, _INFO, 64)
    plaintext, bucket = _pad_plaintext(bytes(plaintext), padding)
    iv = secrets.token_bytes(16)
    ciphertext = _aes256ctr(keys[:32], iv, plaintext)
    tag = hmac.new(keys[32:], aad + iv + ciphertext,
                   hashlib.sha256).digest()
    return {
        "v": SEALED_VERSION,
        "alg": SEALED_ALG,
        "recipient": recipient_record.get("name"),
        "recipient_fingerprint": recipient_record["fingerprint"],
        "ephemeral_public_key": ephemeral_public,
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "tag": base64.b64encode(tag).decode(),
        **({"padding": bucket} if bucket else {}),
    }


def validate_sealed(sealed) -> dict:
    """Structural validation only; authenticity is open_payload's
    job. Raises IdentityError with code bad_sealed."""
    if not isinstance(sealed, dict) \
            or sealed.get("v") != SEALED_VERSION \
            or sealed.get("alg") != SEALED_ALG:
        raise IdentityError("sealed payload version/alg unknown",
                            code="bad_sealed")
    caps = {"recipient": MAX_NAME_CHARS,
            "recipient_fingerprint": MAX_FINGERPRINT_CHARS,
            "ephemeral_public_key": MAX_PUBLIC_KEY_CHARS,
            "iv": 24, "ciphertext": MAX_CIPHERTEXT_B64_CHARS,
            "tag": 44}
    for field_name, cap in caps.items():
        value = sealed.get(field_name)
        if not isinstance(value, str) or not value \
                or len(value) > cap:
            raise IdentityError(
                f"sealed payload field {field_name!r} must be a "
                "bounded non-empty string", code="bad_sealed")
    decoded = {}
    for field_name in ("iv", "ciphertext", "tag"):
        try:
            decoded[field_name] = base64.b64decode(
                sealed[field_name], validate=True)
        except (ValueError, TypeError):
            raise IdentityError(
                f"sealed payload field {field_name!r} is not base64",
                code="bad_sealed") from None
    if "padding" in sealed:
        padding = sealed["padding"]
        # v1.7 fix: the old condition's operator precedence let
        # negative multiples of 4096 (and 0, and huge values) pass.
        if type(padding) is not int or padding <= 0 \
                or padding > MAX_PADDING_BYTES \
                or (padding not in PADDING_BUCKETS
                    and padding % 4096 != 0):
            raise IdentityError("sealed payload padding invalid",
                                code="bad_sealed")
    if len(decoded["iv"]) != 16 or len(decoded["tag"]) != 32 \
            or not decoded["ciphertext"] \
            or len(decoded["ciphertext"]) \
            > MAX_SEALED_CIPHERTEXT_BYTES:
        raise IdentityError("sealed payload field lengths invalid",
                            code="bad_sealed")
    return sealed


def open_payload(keypair: EncryptionKeypair, sealed: dict,
                 aad: bytes = b"") -> bytes:
    """Open a sealed payload addressed to ``keypair`` (current or
    retired key). Wrong recipient, tampering, or AAD mismatch all
    fail closed with structured codes; no plaintext is released
    before the tag verifies."""
    validate_sealed(sealed)
    if not isinstance(aad, (bytes, bytearray)) \
            or len(aad) > MAX_AAD_BYTES:
        raise IdentityError("aad must be bounded bytes",
                            code="bad_payload")
    aad = bytes(aad)
    found = keypair._private_for(sealed["recipient_fingerprint"])
    if found is None:
        raise IdentityError(
            "sealed payload is addressed to a different recipient "
            f"({str(sealed.get('recipient'))!r} / "
            f"{sealed['recipient_fingerprint'][:16]}…)",
            code="wrong_recipient",
            hint="Only the destination machine can open this; relays "
                 "must forward it untouched.")
    private_pem, public_pem = found
    shared = _derive(private_pem, sealed["ephemeral_public_key"])
    if len(shared) != 32 or not any(shared):
        raise IdentityError("key agreement produced a weak secret",
                            code="decrypt_failed")
    salt = hashlib.sha256(
        sealed["ephemeral_public_key"].encode()
        + public_pem.encode()).digest()
    keys = _hkdf_sha256(shared, salt, _INFO, 64)
    iv = base64.b64decode(sealed["iv"])
    ciphertext = base64.b64decode(sealed["ciphertext"])
    tag = base64.b64decode(sealed["tag"])
    expect = hmac.new(keys[32:], aad + iv + ciphertext,
                      hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise IdentityError(
            "sealed payload authentication failed (tampered, wrong "
            "key, or AAD mismatch)", code="decrypt_failed")
    plaintext = _aes256ctr(keys[:32], iv, ciphertext)
    if sealed.get("padding"):
        if len(plaintext) != sealed["padding"]:
            raise IdentityError("padded payload size mismatch",
                                code="decrypt_failed")
        return _unpad_plaintext(plaintext)
    return plaintext
