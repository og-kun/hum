"""Per-machine identity, trust, replay, and abuse controls for .hum v0.6.

Crypto path, honestly: Python's stdlib has no Ed25519 and the
``cryptography`` package is not a .hum dependency. When an ``openssl``
binary with Ed25519 support is available, identities are real Ed25519
keypairs generated and used through OpenSSL's own CLI (no primitive is
implemented here). Otherwise identity falls back to HMAC-SHA256 with a
per-machine secret: fingerprints can be pinned (TOFU), but verifying an
HMAC origin signature requires the verifier to hold that machine's
secret (pairwise), so HMAC identity is weaker and documented as such.
"""
from __future__ import annotations

import atexit
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import math
import threading
import time

try:
    from hum_limits import (
        MAX_CANONICAL_BYTES, MAX_CIRCUIT_PEERS, MAX_FINGERPRINT_CHARS,
        MAX_KEY_CACHE_FILES, MAX_KEY_FILE_BYTES, MAX_NAME_CHARS,
        MAX_NONCE_CHARS, MAX_PUBLIC_KEY_CHARS, MAX_RATE_BUCKETS,
        MAX_REASON_CHARS, MAX_REPLAY_NONCES,
        MAX_REPLAY_WINDOW_SECONDS, MAX_REVOCATIONS,
        MAX_SIGNATURE_CHARS, MAX_TRUST_PINS, LimitsError,
        atomic_write_bytes, check_json, read_capped)
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum_limits import (
        MAX_CANONICAL_BYTES, MAX_CIRCUIT_PEERS, MAX_FINGERPRINT_CHARS,
        MAX_KEY_CACHE_FILES, MAX_KEY_FILE_BYTES, MAX_NAME_CHARS,
        MAX_NONCE_CHARS, MAX_PUBLIC_KEY_CHARS, MAX_RATE_BUCKETS,
        MAX_REASON_CHARS, MAX_REPLAY_NONCES,
        MAX_REPLAY_WINDOW_SECONDS, MAX_REVOCATIONS,
        MAX_SIGNATURE_CHARS, MAX_TRUST_PINS, LimitsError,
        atomic_write_bytes, check_json, read_capped)


class IdentityError(Exception):
    code = "identity_error"

    def __init__(self, message="", code=None, hint=None):
        super().__init__(message)
        if code:
            self.code = code
        self.hint = hint


def _openssl_ed25519_available() -> bool:
    exe = shutil.which("openssl")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, "list", "-public-key-algorithms"],
                             capture_output=True, text=True, timeout=5)
        return "ED25519" in (out.stdout + out.stderr).upper()
    except (OSError, subprocess.SubprocessError):
        return False


_OPENSSL_ED25519 = None


def ed25519_available() -> bool:
    global _OPENSSL_ED25519
    if _OPENSSL_ED25519 is None:
        _OPENSSL_ED25519 = _openssl_ed25519_available()
    return _OPENSSL_ED25519


def _run_openssl(args, data: bytes = b"") -> bytes:
    exe = shutil.which("openssl")
    if not exe:
        raise IdentityError("openssl binary not available",
                            code="crypto_unavailable")
    proc = subprocess.run([exe] + args, input=data, capture_output=True,
                          timeout=10)
    if proc.returncode != 0:
        raise IdentityError(
            "openssl failed: " + proc.stderr.decode("utf-8", "replace")[:200],
            code="crypto_unavailable")
    return proc.stdout


def fingerprint_of(backend: str, public_material: bytes) -> str:
    return hashlib.sha256(
        b"hum-identity-v1\0" + backend.encode() + b"\0"
        + public_material).hexdigest()


def _canonical(obj) -> bytes:
    # Bounded, iterative shape check first (v1.7): deeply nested or
    # oversized records refuse with identity_error/too_large instead
    # of RecursionError or an unbounded allocation in json.dumps.
    try:
        check_json(obj)
    except LimitsError as e:
        raise IdentityError(str(e), code=e.code) from e
    try:
        raw = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False,
                         allow_nan=False).encode()
    except (ValueError, UnicodeEncodeError) as e:
        raise IdentityError(f"value is not canonicalizable: {e}",
                            code="bad_identity") from e
    if len(raw) > MAX_CANONICAL_BYTES:
        raise IdentityError("canonical form exceeds size bound",
                            code="too_large")
    return raw


def _valid_name(v) -> bool:
    return isinstance(v, str) and 0 < len(v) <= MAX_NAME_CHARS


def _valid_fingerprint(v) -> bool:
    # Fingerprints are SHA-256 hex (64 lowercase hex chars);
    # anything else is corrupt/hostile, never a pin (v1.7).
    return isinstance(v, str) and len(v) == 64 and all(
        c in "0123456789abcdef" for c in v)


# -- subprocess key-file cache (v0.7 performance) ---------------------
# Signing/verifying through the openssl CLI needs key material in
# files. Writing a fresh tempdir per call dominated latency, so key
# files are cached once per process in a private (0700) tempdir that
# is removed at exit. Private keys are named by fingerprint and
# written 0600; public keys likewise. The cache never outlives the
# process and is never shared between users (mkdtemp is 0700).
_KEY_CACHE_DIR = None
_KEY_CACHE_LOCK = threading.RLock()
_KEY_CACHE_FILES: dict = {}


def _key_cache_dir() -> str:
    global _KEY_CACHE_DIR
    if _KEY_CACHE_DIR is None:
        with _KEY_CACHE_LOCK:
            if _KEY_CACHE_DIR is None:
                _KEY_CACHE_DIR = tempfile.mkdtemp(
                    prefix="hum-identity-")
                atexit.register(shutil.rmtree, _KEY_CACHE_DIR,
                                ignore_errors=True)
    return _KEY_CACHE_DIR


def _cached_key_file(kind: str, material: bytes) -> str:
    """Path to a 0600 file holding ``material``, cached by content
    hash for the life of the process."""
    digest = hashlib.sha256(material).hexdigest()
    cache_key = (kind, digest)
    with _KEY_CACHE_LOCK:
        path = _KEY_CACHE_FILES.get(cache_key)
        if path and os.path.exists(path):
            return path
        # Bounded cache (v1.7): a peer presenting endless distinct
        # public keys must not fill the disk with cache files.
        while len(_KEY_CACHE_FILES) >= MAX_KEY_CACHE_FILES:
            old_key, old_path = next(iter(_KEY_CACHE_FILES.items()))
            del _KEY_CACHE_FILES[old_key]
            try:
                os.unlink(old_path)
            except OSError:
                pass
        path = os.path.join(_key_cache_dir(),
                            f"{kind}-{digest[:32]}.pem")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        try:
            os.write(fd, material)
        finally:
            os.close(fd)
        _KEY_CACHE_FILES[cache_key] = path
        return path


class MachineIdentity:
    """One machine's signing identity.

    backend ``ed25519-openssl``: real asymmetric keys; anyone holding
    the public key (carried in handshakes/envelopes) can verify.
    backend ``hmac``: symmetric secret; fingerprint is pinnable, but
    verification needs the secret itself (see module docstring).
    """

    def __init__(self, name: str, backend: str, private_material: bytes,
                 public_key_pem: str = None):
        if not _valid_name(name):
            raise IdentityError("identity name invalid",
                                code="bad_identity")
        if backend not in ("ed25519-openssl", "hmac"):
            raise IdentityError("identity backend invalid",
                                code="bad_backend")
        if not isinstance(private_material, (bytes, bytearray)) \
                or not 0 < len(private_material) <= MAX_KEY_FILE_BYTES:
            raise IdentityError("identity private material invalid",
                                code="bad_identity")
        if public_key_pem is not None and (
                not isinstance(public_key_pem, str)
                or len(public_key_pem) > MAX_PUBLIC_KEY_CHARS):
            raise IdentityError("identity public key invalid",
                                code="bad_identity")
        self.name = name
        self.backend = backend
        self._private = private_material
        self.public_key_pem = public_key_pem
        public_material = (public_key_pem.encode()
                           if public_key_pem else private_material)
        self.fingerprint = fingerprint_of(backend, public_material)

    # -- construction ---------------------------------------------------
    @classmethod
    def generate(cls, name: str, backend: str = "auto") -> "MachineIdentity":
        if backend == "auto":
            backend = "ed25519-openssl" if ed25519_available() else "hmac"
        if backend == "ed25519-openssl":
            if not ed25519_available():
                raise IdentityError(
                    "Ed25519 requested but openssl with Ed25519 support "
                    "was not found", code="crypto_unavailable",
                    hint="Install openssl >= 1.1.1 or use backend='hmac'.")
            with tempfile.TemporaryDirectory() as td:
                key = os.path.join(td, "key.pem")
                _run_openssl(["genpkey", "-algorithm", "ED25519",
                              "-out", key])
                with open(key, "rb") as f:
                    private_pem = f.read()
                public_pem = _run_openssl(
                    ["pkey", "-in", key, "-pubout"]).decode()
            return cls(name, backend, private_pem, public_pem)
        if backend == "hmac":
            return cls(name, backend, secrets.token_bytes(32))
        raise IdentityError(f"unknown identity backend: {backend}",
                            code="bad_backend")

    @classmethod
    def from_secret(cls, name: str, secret) -> "MachineIdentity":
        if isinstance(secret, str):
            secret = secret.encode()
        if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
            raise IdentityError(
                "identity secret must be at least 16 bytes",
                code="bad_secret")
        return cls(name, "hmac", bytes(secret))

    # -- persistence (private material never goes in state.json) --------
    def save(self, directory: str) -> str:
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "identity.json")
        record = {"name": self.name, "backend": self.backend,
                  "fingerprint": self.fingerprint,
                  "public_key": self.public_key_pem,
                  "private_material_b64":
                      base64.b64encode(self._private).decode()}
        # Atomic (v1.7): disk-full/crash leaves old or new, never torn.
        atomic_write_bytes(path, json.dumps(record, indent=2).encode(),
                           mode=0o600)
        return path

    @classmethod
    def load(cls, directory: str) -> "MachineIdentity":
        path = os.path.join(directory, "identity.json")
        try:
            record = json.loads(read_capped(path, MAX_KEY_FILE_BYTES))
            if not isinstance(record, dict):
                raise ValueError("identity record must be an object")
            private = base64.b64decode(
                record["private_material_b64"], validate=True)
            ident = cls(record["name"], record["backend"], private,
                        record.get("public_key"))
        except IdentityError:
            raise
        except (OSError, ValueError, KeyError, TypeError,
                LimitsError) as e:
            # Corrupt security state fails closed, structured --
            # never silently regenerated (that would reset identity).
            raise IdentityError(
                f"stored identity unreadable/corrupt: {e}",
                code="identity_corrupt") from e
        if ident.fingerprint != record.get("fingerprint"):
            raise IdentityError("stored identity fingerprint mismatch",
                                code="identity_corrupt")
        return ident

    @classmethod
    def load_or_generate(cls, directory: str, name: str,
                         backend: str = "auto") -> "MachineIdentity":
        if os.path.exists(os.path.join(directory, "identity.json")):
            ident = cls.load(directory)
            if ident.name != name:
                raise IdentityError(
                    f"stored identity is for {ident.name!r}, not {name!r}",
                    code="identity_changed")
            return ident
        ident = cls.generate(name, backend)
        ident.save(directory)
        return ident

    # -- sign / verify ----------------------------------------------------
    def public_record(self) -> dict:
        return {"name": self.name, "backend": self.backend,
                "fingerprint": self.fingerprint,
                "public_key": self.public_key_pem}

    def sign(self, data: bytes) -> str:
        if not isinstance(data, (bytes, bytearray)) \
                or len(data) > MAX_CANONICAL_BYTES:
            raise IdentityError("data to sign out of bounds",
                                code="too_large")
        data = bytes(data)
        if self.backend == "hmac":
            return hmac.new(self._private, data,
                            hashlib.sha256).hexdigest()
        key = _cached_key_file("priv", self._private)
        # Ed25519 is a oneshot operation: openssl needs a real file
        # to size, stdin pipes fail.
        fd, msg = tempfile.mkstemp(dir=_key_cache_dir(),
                                   prefix="msg-")
        try:
            os.write(fd, data)
            os.close(fd)
            sig = _run_openssl(["pkeyutl", "-sign", "-inkey", key,
                                "-rawin", "-in", msg])
        finally:
            try:
                os.unlink(msg)
            except OSError:
                pass
        return base64.b64encode(sig).decode()

    @staticmethod
    def verify(record: dict, data: bytes, signature: str,
               peer_secret=None) -> bool:
        """Verify against a public record. HMAC records additionally
        need ``peer_secret`` (the origin machine's secret, shared
        pairwise out of band); without it verification is impossible
        and returns False rather than pretending."""
        if not isinstance(record, dict) \
                or not isinstance(signature, str) \
                or not 0 < len(signature) <= MAX_SIGNATURE_CHARS \
                or not isinstance(data, (bytes, bytearray)) \
                or len(data) > MAX_CANONICAL_BYTES \
                or not _valid_name(record.get("name")) \
                or not _valid_fingerprint(record.get("fingerprint")):
            return False
        data = bytes(data)
        backend = record.get("backend")
        try:
            if backend == "hmac":
                if peer_secret is None:
                    return False
                if isinstance(peer_secret, str):
                    peer_secret = peer_secret.encode()
                expect = hmac.new(peer_secret, data,
                                  hashlib.sha256).hexdigest()
                return hmac.compare_digest(
                    signature.encode("utf-8", "surrogatepass"),
                    expect.encode())
            if backend == "ed25519-openssl":
                public_pem = record.get("public_key")
                if not isinstance(public_pem, str) or not public_pem \
                        or len(public_pem) > MAX_PUBLIC_KEY_CHARS:
                    return False
                if fingerprint_of(backend, public_pem.encode()) \
                        != record.get("fingerprint"):
                    return False
                try:
                    sig = base64.b64decode(signature, validate=True)
                except (ValueError, TypeError):
                    return False
                exe = shutil.which("openssl")
                if not exe:
                    return False
                pub = _cached_key_file("pub", public_pem.encode())
                paths = []
                try:
                    for prefix, blob in (("sig-", sig),
                                         ("msg-", data)):
                        fd, path = tempfile.mkstemp(
                            dir=_key_cache_dir(), prefix=prefix)
                        os.write(fd, blob)
                        os.close(fd)
                        paths.append(path)
                    proc = subprocess.run(
                        [exe, "pkeyutl", "-verify", "-pubin",
                         "-inkey", pub, "-rawin", "-in", paths[1],
                         "-sigfile", paths[0]],
                        capture_output=True, timeout=10)
                    return proc.returncode == 0
                finally:
                    for path in paths:
                        try:
                            os.unlink(path)
                        except OSError:
                            pass
        except (OSError, subprocess.SubprocessError, IdentityError):
            return False
        return False


# -- revocation + rotation records (v0.7) -----------------------------
# A revocation is a signed statement that an identity fingerprint must
# no longer be trusted. Self-revocation (signed by the revoked key
# itself, e.g. before decommissioning or after suspected compromise
# while the key is still in hand) verifies against the public key
# carried in the record. A third-party revocation must be signed by
# an identity the verifier already pins; TrustRegistry enforces that.
# Revocations gossip through federation handshakes and are checked on
# every handshake and signed envelope.

def make_revocation(identity: "MachineIdentity", reason: str = "",
                    issuer: "MachineIdentity" = None,
                    revoked_record: dict = None) -> dict:
    """Signed revocation record. By default ``identity`` revokes
    itself; pass ``issuer`` + ``revoked_record`` for a third-party
    revocation signed by the issuer."""
    if not isinstance(reason, str) or len(reason) > MAX_REASON_CHARS:
        raise IdentityError("revocation reason out of bounds",
                            code="bad_revocation")
    signer = issuer or identity
    target = revoked_record or identity.public_record()
    record = {
        "type": "revocation",
        "name": target.get("name"),
        "backend": target.get("backend"),
        "fingerprint": target.get("fingerprint"),
        "public_key": target.get("public_key"),
        "reason": reason or "",
        "revoked_at": time.time(),
        "issuer": signer.name,
        "issuer_backend": signer.backend,
        "issuer_fingerprint": signer.fingerprint,
        "issuer_public_key": signer.public_key_pem,
    }
    record["sig"] = signer.sign(_canonical(record))
    return record


def verify_revocation(record, peer_secret=None) -> bool:
    """Structural + signature check. Does not decide whether the
    issuer is trusted — TrustRegistry.add_revocation does that."""
    if not isinstance(record, dict) \
            or record.get("type") != "revocation" \
            or not _valid_name(record.get("name")) \
            or not _valid_fingerprint(record.get("fingerprint")) \
            or not isinstance(record.get("sig"), str) \
            or len(record["sig"]) > MAX_SIGNATURE_CHARS \
            or not isinstance(record.get("reason", ""), str) \
            or len(record.get("reason", "")) > MAX_REASON_CHARS:
        return False
    body = {k: v for k, v in record.items() if k != "sig"}
    try:
        check_json(body, max_total_chars=MAX_KEY_FILE_BYTES)
    except LimitsError:
        return False
    issuer_record = {"name": record.get("issuer"),
                     "backend": record.get("issuer_backend"),
                     "fingerprint": record.get("issuer_fingerprint"),
                     "public_key": record.get("issuer_public_key")}
    return MachineIdentity.verify(issuer_record, _canonical(body),
                                  record["sig"],
                                  peer_secret=peer_secret)


def make_rotation(old: "MachineIdentity",
                  new: "MachineIdentity") -> dict:
    """Signed statement linking an old identity to its successor,
    signed by the old key (and countersigned by the new key when it
    can sign). Peers verify before re-pinning, so rotation is
    authenticated instead of a silent fingerprint change."""
    if old.name != new.name:
        raise IdentityError("rotation must keep the machine name",
                            code="bad_rotation")
    record = {
        "type": "rotation",
        "name": old.name,
        "old_backend": old.backend,
        "old_fingerprint": old.fingerprint,
        "old_public_key": old.public_key_pem,
        "new_record": new.public_record(),
        "rotated_at": time.time(),
    }
    record["sig"] = old.sign(_canonical(record))
    body = {k: v for k, v in record.items()
            if k not in ("sig", "new_sig")}
    record["new_sig"] = new.sign(_canonical(body))
    return record


def verify_rotation(record, peer_secret=None,
                    new_peer_secret=None) -> bool:
    if not isinstance(record, dict) \
            or record.get("type") != "rotation" \
            or not _valid_name(record.get("name")) \
            or not isinstance(record.get("new_record"), dict) \
            or record["new_record"].get("name") != record.get("name"):
        return False
    try:
        check_json(record, max_total_chars=MAX_KEY_FILE_BYTES)
    except LimitsError:
        return False
    body = {k: v for k, v in record.items()
            if k not in ("sig", "new_sig")}
    old_record = {"name": record.get("name"),
                  "backend": record.get("old_backend"),
                  "fingerprint": record.get("old_fingerprint"),
                  "public_key": record.get("old_public_key")}
    if not MachineIdentity.verify(old_record, _canonical(body),
                                  record.get("sig", ""),
                                  peer_secret=peer_secret):
        return False
    return MachineIdentity.verify(record["new_record"],
                                  _canonical(body),
                                  record.get("new_sig", ""),
                                  peer_secret=new_peer_secret)


class TrustRegistry:
    """TOFU pinning: first handshake pins a peer's identity
    fingerprint; a later different fingerprint for the same name is
    rejected as ``identity_changed`` until the owner explicitly
    re-pins with ``replace=True`` (key rotation is a decision, not
    an accident)."""

    def __init__(self, pins: dict = None, peer_secrets: dict = None,
                 revocations: list = None):
        self.pins: dict = {}
        self.revocations: dict = {}  # fingerprint -> revocation record
        if peer_secrets is not None and (
                not isinstance(peer_secrets, dict)
                or len(peer_secrets) > MAX_TRUST_PINS):
            raise IdentityError("peer_secrets out of bounds",
                                code="bad_identity")
        self.peer_secrets = dict(peer_secrets or {})
        if revocations is not None and (
                not isinstance(revocations, (list, tuple))
                or len(revocations) > MAX_REVOCATIONS):
            raise IdentityError("revocations out of bounds",
                                code="bad_revocation")
        for record in revocations or []:
            self.add_revocation(record)
        if pins is not None and (not isinstance(pins, dict)
                                 or len(pins) > MAX_TRUST_PINS):
            raise IdentityError("pins out of bounds",
                                code="bad_identity")
        for name, record in (pins or {}).items():
            self.pin(record)

    # -- revocation (v0.7) ----------------------------------------------
    def add_revocation(self, record: dict) -> bool:
        """Accept a revocation if its signature verifies and either
        it is a self-revocation or the issuer is already pinned.
        Returns True when stored (or already known). Unverifiable or
        untrusted-issuer revocations are refused, never stored —
        otherwise anyone could revoke anyone."""
        if not isinstance(record, dict):
            return False
        fingerprint = record.get("fingerprint")
        if not _valid_fingerprint(fingerprint):
            return False
        if fingerprint in self.revocations:
            return True
        if len(self.revocations) >= MAX_REVOCATIONS:
            return False  # bounded; owner must prune deliberately
        self_signed = record.get("issuer_fingerprint") == fingerprint
        issuer_pinned = any(
            pin["fingerprint"] == record.get("issuer_fingerprint")
            for pin in self.pins.values())
        if not (self_signed or issuer_pinned):
            return False
        if not verify_revocation(
                record,
                peer_secret=self.peer_secrets.get(record.get("issuer"))):
            return False
        self.revocations[fingerprint] = dict(record)
        return True

    def is_revoked(self, name: str = None,
                   fingerprint: str = None) -> bool:
        if fingerprint and fingerprint in self.revocations:
            return True
        if name and not fingerprint:
            pin = self.pins.get(name)
            if pin and pin["fingerprint"] in self.revocations:
                return True
        return False

    def check_not_revoked(self, name: str = None,
                          fingerprint: str = None) -> None:
        if self.is_revoked(name, fingerprint):
            record = self.revocations.get(fingerprint) or {}
            raise IdentityError(
                f"identity {name or fingerprint} has been revoked"
                + (f": {record['reason']}" if record.get("reason")
                   else ""),
                code="identity_revoked",
                hint="The peer must rotate to a fresh identity and "
                     "re-handshake; do not re-pin the revoked key.")

    def revocation_records(self) -> list:
        return [dict(r) for _, r in sorted(self.revocations.items())]

    def accept_rotation(self, record: dict) -> dict:
        """Verify a signed rotation statement against the pinned old
        identity, then re-pin the successor. The old fingerprint is
        revoked locally so stale envelopes from it stop verifying."""
        if not verify_rotation(
                record,
                peer_secret=self.peer_secrets.get(record.get("name"))):
            raise IdentityError(
                "rotation statement signature invalid",
                code="bad_rotation")
        pinned = self.pins.get(record["name"])
        if pinned and pinned["fingerprint"] \
                != record["old_fingerprint"]:
            raise IdentityError(
                "rotation does not match the pinned identity",
                code="identity_changed")
        self.check_not_revoked(fingerprint=record["new_record"]
                               ["fingerprint"])
        stored = self.pin(record["new_record"], replace=True)
        self.revocations[record["old_fingerprint"]] = {
            "type": "revocation", "name": record["name"],
            "fingerprint": record["old_fingerprint"],
            "reason": "rotated", "revoked_at": time.time(),
            "issuer": record["name"],
            "issuer_fingerprint": record["old_fingerprint"]}
        return stored

    def pin(self, record: dict, replace: bool = False) -> dict:
        if not isinstance(record, dict):
            raise IdentityError("identity record must be an object",
                                code="bad_identity")
        name = record.get("name")
        fingerprint = record.get("fingerprint")
        backend = record.get("backend")
        if not _valid_name(name) \
                or not _valid_fingerprint(fingerprint) \
                or backend not in ("ed25519-openssl", "hmac"):
            raise IdentityError("identity record is incomplete",
                                code="bad_identity")
        if name not in self.pins and len(self.pins) >= MAX_TRUST_PINS:
            raise IdentityError("trust pin cap exceeded",
                                code="too_many_peers")
        if backend == "ed25519-openssl":
            public_pem = record.get("public_key")
            if not isinstance(public_pem, str) \
                    or len(public_pem) > MAX_PUBLIC_KEY_CHARS \
                    or fingerprint_of(
                    backend, public_pem.encode()) != fingerprint:
                raise IdentityError(
                    "identity public key does not match its fingerprint",
                    code="bad_identity")
        self.check_not_revoked(name, fingerprint)
        old = self.pins.get(name)
        if old and old["fingerprint"] != fingerprint and not replace:
            raise IdentityError(
                f"identity for {name} changed: pinned "
                f"{old['fingerprint'][:16]}…, presented "
                f"{fingerprint[:16]}…",
                code="identity_changed",
                hint="If the peer legitimately rotated keys, verify "
                     "the new fingerprint out of band, then re-pin "
                     "with replace=True.")
        stored = {"name": name, "backend": backend,
                  "fingerprint": fingerprint,
                  "public_key": record.get("public_key"),
                  "pinned_at": (old or {}).get("pinned_at") or time.time()}
        self.pins[name] = stored
        return stored

    def check(self, record: dict) -> dict:
        """Pin on first sight (TOFU), reject changes after that."""
        return self.pin(record)

    def get(self, name: str):
        return self.pins.get(name)

    def verify(self, record: dict, data: bytes, signature: str) -> bool:
        pinned = self.check(record)
        return MachineIdentity.verify(
            pinned, data, signature,
            peer_secret=self.peer_secrets.get(record.get("name")))

    def to_dict(self) -> dict:
        return {name: dict(r) for name, r in self.pins.items()}


class ReplayGuard:
    """Nonce cache + timestamp window for signed envelopes. A signed
    envelope is accepted once, inside ``window`` seconds of its ``ts``;
    reuse of (origin, nonce) is ``replay_detected``, stale/future
    timestamps are ``stale_envelope``. The cache is bounded and
    expires entries older than the window."""

    def __init__(self, window: float = 300.0, max_nonces: int = 10000):
        if window is not None and (
                not isinstance(window, (int, float))
                or isinstance(window, bool)
                or not math.isfinite(window)
                or not 0 < window <= MAX_REPLAY_WINDOW_SECONDS):
            raise IdentityError("replay window out of bounds",
                                code="bad_window")
        if type(max_nonces) is not int \
                or not 1 <= max_nonces <= MAX_REPLAY_NONCES:
            raise IdentityError("max_nonces out of bounds",
                                code="bad_window")
        self.window = window
        self.max_nonces = max_nonces
        self._seen: dict = {}
        self._lock = threading.Lock()

    def check(self, env: dict, now: float = None) -> None:
        if self.window is None:
            return
        now = time.time() if now is None else now
        ts = env.get("ts")
        nonce = env.get("nonce")
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) \
                or not math.isfinite(ts) \
                or not isinstance(nonce, str) or not nonce \
                or len(nonce) > MAX_NONCE_CHARS:
            raise IdentityError(
                "signed envelope needs ts and nonce for replay "
                "protection", code="missing_nonce")
        if abs(now - ts) > self.window:
            raise IdentityError(
                f"envelope timestamp outside {self.window}s window",
                code="stale_envelope",
                hint="Check clock skew between machines, or widen "
                     "replay_window.")
        key = (env.get("origin") or env.get("from") or "", nonce)
        with self._lock:
            cutoff = now - self.window
            expired = [k for k, t in self._seen.items() if t < cutoff]
            for k in expired:
                del self._seen[k]
            if key in self._seen:
                raise IdentityError(
                    "envelope nonce already seen (replay)",
                    code="replay_detected")
            if len(self._seen) >= self.max_nonces:
                oldest = min(self._seen, key=self._seen.get)
                del self._seen[oldest]
            self._seen[key] = now

    def __len__(self):
        return len(self._seen)


class TokenBucket:
    """Classic token bucket: ``rate`` tokens/second, ``burst`` cap."""

    def __init__(self, rate: float, burst: float = None):
        if not isinstance(rate, (int, float)) \
                or isinstance(rate, bool) or not math.isfinite(rate) \
                or not 0 < rate <= 1_000_000:
            raise IdentityError("rate out of bounds", code="bad_rate")
        if burst is not None and (
                not isinstance(burst, (int, float))
                or isinstance(burst, bool)
                or not math.isfinite(burst)
                or not 0 < burst <= 1_000_000):
            raise IdentityError("burst out of bounds", code="bad_rate")
        self.rate = float(rate)
        self.burst = float(burst if burst is not None else rate)
        self._tokens = self.burst
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    def allow(self, cost: float = 1.0, now: float = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            elapsed = max(0.0, now - self._updated)
            self._tokens = min(self.burst,
                               self._tokens + elapsed * self.rate)
            self._updated = now
            if self._tokens >= cost:
                self._tokens -= cost
                return True
            return False


class RateLimiter:
    """Per-peer and per-tool token buckets. Either quota may be None
    (unlimited). ``check(peer, tool)`` returns the exceeded scope
    name or None."""

    def __init__(self, peer_rate=None, tool_rate=None):
        self.peer_rate = peer_rate    # (rate, burst) or None
        self.tool_rate = tool_rate
        self._peer_buckets: dict = {}
        self._tool_buckets: dict = {}
        self._lock = threading.Lock()
        self.rejected = 0

    def _bucket(self, store, key, spec):
        if not isinstance(key, str) or len(key) > MAX_NAME_CHARS:
            key = "?"
        bucket = store.get(key)
        if bucket is None:
            if len(store) >= MAX_RATE_BUCKETS:
                return None  # flood of new peers: refuse, bounded
            rate, burst = spec if isinstance(spec, (tuple, list)) \
                else (spec, None)
            bucket = store[key] = TokenBucket(rate, burst)
        return bucket

    def check(self, peer: str, tool: str):
        with self._lock:
            if self.peer_rate is not None:
                bucket = self._bucket(
                    self._peer_buckets, peer, self.peer_rate)
                if bucket is None or not bucket.allow():
                    self.rejected += 1
                    return "peer"
            if self.tool_rate is not None:
                bucket = self._bucket(
                    self._tool_buckets, tool, self.tool_rate)
                if bucket is None or not bucket.allow():
                    self.rejected += 1
                    return "tool"
        return None


class CircuitBreaker:
    """Per-peer breaker: opens after ``threshold`` consecutive
    failures, stays open ``cooldown`` seconds, then half-open allows
    one probe; probe success closes, failure re-opens."""

    def __init__(self, threshold: int = 3, cooldown: float = 30.0):
        if type(threshold) is not int or not 1 <= threshold <= 10_000 \
                or not isinstance(cooldown, (int, float)) \
                or isinstance(cooldown, bool) \
                or not math.isfinite(cooldown) \
                or not 0 <= cooldown <= MAX_REPLAY_WINDOW_SECONDS:
            raise IdentityError("circuit breaker config out of bounds",
                                code="bad_circuit")
        self.threshold = threshold
        self.cooldown = cooldown
        self._state: dict = {}  # peer -> {failures, opened_at, probing}
        self._lock = threading.Lock()

    def allow(self, peer: str, now: float = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            st = self._state.get(peer)
            if not st or st["failures"] < self.threshold:
                return True
            if now - st["opened_at"] >= self.cooldown \
                    and not st["probing"]:
                st["probing"] = True
                return True
            return False

    def record_success(self, peer: str):
        with self._lock:
            self._state.pop(peer, None)

    def record_failure(self, peer: str, now: float = None):
        now = time.monotonic() if now is None else now
        if not isinstance(peer, str) or len(peer) > MAX_NAME_CHARS:
            peer = "?"
        with self._lock:
            if peer not in self._state \
                    and len(self._state) >= MAX_CIRCUIT_PEERS:
                return  # bounded; untracked peers stay closed-circuit
            st = self._state.setdefault(
                peer, {"failures": 0, "opened_at": 0.0,
                       "probing": False})
            st["failures"] += 1
            st["probing"] = False
            if st["failures"] >= self.threshold:
                st["opened_at"] = now

    def state(self, peer: str) -> str:
        st = self._state.get(peer)
        if not st or st["failures"] < self.threshold:
            return "closed"
        if time.monotonic() - st["opened_at"] >= self.cooldown:
            return "half_open"
        return "open"

    def snapshot(self) -> dict:
        return {peer: self.state(peer) for peer in self._state}


def generate_self_signed_cert(directory: str, hostname: str = "localhost",
                              days: int = 365) -> tuple:
    """Dev-only self-signed cert via openssl. Returns (cert, key)
    paths; key file is 0600. Production should use a real CA."""
    if not shutil.which("openssl"):
        raise IdentityError(
            "openssl not available; supply cert/key files from your CA",
            code="crypto_unavailable")
    os.makedirs(directory, exist_ok=True)
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    _run_openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes",
                  "-keyout", key, "-out", cert, "-days", str(days),
                  "-subj", f"/CN={hostname}",
                  "-addext", f"subjectAltName=DNS:{hostname},"
                             "IP:127.0.0.1"])
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass
    return cert, key
