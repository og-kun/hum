"""Forward-secret sessions with length padding for .hum v0.8.

Both sides contribute a fresh ephemeral X25519 keypair per epoch, so
no long-term key can decrypt a recorded session later: ephemeral
private keys are wiped as soon as the shared secret is derived, and
session keys are wiped on rekey and on close. Directional keys
(initiator->responder vs responder->initiator) are derived with
separate HKDF-SHA256 info strings, each direction splits into an
AES-256-CTR encryption key and an HMAC-SHA256 key, and every message
is encrypt-then-MAC with a strictly increasing per-direction sequence
number (monotonic across epochs) for replay protection. The MAC
covers the session id, epoch, sequence, direction, padding bucket,
caller AAD, IV, and ciphertext, and is verified before any decryption.

No primitive is invented here: X25519, HKDF, and AES-256-CTR come
from ``hum_crypto`` (OpenSSL CLI + stdlib HMAC composition, as in
v0.7); this module only composes them into a session.

Authentication: a bare ephemeral DH exchange does not authenticate
who is on the other end, so since v0.10 the ``Machine`` layer in
``hum.py`` binds establishment (and rekey) to pinned machine
identities: hellos/replies from a machine with an identity carry
``identity_record`` + ``identity_sig`` (see
:func:`sign_session_handshake`), receivers verify the signature
against their trust-registry pin (TOFU on first handshake, exactly
like signed envelopes), and an unsigned or wrongly signed hello from
an already-pinned name -- or any unsigned hello at a
``require_identity`` machine -- is refused, so a relay cannot
man-in-the-middle establishment or impersonate a pinned peer by
swapping ephemeral keys. Raw ``SessionEndpoint`` use without that
layer, and machines with no identity and no pin, remain
unauthenticated: names are labels there, and first-contact TOFU
still trusts whoever answers first. Relays still see routing
metadata: names, session id, epoch, seq, and the padding bucket
(which bounds, but does not hide, length).

Padding: plaintext is framed as a 4-byte big-endian length prefix
plus the payload, then zero-padded inside the encryption to a bucket
size, so ciphertext length equals the bucket. ``padding=None`` sends
the framed payload unpadded (ciphertext length reveals payload
length + 4); ``padding=True`` picks the smallest bucket that fits,
or the next multiple of 4096 above that; an explicit bucket
(256/1024/4096) is exact and fails with ``bad_padding`` if the framed
payload does not fit.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

try:
    from hum_crypto import (_aes256ctr, _derive, _generate_keypair,
                            _hkdf_sha256)
    from hum_identity import IdentityError, _canonical
    from hum_limits import (
        MAX_AAD_BYTES, MAX_CAPABILITY_CHARS, MAX_NAME_CHARS,
        MAX_PADDING_BYTES, MAX_PUBLIC_KEY_CHARS,
        MAX_SEALED_CIPHERTEXT_BYTES, MAX_SEALED_PLAINTEXT_BYTES,
        MAX_SESSION_AGE_SECONDS, MAX_SESSION_CAPABILITIES,
        MAX_SESSION_EPOCH, MAX_SESSION_ID_CHARS,
        MAX_SESSION_MESSAGES, MAX_SESSION_SEQ)
except ImportError:  # pragma: no cover
    from .hum_crypto import (_aes256ctr, _derive, _generate_keypair,
                            _hkdf_sha256)
    from .hum_identity import IdentityError, _canonical
    from .hum_limits import (
        MAX_AAD_BYTES, MAX_CAPABILITY_CHARS, MAX_NAME_CHARS,
        MAX_PADDING_BYTES, MAX_PUBLIC_KEY_CHARS,
        MAX_SEALED_CIPHERTEXT_BYTES, MAX_SEALED_PLAINTEXT_BYTES,
        MAX_SESSION_AGE_SECONDS, MAX_SESSION_CAPABILITIES,
        MAX_SESSION_EPOCH, MAX_SESSION_ID_CHARS,
        MAX_SESSION_MESSAGES, MAX_SESSION_SEQ)

MAX_CIPHERTEXT_B64_CHARS = (MAX_SEALED_CIPHERTEXT_BYTES // 3 + 1) * 4

SESSION_VERSION = 1
SESSION_ALG = "x25519-session-hkdf-sha256-aes256ctr-hmacsha256"
SESSION_CAPABILITIES = ("session-v1", "padding")
# session-v2 (v2.5): same wire version and alg id, but key
# derivation mixes the algorithm-negotiation transcript
# (hum_algorithms.negotiation_context) into the HKDF salt:
# salt = SHA256(session-v1 salt || negotiation_context).  A
# transcript-bound hello/reply advertises "session-v2" and carries
# "transcript_hash"; both are inside the identity signature when
# signed.  Unnegotiated sessions are unchanged v1 derivation and
# are explicitly labelled "session-v1-unnegotiated" -- a peer that
# negotiated must never silently fall back to them (downgrade
# refusal in _validate_peer_message).
SESSION_V2_CAPABILITIES = ("session-v1", "session-v2", "padding")
_NEGOTIATION_CONTEXT_PREFIX = b"hum-alg-negotiation-v1\0"
PADDING_BUCKETS = (256, 1024, 4096)

_FRAME_LEN = 4  # big-endian uint32 payload length prefix


# -- padding ----------------------------------------------------------

def _target_length(framed_len: int, bucket) -> int:
    """Padded length for a framed payload under ``bucket`` rules:
    None -> unpadded, True -> smallest bucket that fits (else next
    multiple of the largest bucket), int -> that exact bucket."""
    if bucket is None:
        return framed_len
    if bucket is True:
        for size in PADDING_BUCKETS:
            if framed_len <= size:
                return size
        largest = PADDING_BUCKETS[-1]
        return ((framed_len + largest - 1) // largest) * largest
    if type(bucket) is int and bucket in PADDING_BUCKETS:
        if framed_len > bucket:
            raise IdentityError(
                f"framed payload of {framed_len} bytes does not fit "
                f"padding bucket {bucket}",
                code="bad_padding",
                hint="Use padding=True for automatic bucket choice, "
                     "or a larger bucket.")
        return bucket
    raise IdentityError(
        f"padding must be None, True, or one of {PADDING_BUCKETS}, "
        f"got {bucket!r}", code="bad_padding")


def pad_payload(data: bytes, bucket=None) -> bytes:
    """Frame ``data`` with a length prefix and zero-pad to ``bucket``
    (see module docstring). The result is what gets encrypted, so its
    length is the ciphertext length."""
    if not isinstance(data, (bytes, bytearray)) \
            or len(data) > MAX_SEALED_PLAINTEXT_BYTES:
        raise IdentityError("payload to pad must be bounded bytes",
                            code="bad_padding")
    data = bytes(data)
    if len(data) > 0xFFFFFFFF:
        raise IdentityError("payload too large to frame",
                            code="bad_padding")
    framed_len = _FRAME_LEN + len(data)
    target = _target_length(framed_len, bucket)
    return (len(data).to_bytes(_FRAME_LEN, "big") + data
            + b"\x00" * (target - framed_len))


def unpad_payload(padded: bytes) -> bytes:
    """Inverse of :func:`pad_payload`. Fails closed with
    ``bad_padding`` on a truncated frame, a length prefix that
    overruns the buffer, or non-zero trailing padding."""
    if not isinstance(padded, (bytes, bytearray)) \
            or len(padded) < _FRAME_LEN \
            or len(padded) > MAX_PADDING_BYTES + _FRAME_LEN:
        raise IdentityError("padded payload too short to hold a frame",
                            code="bad_padding")
    padded = bytes(padded)
    length = int.from_bytes(padded[:_FRAME_LEN], "big")
    if _FRAME_LEN + length > len(padded):
        raise IdentityError(
            "padded payload length prefix overruns the buffer",
            code="bad_padding")
    if any(padded[_FRAME_LEN + length:]):
        raise IdentityError("padded payload has non-zero padding",
                            code="bad_padding")
    return padded[_FRAME_LEN:_FRAME_LEN + length]


# -- capability negotiation -------------------------------------------

def negotiate_session(local_caps, peer_caps) -> str:
    """``'session-v2'`` when both sides advertise it (transcript-
    bound derivation; the caller must supply the negotiation
    transcript to the endpoint), else ``'session-v1'`` when both
    advertise that, else the ``'sealed-v1'`` one-shot fallback from
    v0.7. Accepts iterables of capability strings, a single string,
    or None."""
    def as_set(caps):
        # Type-safe + bounded (v1.7): hostile capabilities values
        # (ints, dicts, huge lists) negotiate to the fallback,
        # never raise TypeError or allocate unboundedly.
        if caps is None:
            return set()
        if isinstance(caps, str):
            return {caps} if len(caps) <= MAX_CAPABILITY_CHARS \
                else set()
        if not isinstance(caps, (list, tuple)) \
                or len(caps) > MAX_SESSION_CAPABILITIES:
            return set()
        return {c for c in caps if isinstance(c, str)
                and len(c) <= MAX_CAPABILITY_CHARS}
    local, peer = as_set(local_caps), as_set(peer_caps)
    if "session-v2" in local and "session-v2" in peer:
        return "session-v2"
    if "session-v1" in local and "session-v1" in peer:
        return "session-v1"
    return "sealed-v1"


def normalize_negotiation_context(negotiation) -> bytes:
    """Normalize a negotiation binding to context bytes: accepts a
    NegotiationResult (anything with ``transcript_hash``), a
    64-char hex transcript hash, or ready-made
    ``hum_algorithms.negotiation_context`` bytes.  Fail-closed on
    anything else -- a malformed binding must never degrade to an
    unnegotiated session."""
    transcript_hash = getattr(negotiation, "transcript_hash", None)
    if transcript_hash is not None:
        negotiation = transcript_hash
    if isinstance(negotiation, str):
        try:
            raw = bytes.fromhex(negotiation)
        except ValueError:
            raise IdentityError(
                "transcript_hash must be hex",
                code="transcript_mismatch") from None
        if len(raw) != 32 or negotiation != raw.hex():
            raise IdentityError(
                "transcript_hash must be a lowercase SHA-256 hex "
                "digest", code="transcript_mismatch")
        return _NEGOTIATION_CONTEXT_PREFIX + raw
    if isinstance(negotiation, (bytes, bytearray)):
        raw = bytes(negotiation)
        if len(raw) == len(_NEGOTIATION_CONTEXT_PREFIX) + 32 \
                and raw.startswith(_NEGOTIATION_CONTEXT_PREFIX):
            return raw
    raise IdentityError(
        "negotiation binding must be a NegotiationResult, a "
        "transcript_hash hex digest, or negotiation_context bytes",
        code="transcript_mismatch")


# -- identity binding for hellos/replies (v0.10) -----------------------
# A hello/reply dict may carry two extra fields: ``identity_record``
# (the sender's public MachineIdentity record) and ``identity_sig``
# (the sender's signature over the canonical JSON of every other
# field -- type, session_id, epoch, from/to, ephemeral key,
# capabilities, and the identity record itself). This mirrors how
# hum_identity signs revocation/rotation records (canonical body,
# signature field excluded) and how hum.py's sign_origin binds an
# envelope; no new primitive. The ``type`` field inside the signed
# body domain-separates these signatures from envelope/revocation
# signatures. Verification policy (pins, TOFU, require_identity)
# lives in hum.py's Machine, which owns the trust registry.

def session_handshake_payload(msg: dict) -> bytes:
    """Canonical bytes ``identity_sig`` covers: every field of the
    hello/reply except ``identity_sig`` itself, so tampering with
    any field (ephemeral key included) breaks the signature."""
    body = {k: v for k, v in msg.items() if k != "identity_sig"}
    return _canonical(body)


def sign_session_handshake(msg: dict, identity) -> dict:
    """Return a copy of a hello/reply dict signed by ``identity``
    (a hum_identity.MachineIdentity): attaches its public record as
    ``identity_record`` and the signature as ``identity_sig``. The
    input dict is not mutated; any prior identity fields are
    replaced, never carried under a new signature."""
    signed = dict(msg)
    signed["identity_record"] = identity.public_record()
    signed.pop("identity_sig", None)
    signed["identity_sig"] = identity.sign(
        session_handshake_payload(signed))
    return signed


# -- session endpoint -------------------------------------------------

def _wipe(material) -> None:
    """Overwrite a bytearray in place so existing references (and the
    memory behind them) no longer hold key material."""
    if isinstance(material, bytearray):
        for i in range(len(material)):
            material[i] = 0


def _field(data: bytes) -> bytes:
    """Length-prefixed field for unambiguous MAC input."""
    return len(data).to_bytes(4, "big") + data


class SessionEndpoint:
    """One side of a forward-secret session.

    Initiator: ``hello = a.start()``; responder:
    ``reply = b.accept(hello)``; initiator: ``a.complete(reply)``.
    Then both sides ``seal``/``open``. Rekey is the same shape with
    ``rekey()`` / ``accept_rekey(hello)`` / ``complete_rekey(reply)``
    and bumps the epoch; the responder switches epochs as soon as it
    accepts, so in-flight old-epoch messages fail after a rekey --
    complete the exchange before sending more. Not thread-safe; use
    one endpoint from one thread or guard it externally.

    The endpoint itself does no identity verification; the Machine
    layer verifies signed hellos/replies and records the verified
    peer fingerprint in ``peer_identity_fingerprint`` (None =
    unauthenticated session, e.g. raw endpoint use or a peer with
    no identity and no pin).
    """

    def __init__(self, name: str, peer_name: str = None,
                 max_messages: int = 100, max_age: float = 3600,
                 clock=time.time, negotiation=None):
        if not isinstance(name, str) or not name \
                or len(name) > MAX_NAME_CHARS:
            raise IdentityError("session endpoint needs a bounded name",
                                code="bad_session")
        if peer_name is not None and (not isinstance(peer_name, str)
                                      or not peer_name
                                      or len(peer_name) > MAX_NAME_CHARS
                                      or peer_name == name):
            raise IdentityError(
                "peer_name must be a non-empty name other than our own",
                code="bad_session")
        if max_messages is not None and (
                type(max_messages) is not int
                or not 0 < max_messages <= MAX_SESSION_MESSAGES):
            raise IdentityError("max_messages out of bounds",
                                code="bad_session")
        if max_age is not None and (
                not isinstance(max_age, (int, float))
                or isinstance(max_age, bool)
                or max_age != max_age  # NaN
                or not 0 < max_age <= MAX_SESSION_AGE_SECONDS):
            raise IdentityError("max_age out of bounds",
                                code="bad_session")
        # Transcript binding (session-v2): when the caller has
        # negotiated algorithms with this peer, it passes the
        # result/hash/context here and derivation is bound to that
        # transcript; None is the explicitly-labelled unnegotiated
        # v1 derivation.  There is no third state.
        self._negotiation_context = (
            normalize_negotiation_context(negotiation)
            if negotiation is not None else None)
        self.name = name
        self.peer_name = peer_name
        self.max_messages = max_messages
        self.max_age = max_age
        self._clock = clock

        self.session_id = None
        self.epoch = 0
        self.role = None  # "initiator" | "responder" once started
        # Set by the Machine layer after it verifies the peer's
        # signed hello/reply against a trust pin; None means this
        # session's peer was not identity-authenticated.
        self.peer_identity_fingerprint = None
        self._closed = False
        self._established = False
        # Pending handshake (initial or rekey): ephemeral private key
        # as bytearray so it can be wiped after derivation.
        self._pending_private = None
        self._pending_public = None
        self._pending_epoch = None
        # Directional session keys, bytearrays so rekey/close can
        # overwrite them in place.
        self._send_enc_key = None
        self._send_mac_key = None
        self._recv_enc_key = None
        self._recv_mac_key = None
        self._send_seq = 0        # last seq sent; next is +1
        self._recv_seq = 0        # last seq accepted from the peer
        self._sent_in_epoch = 0
        self._epoch_started_at = None

    # -- state ---------------------------------------------------------
    @property
    def established(self) -> bool:
        return self._established and not self._closed

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def transcript_bound(self) -> bool:
        """True when this endpoint derives session-v2 keys bound to
        a negotiation transcript."""
        return self._negotiation_context is not None

    @property
    def key_derivation(self) -> str:
        """Explicit derivation label: ``session-v2-transcript-bound``
        or ``session-v1-unnegotiated`` (never ambiguous)."""
        return ("session-v2-transcript-bound"
                if self.transcript_bound
                else "session-v1-unnegotiated")

    @property
    def transcript_hash(self):
        if not self.transcript_bound:
            return None
        return self._negotiation_context[
            len(_NEGOTIATION_CONTEXT_PREFIX):].hex()

    @property
    def identity_authenticated(self) -> bool:
        """True when the Machine layer verified the peer's signed
        hello/reply against a pinned identity for this session."""
        return self.peer_identity_fingerprint is not None

    def _check_open(self) -> None:
        if self._closed:
            raise IdentityError("session is closed",
                                code="session_closed")

    def _check_established(self) -> None:
        self._check_open()
        if not self._established:
            raise IdentityError(
                "session is not established yet",
                code="session_not_established",
                hint="Complete start/accept/complete before sealing "
                     "or opening.")

    # -- handshake -------------------------------------------------------
    def _hello(self, epoch: int) -> dict:
        private_pem, public_pem = _generate_keypair()
        self._pending_private = bytearray(private_pem)
        self._pending_public = public_pem
        self._pending_epoch = epoch
        hello = {
            "type": "hum-session-hello",
            "v": SESSION_VERSION,
            "session_id": self.session_id,
            "epoch": epoch,
            "from": self.name,
            "to": self.peer_name,
            "ephemeral_public_key": public_pem,
            "capabilities": list(
                SESSION_V2_CAPABILITIES if self.transcript_bound
                else SESSION_CAPABILITIES),
        }
        if self.transcript_bound:
            hello["transcript_hash"] = self.transcript_hash
        return hello

    def start(self) -> dict:
        """Begin a session as initiator; returns the hello to send to
        the responder. The session is usable after ``complete``."""
        self._check_open()
        if self.role is not None or self._established:
            raise IdentityError("session already started",
                                code="bad_session")
        self.role = "initiator"
        self.session_id = secrets.token_hex(16)
        return self._hello(epoch=1)

    def _validate_peer_message(self, msg, expect_type: str,
                               expect_epoch: int) -> None:
        if not isinstance(msg, dict) \
                or msg.get("type") != expect_type \
                or msg.get("v") != SESSION_VERSION:
            raise IdentityError(
                f"expected a {expect_type} v{SESSION_VERSION} message",
                code="bad_session")
        if self.session_id is not None \
                and msg.get("session_id") != self.session_id:
            raise IdentityError("session_id does not match this session",
                                code="bad_session")
        if not isinstance(msg.get("session_id"), str) \
                or not msg["session_id"] \
                or len(msg["session_id"]) > MAX_SESSION_ID_CHARS:
            raise IdentityError("handshake message lacks a bounded "
                                "session_id", code="bad_session")
        if type(msg.get("epoch")) is not int \
                or not 0 < msg["epoch"] <= MAX_SESSION_EPOCH \
                or msg.get("epoch") != expect_epoch:
            raise IdentityError(
                f"handshake epoch {msg.get('epoch')!r} is not the "
                f"expected epoch {expect_epoch}", code="bad_session")
        sender = msg.get("from")
        if not isinstance(sender, str) or not sender \
                or len(sender) > MAX_NAME_CHARS \
                or sender == self.name:
            raise IdentityError("handshake sender is missing or is us",
                                code="bad_session")
        if self.peer_name is not None and sender != self.peer_name:
            raise IdentityError(
                f"handshake is from {sender!r}, not the expected peer "
                f"{self.peer_name!r}", code="bad_session")
        if msg.get("to") not in (None, self.name):
            raise IdentityError("handshake is addressed to someone else",
                                code="bad_session")
        if not isinstance(msg.get("ephemeral_public_key"), str) \
                or not msg["ephemeral_public_key"] \
                or len(msg["ephemeral_public_key"]) \
                > MAX_PUBLIC_KEY_CHARS:
            raise IdentityError(
                "handshake lacks a bounded ephemeral public key",
                code="bad_session")
        caps = msg.get("capabilities")
        if caps is not None and (
                not isinstance(caps, (list, tuple))
                or len(caps) > MAX_SESSION_CAPABILITIES
                or any(not isinstance(c, str)
                       or len(c) > MAX_CAPABILITY_CHARS
                       for c in caps)):
            raise IdentityError("handshake capabilities out of bounds",
                                code="bad_session")
        mode = negotiate_session(
            SESSION_V2_CAPABILITIES if self.transcript_bound
            else SESSION_CAPABILITIES,
            msg.get("capabilities"))
        if mode == "sealed-v1":
            raise IdentityError(
                "peer does not advertise session-v1",
                code="bad_session",
                hint="Fall back to sealed-v1 one-shot payloads "
                     "(negotiate_session).")
        # Downgrade refusal, both directions: a negotiated endpoint
        # requires the peer's hello/reply to carry session-v2 and
        # exactly our transcript hash; an unnegotiated endpoint
        # refuses a transcript-bound peer rather than deriving
        # unbound keys against a peer deriving bound ones.  A
        # relay swapping/stripping the transcript therefore fails
        # establishment here, before any key derivation, and a
        # tampered transcript that somehow passed would still
        # derive different keys and fail the first MAC.
        peer_hash = msg.get("transcript_hash")
        if self.transcript_bound:
            if mode != "session-v2" or peer_hash is None:
                raise IdentityError(
                    "negotiated session requires a transcript-bound "
                    "(session-v2) peer hello/reply; refusing to "
                    "downgrade to unnegotiated derivation",
                    code="downgrade_stripped",
                    hint="The peer did not negotiate, or a relay "
                         "stripped the binding. Abort; do not retry "
                         "unnegotiated.")
            if peer_hash != self.transcript_hash:
                raise IdentityError(
                    "peer transcript_hash does not match the "
                    "negotiation transcript we computed",
                    code="transcript_mismatch",
                    hint="Abort establishment; investigate the "
                         "relay or the peer's offer.")
        elif peer_hash is not None or mode == "session-v2":
            raise IdentityError(
                "peer requires transcript-bound (session-v2) "
                "derivation but this endpoint did not negotiate; "
                "refusing mismatched derivation",
                code="transcript_mismatch",
                hint="Negotiate algorithms first and pass the "
                     "result to SessionEndpoint(negotiation=...).")

    def _derive_keys(self, my_private: bytearray, my_public: str,
                     peer_public: str, epoch: int,
                     i_am_initiator: bool) -> tuple:
        """DH + directional HKDF. Returns (send_enc, send_mac,
        recv_enc, recv_mac) as bytearrays. Raises bad_session if the
        peer key does not produce a usable secret; the caller's
        current keys are untouched in that case."""
        try:
            shared = _derive(bytes(my_private), peer_public)
        except IdentityError:
            raise IdentityError(
                "key agreement with the peer ephemeral key failed",
                code="bad_session") from None
        if len(shared) != 32 or not any(shared):
            raise IdentityError("key agreement produced a weak secret",
                                code="bad_session")
        initiator_public = my_public if i_am_initiator else peer_public
        responder_public = peer_public if i_am_initiator else my_public
        salt = hashlib.sha256(
            b"hum-session-v1\0" + self.session_id.encode() + b"\0"
            + epoch.to_bytes(8, "big")
            + initiator_public.encode()
            + responder_public.encode()).digest()
        if self._negotiation_context is not None:
            # session-v2: bind keys to the negotiation transcript
            # (SPEC-v1.5 section 4 / negotiation_context contract).
            salt = hashlib.sha256(
                salt + self._negotiation_context).digest()
        directions = {}
        for label in (b"initiator->responder", b"responder->initiator"):
            keys = _hkdf_sha256(
                shared, salt,
                b"hum-session-v1 " + label
                + b" epoch=" + str(epoch).encode(), 64)
            directions[label] = (bytearray(keys[:32]),
                                 bytearray(keys[32:]))
        send_label = (b"initiator->responder" if i_am_initiator
                      else b"responder->initiator")
        recv_label = (b"responder->initiator" if i_am_initiator
                      else b"initiator->responder")
        return (*directions[send_label], *directions[recv_label])

    def _install_keys(self, keys: tuple, epoch: int) -> None:
        """Wipe any previous epoch keys and install the new ones.
        Sequence numbers deliberately keep increasing across epochs."""
        for old in (self._send_enc_key, self._send_mac_key,
                    self._recv_enc_key, self._recv_mac_key):
            _wipe(old)
        (self._send_enc_key, self._send_mac_key,
         self._recv_enc_key, self._recv_mac_key) = keys
        self.epoch = epoch
        self._sent_in_epoch = 0
        self._epoch_started_at = self._clock()
        self._established = True

    def _clear_pending(self) -> None:
        _wipe(self._pending_private)
        self._pending_private = None
        self._pending_public = None
        self._pending_epoch = None

    def accept(self, hello: dict) -> dict:
        """Accept an initiator's hello as responder; returns the reply
        to send back. This side is established immediately."""
        self._check_open()
        if self.role is not None or self._established:
            raise IdentityError(
                "session already started; use accept_rekey for a "
                "rekey hello", code="bad_session")
        self._validate_peer_message(hello, "hum-session-hello",
                                    expect_epoch=1)
        self.role = "responder"
        self.session_id = hello["session_id"]
        learned_peer = self.peer_name is None
        if learned_peer:
            self.peer_name = hello["from"]
        try:
            reply = self._hello(epoch=1)
            reply["type"] = "hum-session-reply"
            keys = self._derive_keys(
                self._pending_private, self._pending_public,
                hello["ephemeral_public_key"], epoch=1,
                i_am_initiator=False)
        except BaseException:
            # A failed accept leaves no half-open session behind.
            self._clear_pending()
            self.role = None
            self.session_id = None
            if learned_peer:
                self.peer_name = None
            raise
        self._clear_pending()
        self._install_keys(keys, epoch=1)
        return reply

    def complete(self, reply: dict) -> None:
        """Finish the handshake as initiator with the responder's
        reply. The session is established on return."""
        self._check_open()
        if self.role != "initiator" or self._established \
                or self._pending_epoch != 1:
            raise IdentityError(
                "no initial handshake is pending on this endpoint",
                code="bad_session")
        self._validate_peer_message(reply, "hum-session-reply",
                                    expect_epoch=1)
        keys = self._derive_keys(
            self._pending_private, self._pending_public,
            reply["ephemeral_public_key"], epoch=1,
            i_am_initiator=True)
        if self.peer_name is None:
            self.peer_name = reply["from"]
        self._clear_pending()
        self._install_keys(keys, epoch=1)

    # -- rekey -----------------------------------------------------------
    def needs_rekey(self) -> bool:
        """True once this epoch has sent ``max_messages`` messages or
        is ``max_age`` seconds old (either may be None = unlimited).
        False before establishment and after close."""
        if not self.established:
            return False
        if self.max_messages is not None \
                and self._sent_in_epoch >= self.max_messages:
            return True
        if self.max_age is not None \
                and self._epoch_started_at is not None \
                and self._clock() - self._epoch_started_at \
                >= self.max_age:
            return True
        return False

    def rekey(self) -> dict:
        """Start a rekey: fresh ephemeral, same session id, epoch+1.
        Returns the hello for the peer's ``accept_rekey``. Old keys
        stay in use here until ``complete_rekey``."""
        self._check_established()
        if self._pending_epoch is not None:
            raise IdentityError("a rekey is already pending",
                                code="bad_session")
        return self._hello(epoch=self.epoch + 1)

    def accept_rekey(self, hello: dict) -> dict:
        """Accept a peer's rekey hello and switch to the new epoch
        immediately (old keys wiped); returns the reply for the
        peer's ``complete_rekey``. If both sides started a rekey at
        once, the session initiator's hello wins: the responder
        abandons its own pending rekey and accepts, while the
        initiator rejects the responder's hello with ``bad_session``
        (its own hello is the one that will complete)."""
        self._check_established()
        if self._pending_epoch is not None:
            if self.role == "initiator":
                raise IdentityError(
                    "both sides started a rekey; the session "
                    "initiator's rekey wins, so this hello is "
                    "rejected", code="bad_session")
            self._clear_pending()
        self._validate_peer_message(hello, "hum-session-hello",
                                    expect_epoch=self.epoch + 1)
        reply = self._hello(epoch=self.epoch + 1)
        reply["type"] = "hum-session-reply"
        try:
            # The rekey initiator keeps its original direction label;
            # direction is a property of the session, not the epoch.
            keys = self._derive_keys(
                self._pending_private, self._pending_public,
                hello["ephemeral_public_key"], epoch=self.epoch + 1,
                i_am_initiator=(self.role == "initiator"))
        except BaseException:
            self._clear_pending()
            raise
        self._clear_pending()
        self._install_keys(keys, epoch=self.epoch + 1)
        return reply

    def complete_rekey(self, reply: dict) -> None:
        """Finish a rekey started with ``rekey()``: derive the new
        epoch keys and wipe the old ones."""
        self._check_established()
        if self._pending_epoch != self.epoch + 1:
            raise IdentityError("no rekey is pending on this endpoint",
                                code="bad_session")
        self._validate_peer_message(reply, "hum-session-reply",
                                    expect_epoch=self._pending_epoch)
        keys = self._derive_keys(
            self._pending_private, self._pending_public,
            reply["ephemeral_public_key"], epoch=self._pending_epoch,
            i_am_initiator=(self.role == "initiator"))
        epoch = self._pending_epoch
        self._clear_pending()
        self._install_keys(keys, epoch=epoch)

    # -- seal / open -------------------------------------------------------
    def _mac_input(self, epoch: int, seq: int, padding: int,
                   aad: bytes, iv: bytes, ciphertext: bytes,
                   sending: bool) -> bytes:
        if self.role == "initiator":
            direction = (b"initiator->responder" if sending
                         else b"responder->initiator")
        else:
            direction = (b"responder->initiator" if sending
                         else b"initiator->responder")
        return b"".join((
            b"hum-session-v1\0",
            _field(self.session_id.encode()),
            epoch.to_bytes(8, "big"),
            seq.to_bytes(8, "big"),
            _field(direction),
            padding.to_bytes(8, "big"),
            _field(aad),
            _field(iv),
            ciphertext,
        ))

    def seal(self, plaintext: bytes, aad: bytes = b"",
             padding=None) -> dict:
        """Seal one message. ``padding`` is None (framed only),
        True (smallest fitting bucket), or an exact bucket from
        ``PADDING_BUCKETS``; the dict's ``padding`` field reports the
        bucket used, or 0 when unpadded. Ciphertext length equals
        the bucket when padding is requested."""
        self._check_established()
        if not isinstance(plaintext, (bytes, bytearray)) \
                or len(plaintext) > MAX_SEALED_PLAINTEXT_BYTES:
            raise IdentityError("plaintext must be bounded bytes",
                                code="bad_session")
        if not isinstance(aad, (bytes, bytearray)) \
                or len(aad) > MAX_AAD_BYTES:
            raise IdentityError("aad must be bounded bytes",
                                code="bad_session")
        if self._send_seq >= MAX_SESSION_SEQ:
            raise IdentityError("session sequence exhausted; rekey "
                                "with a fresh session",
                                code="session_rekey_required")
        padded = pad_payload(bytes(plaintext), bucket=padding)
        bucket_used = 0 if padding is None else len(padded)
        seq = self._send_seq + 1
        iv = secrets.token_bytes(16)
        ciphertext = _aes256ctr(bytes(self._send_enc_key), iv, padded)
        tag = hmac.new(
            bytes(self._send_mac_key),
            self._mac_input(self.epoch, seq, bucket_used, bytes(aad),
                            iv, ciphertext, sending=True),
            hashlib.sha256).digest()
        self._send_seq = seq
        self._sent_in_epoch += 1
        return {
            "v": SESSION_VERSION,
            "alg": SESSION_ALG,
            "session_id": self.session_id,
            "epoch": self.epoch,
            "seq": seq,
            "iv": base64.b64encode(iv).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "tag": base64.b64encode(tag).decode(),
            "padding": bucket_used,
        }

    def open(self, sealed: dict, aad: bytes = b"") -> bytes:
        """Open one sealed message. Sequence must strictly increase
        per direction (``session_replay`` otherwise); the tag is
        verified before decryption (``decrypt_failed``), and the
        receive sequence only advances after a fully successful open,
        so a tampered copy does not burn the genuine message's seq."""
        self._check_established()
        if not isinstance(aad, (bytes, bytearray)) \
                or len(aad) > MAX_AAD_BYTES:
            raise IdentityError("aad must be bounded bytes",
                                code="bad_session")
        if not isinstance(sealed, dict) \
                or sealed.get("v") != SESSION_VERSION \
                or sealed.get("alg") != SESSION_ALG \
                or sealed.get("session_id") != self.session_id:
            raise IdentityError(
                "sealed message is not for this session",
                code="bad_session")
        if sealed.get("epoch") != self.epoch:
            raise IdentityError(
                f"sealed message epoch {sealed.get('epoch')!r} does "
                f"not match current epoch {self.epoch} (stale epoch "
                "after rekey, or from the future)",
                code="bad_session")
        seq = sealed.get("seq")
        if type(seq) is not int or not 1 <= seq <= MAX_SESSION_SEQ:
            # v1.7: huge seq overflowed to_bytes(8) with a raw
            # OverflowError before the MAC check.
            raise IdentityError("sealed message seq is invalid",
                                code="bad_session")
        if seq <= self._recv_seq:
            raise IdentityError(
                f"sealed message seq {seq} is not after last accepted "
                f"seq {self._recv_seq} (replay or out of order)",
                code="session_replay")
        padding = sealed.get("padding")
        if type(padding) is not int \
                or not 0 <= padding <= MAX_PADDING_BYTES:
            raise IdentityError("sealed message padding is invalid",
                                code="bad_session")
        for field_name, cap in (("iv", 24), ("tag", 44),
                                ("ciphertext",
                                 MAX_CIPHERTEXT_B64_CHARS)):
            value = sealed.get(field_name)
            if not isinstance(value, str) or not value \
                    or len(value) > cap:
                raise IdentityError(
                    "sealed message field out of bounds",
                    code="bad_session")
        try:
            iv = base64.b64decode(sealed["iv"], validate=True)
            ciphertext = base64.b64decode(sealed["ciphertext"],
                                          validate=True)
            tag = base64.b64decode(sealed["tag"], validate=True)
        except (KeyError, TypeError, ValueError):
            raise IdentityError(
                "sealed message iv/ciphertext/tag missing or not "
                "base64", code="bad_session") from None
        if len(iv) != 16 or len(tag) != 32 or not ciphertext \
                or len(ciphertext) > MAX_SEALED_CIPHERTEXT_BYTES:
            raise IdentityError("sealed message field lengths invalid",
                                code="bad_session")
        expect = hmac.new(
            bytes(self._recv_mac_key),
            self._mac_input(self.epoch, seq, padding, bytes(aad),
                            iv, ciphertext, sending=False),
            hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise IdentityError(
                "sealed message authentication failed (tampered, "
                "wrong direction, or AAD mismatch)",
                code="decrypt_failed")
        if padding and len(ciphertext) != padding:
            raise IdentityError(
                "ciphertext length does not match its padding bucket",
                code="bad_padding")
        padded = _aes256ctr(bytes(self._recv_enc_key), iv, ciphertext)
        plaintext = unpad_payload(padded)
        self._recv_seq = seq
        return plaintext

    # -- close -------------------------------------------------------------
    def close(self) -> None:
        """Wipe all key material (overwritten in place, then dropped)
        and refuse further use with ``session_closed``. Idempotent."""
        for material in (self._send_enc_key, self._send_mac_key,
                         self._recv_enc_key, self._recv_mac_key,
                         self._pending_private):
            _wipe(material)
        self._send_enc_key = None
        self._send_mac_key = None
        self._recv_enc_key = None
        self._recv_mac_key = None
        self._pending_private = None
        self._pending_public = None
        self._pending_epoch = None
        self._established = False
        self._closed = True
