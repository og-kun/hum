"""Algorithm agility registry + post-quantum readiness for .hum v1.5.

Why this module exists: until v1.4 every algorithm .hum used was
implicit in module code (a string constant here, an OpenSSL flag
there). A harness meant to outlive its cryptography needs the
opposite: stable explicit algorithm ids, a registry that says what
each id is for and whether it is still trusted, negotiation between
peers that picks the strongest mutually supported algorithm above a
local policy floor, and downgrade resistance -- a man in the middle
who strips the strong options out of an offer must be detected, not
obeyed.

No primitive is implemented here, and none is hand-rolled anywhere in
this module:

- Classical primitives stay where they already were: SHA-256/HMAC
  from ``hashlib``/``hmac``, Ed25519 and X25519 and AES-256-CTR via
  the OpenSSL CLI (``hum_identity`` / ``hum_crypto``), HKDF-SHA256 as
  the RFC 5869 composition of stdlib HMAC already in ``hum_crypto``.
- Post-quantum primitives, when available, come from the Go standard
  library (``crypto/mlkem``, ``crypto/mldsa`` -- FIPS 203 / FIPS 204)
  through a small compiled helper, invoked the same way the OpenSSL
  CLI is invoked: a subprocess, secrets on stdin, never argv. The
  helper source is embedded below and compiled on first use into a
  private temp directory; nothing is downloaded and the Python core
  stays stdlib-only with no runtime dependencies. Where no Go
  toolchain with those packages exists, the PQ ids stay
  reserved-only and every PQ entry point fails closed with
  ``pq_unavailable`` instead of pretending.

Honest status, per algorithm, is data in the registry
(:data:`REGISTRY`): ``implemented`` says whether a real library
primitive backs the id in a conforming deployment, ``status`` says
whether policy may select it. SLH-DSA (FIPS 205) is reserved-only:
no library in the supported toolchain set provides it (system
OpenSSL 3.0 has no PQ at all; Go stdlib has ML-KEM/ML-DSA but not
SLH-DSA), and this module records that dependency rather than
faking the primitive.

Negotiation shape (SPEC-v1.5-algorithms.md is normative):

- Each peer builds an *offer*: ``{"type": "hum-alg-offer", "v": 1,
  "from": name, "nonce": hex, "algorithms": {purpose: [ids,
  strongest first]}}``.
- :func:`negotiate` validates both offers (unknown ids, wrong
  purpose, reserved/deprecated ids, duplicates, oversize all fail
  closed with distinct codes), then per purpose picks the strongest
  id both sides offered that meets the local policy floor. A common
  algorithm that exists but sits below the floor is
  ``below_policy_floor``; no common algorithm at all is
  ``no_common_algorithm``. The two are never conflated.
- The result carries a *transcript hash* over both offers exactly
  as seen plus the selection. Each side signs a confirmation of
  that transcript with its machine identity
  (:func:`make_confirmation`); the peer checks it against the
  offers *it* sent and received (:func:`verify_confirmation`). If a
  relay stripped strong options from an offer in flight, the two
  transcripts disagree and verification fails with
  ``downgrade_stripped``. This is the same binding trick
  ``hum_session.sign_session_handshake`` uses (signature over the
  canonical form of every field), and :func:`attach_to_handshake`
  composes with it directly: an ``algorithms`` field added to a
  session hello before signing is covered by ``identity_sig``.

Hybrid key establishment combines a classical and a PQ shared
secret through the existing HKDF-SHA256 (length-prefixed
concatenation as IKM, transcript hash as salt, algorithm id in the
info string) -- no new combiner is invented. Hybrid signatures
require *both* component signatures to verify; a missing or invalid
component fails closed. Wire slots for both are defined now, with
exact component sizes from the registry, so a future PQ primitive
drops in without a format change.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field

from hum_crypto import _hkdf_sha256
from hum_identity import IdentityError, MachineIdentity, _canonical

ALGORITHMS_VERSION = 1

# Purpose classes. Negotiation happens independently per class.
PURPOSES = ("hash", "mac", "signature", "kem", "kdf",
            "aead-or-composite", "transport")

# Registry statuses.
STATUSES = ("current", "legacy-verify-only", "deprecated",
            "reserved-future")

# Resource caps: offers and confirmations are peer-controlled input.
MAX_OFFER_IDS_PER_PURPOSE = 32
MAX_NAME_CHARS = 128
MAX_NONCE_CHARS = 128
MAX_COMPONENT_B64_CHARS = 65536
MAX_ALG_ID_CHARS = 128
MAX_OFFER_PURPOSES = len(PURPOSES)
MAX_CONFIRMATION_FIELDS = 16
MAX_POLICY_FLOOR = 10_000
MAX_PQ_MESSAGE_BYTES = 1_000_000


class AlgorithmError(IdentityError):
    """Negotiation/registry failure with a stable machine code.

    Subclasses IdentityError so existing ``except IdentityError``
    handlers keep working; ``code`` is the branchable part."""


def _fail(message, code, hint=None):
    raise AlgorithmError(message, code=code, hint=hint)


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Algorithm:
    """One registry entry. ``strength`` ranks ids *within* a purpose
    class only (higher is stronger/preferred); it is a policy input,
    not a claim of bits of security across classes. ``components``
    names the component ids of a hybrid/composite. ``sizes`` records
    exact wire sizes (bytes) where the format fixes them."""
    id: str
    purpose: str
    status: str
    strength: int
    implemented: bool
    where: str
    notes: str
    aliases: tuple = ()
    components: tuple = ()
    sizes: dict = field(default_factory=dict)
    pq: bool = False

    def to_dict(self) -> dict:
        return {"id": self.id, "purpose": self.purpose,
                "status": self.status, "strength": self.strength,
                "implemented": self.implemented, "where": self.where,
                "notes": self.notes, "aliases": list(self.aliases),
                "components": list(self.components),
                "sizes": dict(self.sizes), "pq": self.pq}


def _alg(*args, **kwargs):
    return Algorithm(*args, **kwargs)


# Inventory rule: every algorithm string that appears in the shipped
# codebase must resolve here (enforced by a grep-style test). Ids are
# stable: once shipped, an id never changes meaning; a changed
# construction gets a new id.
_REGISTRY_LIST = [
    # -- hash ------------------------------------------------------
    _alg("sha-256", "hash", "current", 100, True,
         "hashlib.sha256 (hum.py, hum_identity, hum_crypto, "
         "hum_session, hum_bundle, hum_rosetta, hum_capability; "
         "Go crypto/sha256 and Rust sha2 in hum_compile binaries)",
         "The one hash .hum uses: fingerprints, bundle ids, "
         "archive checksums, HKDF/HMAC inner hash. 128-bit "
         "collision resistance classically, ~85-bit against Grover; "
         "no migration urgency, but the id exists so a future "
         "SHA-384/SHA3 successor is a registry entry, not a rewrite.",
         aliases=("sha256",), sizes={"digest": 32}),
    # -- mac -------------------------------------------------------
    _alg("hmac-sha-256", "mac", "current", 100, True,
         "hmac.new(..., hashlib.sha256) (envelope sig in hum.py, "
         "encrypt-then-MAC tags in hum_crypto/hum_session, identity "
         "backend 'hmac' in hum_identity; Go crypto/hmac, Rust hmac "
         "crate in hum_compile binaries)",
         "Envelope signing, sealed/session tags, pairwise identity "
         "fallback. Symmetric: anyone holding the secret can mint. "
         "Constant-time comparison everywhere (hmac.compare_digest).",
         aliases=("hmacsha256", "hmac"), sizes={"tag": 32}),
    # -- signature -------------------------------------------------
    _alg("hmac-sha-256-identity", "signature", "current", 10, True,
         "hum_identity.MachineIdentity backend 'hmac'",
         "Pairwise symmetric identity: fingerprint is pinnable, but "
         "verification needs the shared secret and any holder can "
         "forge. Current only as the no-OpenSSL fallback; policy "
         "floors should prefer ed25519 wherever available. This is "
         "the first id a floor should exclude.",
         aliases=("hmac-identity",), components=("hmac-sha-256",)),
    _alg("ed25519", "signature", "current", 100, True,
         "OpenSSL CLI via hum_identity (backend 'ed25519-openssl'); "
         "Go crypto/ed25519 and Rust ed25519-dalek in hum_compile "
         "binaries",
         "Machine identity signatures: envelopes, session hellos, "
         "revocations, rotations, capability tokens. Not "
         "post-quantum: a cryptographically relevant quantum "
         "computer breaks it, which is why the hybrid below exists.",
         aliases=("ed25519-openssl",),
         sizes={"public_key": 32, "signature": 64}),
    _alg("ml-dsa-65", "signature", "current", 200, True,
         "Go stdlib crypto/mldsa (FIPS 204) via the compiled helper "
         "in this module; optional backend, availability-detected",
         "Post-quantum signatures, NIST category 3. Implemented "
         "only where a Go toolchain with crypto/mldsa is present "
         "(Go >= 1.26-era stdlib; verified in-workspace with Go "
         "1.27.5). Large keys/signatures vs Ed25519; seed is 32 "
         "bytes. Where the helper is unavailable this id must not "
         "be offered (see pq_available()).",
         sizes={"public_key": 1952, "signature": 3309, "seed": 32},
         pq=True),
    _alg("ed25519+ml-dsa-65", "signature", "current", 300, True,
         "hum_algorithms hybrid signatures (both components must "
         "verify); components via hum_identity + Go helper",
         "Hybrid signature: secure if either component holds. The "
         "recommended signature id once both peers can do PQ; "
         "downgrading from it to ed25519 alone is exactly what "
         "transcript binding detects.",
         components=("ed25519", "ml-dsa-65"), pq=True),
    _alg("slh-dsa-sha2-128s", "signature", "reserved-future", 190,
         False,
         "not implemented: no library in the supported toolchain "
         "set provides SLH-DSA (FIPS 205)",
         "Reserved id. Hash-based, conservative PQ signature; "
         "dependency recorded: needs OpenSSL >= 3.5, a Go stdlib "
         "SLH-DSA package, or an audited crate -- none present "
         "offline in-workspace. Must not be offered until a real "
         "primitive backs it.",
         sizes={"public_key": 32, "signature": 7856}, pq=True),
    # -- kem / key agreement ---------------------------------------
    _alg("x25519", "kem", "current", 100, True,
         "OpenSSL CLI via hum_crypto/hum_session (backend "
         "'x25519-openssl'); Go crypto/ecdh and Rust x25519-dalek "
         "in hum_compile binaries",
         "Ephemeral-static sealing (v0.7) and forward-secret "
         "session agreement (v0.8). Not post-quantum: recorded "
         "traffic is decryptable by a future quantum adversary "
         "(harvest-now-decrypt-later), the main PQ migration "
         "driver.",
         aliases=("x25519-openssl",),
         sizes={"public_key": 32, "shared_secret": 32}),
    _alg("ml-kem-768", "kem", "current", 200, True,
         "Go stdlib crypto/mlkem (FIPS 203) via the compiled "
         "helper in this module; optional backend",
         "Post-quantum KEM, NIST category 3. Implemented only "
         "where the Go helper is available (verified in-workspace, "
         "Go 1.27.5). Decapsulation of a wrong/tampered ciphertext "
         "yields an unrelated secret (implicit rejection), never "
         "an error oracle.",
         sizes={"encapsulation_key": 1184, "ciphertext": 1088,
                "shared_secret": 32, "seed": 64}, pq=True),
    _alg("ml-kem-1024", "kem", "current", 210, True,
         "Go stdlib crypto/mlkem (FIPS 203) via the compiled "
         "helper in this module; optional backend",
         "Post-quantum KEM, NIST category 5. Same availability "
         "rule as ml-kem-768.",
         sizes={"encapsulation_key": 1568, "ciphertext": 1568,
                "shared_secret": 32, "seed": 64}, pq=True),
    _alg("x25519+ml-kem-768", "kem", "current", 300, True,
         "hum_algorithms hybrid key establishment: X25519 via "
         "hum_crypto + ML-KEM-768 via Go helper, combined with "
         "HKDF-SHA256",
         "Hybrid KEM: session secret is secure if either component "
         "holds. Recommended kem id where both peers support it; "
         "protects recorded traffic against harvest-now-decrypt-"
         "later without betting solely on a young PQ primitive.",
         components=("x25519", "ml-kem-768"), pq=True),
    _alg("x25519+ml-kem-1024", "kem", "current", 310, True,
         "hum_algorithms hybrid key establishment (category-5 PQ "
         "component)",
         "Hybrid KEM with ML-KEM-1024, for floors that demand "
         "category 5.",
         components=("x25519", "ml-kem-1024"), pq=True),
    # -- kdf -------------------------------------------------------
    _alg("hkdf-sha-256", "kdf", "current", 100, True,
         "hum_crypto._hkdf_sha256 (RFC 5869 over stdlib HMAC); "
         "same construction in Go/Rust hum_compile binaries; "
         "hybrid combiner in this module",
         "Derives sealing/session keys and combines hybrid shared "
         "secrets. Salt/info domain-separate every use; info "
         "strings are part of each construction's id.",
         aliases=("hkdf-sha256",)),
    # -- aead-or-composite -----------------------------------------
    _alg("aes-256-ctr+hmac-sha-256", "aead-or-composite", "current",
         100, True,
         "OpenSSL CLI 'enc -aes-256-ctr' via hum_crypto; Go "
         "crypto/aes+cipher and Rust aes+ctr crates in hum_compile "
         "binaries; tag is HMAC-SHA256 encrypt-then-MAC",
         "Bulk confidentiality+authenticity. openssl enc refuses "
         "AEAD ciphers, so authenticity is the standard EtM "
         "composition with independent HKDF-derived keys; tag "
         "verified before any plaintext is released. AES-256 "
         "keeps ~128-bit security against Grover.",
         aliases=("aes256ctr-hmacsha256",),
         components=("hmac-sha-256", "hkdf-sha-256"),
         sizes={"key": 32, "iv": 16, "tag": 32}),
    _alg("x25519-hkdf-sha256-aes256ctr-hmacsha256",
         "aead-or-composite", "current", 110, True,
         "hum_crypto.SEALED_ALG (sealed payload v1); same wire id "
         "in Go/Rust hum_compile binaries",
         "The v0.7 sealed-payload construction, wire id unchanged "
         "since introduction. Ephemeral-static: recipient static-"
         "key compromise exposes past payloads (documented).",
         components=("x25519", "hkdf-sha-256",
                     "aes-256-ctr+hmac-sha-256")),
    _alg("x25519-session-hkdf-sha256-aes256ctr-hmacsha256",
         "aead-or-composite", "current", 120, True,
         "hum_session.SESSION_ALG (forward-secret session v1)",
         "The v0.8 session construction: per-epoch ephemeral "
         "X25519 both sides, directional HKDF keys, EtM per "
         "message, monotonic sequence numbers.",
         components=("x25519", "hkdf-sha-256",
                     "aes-256-ctr+hmac-sha-256")),
    _alg("x25519+ml-kem-768-hkdf-sha256-aes256ctr-hmacsha256",
         "aead-or-composite", "reserved-future", 220, False,
         "wire slot defined in SPEC-v1.5 section 5; session/sealed "
         "integration is the documented next step, not shipped",
         "Reserved composite id for hybrid-KEM sealing/sessions. "
         "The KEM and combiner are implemented and tested; the "
         "sealed/session wire formats do not carry it yet, so it "
         "must not be offered for this purpose until they do.",
         components=("x25519+ml-kem-768", "hkdf-sha-256",
                     "aes-256-ctr+hmac-sha-256"), pq=True),
    # -- transport -------------------------------------------------
    _alg("tls-1.2+", "transport", "current", 100, True,
         "Python ssl (PROTOCOL_TLS_SERVER, minimum TLSv1.2) in "
         "hum.py; Go crypto/tls and Rust rustls in hum_compile "
         "binaries",
         "Transport confidentiality/authentication where TLS is "
         "configured. Cipher-suite agility is the TLS stack's, not "
         ".hum's; this id records the floor .hum sets. Classical "
         "key exchange inside TLS is not PQ unless the stack "
         "negotiates a hybrid group.",
         aliases=("tls",)),
]

REGISTRY = {entry.id: entry for entry in _REGISTRY_LIST}
_ALIASES = {}
for _entry in _REGISTRY_LIST:
    for _alias in _entry.aliases:
        _ALIASES[_alias] = _entry.id


def lookup(alg_id):
    """Registry entry for ``alg_id`` (aliases resolve), or None.
    Never raises on hostile input."""
    if not isinstance(alg_id, str):
        return None
    entry = REGISTRY.get(alg_id)
    if entry is not None:
        return entry
    canonical = _ALIASES.get(alg_id)
    return REGISTRY.get(canonical) if canonical else None


def canonical_id(alg_id):
    """Canonical registry id for an id or alias, or None."""
    entry = lookup(alg_id)
    return entry.id if entry else None


def algorithms_for(purpose, *, negotiable_only=False):
    """Registry entries for a purpose, strongest first."""
    entries = [e for e in _REGISTRY_LIST if e.purpose == purpose]
    if negotiable_only:
        entries = [e for e in entries if is_negotiable(e)]
    return sorted(entries, key=lambda e: (-e.strength, e.id))


def is_negotiable(entry) -> bool:
    """May policy select this id in negotiation? Reserved and
    deprecated ids never negotiate; legacy-verify-only ids verify
    old artifacts but are never selected for new ones; a PQ id
    whose backend is unavailable here must not be offered."""
    if entry.status != "current" or not entry.implemented:
        return False
    if entry.pq and not pq_available():
        return False
    return True


def registry_as_dict() -> dict:
    """The whole registry as plain data (for docs/tooling/audit)."""
    return {"v": ALGORITHMS_VERSION,
            "algorithms": [e.to_dict() for e in _REGISTRY_LIST]}


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Policy:
    """Local negotiation policy.

    ``floors``: purpose -> minimum strength, or purpose -> an
    algorithm id whose strength is the floor. ``required_purposes``:
    purposes that must negotiate successfully (default: signature
    and kem, the two classes a session establishment decides).
    ``allow_legacy_verify_only`` never makes legacy ids selectable;
    it exists so callers can state verification policy in the same
    object (see :func:`verify_allowed`)."""
    floors: dict = field(default_factory=dict)
    required_purposes: tuple = ("signature", "kem")

    def floor_strength(self, purpose) -> int:
        if not isinstance(self.floors, dict) \
                or len(self.floors) > MAX_OFFER_PURPOSES \
                or not isinstance(self.required_purposes,
                                  (list, tuple)) \
                or len(self.required_purposes) > MAX_OFFER_PURPOSES \
                or any(p not in PURPOSES
                       for p in self.required_purposes):
            _fail("policy out of bounds", code="bad_policy")
        floor = self.floors.get(purpose, 0)
        if isinstance(floor, str):
            entry = lookup(floor)
            if entry is None or entry.purpose != purpose:
                _fail(f"policy floor {floor!r} is not a {purpose} "
                      f"algorithm", code="bad_policy")
            return entry.strength
        if type(floor) is not int or not 0 <= floor <= MAX_POLICY_FLOOR:
            _fail(f"policy floor for {purpose} must be a "
                  f"non-negative int or algorithm id",
                  code="bad_policy")
        return floor


# Default floor: Ed25519-or-better signatures (excludes the HMAC
# identity fallback), X25519-or-better key establishment. Owners who
# can do PQ raise the kem/signature floors to the hybrid ids.
DEFAULT_POLICY = Policy(floors={"signature": "ed25519",
                               "kem": "x25519"})
# PQ-required floor: hybrid or nothing, for both classes.
PQ_POLICY = Policy(floors={"signature": "ed25519+ml-dsa-65",
                           "kem": "x25519+ml-kem-768"})


def verify_allowed(alg_id, policy: Policy = DEFAULT_POLICY) -> bool:
    """May an existing artifact signed/sealed under ``alg_id`` still
    be *verified/opened*? Current and legacy-verify-only ids yes;
    deprecated/reserved/unknown no. Verification permission is
    deliberately wider than negotiation permission: rotating away
    from an algorithm must not orphan old artifacts until policy
    says so explicitly by marking it deprecated."""
    entry = lookup(alg_id)
    if entry is None:
        return False
    return entry.status in ("current", "legacy-verify-only")


# ---------------------------------------------------------------------------
# Offers and negotiation
# ---------------------------------------------------------------------------

def local_offer(name: str, *, include_pq=None) -> dict:
    """This machine's offer: every negotiable id per purpose,
    strongest first. ``include_pq`` defaults to backend
    availability; forcing it True without a backend is refused --
    never offer what you cannot do."""
    if include_pq is None:
        include_pq = pq_available()
    if include_pq and not pq_available():
        _fail("PQ algorithms requested but no PQ backend is "
              "available on this machine", code="pq_unavailable",
              hint="Install a Go toolchain with crypto/mlkem and "
                   "crypto/mldsa, or offer classical ids only.")
    algorithms = {}
    for purpose in PURPOSES:
        ids = [e.id for e in algorithms_for(purpose,
                                            negotiable_only=True)
               if include_pq or not e.pq]
        if ids:
            algorithms[purpose] = ids
    return make_offer(name, algorithms)


def make_offer(name: str, algorithms: dict, nonce: str = None) -> dict:
    """Build (and validate) an offer dict."""
    offer = {"type": "hum-alg-offer", "v": ALGORITHMS_VERSION,
             "from": name,
             "nonce": nonce or secrets.token_hex(16),
             "algorithms": algorithms}
    validate_offer(offer)
    return offer


def validate_offer(offer) -> dict:
    """Validate an offer's shape and ids; return it normalised
    (canonical ids, strongest first per purpose). Fails closed:
    unknown id -> ``unknown_algorithm``; id in the wrong purpose
    class -> ``algorithm_purpose_mismatch``; reserved/deprecated/
    legacy id offered for negotiation -> ``algorithm_not_negotiable``;
    structural problems -> ``malformed_offer``."""
    if not isinstance(offer, dict) \
            or offer.get("type") != "hum-alg-offer" \
            or offer.get("v") != ALGORITHMS_VERSION \
            or set(offer) != {"type", "v", "from", "nonce",
                              "algorithms"}:
        _fail("not a hum-alg-offer v1 object", code="malformed_offer")
    name, nonce = offer["from"], offer["nonce"]
    if not isinstance(name, str) or not name \
            or len(name) > MAX_NAME_CHARS \
            or not isinstance(nonce, str) or not nonce \
            or len(nonce) > MAX_NONCE_CHARS:
        _fail("offer from/nonce malformed", code="malformed_offer")
    algorithms = offer["algorithms"]
    if not isinstance(algorithms, dict) or not algorithms \
            or len(algorithms) > MAX_OFFER_PURPOSES:
        _fail("offer algorithms must be a bounded non-empty object",
              code="malformed_offer")
    normalised = {}
    for purpose, ids in algorithms.items():
        if purpose not in PURPOSES:
            _fail(f"unknown purpose class {purpose!r}",
                  code="malformed_offer")
        if not isinstance(ids, list) or not ids \
                or len(ids) > MAX_OFFER_IDS_PER_PURPOSE:
            _fail(f"offer[{purpose}] must be a list of 1.."
                  f"{MAX_OFFER_IDS_PER_PURPOSE} ids",
                  code="malformed_offer")
        seen, entries = set(), []
        for alg_id in ids:
            if not isinstance(alg_id, str) \
                    or len(alg_id) > MAX_ALG_ID_CHARS:
                _fail("algorithm id out of bounds",
                      code="unknown_algorithm")
            entry = lookup(alg_id)
            if entry is None:
                _fail(f"unknown algorithm id {alg_id!r}",
                      code="unknown_algorithm",
                      hint="Refusing to guess: an id this build does "
                           "not know cannot be negotiated.")
            if entry.purpose != purpose:
                _fail(f"algorithm {entry.id} is a {entry.purpose} "
                      f"algorithm, offered under {purpose}",
                      code="algorithm_purpose_mismatch")
            if entry.status != "current" or not entry.implemented:
                _fail(f"algorithm {entry.id} is {entry.status} and "
                      f"must not be negotiated",
                      code="algorithm_not_negotiable")
            if entry.id in seen:
                _fail(f"duplicate algorithm id {entry.id} in offer",
                      code="malformed_offer")
            seen.add(entry.id)
            entries.append(entry)
        entries.sort(key=lambda e: (-e.strength, e.id))
        normalised[purpose] = [e.id for e in entries]
    return {"type": "hum-alg-offer", "v": ALGORITHMS_VERSION,
            "from": name, "nonce": nonce, "algorithms": normalised}


@dataclass(frozen=True)
class NegotiationResult:
    selected: dict          # purpose -> algorithm id
    initiator_offer: dict   # normalised, as seen by this side
    responder_offer: dict
    transcript_hash: str    # hex SHA-256 over offers + selection

    def to_dict(self) -> dict:
        return {"selected": dict(self.selected),
                "transcript_hash": self.transcript_hash}


def _transcript_hash(initiator_offer, responder_offer, selected):
    body = {"type": "hum-alg-transcript", "v": ALGORITHMS_VERSION,
            "initiator_offer": initiator_offer,
            "responder_offer": responder_offer,
            "selected": selected}
    return hashlib.sha256(_canonical(body)).hexdigest()


def negotiate(initiator_offer, responder_offer,
              policy: Policy = DEFAULT_POLICY) -> NegotiationResult:
    """Pick, per purpose, the strongest id both offers carry that
    meets the local policy floor. Deterministic: both sides running
    this over the same two offers get the same selection and
    transcript hash. Required purposes must succeed; optional
    purposes negotiate when both sides offered them.

    Failure codes: ``below_policy_floor`` (a common algorithm
    exists but the strongest common one is under the floor -- the
    downgrade-shaped failure), ``no_common_algorithm`` (disjoint
    offers), plus every validate_offer code."""
    initiator = validate_offer(initiator_offer)
    responder = validate_offer(responder_offer)
    if initiator["from"] == responder["from"]:
        _fail("both offers claim the same sender name",
              code="malformed_offer")
    selected = {}
    purposes = set(initiator["algorithms"]) \
        | set(responder["algorithms"]) \
        | set(policy.required_purposes)
    for purpose in sorted(purposes):
        local_ids = initiator["algorithms"].get(purpose, [])
        peer_ids = responder["algorithms"].get(purpose, [])
        common = [REGISTRY[i] for i in local_ids if i in peer_ids]
        required = purpose in policy.required_purposes
        if not common:
            if required:
                _fail(f"no common {purpose} algorithm between "
                      f"{initiator['from']} and {responder['from']}",
                      code="no_common_algorithm")
            continue
        best = max(common, key=lambda e: (e.strength, e.id))
        floor = policy.floor_strength(purpose)
        if best.strength < floor:
            _fail(f"strongest common {purpose} algorithm "
                  f"{best.id} (strength {best.strength}) is below "
                  f"the local policy floor ({floor})",
                  code="below_policy_floor",
                  hint="Refusing to downgrade. Raise the peer's "
                       "offer or lower the floor deliberately; "
                       "never silently.")
        # A PQ selection this machine cannot actually perform is a
        # failed negotiation, not a promise.
        if best.pq and not pq_available():
            _fail(f"selected {best.id} but no PQ backend is "
                  f"available on this machine",
                  code="pq_unavailable")
        selected[purpose] = best.id
    return NegotiationResult(
        selected=selected, initiator_offer=initiator,
        responder_offer=responder,
        transcript_hash=_transcript_hash(initiator, responder,
                                         selected))


# ---------------------------------------------------------------------------
# Transcript binding: signed confirmations
# ---------------------------------------------------------------------------

def make_confirmation(result: NegotiationResult,
                      identity: MachineIdentity) -> dict:
    """Sign the negotiation transcript with our machine identity.
    The confirmation covers both offers *as this side saw them* and
    the selection, so a relay that altered an offer in flight
    produces a transcript the other side cannot match."""
    body = {"type": "hum-alg-confirmation", "v": ALGORITHMS_VERSION,
            "from": identity.name,
            "selected": dict(result.selected),
            "transcript_hash": result.transcript_hash}
    signed = dict(body)
    signed["identity_record"] = identity.public_record()
    signed["identity_sig"] = identity.sign(_canonical(signed))
    return signed


def verify_confirmation(confirmation, *, expected: NegotiationResult,
                        peer_record: dict = None,
                        peer_secret=None) -> bool:
    """Check a peer's confirmation against the negotiation *we*
    computed from the offers we sent and received.

    Returns True only if the signature verifies (against
    ``peer_record`` when pinned, else the record carried in the
    confirmation -- TOFU, same rule as session hellos) and the
    transcript matches ours exactly. Raises ``downgrade_stripped``
    when the peer's transcript differs in a way that selected a
    weaker algorithm than our offers support -- the stripping
    signature -- and ``transcript_mismatch`` for any other
    divergence. A bad signature is ``bad_confirmation_signature``.
    Never returns False silently: callers must not be able to
    ignore a failed check by forgetting a boolean."""
    if not isinstance(confirmation, dict) \
            or len(confirmation) > MAX_CONFIRMATION_FIELDS \
            or confirmation.get("type") != "hum-alg-confirmation" \
            or confirmation.get("v") != ALGORITHMS_VERSION:
        _fail("not a hum-alg-confirmation v1 object",
              code="malformed_confirmation")
    record = peer_record or confirmation.get("identity_record")
    if not isinstance(record, dict) \
            or confirmation.get("from") != record.get("name"):
        _fail("confirmation identity record missing or mismatched",
              code="malformed_confirmation")
    body = {k: v for k, v in confirmation.items()
            if k != "identity_sig"}
    if not MachineIdentity.verify(record, _canonical(body),
                                  confirmation.get("identity_sig", ""),
                                  peer_secret=peer_secret):
        _fail("confirmation signature does not verify",
              code="bad_confirmation_signature")
    if confirmation.get("transcript_hash") \
            != expected.transcript_hash \
            or confirmation.get("selected") != expected.selected:
        peer_selected = confirmation.get("selected") or {}
        weaker = any(
            purpose in expected.selected
            and (lookup(peer_selected.get(purpose)) is None
                 or lookup(peer_selected[purpose]).strength
                 < REGISTRY[expected.selected[purpose]].strength)
            for purpose in expected.selected)
        if weaker:
            _fail("peer transcript selected a weaker algorithm "
                  "than the offers support: an offer was stripped "
                  "or altered in flight",
                  code="downgrade_stripped",
                  hint="Abort establishment. Do not retry with the "
                       "weaker selection; investigate the relay.")
        _fail("peer negotiation transcript does not match ours",
              code="transcript_mismatch")
    return True


def attach_to_handshake(hello: dict, offer: dict) -> dict:
    """Adapter: return a copy of a session hello/reply carrying our
    algorithm offer. Sign the result with
    ``hum_session.sign_session_handshake`` afterwards -- its
    signature covers every field except ``identity_sig``, so the
    offer is bound into the handshake exactly like the ephemeral
    key. (Integration point: SPEC-v1.5 section 4. The session wire
    format itself is unchanged; receivers that predate v1.5 ignore
    the extra field, v1.5 receivers negotiate from it and refuse
    below-floor selections before key derivation.)"""
    attached = dict(hello)
    attached["algorithms"] = validate_offer(offer)
    return attached


def negotiation_context(result: NegotiationResult) -> bytes:
    """Bytes to mix into key derivation (HKDF salt/info) so session
    keys are cryptographically bound to what was negotiated, not
    just to the ephemeral keys. A session-v2 derivation uses
    ``salt = SHA256(existing_salt || negotiation_context)``; the
    hybrid combiner below already takes the transcript this way."""
    return b"hum-alg-negotiation-v1\0" \
        + bytes.fromhex(result.transcript_hash)


# ---------------------------------------------------------------------------
# Hybrid key establishment combiner
# ---------------------------------------------------------------------------

def _field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def combine_hybrid_secrets(alg_id: str, classical_secret: bytes,
                           pq_secret: bytes,
                           transcript_hash: str = "") -> bytes:
    """Combine classical + PQ shared secrets into one 32-byte
    secret via the existing HKDF-SHA256. IKM is the length-prefixed
    concatenation (unambiguous split), salt is the negotiation
    transcript hash when given (binding keys to what was
    negotiated), info names the hybrid id. Either secret alone is
    insufficient: changing or guessing one component while the
    other is unknown yields an unrelated output, which the tests
    assert at the combiner level."""
    entry = lookup(alg_id)
    if entry is None or entry.purpose != "kem" \
            or len(entry.components) != 2:
        _fail(f"{alg_id!r} is not a hybrid kem id",
              code="unknown_algorithm")
    for label, secret in (("classical", classical_secret),
                          ("pq", pq_secret)):
        if not isinstance(secret, (bytes, bytearray)) \
                or len(secret) != 32 or not any(secret):
            _fail(f"{label} shared secret must be 32 non-zero bytes",
                  code="bad_hybrid_secret")
    if transcript_hash:
        try:
            salt = bytes.fromhex(transcript_hash)
        except ValueError:
            _fail("transcript_hash must be hex",
                  code="bad_hybrid_secret")
        if len(salt) != 32:
            _fail("transcript_hash must be a SHA-256 hex digest",
                  code="bad_hybrid_secret")
    else:
        salt = hashlib.sha256(b"hum-hybrid-kem-v1").digest()
    ikm = _field(bytes(classical_secret)) + _field(bytes(pq_secret))
    return _hkdf_sha256(ikm, salt,
                        b"hum-hybrid-kem-v1 " + entry.id.encode(), 32)


def hybrid_kem_share(alg_id: str, classical_public: bytes,
                     pq_material: bytes, *, pq_is_ciphertext: bool):
    """Wire slot for one side of a hybrid KEM exchange. The shape
    is fixed now so any future PQ component drops in unchanged:
    ``{"alg", "classical": {"alg", "public_key"}, "pq": {"alg",
    "encapsulation_key"|"ciphertext"}}`` with base64 material whose
    exact lengths the registry pins. Validated on construction and
    on receipt (:func:`validate_hybrid_kem_share`)."""
    entry = lookup(alg_id)
    if entry is None or len(entry.components) != 2:
        _fail(f"{alg_id!r} is not a hybrid kem id",
              code="unknown_algorithm")
    classical_id, pq_id = entry.components
    pq_field = "ciphertext" if pq_is_ciphertext \
        else "encapsulation_key"
    share = {"alg": entry.id,
             "classical": {"alg": classical_id, "public_key":
                           base64.b64encode(
                               classical_public).decode()},
             "pq": {"alg": pq_id, pq_field:
                    base64.b64encode(pq_material).decode()}}
    validate_hybrid_kem_share(share)
    return share


def validate_hybrid_kem_share(share) -> dict:
    """Validate a hybrid KEM share's shape and component sizes.
    Returns decoded ``{"alg", "classical_public", "pq_material",
    "pq_is_ciphertext"}``. Any deviation fails closed."""
    if not isinstance(share, dict) or set(share) != {
            "alg", "classical", "pq"}:
        _fail("hybrid kem share malformed", code="malformed_share")
    entry = lookup(share.get("alg"))
    if entry is None or entry.purpose != "kem" \
            or len(entry.components) != 2:
        _fail(f"unknown hybrid kem id {share.get('alg')!r}",
              code="unknown_algorithm")
    classical_id, pq_id = entry.components
    classical, pq = share["classical"], share["pq"]
    if not isinstance(classical, dict) \
            or set(classical) != {"alg", "public_key"} \
            or classical.get("alg") != classical_id \
            or not isinstance(pq, dict) or pq.get("alg") != pq_id \
            or len(pq) != 2:
        _fail("hybrid kem share components mismatched",
              code="malformed_share")
    pq_field = next(k for k in pq if k != "alg")
    if pq_field not in ("encapsulation_key", "ciphertext"):
        _fail("hybrid kem pq slot must carry encapsulation_key or "
              "ciphertext", code="malformed_share")

    def decode(value, expected_len, what):
        if not isinstance(value, str) \
                or len(value) > MAX_COMPONENT_B64_CHARS:
            _fail(f"{what} malformed", code="malformed_share")
        try:
            raw = base64.b64decode(value, validate=True)
        except (ValueError, TypeError):
            _fail(f"{what} is not base64", code="malformed_share")
        if len(raw) != expected_len:
            _fail(f"{what} must be {expected_len} bytes, got "
                  f"{len(raw)}", code="malformed_share")
        return raw

    classical_public = decode(
        classical["public_key"],
        REGISTRY[classical_id].sizes["public_key"],
        "classical public_key")
    pq_material = decode(pq[pq_field],
                         REGISTRY[pq_id].sizes[pq_field],
                         f"pq {pq_field}")
    return {"alg": entry.id, "classical_public": classical_public,
            "pq_material": pq_material,
            "pq_is_ciphertext": pq_field == "ciphertext"}


# ---------------------------------------------------------------------------
# PQ backend: Go stdlib crypto/mlkem + crypto/mldsa via a compiled helper
# ---------------------------------------------------------------------------
# The helper is a tiny Go program (source below) speaking JSON on
# stdin/stdout, one operation per invocation, secrets only on stdin.
# It is compiled once per process into a private temp dir. This is
# the same trust shape as the OpenSSL CLI path: a real library
# primitive in a subprocess, availability-detected, fail-closed.

_PQ_HELPER_SOURCE = r'''
package main

import (
	"crypto/mlkem"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

type request struct {
	Op      string `json:"op"`
	Seed    string `json:"seed"`
	Key     string `json:"key"`
	Message string `json:"message"`
	Sig     string `json:"sig"`
}

func b64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		fail("bad base64")
	}
	return b
}
func enc(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func fail(msg string) {
	json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "error": msg})
	os.Exit(0)
}
func done(fields map[string]any) {
	fields["ok"] = true
	json.NewEncoder(os.Stdout).Encode(fields)
}

func main() {
	var req request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fail("bad request")
	}
	switch req.Op {
	case "probe":
		done(map[string]any{"mlkem768": true, "mlkem1024": true, "mldsa65": true})
	case "mlkem768-keygen", "mlkem1024-keygen":
		if req.Op == "mlkem768-keygen" {
			dk, err := mlkem.GenerateKey768()
			if err != nil { fail(err.Error()) }
			done(map[string]any{"seed": enc(dk.Bytes()),
				"encapsulation_key": enc(dk.EncapsulationKey().Bytes())})
		} else {
			dk, err := mlkem.GenerateKey1024()
			if err != nil { fail(err.Error()) }
			done(map[string]any{"seed": enc(dk.Bytes()),
				"encapsulation_key": enc(dk.EncapsulationKey().Bytes())})
		}
	case "mlkem768-encaps", "mlkem1024-encaps":
		if req.Op == "mlkem768-encaps" {
			ek, err := mlkem.NewEncapsulationKey768(b64(req.Key))
			if err != nil { fail(err.Error()) }
			ss, ct := ek.Encapsulate()
			done(map[string]any{"shared_secret": enc(ss), "ciphertext": enc(ct)})
		} else {
			ek, err := mlkem.NewEncapsulationKey1024(b64(req.Key))
			if err != nil { fail(err.Error()) }
			ss, ct := ek.Encapsulate()
			done(map[string]any{"shared_secret": enc(ss), "ciphertext": enc(ct)})
		}
	case "mlkem768-decaps", "mlkem1024-decaps":
		if req.Op == "mlkem768-decaps" {
			dk, err := mlkem.NewDecapsulationKey768(b64(req.Seed))
			if err != nil { fail(err.Error()) }
			ss, err := dk.Decapsulate(b64(req.Key))
			if err != nil { fail(err.Error()) }
			done(map[string]any{"shared_secret": enc(ss)})
		} else {
			dk, err := mlkem.NewDecapsulationKey1024(b64(req.Seed))
			if err != nil { fail(err.Error()) }
			ss, err := dk.Decapsulate(b64(req.Key))
			if err != nil { fail(err.Error()) }
			done(map[string]any{"shared_secret": enc(ss)})
		}
	case "mldsa65-keygen":
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil { fail(err.Error()) }
		done(map[string]any{"seed": enc(sk.Bytes()),
			"public_key": enc(sk.PublicKey().Bytes())})
	case "mldsa65-sign":
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b64(req.Seed))
		if err != nil { fail(err.Error()) }
		sig, err := sk.Sign(nil, b64(req.Message), nil)
		if err != nil { fail(err.Error()) }
		done(map[string]any{"signature": enc(sig)})
	case "mldsa65-verify":
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b64(req.Key))
		if err != nil { fail(err.Error()) }
		err = mldsa.Verify(pk, b64(req.Message), b64(req.Sig), nil)
		done(map[string]any{"valid": err == nil})
	default:
		fail(fmt.Sprintf("unknown op %q", req.Op))
	}
}
'''

_PQ_LOCK = threading.Lock()
_PQ_STATE = {"checked": False, "available": False, "binary": None,
             "detail": "not probed yet"}


def _go_binary():
    return os.environ.get("HUM_GO") or shutil.which("go")


def _build_pq_helper():
    """Compile the helper; return (binary_path, detail)."""
    go = _go_binary()
    if not go:
        return None, "no Go toolchain on PATH (HUM_GO unset)"
    # Per-process private dir (mkdtemp is 0700): a shared cache in a
    # world-writable temp dir could be pre-planted with a hostile
    # binary, so the helper is compiled fresh each process.
    cache = tempfile.mkdtemp(prefix="hum-pq-helper-")
    binary = os.path.join(cache, "hum-pq-helper")
    source = os.path.join(cache, "main.go")
    with open(source, "w", encoding="utf-8") as f:
        f.write(_PQ_HELPER_SOURCE)
    env = dict(os.environ)
    env.setdefault("GOFLAGS", "-mod=mod")
    env["CGO_ENABLED"] = "0"
    proc = subprocess.run(
        [go, "build", "-o", binary, source],
        capture_output=True, text=True, timeout=300, env=env)
    if proc.returncode != 0:
        return None, ("go build of PQ helper failed (toolchain "
                      "may predate crypto/mlkem + crypto/mldsa): "
                      + (proc.stderr or proc.stdout)[:300])
    return binary, "compiled with the local Go toolchain"


def pq_status() -> dict:
    """Availability of the PQ backend, probed once per process.
    ``{"available": bool, "detail": str}`` -- detail names the
    exact dependency when unavailable."""
    with _PQ_LOCK:
        if not _PQ_STATE["checked"]:
            _PQ_STATE["checked"] = True
            try:
                binary, detail = _build_pq_helper()
            except (OSError, subprocess.SubprocessError) as exc:
                binary, detail = None, f"PQ helper build error: {exc}"
            if binary:
                try:
                    probe = _run_pq_helper(binary, {"op": "probe"})
                    if probe.get("mlkem768") and probe.get("mldsa65"):
                        _PQ_STATE.update(available=True, binary=binary,
                                         detail=detail)
                    else:
                        _PQ_STATE["detail"] = \
                            "PQ helper probe incomplete"
                except AlgorithmError as exc:
                    _PQ_STATE["detail"] = str(exc)
            else:
                _PQ_STATE["detail"] = detail
        return {"available": _PQ_STATE["available"],
                "detail": _PQ_STATE["detail"]}


def pq_available() -> bool:
    return pq_status()["available"]


def _run_pq_helper(binary, request: dict) -> dict:
    payload = json.dumps(request).encode()
    if len(payload) > MAX_PQ_MESSAGE_BYTES:
        _fail("PQ helper request exceeds size bound",
              code="pq_operation_failed")
    proc = subprocess.run([binary], input=payload,
                          capture_output=True, timeout=60)
    if len(proc.stdout) > MAX_PQ_MESSAGE_BYTES:
        _fail("PQ helper reply exceeds size bound",
              code="pq_operation_failed")
    try:
        reply = json.loads(proc.stdout.decode())
    except (ValueError, UnicodeDecodeError):
        _fail("PQ helper returned unparseable output",
              code="pq_unavailable")
    if not isinstance(reply, dict) or not reply.get("ok"):
        _fail("PQ helper operation failed: "
              + str(reply.get("error", "unknown"))
              if isinstance(reply, dict) else "PQ helper failed",
              code="pq_operation_failed")
    return reply


def _pq_call(request: dict) -> dict:
    status = pq_status()
    if not status["available"]:
        _fail("post-quantum backend unavailable: "
              + status["detail"], code="pq_unavailable",
              hint="PQ ids are reserved on this machine until a Go "
                   "toolchain with crypto/mlkem + crypto/mldsa is "
                   "present. Classical ids are unaffected.")
    return _run_pq_helper(_PQ_STATE["binary"], request)


def _b64d(value, expected_len, what):
    if not isinstance(value, str) \
            or len(value) > MAX_COMPONENT_B64_CHARS:
        _fail(f"PQ helper returned oversized {what}",
              code="pq_operation_failed")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        _fail(f"PQ helper returned non-base64 {what}",
              code="pq_operation_failed")
    if len(raw) != expected_len:
        _fail(f"PQ helper returned {what} of {len(raw)} bytes, "
              f"expected {expected_len}", code="pq_operation_failed")
    return raw


def _kem_entry(alg_id):
    entry = lookup(alg_id)
    if entry is None or entry.id not in ("ml-kem-768", "ml-kem-1024"):
        _fail(f"{alg_id!r} is not an implemented ML-KEM id",
              code="unknown_algorithm")
    return entry


def mlkem_keygen(alg_id="ml-kem-768"):
    """(seed, encapsulation_key). The seed is the private key
    material; guard it like any private key."""
    entry = _kem_entry(alg_id)
    reply = _pq_call({"op": entry.id.replace("-", "") + "-keygen"})
    return (_b64d(reply["seed"], entry.sizes["seed"], "seed"),
            _b64d(reply["encapsulation_key"],
                  entry.sizes["encapsulation_key"],
                  "encapsulation_key"))


def mlkem_encapsulate(alg_id, encapsulation_key: bytes):
    """(shared_secret, ciphertext) for a peer's encapsulation key."""
    entry = _kem_entry(alg_id)
    if len(encapsulation_key) != entry.sizes["encapsulation_key"]:
        _fail(f"encapsulation key must be "
              f"{entry.sizes['encapsulation_key']} bytes",
              code="bad_hybrid_secret")
    reply = _pq_call({"op": entry.id.replace("-", "") + "-encaps",
                      "key": base64.b64encode(
                          encapsulation_key).decode()})
    return (_b64d(reply["shared_secret"], 32, "shared_secret"),
            _b64d(reply["ciphertext"], entry.sizes["ciphertext"],
                  "ciphertext"))


def mlkem_decapsulate(alg_id, seed: bytes, ciphertext: bytes) -> bytes:
    """Shared secret from our seed + peer ciphertext. A wrong seed
    or tampered ciphertext yields an unrelated secret (implicit
    rejection), which then fails downstream MAC verification --
    never an error that leaks which part was wrong."""
    entry = _kem_entry(alg_id)
    if len(seed) != entry.sizes["seed"] \
            or len(ciphertext) != entry.sizes["ciphertext"]:
        _fail("ML-KEM seed/ciphertext length wrong",
              code="bad_hybrid_secret")
    reply = _pq_call({"op": entry.id.replace("-", "") + "-decaps",
                      "seed": base64.b64encode(seed).decode(),
                      "key": base64.b64encode(ciphertext).decode()})
    return _b64d(reply["shared_secret"], 32, "shared_secret")


def mldsa_keygen():
    """(seed, public_key) for ML-DSA-65."""
    entry = REGISTRY["ml-dsa-65"]
    reply = _pq_call({"op": "mldsa65-keygen"})
    return (_b64d(reply["seed"], entry.sizes["seed"], "seed"),
            _b64d(reply["public_key"], entry.sizes["public_key"],
                  "public_key"))


def mldsa_sign(seed: bytes, message: bytes) -> bytes:
    entry = REGISTRY["ml-dsa-65"]
    if len(seed) != entry.sizes["seed"]:
        _fail("ML-DSA seed length wrong", code="bad_hybrid_secret")
    reply = _pq_call({"op": "mldsa65-sign",
                      "seed": base64.b64encode(seed).decode(),
                      "message": base64.b64encode(message).decode()})
    return _b64d(reply["signature"], entry.sizes["signature"],
                 "signature")


def mldsa_verify(public_key: bytes, message: bytes,
                 signature: bytes) -> bool:
    entry = REGISTRY["ml-dsa-65"]
    if len(public_key) != entry.sizes["public_key"] \
            or len(signature) != entry.sizes["signature"]:
        return False
    try:
        reply = _pq_call({"op": "mldsa65-verify",
                          "key": base64.b64encode(
                              public_key).decode(),
                          "message": base64.b64encode(
                              message).decode(),
                          "sig": base64.b64encode(signature).decode()})
    except AlgorithmError:
        return False
    return bool(reply.get("valid"))


# ---------------------------------------------------------------------------
# Hybrid signatures: both components must verify
# ---------------------------------------------------------------------------

def hybrid_sign(message: bytes, identity: MachineIdentity,
                mldsa_seed: bytes) -> dict:
    """Sign with Ed25519 identity + ML-DSA-65. Wire slot:
    ``{"alg": "ed25519+ml-dsa-65", "components": [{"alg", "sig"},
    ...]}`` in registry component order."""
    if identity.backend != "ed25519-openssl":
        _fail("hybrid signatures need an Ed25519 identity component",
              code="bad_backend")
    return {"alg": "ed25519+ml-dsa-65",
            "components": [
                {"alg": "ed25519", "sig": identity.sign(message)},
                {"alg": "ml-dsa-65",
                 "sig": base64.b64encode(
                     mldsa_sign(mldsa_seed, message)).decode()}]}


def hybrid_verify(message: bytes, bundle, ed25519_record: dict,
                  mldsa_public_key: bytes) -> bool:
    """True only if *both* components verify. Missing, extra,
    reordered, or invalid components all fail closed (False)."""
    if not isinstance(bundle, dict) \
            or bundle.get("alg") != "ed25519+ml-dsa-65" \
            or set(bundle) != {"alg", "components"}:
        return False
    components = bundle.get("components")
    if not isinstance(components, list) or len(components) != 2 \
            or [c.get("alg") if isinstance(c, dict) else None
                for c in components] != ["ed25519", "ml-dsa-65"]:
        return False
    if not MachineIdentity.verify(ed25519_record, message,
                                  components[0].get("sig", "")):
        return False
    try:
        pq_sig = base64.b64decode(components[1].get("sig", ""),
                                  validate=True)
    except (ValueError, TypeError):
        return False
    return mldsa_verify(mldsa_public_key, message, pq_sig)


__all__ = [
    "ALGORITHMS_VERSION", "PURPOSES", "STATUSES", "REGISTRY",
    "Algorithm", "AlgorithmError", "Policy", "DEFAULT_POLICY",
    "PQ_POLICY", "NegotiationResult", "lookup", "canonical_id",
    "algorithms_for", "is_negotiable", "registry_as_dict",
    "verify_allowed", "local_offer", "make_offer", "validate_offer",
    "negotiate", "make_confirmation", "verify_confirmation",
    "attach_to_handshake", "negotiation_context",
    "combine_hybrid_secrets", "hybrid_kem_share",
    "validate_hybrid_kem_share", "pq_status", "pq_available",
    "mlkem_keygen", "mlkem_encapsulate", "mlkem_decapsulate",
    "mldsa_keygen", "mldsa_sign", "mldsa_verify",
    "hybrid_sign", "hybrid_verify",
]
