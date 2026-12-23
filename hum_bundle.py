"""Delay-tolerant bundle layer for .hum (v1.2).

Store-carry-forward transport for .hum envelopes across minutes-to-
hours latency, partitions, and nodes with NO shared wall clock — the
interplanetary gap. A bundle wraps one opaque .hum envelope (the
bundle layer reads only its size) with a content-addressed id,
logical-clock creation stamp, a lifetime budget in hops and/or
logical age, a priority class, and an optional custody flag.

Design rules, in line with the constitutional spine:

- Manifests/envelopes stay data. This layer never executes payloads;
  delivery hands the envelope to the owner, whose harness decides.
- Fail closed. A bundle whose content hash does not match its id, a
  fragment whose hash does not match, a corrupt store entry, an
  unknown bundle version or field: all refused or quarantined, never
  silently delivered.
- No wall-clock authority. Ordering and expiry use Lamport/vector
  logical clocks and hop/age budgets. ``wall_hint`` may ride along
  as an untrusted hint for humans; nothing in this module reads it
  for a decision, so arbitrarily skewed or jumping wall clocks
  cannot break ordering or expiry.
- No hand-rolled crypto. Integrity is SHA-256 (hashlib) over the
  same canonical JSON ``hum._canonical`` produces. Optional signing
  reuses ``hum_identity.MachineIdentity`` (Ed25519 via OpenSSL, or
  HMAC) over the bundle's immutable core, exactly as origin signing
  covers relay-immutable envelope fields. Hash-only bundles are
  tamper-evident against accidents and naive edits, but anyone can
  mint a fresh valid bundle — authenticity needs the signature (or
  a signed/sealed envelope inside). See SPEC-v1.2-bundle.md.

Mutable vs immutable fields: ``bundle_id`` is the SHA-256 of the
canonical immutable core (kind, source, destination, created,
lifetime, priority, custody, payload/fragment, payload_size). The
fields a relay legitimately changes — ``hops_remaining``, ``age``,
``custodian``, ``wall_hint`` — sit outside the core and are range-
checked on receipt (``0 <= hops_remaining <= lifetime.max_hops``,
``age >= 0``). A relay can therefore reset hops/age up to the
original budget; it cannot widen the budget, redirect the bundle,
or alter the payload without breaking the id (and the signature,
when present). That residual relay power is documented, not hidden.

Everything here is stdlib-only and deterministic: no sleeping, no
network, no reading the system clock for decisions. Time advances
only when the owner calls ``tick()``.
"""
from __future__ import annotations

import base64
import contextlib
import copy
import functools
import hashlib
import hmac
import json
import math
import os
from collections import OrderedDict

try:
    from hum import HumError, _canonical
    from hum_limits import (
        MAX_FINGERPRINT_CHARS, MAX_PUBLIC_KEY_CHARS,
        MAX_QUARANTINE_ENTRIES, MAX_SIGNATURE_CHARS,
        MAX_STORE_FILE_BYTES, LimitsError, atomic_write_bytes,
        read_capped)
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum import HumError, _canonical
    from .hum_limits import (
        MAX_FINGERPRINT_CHARS, MAX_PUBLIC_KEY_CHARS,
        MAX_QUARANTINE_ENTRIES, MAX_SIGNATURE_CHARS,
        MAX_STORE_FILE_BYTES, LimitsError, atomic_write_bytes,
        read_capped)

BUNDLE_VERSION = "1"
BUNDLE_KINDS = ("data", "fragment", "custody-ack")
PRIORITIES = ("bulk", "normal", "expedited")  # index = rank, higher wins
_PRIORITY_RANK = {name: i for i, name in enumerate(PRIORITIES)}

# Resource caps: hostile input must not allocate unboundedly.
MAX_NAME_LEN = 128
MAX_PAYLOAD_BYTES = 1_000_000        # aligns with the 1 MB transport cap
MAX_BUNDLE_BYTES = 1_100_000
MAX_HOPS = 10_000
MAX_AGE = 10**12
MAX_VECTOR_NODES = 1024
MAX_FRAGMENTS = 100_000
MAX_FRAGMENT_BYTES = 1_000_000
MAX_FRAGMENT_B64_CHARS = (MAX_FRAGMENT_BYTES // 3 + 1) * 4
MAX_SEEN_CAPACITY = 1_000_000
MAX_STORE_BUNDLES = 1_000_000
MAX_STORE_BYTES = MAX_STORE_FILE_BYTES
MAX_WALL_HINT = 10 ** 15

_CORE_FIELDS = ("hum_bundle", "kind", "source", "destination",
                "created", "lifetime", "priority", "custody",
                "payload", "payload_size", "fragment")
_MUTABLE_FIELDS = ("hops_remaining", "age", "custodian", "wall_hint")
_ALL_FIELDS = frozenset(_CORE_FIELDS + _MUTABLE_FIELDS
                        + ("bundle_id", "sig"))


class BundleError(HumError):
    code = "bundle_error"


def _transactional(method):
    """Roll a persistent store back to its pre-call state when a
    mutation fails part-way (disk full, read-only directory, ...),
    so in-memory state never claims a delivery/custody transfer
    the disk did not record -- and a retry cannot double-deliver.
    Only the outermost call snapshots; in-memory stores (path=None)
    skip the copy."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._atomic():
            return method(self, *args, **kwargs)
    return wrapper


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_name(v):
    return isinstance(v, str) and 0 < len(v) <= MAX_NAME_LEN


def _canonical_core(bundle: dict) -> bytes:
    """Canonical bytes of the immutable core. ``hum._canonical``
    strips a top-level ``sig`` key; the core dict built here has
    none, so this is exactly the envelope canonical form."""
    return _canonical({k: bundle[k] for k in _CORE_FIELDS})


def bundle_id_of(bundle: dict) -> str:
    """Content address: SHA-256 hex of the canonical immutable core."""
    return hashlib.sha256(_canonical_core(bundle)).hexdigest()


def bundle_size(bundle: dict) -> int:
    """Canonical size in bytes of the whole bundle as stored/sent."""
    return len(_canonical(bundle))


# ---------------------------------------------------------------------------
# Logical clocks. No wall clock is consulted anywhere below.
# ---------------------------------------------------------------------------

class LamportClock:
    """Lamport clock: tick locally, merge on receive. Gives a causal
    partial order; ``order_key`` adds the node name as tiebreak for a
    deterministic total order consistent with causality."""

    def __init__(self, node: str, value: int = 0):
        if not _is_name(node):
            raise BundleError("clock node must be a non-empty name",
                              code="bad_clock")
        if not _is_int(value) or not 0 <= value <= MAX_AGE:
            raise BundleError("lamport value out of bounds",
                              code="bad_clock")
        self.node = node
        self.value = value

    def tick(self) -> int:
        if self.value >= MAX_AGE:
            raise BundleError("lamport clock exhausted",
                              code="bad_clock")
        self.value += 1
        return self.value

    def update(self, remote) -> int:
        """Merge a received stamp (int or LamportClock): local becomes
        max(local, remote) + 1, so the receive event orders after the
        send event whatever either wall clock says."""
        rv = remote.value if isinstance(remote, LamportClock) else remote
        if not _is_int(rv) or not 0 <= rv < MAX_AGE:
            raise BundleError("lamport stamp out of bounds",
                              code="bad_clock")
        self.value = max(self.value, rv) + 1
        return self.value

    def stamp(self) -> dict:
        return {"node": self.node, "lamport": self.value}

    def order_key(self):
        return (self.value, self.node)

    @staticmethod
    def order_key_of(stamp: dict):
        return (stamp["lamport"], stamp["node"])

    def to_dict(self) -> dict:
        return self.stamp()

    @classmethod
    def from_dict(cls, d: dict) -> "LamportClock":
        if not isinstance(d, dict):
            raise BundleError("lamport clock must be an object",
                              code="bad_clock")
        return cls(d.get("node"), d.get("lamport", 0))

    def __repr__(self):
        return f"LamportClock({self.node!r}, {self.value})"


class VectorClock:
    """Vector clock: per-node counters. ``compare`` distinguishes
    causal order from concurrency, which Lamport alone cannot."""

    def __init__(self, node: str, counters: dict = None):
        if not _is_name(node):
            raise BundleError("clock node must be a non-empty name",
                              code="bad_clock")
        self.node = node
        self.counters = {}
        if counters:
            self.counters = _validate_vector(counters)

    def tick(self) -> dict:
        if self.counters.get(self.node, 0) >= MAX_AGE:
            raise BundleError("vector clock exhausted",
                              code="bad_clock")
        self.counters[self.node] = self.counters.get(self.node, 0) + 1
        return self.to_dict()

    def merge(self, other) -> dict:
        """Component-wise max with a received vector (dict or
        VectorClock), then tick own entry: the merge event happens
        after everything the sender had seen."""
        ov = other.counters if isinstance(other, VectorClock) else other
        ov = _validate_vector(ov)
        merged = dict(self.counters)
        for k, v in ov.items():
            if v > merged.get(k, 0):
                merged[k] = v
        if len(merged) > MAX_VECTOR_NODES:
            raise BundleError("vector clock node cap exceeded",
                              code="bad_clock")
        self.counters = merged
        return self.tick()

    def compare(self, other) -> str:
        """'before' | 'after' | 'equal' | 'concurrent' for self vs other."""
        ov = other.counters if isinstance(other, VectorClock) else other
        return compare_vectors(self.counters, _validate_vector(ov))

    def happens_before(self, other) -> bool:
        return self.compare(other) == "before"

    def to_dict(self) -> dict:
        return dict(sorted(self.counters.items()))

    @classmethod
    def from_dict(cls, node: str, counters: dict) -> "VectorClock":
        return cls(node, counters)

    def __repr__(self):
        return f"VectorClock({self.node!r}, {self.counters!r})"


def _validate_vector(v) -> dict:
    if not isinstance(v, dict) or len(v) > MAX_VECTOR_NODES:
        raise BundleError("vector clock must be an object within caps",
                          code="bad_clock")
    out = {}
    for k, val in v.items():
        if not _is_name(k) or not _is_int(val) or val < 0 \
                or val > MAX_AGE:
            raise BundleError("vector clock entry invalid",
                              code="bad_clock")
        if val:
            out[k] = val
    return out


def compare_vectors(a: dict, b: dict) -> str:
    """Causal comparison of two vector-clock dicts."""
    a = _validate_vector(a)
    b = _validate_vector(b)
    keys = set(a) | set(b)
    a_le = all(a.get(k, 0) <= b.get(k, 0) for k in keys)
    b_le = all(b.get(k, 0) <= a.get(k, 0) for k in keys)
    if a_le and b_le:
        return "equal"
    if a_le:
        return "before"
    if b_le:
        return "after"
    return "concurrent"


# ---------------------------------------------------------------------------
# Bundle construction and validation
# ---------------------------------------------------------------------------

def make_bundle(source, destination, payload, *, created,
                max_hops=64, max_age=None, priority="normal",
                custody=False, kind="data", fragment=None,
                wall_hint=None, identity=None) -> dict:
    """Build a bundle. ``created`` is a logical stamp
    ``{"node", "lamport", "vector"}`` (see ``BundleStore.stamp``).
    ``payload`` is the opaque .hum envelope dict (None for fragments,
    whose bytes ride in ``fragment["data"]``). ``identity``, when
    given, is a ``hum_identity.MachineIdentity`` signing the core."""
    if not isinstance(payload, (dict, type(None))):
        raise BundleError("payload must be an envelope object or None",
                          code="bad_bundle")
    bundle = {
        "hum_bundle": BUNDLE_VERSION,
        "kind": kind,
        "source": source,
        "destination": destination,
        "created": copy.deepcopy(created),
        "lifetime": {"max_hops": max_hops, "max_age": max_age},
        "priority": priority,
        "custody": bool(custody),
        "payload": copy.deepcopy(payload),
        "payload_size": (len(_canonical(payload))
                         if payload is not None else 0),
        "fragment": copy.deepcopy(fragment),
        "hops_remaining": max_hops,
        "age": 0,
        "custodian": source if custody else None,
        "wall_hint": wall_hint,
    }
    bundle["bundle_id"] = bundle_id_of(bundle)
    if identity is not None:
        bundle["sig"] = _sign_core(bundle, identity)
    validate_bundle(bundle)
    return bundle


def _sign_core(bundle: dict, identity) -> dict:
    return {
        "signer": identity.name,
        "backend": identity.backend,
        "fingerprint": identity.fingerprint,
        "public_key": identity.public_key_pem,
        "signature": identity.sign(_canonical_core(bundle)),
    }


def sign_bundle(bundle: dict, identity) -> dict:
    """Return a copy signed by ``identity`` over the immutable core.
    The signature survives relaying (mutable fields are outside the
    core), like origin signatures on envelopes."""
    validate_bundle(bundle)
    signed = copy.deepcopy(bundle)
    signed["sig"] = _sign_core(signed, identity)
    validate_bundle(signed)
    return signed


def verify_bundle_signature(bundle: dict, peer_secret=None) -> bool:
    """Verify ``sig`` against its embedded public record using
    ``hum_identity.MachineIdentity.verify``. HMAC-backend records
    need ``peer_secret`` (pairwise), exactly as envelope identity
    verification does; without it this returns False, never a
    pretend-True. Note: this proves the holder of that key signed;
    pinning the fingerprint to a trusted name is the owner's job
    (TrustRegistry), as with envelopes."""
    sig = bundle.get("sig") if isinstance(bundle, dict) else None
    if not isinstance(sig, dict):
        return False
    try:
        from hum_identity import MachineIdentity
    except ImportError:  # pragma: no cover
        from .hum_identity import MachineIdentity
    record = {"name": sig.get("signer"), "backend": sig.get("backend"),
              "fingerprint": sig.get("fingerprint"),
              "public_key": sig.get("public_key")}
    try:
        return MachineIdentity.verify(record, _canonical_core(bundle),
                                      sig.get("signature"),
                                      peer_secret=peer_secret)
    except (BundleError, HumError):
        return False


def validate_bundle(bundle) -> dict:
    """Strict structural + integrity validation. Raises BundleError
    with a stable code; returns the bundle unchanged on success.
    Unknown fields and unknown versions fail closed."""
    def bad(msg, code="bad_bundle"):
        raise BundleError(msg, code=code)

    if not isinstance(bundle, dict):
        bad("bundle must be a JSON object")
    unknown = set(bundle) - _ALL_FIELDS
    if unknown:
        bad(f"unknown bundle fields: {sorted(unknown)}")
    if bundle.get("hum_bundle") != BUNDLE_VERSION:
        bad(f"unknown bundle version: {bundle.get('hum_bundle')!r}",
            code="bad_bundle_version")
    if bundle.get("kind") not in BUNDLE_KINDS:
        bad(f"unknown bundle kind: {bundle.get('kind')!r}")
    for f in ("source", "destination"):
        if not _is_name(bundle.get(f)):
            bad(f"bundle {f} must be a non-empty name")
    created = bundle.get("created")
    if not isinstance(created, dict) \
            or set(created) != {"node", "lamport", "vector"} \
            or not _is_name(created.get("node")) \
            or not _is_int(created.get("lamport")) \
            or not 0 <= created["lamport"] <= MAX_AGE:
        bad("bundle created stamp invalid", code="bad_clock")
    _validate_vector(created["vector"])
    lifetime = bundle.get("lifetime")
    if not isinstance(lifetime, dict) \
            or set(lifetime) != {"max_hops", "max_age"} \
            or not _is_int(lifetime.get("max_hops")) \
            or not 0 <= lifetime["max_hops"] <= MAX_HOPS \
            or not (lifetime.get("max_age") is None
                    or (_is_int(lifetime["max_age"])
                        and 0 <= lifetime["max_age"] <= MAX_AGE)):
        bad("bundle lifetime budget invalid")
    if bundle.get("priority") not in PRIORITIES:
        bad(f"unknown priority class: {bundle.get('priority')!r}")
    if not isinstance(bundle.get("custody"), bool):
        bad("bundle custody flag must be a boolean")
    kind = bundle["kind"]
    payload = bundle.get("payload")
    fragment = bundle.get("fragment")
    if kind == "fragment":
        if payload is not None:
            bad("fragment bundle must not carry a whole payload")
        _validate_fragment_info(fragment)
    else:
        if not isinstance(payload, dict):
            bad("bundle payload must be an envelope object")
        if fragment is not None:
            bad("non-fragment bundle must not carry fragment info")
    if not _is_int(bundle.get("payload_size")) \
            or not 0 <= bundle["payload_size"] <= MAX_PAYLOAD_BYTES:
        bad("bundle payload_size out of range")
    if payload is not None \
            and bundle["payload_size"] != len(_canonical(payload)):
        bad("bundle payload_size does not match payload",
            code="bundle_tampered")
    if not _is_int(bundle.get("hops_remaining")) \
            or not 0 <= bundle["hops_remaining"] \
            <= lifetime["max_hops"]:
        bad("bundle hops_remaining outside its budget")
    if not _is_int(bundle.get("age")) \
            or not 0 <= bundle["age"] <= MAX_AGE:
        bad("bundle age out of range")
    if bundle.get("custodian") is not None \
            and not _is_name(bundle["custodian"]):
        bad("bundle custodian must be a name or null")
    wall = bundle.get("wall_hint")
    if wall is not None and (isinstance(wall, bool)
                             or not isinstance(wall, (int, float))
                             or (isinstance(wall, float)
                                 and not math.isfinite(wall))
                             or abs(wall) > MAX_WALL_HINT):
        bad("bundle wall_hint must be a bounded finite number or null")
    sig = bundle.get("sig")
    if sig is not None:
        if not isinstance(sig, dict) \
                or set(sig) != {"signer", "backend", "fingerprint",
                                "public_key", "signature"} \
                or not _is_name(sig.get("signer")) \
                or sig.get("backend") not in ("ed25519-openssl", "hmac") \
                or not isinstance(sig.get("fingerprint"), str) \
                or not 0 < len(sig["fingerprint"]) \
                <= MAX_FINGERPRINT_CHARS \
                or not (sig.get("public_key") is None
                        or (isinstance(sig.get("public_key"), str)
                            and len(sig["public_key"])
                            <= MAX_PUBLIC_KEY_CHARS)) \
                or not isinstance(sig.get("signature"), str) \
                or not 0 < len(sig["signature"]) \
                <= MAX_SIGNATURE_CHARS:
            bad("bundle sig record invalid", code="bad_signature")
    bid = bundle.get("bundle_id")
    if not isinstance(bid, str) or len(bid) != 64:
        bad("bundle_id must be a SHA-256 hex string")
    if not hmac.compare_digest(bid, bundle_id_of(bundle)):
        bad("bundle_id does not match bundle content",
            code="bundle_tampered")
    if bundle_size(bundle) > MAX_BUNDLE_BYTES:
        bad("bundle exceeds size cap", code="bundle_too_large")
    return bundle


def _validate_fragment_info(fragment):
    def bad(msg, code="bad_fragment"):
        raise BundleError(msg, code=code)
    if not isinstance(fragment, dict) \
            or set(fragment) != {"of", "index", "count", "offset",
                                 "total_size", "payload_hash",
                                 "fragment_hash", "data", "original"}:
        bad("fragment info invalid")
    if not isinstance(fragment["of"], str) \
            or len(fragment["of"]) != 64:
        bad("fragment 'of' must be the original bundle_id")
    if not _is_int(fragment["count"]) \
            or not 1 <= fragment["count"] <= MAX_FRAGMENTS \
            or not _is_int(fragment["index"]) \
            or not 0 <= fragment["index"] < fragment["count"] \
            or not _is_int(fragment["offset"]) \
            or fragment["offset"] < 0 \
            or not _is_int(fragment["total_size"]) \
            or not 0 < fragment["total_size"] <= MAX_PAYLOAD_BYTES \
            or fragment["offset"] >= fragment["total_size"]:
        bad("fragment geometry invalid")
    for f in ("payload_hash", "fragment_hash"):
        if not isinstance(fragment[f], str) \
                or len(fragment[f]) != 64:
            bad(f"fragment {f} must be SHA-256 hex")
    data = _fragment_bytes(fragment)  # raises on bad base64 / size
    if fragment["offset"] + len(data) > fragment["total_size"]:
        bad("fragment overruns total_size")
    if not hmac.compare_digest(
            hashlib.sha256(data).hexdigest(),
            fragment["fragment_hash"]):
        bad("fragment data hash mismatch", code="bundle_tampered")
    original = fragment["original"]
    if not isinstance(original, dict) \
            or set(original) != {"kind", "source", "destination",
                                 "created", "lifetime", "priority",
                                 "custody", "payload_size"} \
            or original.get("kind") != "data":
        bad("fragment original-core record invalid")


def _fragment_bytes(fragment) -> bytes:
    data = fragment.get("data")
    if not isinstance(data, str) or len(data) > MAX_FRAGMENT_B64_CHARS:
        # Refuse on encoded length before decoding allocates.
        raise BundleError("fragment data must be bounded base64 text",
                          code="bad_fragment")
    try:
        raw = base64.b64decode(data, validate=True)
    except (ValueError, TypeError):
        raise BundleError("fragment data is not valid base64",
                          code="bad_fragment") from None
    if not raw or len(raw) > MAX_FRAGMENT_BYTES:
        raise BundleError("fragment data size out of range",
                          code="bad_fragment")
    return raw


def is_expired(bundle: dict) -> bool:
    """Logical expiry only: age past its budget. Hop exhaustion is
    handled at forward time (a bundle at its destination with zero
    hops left still delivers). Wall time is never consulted."""
    max_age = bundle["lifetime"]["max_age"]
    return max_age is not None and bundle["age"] > max_age


# ---------------------------------------------------------------------------
# Fragmentation / reassembly for tiny links
# ---------------------------------------------------------------------------

def fragment_bundle(bundle: dict, max_fragment_bytes: int,
                    *, created=None) -> list:
    """Split a data bundle's payload into fragment bundles each
    carrying at most ``max_fragment_bytes`` of payload bytes. The
    fragments inherit source/destination/priority/custody/lifetime;
    each is independently content-addressed and hash-checked.
    ``created`` stamps the fragments (default: the original stamp)."""
    validate_bundle(bundle)
    if bundle["kind"] != "data":
        raise BundleError("only data bundles can be fragmented",
                          code="bad_fragment")
    if not _is_int(max_fragment_bytes) \
            or not 1 <= max_fragment_bytes <= MAX_FRAGMENT_BYTES:
        raise BundleError("max_fragment_bytes out of range",
                          code="bad_fragment")
    raw = _canonical(bundle["payload"])
    chunks = [raw[i:i + max_fragment_bytes]
              for i in range(0, len(raw), max_fragment_bytes)]
    if len(chunks) > MAX_FRAGMENTS:
        raise BundleError("fragment count cap exceeded",
                          code="bad_fragment")
    original = {k: copy.deepcopy(bundle[k]) for k in
                ("kind", "source", "destination", "created",
                 "lifetime", "priority", "custody", "payload_size")}
    stamp = copy.deepcopy(created) if created is not None \
        else copy.deepcopy(bundle["created"])
    out = []
    offset = 0
    for i, chunk in enumerate(chunks):
        frag = {
            "of": bundle["bundle_id"], "index": i,
            "count": len(chunks), "offset": offset,
            "total_size": len(raw),
            "payload_hash": hashlib.sha256(raw).hexdigest(),
            "fragment_hash": hashlib.sha256(chunk).hexdigest(),
            "data": base64.b64encode(chunk).decode("ascii"),
            "original": copy.deepcopy(original),
        }
        fb = make_bundle(bundle["source"], bundle["destination"],
                         None, created=stamp,
                         max_hops=bundle["lifetime"]["max_hops"],
                         max_age=bundle["lifetime"]["max_age"],
                         priority=bundle["priority"],
                         custody=bundle["custody"], kind="fragment",
                         fragment=frag)
        fb["hops_remaining"] = bundle["hops_remaining"]
        fb["age"] = bundle["age"]
        fb["custodian"] = bundle["custodian"]
        out.append(fb)
        offset += len(chunk)
    return out


def reassemble(fragments) -> dict:
    """Rebuild the original data bundle from its fragments, in any
    order. Refuses partial delivery: missing, duplicated-with-
    different-bytes, inconsistent, or corrupt fragments all raise;
    the rebuilt bundle must hash back to the claimed original id."""
    if isinstance(fragments, (str, bytes, dict)) \
            or fragments is None:
        raise BundleError("fragments must be a list of bundles",
                          code="bad_fragment")
    try:
        frags = list(fragments)
    except TypeError:
        raise BundleError("fragments must be iterable",
                          code="bad_fragment") from None
    if len(frags) > MAX_FRAGMENTS:
        raise BundleError("fragment input count cap exceeded",
                          code="bad_fragment")
    if not frags:
        raise BundleError("no fragments to reassemble",
                          code="fragment_missing")
    for f in frags:
        validate_bundle(f)
        if f["kind"] != "fragment":
            raise BundleError("reassembly input is not a fragment",
                              code="bad_fragment")
    first = frags[0]["fragment"]
    of, count = first["of"], first["count"]
    by_index = {}
    for f in frags:
        info = f["fragment"]
        if info["of"] != of or info["count"] != count \
                or info["total_size"] != first["total_size"] \
                or info["payload_hash"] != first["payload_hash"] \
                or info["original"] != first["original"]:
            raise BundleError("fragments disagree about the original",
                              code="bad_fragment")
        prev = by_index.get(info["index"])
        if prev is not None:
            if prev["fragment"]["data"] != info["data"] \
                    or prev["fragment"]["offset"] != info["offset"]:
                raise BundleError(
                    "conflicting fragments for one index",
                    code="bad_fragment")
            continue  # exact duplicate: harmless
        by_index[info["index"]] = f
    if len(by_index) != count:
        missing = sorted(set(range(count)) - set(by_index))
        shown = missing[:20]
        raise BundleError(
            f"missing {len(missing)} fragments: {shown}"
            + ("..." if len(missing) > 20 else ""),
            code="fragment_missing")
    raw = b"".join(_fragment_bytes(by_index[i]["fragment"])
                   for i in range(count))
    # Offsets must tile the payload exactly, in order.
    offset = 0
    for i in range(count):
        info = by_index[i]["fragment"]
        if info["offset"] != offset:
            raise BundleError("fragment offsets do not tile payload",
                              code="bad_fragment")
        offset += len(_fragment_bytes(info))
    if len(raw) != first["total_size"] \
            or not hmac.compare_digest(
                hashlib.sha256(raw).hexdigest(),
                first["payload_hash"]):
        raise BundleError("reassembled payload hash mismatch",
                          code="bundle_tampered")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BundleError("reassembled payload is not JSON",
                          code="bad_fragment") from None
    orig = first["original"]
    bundle = make_bundle(orig["source"], orig["destination"], payload,
                         created=orig["created"],
                         max_hops=orig["lifetime"]["max_hops"],
                         max_age=orig["lifetime"]["max_age"],
                         priority=orig["priority"],
                         custody=orig["custody"])
    if bundle["bundle_id"] != of:
        raise BundleError("reassembled bundle id mismatch",
                          code="bundle_tampered")
    return bundle


# ---------------------------------------------------------------------------
# Bounded duplicate suppression
# ---------------------------------------------------------------------------

class SeenSet:
    """Bounded LRU set of bundle ids. Memory is capped; an id evicted
    under pressure may be accepted again later — exactly-once holds
    within the bound, and the bound is the owner's explicit choice."""

    def __init__(self, capacity: int = 100_000):
        if not _is_int(capacity) \
                or not 1 <= capacity <= MAX_SEEN_CAPACITY:
            raise BundleError("seen-set capacity out of bounds",
                              code="bad_bundle")
        self.capacity = capacity
        self._ids = OrderedDict()

    def __contains__(self, bundle_id):
        return bundle_id in self._ids

    def __len__(self):
        return len(self._ids)

    def add(self, bundle_id) -> bool:
        """True if newly seen, False if it was already present."""
        if not isinstance(bundle_id, str) \
                or not 0 < len(bundle_id) <= 128:
            raise BundleError("seen id must be a bounded string",
                              code="bad_bundle")
        if bundle_id in self._ids:
            self._ids.move_to_end(bundle_id)
            return False
        self._ids[bundle_id] = None
        while len(self._ids) > self.capacity:
            self._ids.popitem(last=False)
        return True

    def to_list(self):
        return list(self._ids)

    @classmethod
    def from_list(cls, ids, capacity=100_000):
        # Strict (v1.7): malformed security state is refused, never
        # silently dropped -- a dropped delivered-id would allow
        # redelivery after restart.
        if not isinstance(ids, (list, tuple)) \
                or len(ids) > MAX_SEEN_CAPACITY:
            raise BundleError("seen id list out of bounds",
                              code="bad_bundle")
        s = cls(capacity)
        for i in ids:
            s.add(i)  # raises on non-string / oversized ids
        return s


# ---------------------------------------------------------------------------
# Persistent bounded store + forwarding + custody + anti-entropy
# ---------------------------------------------------------------------------

class BundleStore:
    """One node's store-carry-forward state.

    Persistence: when ``path`` is given, every mutation rewrites the
    state file atomically (temp file in the same directory, fsync,
    ``os.replace``, fsync directory), so a crash recovers either the
    old or the new complete state — never a torn one. On load, each
    stored bundle is re-validated; corrupt entries are quarantined
    (kept aside, counted, audited) and never delivered, while a
    wholly unparseable state file fails closed with
    ``store_corrupt`` rather than silently starting empty and
    dropping custody responsibilities.

    Bounds: ``max_bundles``, ``max_bytes`` (canonical bytes), and
    ``per_source_quota`` (bundles per source). Eviction policy, in
    order: (1) expired bundles; (2) lowest priority, then greatest
    logical age, then oldest creation stamp — but never a bundle
    this node holds custody of (custody is a responsibility, not a
    cache entry) and never a bundle of higher priority than the
    incoming one. If nothing is evictable, the incoming bundle is
    refused (``store_full`` / ``quota_exceeded``) and the sender
    retains it. Fail closed, audited either way.
    """

    def __init__(self, node, path=None, *, max_bundles=10_000,
                 max_bytes=64_000_000, per_source_quota=None,
                 seen_capacity=100_000, identity=None,
                 require_signature=False, peer_secret=None):
        if not _is_name(node):
            raise BundleError("store node must be a non-empty name",
                              code="bad_bundle")
        if not _is_int(max_bundles) \
                or not 1 <= max_bundles <= MAX_STORE_BUNDLES:
            raise BundleError("max_bundles out of bounds",
                              code="bad_bundle")
        if not _is_int(max_bytes) \
                or not 1 <= max_bytes <= MAX_STORE_BYTES:
            raise BundleError("max_bytes out of bounds",
                              code="bad_bundle")
        if per_source_quota is not None and (
                not _is_int(per_source_quota)
                or not 1 <= per_source_quota <= MAX_STORE_BUNDLES):
            raise BundleError("per_source_quota out of bounds",
                              code="bad_bundle")
        self.node = node
        self.path = path
        self.max_bundles = max_bundles
        self.max_bytes = max_bytes
        self.per_source_quota = per_source_quota
        self.identity = identity
        self.require_signature = require_signature
        self.peer_secret = peer_secret
        self.lamport = LamportClock(node)
        self.vector = VectorClock(node)
        self._bundles = {}            # bundle_id -> bundle dict
        self._sizes = {}              # bundle_id -> canonical bytes
        self.seen = SeenSet(seen_capacity)
        self.delivered = SeenSet(seen_capacity)
        self.quarantine = []          # [{reason, bundle_id?}]
        self.audit = []               # bounded event log (dicts)
        self._audit_cap = 10_000
        self._txn_depth = 0
        if path is not None and os.path.exists(path):
            self._load()

    # -- transactional persistence (v1.7) -----------------------------
    @contextlib.contextmanager
    def _atomic(self):
        if self.path is None or self._txn_depth:
            self._txn_depth += 1
            try:
                yield
            finally:
                self._txn_depth -= 1
            return
        snapshot = (
            copy.deepcopy(self._bundles), dict(self._sizes),
            list(self.seen._ids), list(self.delivered._ids),
            copy.deepcopy(self.quarantine),
            copy.deepcopy(self.audit),
            self.lamport.value, dict(self.vector.counters))
        self._txn_depth += 1
        try:
            yield
        except BaseException:
            (self._bundles, self._sizes, seen_ids, delivered_ids,
             self.quarantine, self.audit, lamport_value,
             vector_counters) = snapshot
            self.seen._ids = OrderedDict.fromkeys(seen_ids)
            self.delivered._ids = OrderedDict.fromkeys(delivered_ids)
            self.lamport.value = lamport_value
            self.vector.counters = vector_counters
            raise
        finally:
            self._txn_depth -= 1

    # -- clocks ------------------------------------------------------
    def stamp(self) -> dict:
        """Advance both logical clocks and return a creation stamp."""
        self.lamport.tick()
        self.vector.tick()
        return {"node": self.node, "lamport": self.lamport.value,
                "vector": self.vector.to_dict()}

    def _observe(self, bundle):
        """Merge a received bundle's logical stamp into local clocks,
        so local events after receipt order causally after its
        creation — regardless of any wall clock."""
        created = bundle["created"]
        self.lamport.update(created["lamport"])
        self.vector.merge(created["vector"])

    @_transactional
    def tick(self, steps: int = 1) -> list:
        """Advance logical time: every stored bundle ages by
        ``steps``; bundles past their age budget expire (removed,
        audited, ids returned). This is the ONLY way age advances —
        wall time passing does nothing by itself."""
        if not _is_int(steps) or not 1 <= steps <= MAX_AGE:
            raise BundleError("tick steps out of bounds",
                              code="bad_clock")
        # O(1) arithmetic (v1.7): tick(10**12) must not loop.
        if self.lamport.value + steps > MAX_AGE:
            raise BundleError("logical clock exhausted",
                              code="bad_clock")
        self.lamport.value += steps
        own = self.vector.counters.get(self.node, 0) + steps
        if own > MAX_AGE:
            raise BundleError("logical clock exhausted",
                              code="bad_clock")
        self.vector.counters[self.node] = own
        expired = []
        for bid, bundle in list(self._bundles.items()):
            bundle["age"] = min(bundle["age"] + steps, MAX_AGE)
            if is_expired(bundle):
                expired.append(bid)
        for bid in expired:
            self._remove(bid)
            self._audit("expired", bid)
        self._persist()
        return expired

    # -- audit / persistence -----------------------------------------
    def _audit(self, event, bundle_id=None, detail=None):
        entry = {"event": event, "node": self.node,
                 "lamport": self.lamport.value}
        if bundle_id:
            entry["bundle_id"] = str(bundle_id)[:128]
        if detail:
            entry["detail"] = str(detail)[:256]
        self.audit.append(entry)
        if len(self.audit) > self._audit_cap:
            del self.audit[:len(self.audit) - self._audit_cap]

    def _persist(self):
        if self.path is None:
            return
        state = {
            "hum_bundle_store": 1,
            "node": self.node,
            "lamport": self.lamport.value,
            "vector": self.vector.to_dict(),
            "bundles": [self._bundles[k]
                        for k in sorted(self._bundles)],
            "seen": self.seen.to_list(),
            "delivered": self.delivered.to_list(),
            "quarantine": self.quarantine,
        }
        raw = json.dumps(state, sort_keys=True).encode("utf-8")
        if len(raw) > MAX_STORE_FILE_BYTES:
            raise BundleError("bundle store state exceeds size bound",
                              code="store_io")
        try:
            atomic_write_bytes(self.path, raw, mode=0o600)
        except OSError as e:
            # Structured + transactional: the caller rolls back, so
            # no delivery/custody is claimed that disk did not record.
            raise BundleError(
                f"bundle store persist failed: {e}",
                code="store_io",
                hint="Free disk space / fix permissions, then retry; "
                     "nothing was recorded.") from e

    def _load(self):
        try:
            raw = read_capped(self.path, MAX_STORE_FILE_BYTES,
                              binary=True)
            state = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError,
                LimitsError, RecursionError) as e:
            raise BundleError(
                f"bundle store state unreadable: {e}",
                code="store_corrupt",
                hint="Refusing to start empty and drop custody; "
                     "inspect or move the state file.") from e
        if not isinstance(state, dict) \
                or state.get("hum_bundle_store") != 1 \
                or state.get("node") != self.node \
                or not isinstance(state.get("bundles"), list):
            raise BundleError("bundle store state shape invalid",
                              code="store_corrupt")
        if not _is_int(state.get("lamport")) \
                or not 0 <= state["lamport"] <= MAX_AGE:
            raise BundleError("stored lamport clock corrupt",
                              code="store_corrupt")
        self.lamport = LamportClock(self.node, state["lamport"])
        try:
            self.vector = VectorClock(self.node,
                                      state.get("vector") or {})
        except BundleError:
            raise BundleError("stored vector clock corrupt",
                              code="store_corrupt") from None
        # Security state (seen/delivered) is strict: malformed or
        # oversized lists refuse startup rather than silently
        # resetting exactly-once state (v1.7).
        for field_name in ("seen", "delivered"):
            ids = state.get(field_name)
            if not isinstance(ids, list) \
                    or len(ids) > self.seen.capacity \
                    or len(set(ids)) != len(ids) \
                    or any(not isinstance(i, str) or len(i) != 64
                           or any(c not in "0123456789abcdef"
                                  for c in i) for i in ids):
                raise BundleError(
                    f"stored {field_name} list corrupt",
                    code="store_corrupt")
        try:
            self.seen = SeenSet.from_list(state["seen"],
                                          self.seen.capacity)
            self.delivered = SeenSet.from_list(
                state["delivered"], self.delivered.capacity)
        except BundleError:
            raise BundleError("stored seen/delivered corrupt",
                              code="store_corrupt") from None
        quarantine = state.get("quarantine")
        if not isinstance(quarantine, list) \
                or len(quarantine) > MAX_QUARANTINE_ENTRIES \
                or any(not isinstance(q, dict)
                       or not isinstance(q.get("reason"), str)
                       or len(q["reason"]) > 128
                       or not (q.get("bundle_id") is None
                               or (isinstance(q.get("bundle_id"), str)
                                   and len(q["bundle_id"]) <= 128))
                       for q in quarantine):
            raise BundleError("stored quarantine corrupt",
                              code="store_corrupt")
        self.quarantine = [{"reason": q["reason"],
                            "bundle_id": q.get("bundle_id")}
                           for q in quarantine]
        if len(state["bundles"]) > self.max_bundles:
            raise BundleError(
                "stored bundle count exceeds store bound",
                code="store_corrupt")
        for entry in state["bundles"]:
            try:
                validate_bundle(entry)
                if is_expired(entry):
                    self._audit("expired_on_load",
                                entry["bundle_id"])
                    continue
                if entry["bundle_id"] in self.delivered:
                    continue  # delivered before crash; never again
                if entry["bundle_id"] in self._bundles:
                    raise BundleError(
                        "duplicate bundle id in store state",
                        code="store_corrupt")
                size = bundle_size(entry)
                if self.total_bytes() + size > self.max_bytes:
                    raise BundleError(
                        "stored bundles exceed store byte bound",
                        code="store_corrupt")
                self._bundles[entry["bundle_id"]] = entry
                self._sizes[entry["bundle_id"]] = size
                self.seen.add(entry["bundle_id"])
            except BundleError as e:
                if e.code == "store_corrupt":
                    raise
                # Fail closed per entry: quarantine, never deliver.
                q = {"reason": e.code,
                     "bundle_id": entry.get("bundle_id")
                     if isinstance(entry, dict)
                     and isinstance(entry.get("bundle_id"), str)
                     and len(entry["bundle_id"]) <= 128 else None}
                if len(self.quarantine) < MAX_QUARANTINE_ENTRIES:
                    self.quarantine.append(q)
                self._audit("quarantined", q["bundle_id"], e.code)
        self._audit("loaded", detail=f"{len(self._bundles)} bundles, "
                                     f"{len(self.quarantine)} "
                                     f"quarantined")

    # -- introspection -------------------------------------------------
    def __len__(self):
        return len(self._bundles)

    def __contains__(self, bundle_id):
        return bundle_id in self._bundles

    def bundle_ids(self):
        return sorted(self._bundles)

    def get(self, bundle_id):
        b = self._bundles.get(bundle_id)
        return copy.deepcopy(b) if b is not None else None

    def total_bytes(self):
        return sum(self._sizes.values())

    def stats(self) -> dict:
        return {"node": self.node, "bundles": len(self._bundles),
                "bytes": self.total_bytes(),
                "seen": len(self.seen),
                "delivered": len(self.delivered),
                "quarantined": len(self.quarantine),
                "lamport": self.lamport.value,
                "vector": self.vector.to_dict()}

    # -- creation --------------------------------------------------------
    def create(self, destination, payload, **kwargs) -> dict:
        """Create a bundle from this node, store it (this node is the
        initial custodian when custody is requested), return it."""
        kwargs.setdefault("identity", self.identity)
        bundle = make_bundle(self.node, destination, payload,
                             created=self.stamp(), **kwargs)
        result = self.put(bundle)
        if result["status"] not in ("stored", "delivered"):
            raise BundleError(
                f"own store refused new bundle: {result['status']}",
                code=result.get("code", "store_full"))
        return copy.deepcopy(bundle)

    # -- admission -------------------------------------------------------
    def _remove(self, bundle_id):
        self._bundles.pop(bundle_id, None)
        self._sizes.pop(bundle_id, None)

    def _evictable(self, incoming_priority_rank):
        """Victims in policy order: expired first; then lowest
        priority / greatest age / oldest stamp. Custody-held and
        higher-priority-than-incoming bundles are never victims."""
        victims = []
        for bid, b in self._bundles.items():
            if b["custody"] and b.get("custodian") == self.node:
                continue
            if _PRIORITY_RANK[b["priority"]] > incoming_priority_rank:
                continue
            victims.append((bid, b))
        victims.sort(key=lambda kv: (
            0 if is_expired(kv[1]) else 1,
            _PRIORITY_RANK[kv[1]["priority"]],
            -kv[1]["age"],
            kv[1]["created"]["lamport"],
            kv[0]))
        return [bid for bid, _ in victims]

    def _admit(self, bundle, size) -> dict:
        """Make room per bounds + eviction policy, or refuse."""
        source_count = sum(1 for b in self._bundles.values()
                           if b["source"] == bundle["source"])
        if self.per_source_quota is not None \
                and source_count >= self.per_source_quota:
            # Quota is per-source fairness: evicting another source's
            # bundles to admit this one would defeat it. Only this
            # source's own evictable bundles may make room.
            own = [bid for bid in self._evictable(
                _PRIORITY_RANK[bundle["priority"]])
                if self._bundles[bid]["source"] == bundle["source"]]
            if not own:
                return {"status": "refused", "code": "quota_exceeded"}
            self._remove(own[0])
            self._audit("evicted", own[0], "per-source quota")
            source_count -= 1
        while len(self._bundles) + 1 > self.max_bundles \
                or self.total_bytes() + size > self.max_bytes:
            victims = self._evictable(
                _PRIORITY_RANK[bundle["priority"]])
            if not victims:
                return {"status": "refused", "code": "store_full"}
            victim = victims[0]
            detail = ("expired" if is_expired(self._bundles[victim])
                      else "bounds")
            self._remove(victim)
            self._audit("evicted", victim, detail)
        return {"status": "admitted"}

    @_transactional
    def put(self, bundle) -> dict:
        """Store a bundle without custody negotiation (local creation
        and anti-entropy copies). Returns a status dict; raises only
        on invalid/tampered input (fail closed)."""
        validate_bundle(bundle)
        bid = bundle["bundle_id"]
        if bid in self.delivered:
            return {"status": "duplicate", "bundle_id": bid,
                    "detail": "already delivered here"}
        if bid in self._bundles:
            return {"status": "duplicate", "bundle_id": bid}
        if is_expired(bundle):
            self._audit("expired_on_arrival", bid)
            return {"status": "expired", "bundle_id": bid,
                    "code": "bundle_expired"}
        size = bundle_size(bundle)
        if size > self.max_bytes:
            return {"status": "refused", "bundle_id": bid,
                    "code": "bundle_too_large"}
        admit = self._admit(bundle, size)
        if admit["status"] != "admitted":
            self._audit("refused", bid, admit["code"])
            self._persist()
            return {"status": "refused", "bundle_id": bid,
                    "code": admit["code"]}
        self._bundles[bid] = copy.deepcopy(bundle)
        self._sizes[bid] = size
        self.seen.add(bid)
        self._audit("stored", bid)
        self._persist()
        return {"status": "stored", "bundle_id": bid}

    # -- receipt, custody, delivery -------------------------------------
    @_transactional
    def receive(self, bundle, *, accept_custody=True) -> dict:
        """Receive a bundle from a peer.

        Returns ``{"status", "bundle_id", ...}`` where status is
        ``delivered`` (destination is this node; payload in
        ``payload``, exactly once), ``stored``, ``duplicate``,
        ``expired``, or ``refused``. When the bundle requests
        custody and this node accepts, the result carries a
        ``custody_ack`` bundle for the sender and this node becomes
        the responsible custodian. When custody is refused
        (``accept_custody=False`` or no room), nothing is stored and
        the sender retains responsibility — refusal is explicit,
        never a silent drop.
        """
        validate_bundle(bundle)  # tampered input raises, fail closed
        bid = bundle["bundle_id"]
        if self.require_signature and not verify_bundle_signature(
                bundle, peer_secret=self.peer_secret):
            self._audit("signature_refused", bid)
            raise BundleError("bundle signature missing or invalid",
                              code="signature_error")
        self._observe(bundle)
        if bid in self.delivered or (
                bid in self._bundles
                and bundle["destination"] != self.node):
            self._audit("duplicate", bid)
            result = {"status": "duplicate", "bundle_id": bid}
            # Re-ack custody we already hold so a sender whose ack
            # was lost can still release its copy.
            held = self._bundles.get(bid)
            if held is not None and held["custody"] \
                    and held.get("custodian") == self.node:
                result["custody_ack"] = self._custody_ack(
                    held, to=bundle.get("custodian")
                    or bundle["source"])
            self._persist()
            return result
        if is_expired(bundle):
            self._audit("expired_on_arrival", bid)
            self._persist()
            return {"status": "expired", "bundle_id": bid,
                    "code": "bundle_expired"}
        if bundle["destination"] == self.node \
                and bundle["kind"] in ("data", "custody-ack"):
            return self._deliver(bundle)
        if bundle["custody"] and not accept_custody:
            self._audit("custody_refused", bid)
            self._persist()
            return {"status": "refused", "bundle_id": bid,
                    "code": "custody_refused"}
        incoming = copy.deepcopy(bundle)
        prev_custodian = incoming.get("custodian") \
            or incoming["source"]
        if incoming["custody"]:
            incoming["custodian"] = self.node
        result = self.put(incoming)
        if result["status"] == "stored" and incoming["custody"]:
            result["custody_ack"] = self._custody_ack(
                incoming, to=prev_custodian)
            self._audit("custody_accepted", bid)
            self._persist()
        elif result["status"] == "refused" and bundle["custody"]:
            result["code"] = result.get("code", "store_full")
            self._audit("custody_refused", bid, result["code"])
        return result

    def _deliver(self, bundle) -> dict:
        bid = bundle["bundle_id"]
        self._remove(bid)
        self.seen.add(bid)
        self.delivered.add(bid)
        self._audit("delivered", bid)
        result = {"status": "delivered", "bundle_id": bid,
                  "payload": copy.deepcopy(bundle["payload"]),
                  "source": bundle["source"], "kind": bundle["kind"]}
        if bundle["custody"]:
            result["custody_ack"] = self._custody_ack(bundle)
        self._persist()
        return result

    @_transactional
    def deliver_local(self) -> list:
        """Deliver every stored bundle addressed to this node (e.g.
        fragments reassembled by the owner, or bundles stored before
        a rename). Each payload is returned exactly once."""
        out = []
        for bid in list(self._bundles):
            b = self._bundles[bid]
            if b["destination"] == self.node and b["kind"] == "data":
                out.append(self._deliver(b))
        return out

    @_transactional
    def reassemble_local(self, original_id=None) -> list:
        """Reassemble every complete fragment set held for this node
        and deliver each rebuilt bundle exactly once. Incomplete
        sets stay stored (no partial delivery); their fragments are
        reported under ``pending`` in each result is not needed —
        callers inspect ``stats``/store contents. Returns delivery
        result dicts."""
        groups = {}
        for b in self._bundles.values():
            if b["kind"] == "fragment" \
                    and b["destination"] == self.node \
                    and (original_id is None
                         or b["fragment"]["of"] == original_id):
                groups.setdefault(b["fragment"]["of"], []).append(b)
        out = []
        for of, frags in sorted(groups.items()):
            try:
                bundle = reassemble(frags)
            except BundleError as e:
                if e.code == "fragment_missing":
                    continue  # wait for the rest; never partial
                raise
            for f in frags:
                self._remove(f["bundle_id"])
                self.seen.add(f["bundle_id"])
            out.append(self.receive(bundle))
        self._persist()
        return out

    def _custody_ack(self, bundle, to=None) -> dict:
        """A custody-ack bundle back to the previous custodian (or the
        source). It is itself a bundle: it can be stored, forwarded,
        and fragmented like any other, and it is addressed so the
        holder can release its copy on receipt."""
        ack_payload = {"hum": "0.2", "from": self.node,
                       "tool": "custody_ack",
                       "args": {"ack_for": bundle["bundle_id"],
                                "custodian": self.node,
                                "accepted": True}}
        return make_bundle(
            self.node,
            to or bundle.get("custodian") or bundle["source"],
            ack_payload, created=self.stamp(), kind="custody-ack",
            priority="expedited", identity=self.identity)

    @_transactional
    def apply_custody_ack(self, ack_bundle, *, _trusted=False) -> dict:
        """Consume a custody ack: if it names a bundle this node
        holds custody of, release the local copy — responsibility
        has moved. Acks for unknown bundles are noted, not fatal.

        Authentication (v1.7): an ack arriving from the wire must
        be signed by the custodian it names (``sig`` verifies and
        signer == source == args.custodian, addressed to this
        node); a forged unsigned ack must not release custody.
        ``_trusted`` is only for the in-process ``forward_to``
        path, where the ack object came directly from the peer
        store's ``receive`` return value, never from the wire."""
        validate_bundle(ack_bundle)
        if ack_bundle["kind"] != "custody-ack":
            raise BundleError("not a custody-ack bundle",
                              code="bad_bundle")
        args = (ack_bundle["payload"] or {}).get("args") or {}
        if not isinstance(args, dict):
            args = {}
        target = args.get("ack_for")
        if not _trusted:
            sig = ack_bundle.get("sig") or {}
            authentic = (
                ack_bundle.get("destination") == self.node
                and args.get("accepted") is True
                and isinstance(args.get("custodian"), str)
                and ack_bundle.get("source") == args.get("custodian")
                and sig.get("signer") == args.get("custodian")
                and verify_bundle_signature(
                    ack_bundle, peer_secret=self.peer_secret))
            if not authentic:
                self._audit("custody_ack_refused", target,
                            "untrusted ack")
                return {"status": "refused",
                        "bundle_id": target,
                        "code": "custody_ack_untrusted"}
        held = self._bundles.get(target)
        if held is not None and held["custody"] \
                and held.get("custodian") == self.node:
            self._remove(target)
            self._audit("custody_released", target,
                        f"to {args.get('custodian')}")
            self._persist()
            return {"status": "released", "bundle_id": target}
        self._audit("custody_ack_unknown", target)
        return {"status": "unknown", "bundle_id": target}

    # -- forwarding --------------------------------------------------------
    def next_forward(self, destination=None):
        """Highest-priority forwardable bundle (expedited first, then
        oldest creation stamp, bundle_id tiebreak), or None. Bundles
        addressed to this node and hop-exhausted bundles are not
        forwardable."""
        # min() with the same key the sort used (v2.9): identical
        # selection and tie-breaking, O(n) instead of O(n log n).
        best = None
        best_key = None
        for b in self._bundles.values():
            if b["destination"] == self.node \
                    or b["hops_remaining"] <= 0 \
                    or is_expired(b) \
                    or (destination is not None
                        and b["destination"] != destination):
                continue
            key = (-_PRIORITY_RANK[b["priority"]],
                   b["created"]["lamport"], b["bundle_id"])
            if best_key is None or key < best_key:
                best, best_key = b, key
        return copy.deepcopy(best) if best is not None else None

    @_transactional
    def forward_to(self, other: "BundleStore", bundle_id=None,
                   *, accept_custody=True) -> dict:
        """Forward one bundle (default: ``next_forward``) to a peer
        store, decrementing its hop budget. Custody bundles move
        responsibility only on the peer's ack: accept => local copy
        released; refuse => local copy retained untouched.
        Non-custody bundles are copied (epidemic); the local copy
        stays for other peers, and duplicate suppression absorbs
        re-offers."""
        if bundle_id is None:
            nxt = self.next_forward()
            if nxt is None:
                return {"status": "nothing_to_forward"}
            bundle_id = nxt["bundle_id"]
        held = self._bundles.get(bundle_id)
        if held is None:
            raise BundleError("no such stored bundle",
                              code="unknown_bundle")
        if is_expired(held):
            self._remove(bundle_id)
            self._audit("expired", bundle_id)
            self._persist()
            return {"status": "expired", "bundle_id": bundle_id,
                    "code": "bundle_expired"}
        if held["destination"] != other.node \
                and held["hops_remaining"] <= 0:
            self._remove(bundle_id)
            self._audit("hop_exhausted", bundle_id)
            self._persist()
            return {"status": "expired", "bundle_id": bundle_id,
                    "code": "hop_limit"}
        wire = copy.deepcopy(held)
        if wire["destination"] != other.node:
            wire["hops_remaining"] -= 1
        result = other.receive(wire, accept_custody=accept_custody)
        result = dict(result)
        result.setdefault("bundle_id", bundle_id)
        ack = result.get("custody_ack")
        if ack is not None and held["custody"]:
            self.apply_custody_ack(ack, _trusted=True)
            result["custody"] = "transferred"
        elif held["custody"] and result["status"] == "refused":
            result["custody"] = "retained"
        self._audit("forwarded", bundle_id,
                    f"to {other.node}: {result['status']}")
        self._persist()
        return result

    # -- anti-entropy ------------------------------------------------------
    def summary(self) -> dict:
        """Anti-entropy summary: ids held + ids delivered here, with
        logical clocks. Size is O(ids); bundles themselves move only
        when the peer lacks them."""
        return {"node": self.node, "lamport": self.lamport.value,
                "vector": self.vector.to_dict(),
                "bundles": self.bundle_ids(),
                "delivered": sorted(self.delivered.to_list())}

    @_transactional
    def sync_with(self, other: "BundleStore") -> dict:
        """Epidemic anti-entropy between two stores: exchange
        summaries, transfer only bundles the peer lacks (and has not
        already delivered), both directions. Custody is NOT
        transferred by sync — copies are best-effort and the
        custodian of record keeps responsibility until an explicit
        custody ack; use ``forward_to`` for custody handoff.
        Returns byte counts so efficiency is measured, not asserted:
        ``bytes_naive`` is what shipping every bundle both ways
        would have cost."""
        mine, theirs = self.summary(), other.summary()
        summary_bytes = len(_canonical(mine)) + len(_canonical(theirs))
        naive = sum(self._sizes.values()) + sum(other._sizes.values())
        moved = {"sent": 0, "received": 0, "bytes_bundles": 0}
        for bid in mine["bundles"]:
            if bid not in theirs["bundles"] \
                    and bid not in theirs["delivered"]:
                wire = copy.deepcopy(self._bundles[bid])
                if wire["destination"] != other.node:
                    if wire["hops_remaining"] <= 0:
                        continue
                    wire["hops_remaining"] -= 1
                moved["bytes_bundles"] += bundle_size(wire)
                r = other.receive(wire, accept_custody=False) \
                    if wire["custody"] else other.receive(wire)
                # Custody copies via sync must not claim custody:
                # receive() with accept_custody=False refuses custody
                # bundles outright, so store those copies directly.
                if r["status"] == "refused" and wire["custody"]:
                    copy_wire = copy.deepcopy(wire)
                    copy_wire["custodian"] = \
                        self._bundles[bid].get("custodian")
                    r = other.put(copy_wire)
                if r["status"] in ("stored", "delivered"):
                    moved["sent"] += 1
        for bid in theirs["bundles"]:
            if bid not in mine["bundles"] \
                    and bid not in mine["delivered"] \
                    and bid in other._bundles:
                wire = copy.deepcopy(other._bundles[bid])
                if wire["destination"] != self.node:
                    if wire["hops_remaining"] <= 0:
                        continue
                    wire["hops_remaining"] -= 1
                moved["bytes_bundles"] += bundle_size(wire)
                r = self.receive(wire, accept_custody=False) \
                    if wire["custody"] else self.receive(wire)
                if r["status"] == "refused" and wire["custody"]:
                    copy_wire = copy.deepcopy(wire)
                    copy_wire["custodian"] = \
                        other._bundles[bid].get("custodian")
                    r = self.put(copy_wire)
                if r["status"] in ("stored", "delivered"):
                    moved["received"] += 1
        self._audit("sync", detail=f"with {other.node}")
        other._audit("sync", detail=f"with {self.node}")
        self._persist()
        other._persist()
        return {"sent": moved["sent"], "received": moved["received"],
                "bytes_summary": summary_bytes,
                "bytes_bundles": moved["bytes_bundles"],
                "bytes_total": summary_bytes + moved["bytes_bundles"],
                "bytes_naive": naive}


__all__ = [
    "BUNDLE_VERSION", "BUNDLE_KINDS", "PRIORITIES", "BundleError",
    "LamportClock", "VectorClock", "compare_vectors",
    "make_bundle", "validate_bundle", "bundle_id_of", "bundle_size",
    "sign_bundle", "verify_bundle_signature", "is_expired",
    "fragment_bundle", "reassemble", "SeenSet", "BundleStore",
]
