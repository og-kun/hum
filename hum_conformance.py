"""Conformance vector runner for .hum.

Executes ``conformance/vectors.json`` (or a caller-supplied copy)
against the validators that ship in this package:

- ``manifest`` / ``envelope`` / ``lattice`` / ``validation`` vectors run
  through ``hum.py`` (the same checks ``test_hum_v02`` performs).
- ``identity`` vectors check fingerprint format plus
  ``hum_identity.fingerprint_of`` / ``TrustRegistry.pin``.
- ``revocation`` vectors are record-shape cases. Shape-valid records
  carry clearly fake signatures, so the runner also checks
  ``hum_identity.verify_revocation`` against the vector's
  ``signature_valid`` expectation (``false`` for shipped vectors):
  shape validity never implies a trusted signature.
- ``sealed`` vectors run through ``hum_crypto.validate_sealed``.
- ``bundle`` vectors (v1.2) run through ``hum_bundle.validate_bundle``
  (content-address included) plus logical-clock comparisons.
- ``algorithms`` vectors (v1.5) run through ``hum_algorithms``:
  negotiation selection/refusal codes, offer validation, the
  hybrid HKDF combiner golden value, and registry status lookups.
  Deterministic and backend-independent (no PQ primitive is
  invoked; hybrid *selection* under a PQ floor is unit-tested
  where a backend exists).
- ``binary`` vectors (v1.6) run through ``hum_binary``: golden
  value -> hex encodings (value spelled in JSON notation, with
  ``$int``/``$float_bits``/``$bytes``/``$dict`` tags for values
  JSON cannot spell exactly), framed form, the domain-separated
  hash, and strict-decoder rejections with exact error codes.
  The same vectors pin byte equality for the Go/TypeScript/Rust
  reference implementations in the test suite.
- ``capability`` vectors (v1.4) run through ``hum_capability``'s
  policy decision point: deterministic chains signed with clearly
  labelled test-only HMAC secrets, expecting an exact allow/deny
  code (attenuation, widening, expiry, audience, unknown caveat,
  bad signature, revocation).
- ``rosetta`` vectors (v1.3) run through ``hum_rosetta``: archive
  creation is deterministic, so a vector pins the exact archive
  SHA-256; other vectors check primer numeric encoding, XOR parity,
  truncation refusal, and parity repair of a flipped payload byte.
- ``session`` vectors are shape-checked locally in this module. The
  session layer (``hum_session``) may not exist yet, so this runner
  deliberately does not import or depend on it. The v1 shapes are:

  hello:  ``{"type": "hum-session-hello", "v": 1, "session_id",
             "from", "ephemeral_public_key", "capabilities"}``
          with ``capabilities`` a list of non-empty strings.
  sealed: ``{"v": 1, "alg":
             "x25519-session-hkdf-sha256-aes256ctr-hmacsha256",
             "session_id", "epoch", "seq", "iv", "ciphertext",
             "tag", "padding"}``
          with ``epoch``/``seq``/``padding`` non-negative integers
          (``padding`` is the count of padding bytes), ``iv`` base64
          for 16 bytes, ``tag`` base64 for 32 bytes, and
          ``ciphertext`` non-empty base64.

Imports of ``hum`` / ``hum_identity`` / ``hum_crypto`` are lazy (inside
the section handlers) so importing this module never pulls in the rest
of the package and cannot create an import cycle. A section whose
validator module is unavailable fails its vectors with that detail
instead of aborting the whole run.

Unknown top-level sections fail rather than being silently skipped, so
a typo'd section name cannot produce a vacuous pass.
"""
from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
import sys

DEFAULT_VECTORS_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "conformance", "vectors.json")

# Top-level keys that are metadata, not vector sections.
_METADATA_KEYS = {"hum_conformance", "description"}

_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_IDENTITY_BACKENDS = ("ed25519-openssl", "hmac")
_SESSION_HELLO_TYPE = "hum-session-hello"
_SESSION_SEALED_ALG = "x25519-session-hkdf-sha256-aes256ctr-hmacsha256"


class _VectorFailure(Exception):
    """One vector did not match its expectation."""


def _expect(condition, detail):
    if not condition:
        raise _VectorFailure(detail)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_nonempty_str(value):
    return isinstance(value, str) and bool(value)


def _b64_len(value):
    """Decoded length of a base64 string, or None if not base64."""
    if not isinstance(value, str) or len(value) > 24 * 1024 * 1024:
        return None
    try:
        return len(base64.b64decode(value, validate=True))
    except (ValueError, TypeError):
        return None


# -- section handlers ---------------------------------------------------
# Each handler takes one vector dict and raises _VectorFailure (or lets
# a validator's structured error propagate) when reality disagrees with
# the vector. Returning normally means the vector passed; the return
# value, if a string, becomes the result detail.

def _check_manifest(vector):
    import hum
    if "error_code" in vector:
        try:
            hum.parse_manifest(vector["input"])
        except hum.HumError as exc:
            _expect(exc.code == vector["error_code"],
                    f"error_code {exc.code!r} != {vector['error_code']!r}")
            return f"rejected with {exc.code}"
        raise _VectorFailure("manifest parsed but vector expects an error")
    tools = hum.parse_manifest(vector["input"])
    _expect([t.name for t in tools] == vector["names"],
            f"names {[t.name for t in tools]!r} != {vector['names']!r}")
    _expect([t.register for t in tools] == vector["registers"],
            f"registers {[t.register for t in tools]!r} "
            f"!= {vector['registers']!r}")
    if vector.get("round_trip"):
        again = hum.parse_manifest(hum.render_manifest(tools))
        _expect([t.name for t in again] == vector["names"],
                "round-trip changed tool names")
    for expect, param in zip(vector.get("params", []), tools[0].params):
        _expect((param.name, param.type)
                == (expect["name"], expect["type"]),
                f"param {(param.name, param.type)!r} != {expect!r}")
    return "ok"


def _check_envelope(vector):
    import hum
    if vector["valid"]:
        hum.validate_envelope(copy.deepcopy(vector["envelope"]))
        return "ok"
    try:
        hum.validate_envelope(copy.deepcopy(vector["envelope"]))
    except hum.EnvelopeError as exc:
        _expect(exc.code == vector.get("error_code"),
                f"error_code {exc.code!r} != {vector.get('error_code')!r}")
        return f"rejected with {exc.code}"
    raise _VectorFailure("envelope validated but vector expects rejection")


def _check_lattice(vector):
    import hum
    cell = hum.lattice_cell(vector["intent"], vector["substrate"])
    _expect(cell == vector["cell"],
            f"cell {cell!r} != {vector['cell']!r}")
    decoded = hum.cell_decode(vector["cell"])
    _expect(tuple(decoded) == (vector["intent"], vector["substrate"]),
            f"cell_decode {decoded!r} != "
            f"{(vector['intent'], vector['substrate'])!r}")
    return "ok"


def _check_validation(vector):
    import hum
    coerce = getattr(hum, "_coerce", None)
    _expect(coerce is not None, "hum._coerce validator unavailable")
    if "error_code" in vector:
        try:
            coerce(copy.deepcopy(vector["value"]), vector["type"])
        except hum.ValidationError as exc:
            _expect(exc.code == vector["error_code"],
                    f"error_code {exc.code!r} != {vector['error_code']!r}")
            return f"rejected with {exc.code}"
        raise _VectorFailure("value coerced but vector expects an error")
    result = coerce(copy.deepcopy(vector["value"]), vector["type"])
    _expect(result == vector["result"],
            f"result {result!r} != {vector['result']!r}")
    return "ok"


def _fingerprint_format_ok(fingerprint):
    return isinstance(fingerprint, str) \
        and bool(_FINGERPRINT_RE.match(fingerprint))


def _check_identity(vector):
    import hum_identity
    kind = vector.get("kind")
    if kind == "fingerprint":
        fingerprint = vector.get("fingerprint")
        if vector["valid"]:
            _expect(_fingerprint_format_ok(fingerprint),
                    "fingerprint is not 64 lowercase hex characters")
            actual = hum_identity.fingerprint_of(
                vector["backend"], vector["public_material"].encode())
            _expect(actual == fingerprint,
                    f"fingerprint_of gave {actual!r}, "
                    f"vector says {fingerprint!r}")
            return "ok"
        actual = hum_identity.fingerprint_of(
            vector["backend"], vector["public_material"].encode())
        _expect(not _fingerprint_format_ok(fingerprint)
                or actual != fingerprint,
                "fingerprint is well-formed and matches, "
                "but vector expects rejection")
        return "rejected (format or mismatch)"
    if kind == "record":
        record = copy.deepcopy(vector["record"])
        if vector["valid"]:
            _expect(_fingerprint_format_ok(record.get("fingerprint")),
                    "record fingerprint is not 64 lowercase hex")
            # Fresh registry per vector: pinning is TOFU state and must
            # not leak between cases.
            hum_identity.TrustRegistry().pin(record)
            return "ok"
        code = None
        if not _fingerprint_format_ok(record.get("fingerprint")):
            code = "bad_fingerprint"
        else:
            try:
                hum_identity.TrustRegistry().pin(record)
            except hum_identity.IdentityError as exc:
                code = exc.code
        _expect(code is not None,
                "record pinned but vector expects rejection")
        if "error_code" in vector:
            _expect(code == vector["error_code"],
                    f"error_code {code!r} != {vector['error_code']!r}")
        return f"rejected with {code}"
    raise _VectorFailure(f"unknown identity vector kind {kind!r}")


def _revocation_shape_error(record):
    """None if the record shape is valid, else a short reason.

    Mirrors the fields ``hum_identity.make_revocation`` emits. This is
    shape only; signature trust is verify_revocation's job.
    """
    if not isinstance(record, dict):
        return "record is not an object"
    if record.get("type") != "revocation":
        return "type is not 'revocation'"
    for field in ("name", "issuer"):
        if not _is_nonempty_str(record.get(field)):
            return f"{field} must be a non-empty string"
    for field in ("backend", "issuer_backend"):
        if record.get(field) not in _IDENTITY_BACKENDS:
            return f"{field} is not a known identity backend"
    for field in ("fingerprint", "issuer_fingerprint"):
        if not _fingerprint_format_ok(record.get(field)):
            return f"{field} is not 64 lowercase hex characters"
    for backend_field, key_field in (("backend", "public_key"),
                                     ("issuer_backend",
                                      "issuer_public_key")):
        key = record.get(key_field)
        if record[backend_field] == "ed25519-openssl":
            if not _is_nonempty_str(key):
                return f"{key_field} must be a non-empty string " \
                       "for ed25519-openssl"
        elif key is not None:
            return f"{key_field} must be null for hmac"
    if not isinstance(record.get("reason"), str):
        return "reason must be a string"
    revoked_at = record.get("revoked_at")
    if isinstance(revoked_at, bool) \
            or not isinstance(revoked_at, (int, float)) \
            or revoked_at < 0:
        return "revoked_at must be a non-negative number"
    if not _is_nonempty_str(record.get("sig")):
        return "sig must be a non-empty string"
    return None


def _check_revocation(vector):
    record = copy.deepcopy(vector["record"])
    shape_error = _revocation_shape_error(record)
    if not vector["valid"]:
        _expect(shape_error is not None,
                "record shape is valid but vector expects rejection")
        return f"rejected: {shape_error}"
    _expect(shape_error is None, f"bad revocation shape: {shape_error}")
    if "signature_valid" in vector:
        import hum_identity
        actual = hum_identity.verify_revocation(record)
        _expect(actual == vector["signature_valid"],
                f"verify_revocation gave {actual!r}, vector says "
                f"{vector['signature_valid']!r}")
        return "shape ok; signature_valid=" \
               f"{vector['signature_valid']}"
    return "shape ok"


def _check_sealed(vector):
    import hum_crypto
    sealed = copy.deepcopy(vector["sealed"])
    if vector["valid"]:
        hum_crypto.validate_sealed(sealed)
        return "ok"
    try:
        hum_crypto.validate_sealed(sealed)
    except Exception as exc:  # IdentityError, imported lazily above
        code = getattr(exc, "code", None)
        _expect(code is not None,
                f"validate_sealed raised unstructured {exc!r}")
        if "error_code" in vector:
            _expect(code == vector["error_code"],
                    f"error_code {code!r} != {vector['error_code']!r}")
        return f"rejected with {code}"
    raise _VectorFailure("sealed validated but vector expects rejection")


def _session_hello_error(hello):
    if not isinstance(hello, dict):
        return "hello is not an object"
    if hello.get("type") != _SESSION_HELLO_TYPE:
        return f"type is not {_SESSION_HELLO_TYPE!r}"
    if not _is_int(hello.get("v")) or hello["v"] != 1:
        return "v must be the integer 1"
    for field, cap in (("session_id", 128), ("from", 256),
                       ("ephemeral_public_key", 8192)):
        if not _is_nonempty_str(hello.get(field)) \
                or len(hello[field]) > cap:
            return f"{field} must be a bounded non-empty string"
    capabilities = hello.get("capabilities")
    if not isinstance(capabilities, list) \
            or len(capabilities) > 32 or not all(
                _is_nonempty_str(c) and len(c) <= 64
                for c in capabilities):
        return "capabilities must be a bounded list of strings"
    return None


def _session_sealed_error(sealed):
    if not isinstance(sealed, dict):
        return "sealed is not an object"
    if not _is_int(sealed.get("v")) or sealed["v"] != 1:
        return "v must be the integer 1"
    if sealed.get("alg") != _SESSION_SEALED_ALG:
        return f"alg is not {_SESSION_SEALED_ALG!r}"
    if not _is_nonempty_str(sealed.get("session_id")) \
            or len(sealed["session_id"]) > 128:
        return "session_id must be a bounded non-empty string"
    for field, cap in (("epoch", 2 ** 31 - 1),
                       ("seq", 2 ** 63 - 1),
                       ("padding", 16 * 1024 * 1024)):
        if not _is_int(sealed.get(field)) \
                or not 0 <= sealed[field] <= cap:
            return f"{field} must be a bounded non-negative integer"
    if _b64_len(sealed.get("iv")) != 16:
        return "iv must be base64 for 16 bytes"
    if _b64_len(sealed.get("tag")) != 32:
        return "tag must be base64 for 32 bytes"
    ciphertext_len = _b64_len(sealed.get("ciphertext"))
    if not ciphertext_len:
        return "ciphertext must be non-empty base64"
    return None


def _check_session(vector):
    kind = vector.get("kind")
    if kind == "hello":
        error = _session_hello_error(copy.deepcopy(vector["hello"]))
        code = "bad_session_hello"
    elif kind == "sealed":
        error = _session_sealed_error(copy.deepcopy(vector["sealed"]))
        code = "bad_session_sealed"
    else:
        raise _VectorFailure(f"unknown session vector kind {kind!r}")
    if vector["valid"]:
        _expect(error is None, f"bad session {kind} shape: {error}")
        return "ok"
    _expect(error is not None,
            f"session {kind} shape is valid but vector expects "
            "rejection")
    if "error_code" in vector:
        _expect(code == vector["error_code"],
                f"error_code {code!r} != {vector['error_code']!r}")
    return f"rejected with {code}: {error}"


def _check_bundle(vector):
    """Bundle vectors (v1.2) run through hum_bundle.validate_bundle —
    including the content-address check, so the valid vector's
    bundle_id is a real SHA-256 of its canonical core and the
    tampered vector must fail with bundle_tampered. Clock vectors
    check vector-clock comparison and Lamport total order."""
    import hum_bundle
    kind = vector.get("kind")
    if kind == "vector-clock":
        got = hum_bundle.compare_vectors(vector["a"], vector["b"])
        _expect(got == vector["expect"],
                f"compare {got!r} != {vector['expect']!r}")
        return "ok"
    if kind == "lamport-order":
        ka = hum_bundle.LamportClock.order_key_of(vector["a"])
        kb = hum_bundle.LamportClock.order_key_of(vector["b"])
        got = "before" if ka < kb else "after" if ka > kb else "equal"
        _expect(got == vector["expect"],
                f"lamport order {got!r} != {vector['expect']!r}")
        return "ok"
    if kind != "bundle":
        raise _VectorFailure(f"unknown bundle vector kind {kind!r}")
    bundle = copy.deepcopy(vector["bundle"])
    if vector["valid"]:
        hum_bundle.validate_bundle(bundle)
        return "ok"
    try:
        hum_bundle.validate_bundle(bundle)
    except Exception as exc:
        code = getattr(exc, "code", None)
        _expect(code is not None,
                f"validate_bundle raised unstructured {exc!r}")
        if "error_code" in vector:
            _expect(code == vector["error_code"],
                    f"error_code {code!r} != {vector['error_code']!r}")
        return f"rejected with {code}"
    raise _VectorFailure("bundle validated but vector expects rejection")



def _check_rosetta(vector):
    """Rosetta vectors (v1.3): deterministic archive creation pinned
    by SHA-256, primer numeric encoding, XOR parity, truncation
    refusal, and single-block parity repair."""
    import hashlib
    import hum_rosetta
    kind = vector.get("kind")
    if kind == "primer-numeric":
        numeric = hum_rosetta.encode_primer_numeric(
            vector["text"].encode("utf-8")).decode("ascii").strip()
        _expect(numeric == vector["numeric"],
                f"numeric {numeric!r} != {vector['numeric']!r}")
        _expect(hum_rosetta.decode_primer_numeric(
            vector["numeric"].encode("ascii"))
            == vector["text"].encode("utf-8"),
            "numeric does not decode back to text")
        return "ok"
    if kind == "parity":
        parity = hum_rosetta.xor_parity(
            bytes.fromhex(vector["data_hex"]), vector["block_size"])
        _expect(parity.hex() == vector["parity_hex"],
                f"parity {parity.hex()} != {vector['parity_hex']}")
        return "ok"
    if kind in ("create-verify", "reject-truncated", "repair"):
        entries = {name: text.encode("utf-8")
                   for name, text in vector["entries"].items()}
        archive = hum_rosetta.create_archive(entries)
        if kind == "create-verify":
            digest = hashlib.sha256(archive).hexdigest()
            _expect(digest == vector["archive_sha256"],
                    f"archive sha256 {digest} != "
                    f"{vector['archive_sha256']}")
            result = hum_rosetta.read_archive(archive, recover=False)
            _expect(result.entries == entries,
                    "entries do not round-trip")
            return "ok"
        if kind == "reject-truncated":
            try:
                hum_rosetta.read_archive(archive[:vector["cut"]])
            except Exception as exc:
                _expect(getattr(exc, "code", None)
                        == vector["error_code"],
                        f"error_code {getattr(exc, 'code', None)!r} "
                        f"!= {vector['error_code']!r}")
                return f"rejected with {exc.code}"
            raise _VectorFailure(
                "truncated archive read but vector expects rejection")
        # repair: flip one payload byte inside the named entry.
        needle = f"name=entry:{vector['entry']} copy=0 ".encode()
        start = archive.index(b"\n", archive.index(needle)) + 1
        damaged = bytearray(archive)
        damaged[start + vector["flip_offset"]] ^= 0xFF
        result = hum_rosetta.read_archive(bytes(damaged))
        _expect(result.entries == entries,
                "parity repair returned wrong entries")
        _expect(bool(result.recovered), "repair was not reported")
        return "repaired"
    raise _VectorFailure(f"unknown rosetta vector kind {kind!r}")


def _check_algorithms(vector):
    """Algorithm-agility vectors (v1.5): negotiation, offer
    validation, hybrid combiner, registry lookups. No PQ backend
    is invoked, so vectors pass identically with or without one."""
    import hum_algorithms as alg
    kind = vector.get("kind")
    if kind == "negotiate":
        policy = alg.Policy(floors=vector.get("floors") or {})
        try:
            result = alg.negotiate(vector["initiator"],
                                   vector["responder"], policy)
        except Exception as exc:
            _expect(getattr(exc, "code", None)
                    == vector.get("expect_code"),
                    f"code {getattr(exc, 'code', None)!r} != "
                    f"{vector.get('expect_code')!r}")
            return f"refused: {exc.code}"
        _expect("expect_selected" in vector,
                "negotiation succeeded but vector expects refusal "
                f"{vector.get('expect_code')!r}")
        _expect(result.selected == vector["expect_selected"],
                f"selected {result.selected!r} != "
                f"{vector['expect_selected']!r}")
        return "selected " + ",".join(
            f"{k}={v}" for k, v in sorted(result.selected.items()))
    if kind == "validate-offer":
        try:
            alg.validate_offer(vector["offer"])
        except Exception as exc:
            _expect(getattr(exc, "code", None)
                    == vector.get("expect_code"),
                    f"code {getattr(exc, 'code', None)!r} != "
                    f"{vector.get('expect_code')!r}")
            return f"refused: {exc.code}"
        raise _VectorFailure("offer validated but vector expects "
                             f"{vector.get('expect_code')!r}")
    if kind == "combiner":
        combined = alg.combine_hybrid_secrets(
            vector["alg"], bytes.fromhex(vector["classical_hex"]),
            bytes.fromhex(vector["pq_hex"]),
            transcript_hash=vector.get("transcript_hash", ""))
        _expect(combined.hex() == vector["expect_hex"],
                f"combiner {combined.hex()} != "
                f"{vector['expect_hex']}")
        return "combiner ok"
    if kind == "registry":
        entry = alg.lookup(vector["id"])
        _expect(entry is not None, f"unknown id {vector['id']!r}")
        _expect(entry.purpose == vector["expect_purpose"]
                and entry.status == vector["expect_status"]
                and entry.implemented
                == vector["expect_implemented"],
                f"registry entry {entry} does not match vector")
        return f"{entry.id}: {entry.purpose}/{entry.status}"
    raise _VectorFailure(f"unknown algorithms vector kind {kind!r}")


def _check_capability(vector):
    """Capability vectors (v1.4): a full authorize() decision against
    a deterministic chain. Peer secrets in the vector are test-only
    HMAC secrets, labelled as such; they protect nothing."""
    import hum_capability
    revocations = hum_capability.CapabilityRevocations()
    for token_id in vector.get("revoked_token_ids", []):
        revocations.revoke_token_id(token_id)
    pdp = hum_capability.PolicyDecisionPoint(
        vector["trusted_roots"],
        peer_secrets=vector.get("peer_secrets"),
        revocations=revocations)
    decision = pdp.authorize(copy.deepcopy(vector["chain"]),
                             copy.deepcopy(vector["request"]),
                             vector["logical_now"])
    expect = vector["expect"]
    _expect(decision.allow == expect["allow"],
            f"allow {decision.allow!r} != {expect['allow']!r} "
            f"(code {decision.code!r})")
    _expect(decision.code == expect["code"],
            f"code {decision.code!r} != {expect['code']!r}")
    return f"{'allow' if decision.allow else 'deny'}: {decision.code}"


def _check_binary(vector):
    import hum_binary
    kind = vector.get("kind")
    if kind == "reject":
        try:
            hum_binary.decode(bytes.fromhex(vector["hex"]))
        except hum_binary.BinaryError as exc:
            _expect(exc.code == vector["error_code"],
                    f"error_code {exc.code!r} != "
                    f"{vector['error_code']!r}")
            return f"rejected with {exc.code}"
        raise _VectorFailure("binary input decoded but vector "
                             "expects rejection")
    if kind not in ("encode", "framed", "hash"):
        raise _VectorFailure(f"unknown binary vector kind {kind!r}")
    value = hum_binary.from_json_notation(vector["value"])
    if kind == "hash":
        digest = hum_binary.hash_value(value)
        _expect(digest == vector["sha256"],
                f"hash {digest} != {vector['sha256']}")
        return "domain-separated hash ok"
    encoded = (hum_binary.encode_framed(value) if kind == "framed"
               else hum_binary.encode(value))
    _expect(encoded.hex() == vector["hex"],
            f"encoding {encoded.hex()} != {vector['hex']}")
    decoded = (hum_binary.decode_framed(encoded) if kind == "framed"
               else hum_binary.decode(encoded))
    _expect(hum_binary.encode(decoded) == hum_binary.encode(value),
            "decode->encode is not byte-identical")
    return f"{len(encoded)} bytes, canonical"


_HANDLERS = {
    "manifest": _check_manifest,
    "envelope": _check_envelope,
    "lattice": _check_lattice,
    "validation": _check_validation,
    "identity": _check_identity,
    "revocation": _check_revocation,
    "sealed": _check_sealed,
    "session": _check_session,
    "bundle": _check_bundle,
    "rosetta": _check_rosetta,
    "capability": _check_capability,
    "algorithms": _check_algorithms,
    "binary": _check_binary,
}


def run_conformance(path=None) -> dict:
    """Run every vector in the file at ``path`` (default: the shipped
    ``conformance/vectors.json`` next to this module).

    Returns ``{"total", "passed", "failed", "results"}`` where each
    result is ``{"name", "ok", "detail"}`` and names look like
    ``"envelope/v02-valid"`` (sections without vector ids use the
    vector's index). Raises ``OSError`` if the file cannot be read and
    ``ValueError`` if it is not a JSON object; individual bad vectors
    are reported as failed results, not raised.
    """
    vectors_path = path if path is not None else DEFAULT_VECTORS_PATH
    if os.path.getsize(vectors_path) > 16 * 1024 * 1024:
        raise ValueError("vectors file exceeds size bound")
    with open(vectors_path, encoding="utf-8") as f:
        try:
            data = json.load(f)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(
                f"vectors file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("vectors file must contain a JSON object")
    if sum(len(v) for v in data.values()
           if isinstance(v, list)) > 100_000:
        raise ValueError("vectors file exceeds count bound")

    results = []
    for section, vectors in data.items():
        if section in _METADATA_KEYS:
            continue
        handler = _HANDLERS.get(section)
        if handler is None:
            results.append({
                "name": f"unknown-section/{section}",
                "ok": False,
                "detail": f"no conformance handler for section "
                          f"{section!r}",
            })
            continue
        if not isinstance(vectors, list):
            results.append({
                "name": f"{section}/<section>",
                "ok": False,
                "detail": f"section {section!r} must be a list",
            })
            continue
        for index, vector in enumerate(vectors):
            if isinstance(vector, dict) and vector.get("id"):
                name = f"{section}/{vector['id']}"
            else:
                name = f"{section}/{index}"
            try:
                if not isinstance(vector, dict):
                    raise _VectorFailure("vector is not an object")
                detail = handler(vector) or "ok"
                results.append({"name": name, "ok": True,
                                "detail": detail})
            except _VectorFailure as exc:
                results.append({"name": name, "ok": False,
                                "detail": str(exc)})
            except Exception as exc:  # validator raised unexpectedly
                code = getattr(exc, "code", None)
                detail = f"{type(exc).__name__}: {exc}"
                if code:
                    detail += f" (code={code})"
                results.append({"name": name, "ok": False,
                                "detail": detail})

    passed = sum(1 for r in results if r["ok"])
    return {"total": len(results), "passed": passed,
            "failed": len(results) - passed, "results": results}


def main(argv=None) -> int:
    """CLI: print PASS/FAIL per vector plus a summary line.

    ``--json`` prints only the ``run_conformance`` dict as JSON.
    ``--vectors PATH`` runs a different vectors file. Returns 0 only
    when at least one vector ran and every vector passed.
    """
    parser = argparse.ArgumentParser(
        prog="hum_conformance",
        description="Run .hum conformance vectors.")
    parser.add_argument("--json", action="store_true",
                        help="print the result dict as JSON only")
    parser.add_argument("--vectors", metavar="PATH", default=None,
                        help="vectors file (default: shipped "
                             "conformance/vectors.json)")
    args = parser.parse_args(argv)

    try:
        report = run_conformance(args.vectors)
    except (OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"total": 0, "passed": 0, "failed": 1,
                              "results": [{"name": "load",
                                           "ok": False,
                                           "detail": str(exc)}]}))
        else:
            print(f"FAIL load: {exc}")
            print("conformance: 0/0 passed, 1 failed")
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for result in report["results"]:
            if result["ok"]:
                print(f"PASS {result['name']}")
            else:
                print(f"FAIL {result['name']}: {result['detail']}")
        print(f"conformance: {report['passed']}/{report['total']} "
              f"passed, {report['failed']} failed")
    return 0 if report["total"] > 0 and report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
