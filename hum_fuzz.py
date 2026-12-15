"""Seeded, deterministic, defensive fuzz harness for .hum (v1.7).

Stdlib only. This module is a *testing* tool shipped for owners to
run against their own parsers: it mutates checked-in seed inputs
and asserts parser invariants -- structured refusal, no unhandled
exception type, no success on corrupted integrity fields, resource
caps hold. It never executes tools, never touches the network, and
bounds every campaign (iterations and input size are capped).

Run a campaign::

    python3 -m hum_fuzz --seed 1700 --iterations 2000
    python3 -m hum_fuzz --surface envelope --seed 1 --iterations 50000

The test suite runs a smaller seeded campaign
(``test_hum_v17_fuzz.py``); the command above is the longer manual
campaign. A failure prints the surface, seed, iteration, and the
exact mutated input (base64) so it reproduces deterministically.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import sys

MAX_FUZZ_INPUT_BYTES = 2_000_000
MAX_FUZZ_ITERATIONS = 10_000_000

SURFACES = ("envelope", "manifest", "session_hello", "sealed",
            "bundle", "rosetta", "capability", "binary",
            "algorithm_offer")

# Test-only secrets for seed integrity fields. They protect nothing
# and are labelled as such wherever they appear.
_TEST_SECRET = b"hum-fuzz-test-only-secret"


class FuzzFailure(AssertionError):
    """An invariant broke; carries reproduction data."""

    def __init__(self, surface, seed, iteration, data, detail):
        super().__init__(
            f"fuzz failure surface={surface} seed={seed} "
            f"iteration={iteration}: {detail}")
        self.surface = surface
        self.seed = seed
        self.iteration = iteration
        self.data = data
        self.detail = detail


def _json_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def builtin_seeds(surface: str) -> list:
    """Deterministic valid seed inputs per surface (bytes)."""
    if surface == "envelope":
        from hum import sign_envelope
        env = {"hum": "0.2", "from": "machine-a",
               "tool": "fetch_signal", "args": {"channel": "ante"},
               "register": ".kun", "base": 9, "identity": 0,
               "ts": 1700000000, "nonce": "fuzz-nonce-1"}
        return [_json_bytes(env),
                _json_bytes(sign_envelope(env, _TEST_SECRET))]
    if surface == "manifest":
        return [b".kun fetch_signal(channel: string) -> array "
                b"{ fetch signal }\n"
                b".san write_note(text: string) -> object "
                b"{ write note }\n",
                b".chan stream_items(count: integer) -> array "
                b"{ stream }\n"]
    if surface == "session_hello":
        return [_json_bytes({
            "type": "hum-session-hello", "v": 1,
            "session_id": "fuzz-session-0001", "epoch": 1,
            "from": "machine-a", "to": "machine-b",
            "ephemeral_public_key":
                "-----BEGIN PUBLIC KEY-----\n"
                "FAKE-FUZZ-X25519-PUBLIC-MATERIAL\n"
                "-----END PUBLIC KEY-----\n",
            "capabilities": ["session-v1", "padding"]})]
    if surface == "sealed":
        return [_json_bytes({
            "v": 1, "alg": "x25519-hkdf-sha256-aes256ctr-hmacsha256",
            "recipient": "machine-b",
            "recipient_fingerprint": "4f" * 32,
            "ephemeral_public_key":
                "-----BEGIN PUBLIC KEY-----\n"
                "FAKE-FUZZ-X25519-PUBLIC-MATERIAL\n"
                "-----END PUBLIC KEY-----\n",
            "iv": base64.b64encode(bytes(range(16))).decode(),
            "ciphertext": base64.b64encode(b"fake-ciphertext").decode(),
            "tag": base64.b64encode(bytes(range(32))).decode(),
            "padding": 4096})]
    if surface == "bundle":
        from hum_bundle import make_bundle
        bundle = make_bundle(
            "earth", "mars",
            {"hum": "0.2", "from": "earth", "tool": "fetch_signal",
             "args": {"channel": "ante"}, "register": ".kun",
             "base": 9},
            created={"node": "earth", "lamport": 1,
                     "vector": {"earth": 1}},
            max_hops=16, max_age=10000, custody=True)
        return [_json_bytes(bundle)]
    if surface == "rosetta":
        from hum_rosetta import create_archive
        return [create_archive({"note.txt": b"fuzz seed entry\n"})]
    if surface == "capability":
        from hum_capability import issue
        from hum_identity import MachineIdentity
        issuer = MachineIdentity.from_secret(
            "fuzz-issuer", "hum-fuzz-test-only-issuer")
        subject = MachineIdentity.from_secret(
            "fuzz-subject", "hum-fuzz-test-only-subject")
        token = issue(issuer, subject, subject, ["fetch_signal"],
                      ["read"], expires_logical=1000,
                      token_id="ab" * 16)
        return [_json_bytes(token)]
    if surface == "binary":
        from hum_binary import encode, encode_framed
        value = {"tool": "fetch_signal", "args": {"channel": "ante"},
                 "n": 123456789, "items": [1, "two", True, None]}
        return [encode(value), encode_framed(value)]
    if surface == "algorithm_offer":
        from hum_algorithms import make_offer
        return [_json_bytes(make_offer(
            "machine-a",
            {"signature": ["ed25519"], "kem": ["x25519"]},
            nonce="00" * 16))]
    raise ValueError(f"unknown fuzz surface: {surface!r}")


def corpus_seeds(surface: str, corpus_dir=None) -> list:
    """Checked-in corpus files for a surface (bounded reads)."""
    if corpus_dir is None:
        corpus_dir = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "fuzz_corpus")
    path = os.path.join(corpus_dir, surface)
    seeds = []
    if os.path.isdir(path):
        for name in sorted(os.listdir(path))[:256]:
            full = os.path.join(path, name)
            if not os.path.isfile(full):
                continue
            if os.path.getsize(full) > MAX_FUZZ_INPUT_BYTES:
                continue
            with open(full, "rb") as handle:
                seeds.append(handle.read(MAX_FUZZ_INPUT_BYTES))
    return seeds


def seeds_for(surface: str) -> list:
    seeds = corpus_seeds(surface)
    return seeds if seeds else builtin_seeds(surface)


# -- mutators ------------------------------------------------------------

_INTERESTING = (b"0", b"-1", b"99999999999999999999999999",
                b"1e999", b"null", b"true", b'"' + b"A" * 300 + b'"',
                b"[" * 200, b"{" * 200, b"\x00\xff\xfe")


def mutate(data: bytes, rng: random.Random) -> bytes:
    """One deterministic mutation step."""
    if not data:
        return bytes([rng.randrange(256)])
    data = bytearray(data)
    kind = rng.randrange(10)
    if kind == 0:  # truncate
        data = data[:rng.randrange(len(data))]
    elif kind == 1:  # byte flips
        for _ in range(rng.randrange(1, 9)):
            if data:
                data[rng.randrange(len(data))] = rng.randrange(256)
    elif kind == 2:  # delete a span
        start = rng.randrange(len(data))
        del data[start:start + rng.randrange(1, 65)]
    elif kind == 3:  # duplicate a span (replay / repeat fields)
        start = rng.randrange(len(data))
        span = bytes(data[start:start + rng.randrange(1, 129)])
        at = rng.randrange(len(data) + 1)
        data[at:at] = span
    elif kind == 4:  # splice interesting token
        token = rng.choice(_INTERESTING)
        at = rng.randrange(len(data) + 1)
        data[at:at] = token
    elif kind == 5:  # inflate a digit run (declared length >> actual)
        digits = [i for i, b in enumerate(data) if 48 <= b <= 57]
        if digits:
            at = rng.choice(digits)
            data[at:at] = b"999999999"
    elif kind == 6:  # swap two spans (reorder)
        if len(data) > 4:
            a = rng.randrange(len(data) // 2)
            b = rng.randrange(len(data) // 2, len(data))
            data[a], data[b] = data[b], data[a]
    elif kind == 7:  # append junk
        data += bytes(rng.randrange(256)
                      for _ in range(rng.randrange(1, 129)))
    elif kind == 8:  # zero a span
        start = rng.randrange(len(data))
        for i in range(start, min(len(data), start + 32)):
            data[i] = 0
    else:  # repeat whole input (duplication)
        data = data + data
    return bytes(data[:MAX_FUZZ_INPUT_BYTES])


# -- targets -------------------------------------------------------------
# Each target returns True when the input was accepted as valid.
# Structured refusals raise exceptions carrying a ``code`` (or the
# documented ValueError family for manifest/binary parsers); any
# other exception type is an invariant failure.

def _loads(data: bytes):
    return json.loads(data.decode("utf-8"))


def _target_envelope(data: bytes) -> bool:
    from hum import validate_envelope, verify_envelope
    env = _loads(data)
    validate_envelope(env)
    if isinstance(env, dict) and env.get("sig"):
        # Integrity invariant: a present signature must verify
        # against the seed secret; corruption never validates.
        if not verify_envelope(env, _TEST_SECRET):
            raise _IntegrityRefusal("envelope sig does not verify")
    return True


class _IntegrityRefusal(Exception):
    code = "integrity_refused"


def _target_manifest(data: bytes) -> bool:
    from hum import parse_manifest
    parse_manifest(data.decode("utf-8"))
    return True


def _target_session_hello(data: bytes) -> bool:
    from hum_session import SessionEndpoint
    hello = _loads(data)
    endpoint = SessionEndpoint("machine-b", "machine-a")
    try:
        endpoint._validate_peer_message(hello, "hum-session-hello", 1)
    finally:
        endpoint.close()
    return True


def _target_sealed(data: bytes) -> bool:
    from hum_crypto import validate_sealed
    validate_sealed(_loads(data))
    return True


def _target_bundle(data: bytes) -> bool:
    from hum_bundle import validate_bundle
    validate_bundle(_loads(data))
    return True


def _target_rosetta(data: bytes) -> bool:
    from hum_rosetta import read_archive
    archive = read_archive(data)
    # Integrity invariant: recovered entries are exactly the seed
    # entry or the archive refused; never silently wrong bytes.
    entries = archive.entries
    if entries and entries.get("note.txt") not in (
            None, b"fuzz seed entry\n"):
        raise _IntegrityRefusal("rosetta entry bytes corrupted")
    return True


def _target_capability(data: bytes) -> bool:
    from hum_capability import validate_token, verify_chain
    from hum_identity import MachineIdentity
    token = _loads(data)
    validate_token(token)
    issuer = MachineIdentity.from_secret(
        "fuzz-issuer", "hum-fuzz-test-only-issuer")
    # Integrity invariant: a structurally valid token must also
    # verify against the seed issuer; corrupted sig never passes.
    verify_chain([token], [issuer.fingerprint],
                 peer_secrets={"fuzz-issuer":
                               "hum-fuzz-test-only-issuer"})
    return True


def _target_binary(data: bytes) -> bool:
    from hum_binary import decode, decode_framed, encode
    try:
        value = decode(data)
    except Exception:
        value = decode_framed(data)
        return True
    # Canonical invariant: re-encoding a decoded value reproduces
    # the exact bytes (strict decoder accepts canonical form only).
    if encode(value) != data:
        raise _IntegrityRefusal("binary form not canonical")
    return True


def _target_algorithm_offer(data: bytes) -> bool:
    from hum_algorithms import validate_offer
    validate_offer(_loads(data))
    return True


TARGETS = {
    "envelope": _target_envelope,
    "manifest": _target_manifest,
    "session_hello": _target_session_hello,
    "sealed": _target_sealed,
    "bundle": _target_bundle,
    "rosetta": _target_rosetta,
    "capability": _target_capability,
    "binary": _target_binary,
    "algorithm_offer": _target_algorithm_offer,
}

# Exception types a parser may legitimately raise on hostile input.
# Anything else (RecursionError, OverflowError, TypeError, KeyError,
# MemoryError, ...) is a fuzz failure.
_ALLOWED = (ValueError, UnicodeDecodeError, _IntegrityRefusal)


def run_campaign(surface: str, *, seed: int = 1700,
                 iterations: int = 1000) -> dict:
    """Run one seeded campaign; raise FuzzFailure on invariant break.

    Returns counts: iterations, accepted, refused.
    """
    if surface not in TARGETS:
        raise ValueError(f"unknown fuzz surface: {surface!r}")
    if type(iterations) is not int or not 0 <= iterations \
            <= MAX_FUZZ_ITERATIONS:
        raise ValueError("iterations out of bounds")
    rng = random.Random(f"hum-fuzz:{surface}:{seed}")
    seeds = seeds_for(surface)
    target = TARGETS[surface]
    accepted = refused = 0
    for iteration in range(iterations):
        data = rng.choice(seeds)
        for _ in range(rng.randrange(1, 4)):
            data = mutate(data, rng)
        if len(data) > MAX_FUZZ_INPUT_BYTES:
            raise FuzzFailure(surface, seed, iteration, data,
                              "mutator exceeded input cap")
        try:
            target(data)
            accepted += 1
        except _ALLOWED:
            refused += 1
        except Exception as exc:
            if getattr(exc, "code", None):
                refused += 1  # structured refusal with stable code
                continue
            raise FuzzFailure(
                surface, seed, iteration, data,
                f"unhandled {type(exc).__name__}: {exc}") from exc
    return {"surface": surface, "seed": seed,
            "iterations": iterations, "accepted": accepted,
            "refused": refused, "seeds": len(seeds)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="hum_fuzz",
        description="Seeded defensive fuzz campaign for .hum parsers")
    parser.add_argument("--surface", choices=SURFACES, default=None,
                        help="one surface (default: all)")
    parser.add_argument("--seed", type=int, default=1700)
    parser.add_argument("--iterations", type=int, default=2000,
                        help="iterations per surface")
    args = parser.parse_args(argv)
    surfaces = [args.surface] if args.surface else list(SURFACES)
    try:
        for surface in surfaces:
            result = run_campaign(surface, seed=args.seed,
                                  iterations=args.iterations)
            print(f"{surface}: {result['iterations']} iterations, "
                  f"{result['accepted']} accepted, "
                  f"{result['refused']} refused "
                  f"({result['seeds']} seeds)")
    except FuzzFailure as failure:
        print(str(failure), file=sys.stderr)
        print("input (base64): "
              + base64.b64encode(failure.data).decode(),
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
