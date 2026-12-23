"""Seeded, deterministic, defensive fuzz harness for .hum.

Stdlib only. This module is a *testing* tool shipped for owners to
run against their own parsers: it mutates checked-in seed inputs
and asserts parser invariants -- structured refusal, no unhandled
exception type, no success on corrupted integrity fields, resource
caps hold. It never executes tools, never touches the network, and
bounds every campaign (iterations and input size are capped).

Three engines share the same targets and invariants:

- seeded mutational campaigns (v1.7, the original engine);
- coverage-guided campaigns: line-edge coverage inside the
  ``hum*.py`` parser modules (via ``sys.settrace``, no third-party
  coverage package) feeds an AFL-style corpus pool -- inputs that
  discover new edges are retained and scheduled by energy;
- a soak runner that round-robins guided campaigns across all
  surfaces under a wall-clock budget, plus greedy corpus
  minimization (set cover over edges, then delta-debugging shrink).

Run campaigns::

    python3 -m hum_fuzz --seed 1700 --iterations 2000
    python3 -m hum_fuzz --guided --short          # CI-friendly
    python3 -m hum_fuzz --guided --surface binary --iterations 20000
    python3 -m hum_fuzz --soak --seconds 3600 --corpus-out /tmp/corpus
    python3 -m hum_fuzz --minimize --corpus-out /tmp/min-corpus

Iteration-bounded guided runs are deterministic for a given seed;
time-budgeted (soak) runs follow the same seed sequence but stop
where the clock says. A failure prints the surface, seed,
iteration, and the exact mutated input (base64) so it reproduces
deterministically. See docs/FUZZING.md.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import sys
import time

MAX_FUZZ_INPUT_BYTES = 2_000_000
MAX_FUZZ_ITERATIONS = 10_000_000
MAX_POOL_INPUTS = 4096
MAX_SOAK_SECONDS = 7 * 24 * 3600
# CI-friendly short mode: small enough for every push, large
# enough that every surface's guided pool grows past its seeds.
SHORT_GUIDED_ITERATIONS = 200
SHORT_SOAK_SECONDS = 5.0
# Soak floor: every surface executes at least this many guided
# (mutant) iterations -- plus its seeds -- even when earlier
# surfaces consume the whole wall-clock budget under load, so a
# short soak can never report a surface with zero executions.
# The floor is capped so the overshoot past the budget stays
# bounded: at most len(surfaces) * (seeds + cap) inputs.
SOAK_MIN_ITERATIONS_PER_SURFACE = 10
MAX_SOAK_MIN_ITERATIONS_PER_SURFACE = 1000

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
    """Checked-in corpus files for a surface (bounded reads).

    Binary-surface seeds are stored as ``.b64`` text (base64 of the
    exact seed bytes, wrapped at 76 columns) so the checked-in
    corpus -- and the repository -- is 100% UTF-8 text; the loader
    decodes them back to the identical bytes. Raw ``.bin`` files
    (and every other extension) are still read verbatim, so corpora
    saved by older versions keep loading. A malformed ``.b64``
    file fails closed with ``ValueError`` rather than silently
    seeding a campaign with garbage."""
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
                data = handle.read(MAX_FUZZ_INPUT_BYTES)
            if name.endswith(".b64"):
                try:
                    data = base64.b64decode(
                        b"".join(data.split()), validate=True)
                except ValueError as exc:
                    raise ValueError(
                        f"corpus seed {name!r} is not valid "
                        f"base64 text: {exc}") from None
                if len(data) > MAX_FUZZ_INPUT_BYTES:
                    continue
            seeds.append(data)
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


# -- coverage-guided engine ----------------------------------------------
# Edge coverage = (file, prev_line) -> (file, line) transitions inside
# the hum*.py modules beside this file (this module excluded). That is
# the AFL notion of an edge, measured with sys.settrace line events:
# no third-party coverage package, works on every supported Python.
# Only basenames are recorded, so edge sets are path-independent.

_HERE = os.path.dirname(os.path.abspath(__file__))


def _coverage_files() -> frozenset:
    try:
        names = os.listdir(_HERE)
    except OSError:
        return frozenset()
    return frozenset(
        os.path.join(_HERE, name) for name in names
        if name.startswith("hum") and name.endswith(".py")
        and name != "hum_fuzz.py")


class _EdgeTracer:
    """Collect line-edge transitions for one target execution."""

    def __init__(self, files=None):
        self.files = _coverage_files() if files is None else files
        self.edges = set()
        self._prev = {}
        self._wanted = {}

    def _trace(self, frame, event, arg):
        filename = frame.f_code.co_filename
        wanted = self._wanted.get(filename)
        if wanted is None:
            wanted = filename in self.files
            self._wanted[filename] = wanted
        if not wanted:
            return None
        if event == "line":
            key = id(frame)
            current = (os.path.basename(filename), frame.f_lineno)
            previous = self._prev.get(key)
            if previous is not None:
                self.edges.add((previous, current))
            self._prev[key] = current
        elif event == "return":
            self._prev.pop(id(frame), None)
        return self._trace

    def run(self, fn, data=None):
        """Run fn() under tracing; return its edge set."""
        self.edges = set()
        self._prev = {}
        previous_tracer = sys.gettrace()
        sys.settrace(self._trace)
        try:
            fn()
        finally:
            sys.settrace(previous_tracer)
        return self.edges


def _classify(surface, target, data, seed, iteration):
    """True if accepted, False if structured refusal.

    Any other exception is an invariant failure, exactly as in the
    seeded engine.
    """
    try:
        target(data)
        return True
    except _ALLOWED:
        return False
    except Exception as exc:
        if getattr(exc, "code", None):
            return False
        raise FuzzFailure(
            surface, seed, iteration, data,
            f"unhandled {type(exc).__name__}: {exc}") from exc


def _warm_up(surface, target, data):
    """Run target once untraced so lazy imports inside targets do
    not pollute the first traced run's edge set with import-time
    lines (which no later input can reproduce)."""
    _classify(surface, target, data, 0, -1)


def splice(a: bytes, b: bytes, rng: random.Random) -> bytes:
    """Crossover: head of ``a`` joined to tail of ``b``."""
    if not a:
        return bytes(b[:MAX_FUZZ_INPUT_BYTES])
    if not b:
        return bytes(a[:MAX_FUZZ_INPUT_BYTES])
    cut_a = rng.randrange(len(a) + 1)
    cut_b = rng.randrange(len(b) + 1)
    return (a[:cut_a] + b[cut_b:])[:MAX_FUZZ_INPUT_BYTES]


class _PoolEntry:
    __slots__ = ("data", "novelty", "chosen")

    def __init__(self, data, novelty):
        self.data = data
        self.novelty = novelty
        self.chosen = 0

    @property
    def energy(self) -> float:
        # Reward inputs that found many new edges and are small;
        # decay with each selection so the pool keeps rotating.
        size_bonus = 100.0 / (100.0 + len(self.data))
        return (1.0 + self.novelty) * size_bonus / (1.0 + self.chosen)


def _validate_budget(iterations, time_budget):
    if type(iterations) is not int or not 0 <= iterations \
            <= MAX_FUZZ_ITERATIONS:
        raise ValueError("iterations out of bounds")
    if time_budget is not None and not (
            isinstance(time_budget, (int, float))
            and 0 < time_budget <= MAX_SOAK_SECONDS):
        raise ValueError("time_budget out of bounds")


def run_guided_campaign(surface: str, *, seed: int = 1700,
                        iterations: int = 1000, time_budget=None,
                        target=None, seeds=None,
                        max_pool: int = 512,
                        min_iterations: int = 0) -> dict:
    """Coverage-guided campaign for one surface.

    Seeds are evaluated first; every input (seed or mutant) that
    discovers previously unseen line edges joins the corpus pool
    and becomes a mutation parent, scheduled by energy. With only
    ``iterations`` set the run is fully deterministic for ``seed``;
    ``time_budget`` (seconds) additionally stops at the deadline,
    but never before ``min_iterations`` mutant iterations have
    executed (the soak floor; seeds always execute regardless).
    Returns stats plus ``corpus`` (the retained pool inputs).
    """
    if surface not in TARGETS:
        raise ValueError(f"unknown fuzz surface: {surface!r}")
    _validate_budget(iterations, time_budget)
    if type(min_iterations) is not int or not 0 <= min_iterations \
            <= MAX_FUZZ_ITERATIONS:
        raise ValueError("min_iterations out of bounds")
    if type(max_pool) is not int or not 1 <= max_pool \
            <= MAX_POOL_INPUTS:
        raise ValueError("max_pool out of bounds")
    target = TARGETS[surface] if target is None else target
    seed_inputs = seeds_for(surface) if seeds is None else list(seeds)
    if not seed_inputs:
        raise ValueError("no seeds for guided campaign")
    rng = random.Random(f"hum-fuzz-guided:{surface}:{seed}")
    tracer = _EdgeTracer()
    seen_edges = set()
    pool = []
    pool_hashes = set()
    accepted = refused = discovered = executed = 0
    deadline = None if time_budget is None \
        else time.monotonic() + time_budget

    def evaluate(data, iteration):
        nonlocal accepted, refused, discovered, executed
        outcome = []

        def run():
            outcome.append(_classify(
                surface, target, data, seed, iteration))

        edges = tracer.run(run, data)
        executed += 1
        if outcome[0]:
            accepted += 1
        else:
            refused += 1
        new_edges = edges - seen_edges
        if new_edges:
            seen_edges.update(new_edges)
            digest = hashlib.sha256(data).digest()
            if digest not in pool_hashes and len(pool) < max_pool:
                pool_hashes.add(digest)
                pool.append(_PoolEntry(data, len(new_edges)))
                discovered += 1
        return outcome[0]

    _warm_up(surface, target,
             bytes(seed_inputs[0][:MAX_FUZZ_INPUT_BYTES]))
    for index, data in enumerate(seed_inputs):
        evaluate(bytes(data[:MAX_FUZZ_INPUT_BYTES]), -1 - index)
    if not pool:  # degenerate target: keep seeds as parents
        pool.append(_PoolEntry(bytes(seed_inputs[0]), 0))

    for iteration in range(iterations):
        # The deadline may only stop the campaign once the
        # guaranteed floor has executed; check promptly at the
        # floor, then every 16 iterations as before.
        if deadline is not None \
                and iteration >= min_iterations \
                and (iteration % 16 == 0
                     or iteration == min_iterations) \
                and time.monotonic() >= deadline:
            break
        weights = [entry.energy for entry in pool]
        parent = rng.choices(pool, weights=weights, k=1)[0]
        parent.chosen += 1
        data = parent.data
        if len(pool) > 1 and rng.random() < 0.25:
            other = rng.choice(pool)
            data = splice(data, other.data, rng)
        for _ in range(rng.randrange(1, 4)):
            data = mutate(data, rng)
        if len(data) > MAX_FUZZ_INPUT_BYTES:
            raise FuzzFailure(surface, seed, iteration, data,
                              "mutator exceeded input cap")
        evaluate(data, iteration)

    return {"surface": surface, "seed": seed,
            "iterations": executed - len(seed_inputs),
            "executed": executed, "accepted": accepted,
            "refused": refused, "seeds": len(seed_inputs),
            "edges": len(seen_edges), "pool": len(pool),
            "discovered": discovered,
            "corpus": [entry.data for entry in pool]}


# -- corpus minimization ---------------------------------------------------

def _shrink(data: bytes, predicate, max_evals: int = 600) -> bytes:
    """Delta-debugging shrink: remove chunks while predicate holds."""
    evals = [0]

    def holds(candidate):
        if evals[0] >= max_evals:
            return False
        evals[0] += 1
        return predicate(candidate)

    chunk = max(1, len(data) // 2)
    while chunk >= 1 and len(data) > 1:
        index = 0
        progressed = False
        while index < len(data):
            candidate = data[:index] + data[index + chunk:]
            if candidate and candidate != data and holds(candidate):
                data = candidate
                progressed = True
            else:
                index += chunk
        if not progressed:
            chunk //= 2
    return data


def minimize_corpus(surface: str, inputs=None, *, target=None,
                    shrink: bool = True) -> dict:
    """Greedy edge set-cover + shrink over a corpus.

    Keeps the smallest subset whose combined line-edge coverage
    equals the whole corpus's, then delta-debugs each kept input
    down while preserving its outcome class and its full edge set. Deterministic. Returns minimized ``inputs`` and a
    ``report`` (counts/bytes/edges before and after).
    """
    if surface not in TARGETS:
        raise ValueError(f"unknown fuzz surface: {surface!r}")
    target = TARGETS[surface] if target is None else target
    corpus = seeds_for(surface) if inputs is None else list(inputs)
    corpus = [bytes(item[:MAX_FUZZ_INPUT_BYTES]) for item in corpus]
    tracer = _EdgeTracer()
    if corpus:
        _warm_up(surface, target, corpus[0])
    evaluated = []  # (data, accepted, edges)
    for index, data in enumerate(corpus):
        outcome = []
        edges = tracer.run(
            lambda d=data: outcome.append(
                _classify(surface, target, d, 0, index)), data)
        evaluated.append((data, outcome[0], frozenset(edges)))
    all_edges = frozenset().union(
        *(edges for _, _, edges in evaluated)) if evaluated \
        else frozenset()

    uncovered = set(all_edges)
    kept = []
    remaining = list(range(len(evaluated)))
    while uncovered and remaining:
        best = max(
            remaining,
            key=lambda i: (len(evaluated[i][2] & uncovered),
                           -len(evaluated[i][0]), -i))
        gain = evaluated[best][2] & uncovered
        if not gain:
            break
        kept.append(best)
        remaining.remove(best)
        uncovered -= gain
    if not kept and evaluated:
        kept = [min(range(len(evaluated)),
                    key=lambda i: len(evaluated[i][0]))]

    minimized = []
    for position, index in enumerate(kept):
        data, accepted, edges = evaluated[index]
        # Preserve this input's full edge set: preserving only
        # its unique edges lets sequential shrinking drop shared
        # edges that a previously shrunk input already lost.
        required = edges
        if shrink and 1 < len(data) <= 16384:
            def predicate(candidate, accepted=accepted,
                          required=required):
                outcome = []
                cand_edges = tracer.run(
                    lambda: outcome.append(_classify(
                        surface, target, candidate, 0, -1)),
                    candidate)
                return outcome[0] == accepted \
                    and required <= cand_edges
            data = _shrink(data, predicate)
        minimized.append(data)

    # Re-measure: shrink preserves required edges, so coverage of
    # the minimized corpus must still equal the original's.
    final_edges = set()
    for index, data in enumerate(minimized):
        final_edges |= tracer.run(
            lambda d=data: _classify(surface, target, d, 0, index),
            data)
    report = {
        "surface": surface,
        "inputs_before": len(corpus),
        "inputs_after": len(minimized),
        "bytes_before": sum(len(item) for item in corpus),
        "bytes_after": sum(len(item) for item in minimized),
        "edges_before": len(all_edges),
        "edges_after": len(final_edges),
    }
    return {"inputs": minimized, "report": report}


# Binary surfaces save as .b64 text (see corpus_seeds): a saved
# corpus is UTF-8 text too, and loads back byte-identical.
_CORPUS_EXT = {"manifest": ".hum", "binary": ".b64",
               "rosetta": ".b64"}


def save_corpus(directory: str, surface: str, inputs) -> list:
    """Write corpus inputs under directory/<surface>/, deduped.

    Bounded (<=1024 files, each <= input cap). Returns paths.
    """
    if surface not in TARGETS:
        raise ValueError(f"unknown fuzz surface: {surface!r}")
    path = os.path.join(directory, surface)
    os.makedirs(path, exist_ok=True)
    ext = _CORPUS_EXT.get(surface, ".json")
    written, seen = [], set()
    for data in inputs:
        data = bytes(data[:MAX_FUZZ_INPUT_BYTES])
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen or len(written) >= 1024:
            continue
        seen.add(digest)
        full = os.path.join(path, f"seed-{digest[:12]}{ext}")
        payload = base64.encodebytes(data) if ext == ".b64" else data
        with open(full, "wb") as handle:
            handle.write(payload)
        written.append(full)
    return written


# -- soak runner -------------------------------------------------------------

def run_soak(surfaces=None, *, seconds: float = 60.0,
             seed: int = 1700, slice_iterations: int = 200,
             corpus_out=None, crash_dir=None,
             min_iterations_per_surface:
             int = SOAK_MIN_ITERATIONS_PER_SURFACE) -> dict:
    """Round-robin guided campaigns under a wall-clock budget.

    Each surface gets ``slice_iterations`` guided iterations per
    round (seed advances per round); discovered corpus inputs are
    optionally saved under ``corpus_out`` after every round, so a
    long soak (hours to the 7-day cap; see docs/FUZZING.md)
    checkpoints its corpus growth continuously rather than only
    at the end. A fuzz failure saves a crash artifact -- to
    ``crash_dir`` when given, else ``corpus_out`` -- and
    propagates; with neither set the failure still propagates
    with surface/seed/iteration/input on the exception.

    Guaranteed floor: every surface executes at least
    ``min_iterations_per_surface`` guided iterations (plus its
    seeds) regardless of the wall clock. Under load the first
    surfaces can consume the whole budget; surfaces still below
    the floor run anyway -- only their remaining floor, with no
    time budget -- so no surface ever reports zero executions.
    The overshoot is bounded by the floor cap
    (``MAX_SOAK_MIN_ITERATIONS_PER_SURFACE`` per surface), and
    crash detection is unchanged: a failure during a floor run
    saves its artifact and propagates exactly as in-budget.
    """
    surfaces = list(SURFACES) if surfaces is None else list(surfaces)
    for surface in surfaces:
        if surface not in TARGETS:
            raise ValueError(f"unknown fuzz surface: {surface!r}")
    _validate_budget(slice_iterations, seconds)
    if type(min_iterations_per_surface) is not int or not (
            0 <= min_iterations_per_surface
            <= MAX_SOAK_MIN_ITERATIONS_PER_SURFACE):
        raise ValueError(
            "min_iterations_per_surface out of bounds")
    deadline = time.monotonic() + seconds
    totals = {surface: {"executed": 0, "accepted": 0, "refused": 0,
                        "edges": 0, "discovered": 0}
              for surface in surfaces}
    # Guided (mutant) iterations executed per surface, for the
    # floor; seeds are counted in "executed" but not here.
    mutant_done = {surface: 0 for surface in surfaces}
    rounds = 0
    saved = []
    while True:
        rounds += 1
        for surface in surfaces:
            floor_needed = max(
                0, min_iterations_per_surface
                - mutant_done[surface])
            remaining = deadline - time.monotonic()
            if remaining <= 0 and floor_needed == 0:
                continue
            if remaining > 0:
                iterations = max(slice_iterations, floor_needed)
                time_budget = remaining
            else:
                # Budget spent but this surface is below its
                # floor: run exactly the remaining floor.
                iterations = floor_needed
                time_budget = None
            try:
                result = run_guided_campaign(
                    surface, seed=seed + rounds - 1,
                    iterations=iterations,
                    time_budget=time_budget,
                    min_iterations=floor_needed)
            except FuzzFailure as failure:
                artifact_dir = crash_dir or corpus_out
                if artifact_dir:
                    os.makedirs(artifact_dir, exist_ok=True)
                    artifact = os.path.join(
                        artifact_dir,
                        f"crash-{surface}-{failure.seed}-"
                        f"{failure.iteration}.json")
                    with open(artifact, "w", encoding="utf-8") as fh:
                        json.dump({
                            "surface": surface,
                            "seed": failure.seed,
                            "iteration": failure.iteration,
                            "detail": failure.detail,
                            "input_base64": base64.b64encode(
                                failure.data).decode(),
                        }, fh, indent=2, sort_keys=True)
                raise
            bucket = totals[surface]
            for key in ("executed", "accepted", "refused",
                        "discovered"):
                bucket[key] += result[key]
            bucket["edges"] = max(bucket["edges"], result["edges"])
            mutant_done[surface] += result["iterations"]
            if corpus_out:
                saved.extend(save_corpus(
                    corpus_out, surface, result["corpus"]))
        if not surfaces:
            break
        if time.monotonic() >= deadline and all(
                mutant_done[surface]
                >= min_iterations_per_surface
                for surface in surfaces):
            break
    return {"seconds_budget": seconds, "rounds": rounds,
            "min_iterations_per_surface":
                min_iterations_per_surface,
            "surfaces": totals,
            "executed": sum(b["executed"] for b in totals.values()),
            "corpus_files_saved": len(set(saved))}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="hum_fuzz",
        description="Seeded / coverage-guided defensive fuzz "
                    "campaigns for .hum parsers")
    parser.add_argument("--surface", choices=SURFACES, default=None,
                        help="one surface (default: all)")
    parser.add_argument("--seed", type=int, default=1700)
    parser.add_argument("--iterations", type=int, default=None,
                        help="iterations per surface")
    parser.add_argument("--guided", action="store_true",
                        help="coverage-guided engine")
    parser.add_argument("--soak", action="store_true",
                        help="round-robin guided soak under a "
                             "wall-clock budget")
    parser.add_argument("--seconds", type=float, default=None,
                        help="soak time budget in seconds")
    parser.add_argument("--short", action="store_true",
                        help="CI-friendly short mode (guided: "
                             f"{SHORT_GUIDED_ITERATIONS} iterations/"
                             f"surface; soak: {SHORT_SOAK_SECONDS}s)")
    parser.add_argument("--minimize", action="store_true",
                        help="minimize the checked-in corpus "
                             "(edge set cover + shrink)")
    parser.add_argument("--corpus-out", default=None,
                        help="directory to save discovered / "
                             "minimized corpus inputs")
    parser.add_argument("--crash-dir", default=None,
                        help="directory for soak crash artifacts "
                             "(default: --corpus-out)")
    parser.add_argument("--json", action="store_true",
                        help="emit a JSON report")
    args = parser.parse_args(argv)
    surfaces = [args.surface] if args.surface else list(SURFACES)
    report = {}
    try:
        if args.minimize:
            for surface in surfaces:
                result = minimize_corpus(surface)
                report[surface] = result["report"]
                if args.corpus_out:
                    save_corpus(args.corpus_out, surface,
                                result["inputs"])
                if not args.json:
                    r = result["report"]
                    print(f"{surface}: {r['inputs_before']} -> "
                          f"{r['inputs_after']} inputs, "
                          f"{r['bytes_before']} -> "
                          f"{r['bytes_after']} bytes, "
                          f"edges {r['edges_before']} -> "
                          f"{r['edges_after']}")
        elif args.soak:
            seconds = args.seconds
            if seconds is None:
                seconds = SHORT_SOAK_SECONDS if args.short else 60.0
            report = run_soak(surfaces, seconds=seconds,
                              seed=args.seed,
                              corpus_out=args.corpus_out,
                              crash_dir=args.crash_dir)
            if not args.json:
                print(f"soak: {report['rounds']} rounds, "
                      f"{report['executed']} executions in "
                      f"{seconds}s budget")
                for surface in surfaces:
                    b = report["surfaces"][surface]
                    print(f"{surface}: {b['executed']} executed, "
                          f"{b['accepted']} accepted, "
                          f"{b['refused']} refused, "
                          f"{b['edges']} edges, "
                          f"{b['discovered']} discovered")
        elif args.guided or args.short:
            iterations = args.iterations
            if iterations is None:
                iterations = SHORT_GUIDED_ITERATIONS \
                    if args.short else 2000
            for surface in surfaces:
                result = run_guided_campaign(
                    surface, seed=args.seed, iterations=iterations)
                if args.corpus_out:
                    save_corpus(args.corpus_out, surface,
                                result["corpus"])
                report[surface] = {
                    k: v for k, v in result.items() if k != "corpus"}
                if not args.json:
                    print(f"{surface}: {result['iterations']} "
                          f"iterations, {result['accepted']} "
                          f"accepted, {result['refused']} refused, "
                          f"{result['edges']} edges, pool "
                          f"{result['pool']} ({result['discovered']} "
                          f"discovered)")
        else:
            iterations = 2000 if args.iterations is None \
                else args.iterations
            for surface in surfaces:
                result = run_campaign(surface, seed=args.seed,
                                      iterations=iterations)
                report[surface] = result
                if not args.json:
                    print(f"{surface}: {result['iterations']} "
                          f"iterations, {result['accepted']} "
                          f"accepted, {result['refused']} refused "
                          f"({result['seeds']} seeds)")
    except FuzzFailure as failure:
        print(str(failure), file=sys.stderr)
        print("input (base64): "
              + base64.b64encode(failure.data).decode(),
              file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"hum_fuzz: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
