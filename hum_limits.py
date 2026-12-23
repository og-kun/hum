"""Shared resource bounds for .hum v1.7 hardening.

Every externally influenced allocation, loop, and recursion in the
.hum modules is bounded by a constant declared here (or, for the
older per-format caps, in the owning module: bundle, rosetta,
capability, algorithms, binary).  Bounds are fail-closed: input
past a bound is refused with a structured error code *before* the
large allocation / deep recursion / long loop it was asking for,
wherever the declared size makes that possible.

This module is deliberately dependency-free (stdlib only) and
imports nothing from the rest of .hum, so every module -- including
the identity/crypto/session base layer -- can use it without an
import cycle.  It contains no protocol logic: only numbers, an
iterative JSON-shape walker, a capped file read, and an atomic
file write used by the persistence paths.
"""
from __future__ import annotations

import math
import os
import tempfile

# -- names / identifiers -------------------------------------------------
MAX_NAME_CHARS = 256            # machine / peer / sender names
MAX_TOOL_CHARS = 256            # tool names on the wire
MAX_NONCE_CHARS = 256           # envelope / proof nonces
MAX_FINGERPRINT_CHARS = 128     # hex fingerprints (64 in practice)
MAX_SIGNATURE_CHARS = 8192      # hex or base64 signatures
MAX_PUBLIC_KEY_CHARS = 8192     # PEM public keys
MAX_REASON_CHARS = 1024         # revocation / refusal reasons

# -- envelope / canonical JSON -------------------------------------------
MAX_ENVELOPE_BYTES = 1_000_000  # aligns with the 1 MB transport cap
MAX_ENVELOPE_DEPTH = 64         # nested containers in an envelope
MAX_ENVELOPE_NODES = 100_000    # JSON values in one envelope
MAX_CANONICAL_BYTES = 16 * 1024 * 1024   # any canonical-JSON form
MAX_CANONICAL_DEPTH = 64
MAX_CANONICAL_NODES = 1_000_000
MAX_STRING_CHARS = 1_000_000    # one string inside an envelope
MAX_KEY_CHARS = 4096            # one JSON object key (envelope)
MAX_INT_BITS = 4096             # integers in canonical JSON

# -- manifest / grammar / codegen ----------------------------------------
MAX_MANIFEST_CHARS = 1_000_000
MAX_MANIFEST_LINE_CHARS = 4096
MAX_MANIFEST_TOOLS = 4096
MAX_PARAMS_PER_TOOL = 128
MAX_GRAMMAR_CHARS = 1_000_000
MAX_GRAMMAR_PROBLEMS = 1000
MAX_CODEGEN_TOOLS = 4096
MAX_TYPE_CHARS = 512
MAX_SOURCE_CHARS = 1_000_000    # python/js/shell source inspected

# -- harness / machine ----------------------------------------------------
MAX_TOOLS = 4096               # registered tools per harness
MAX_CALLS_PER_BATCH = 1024      # call_many / acall_many / remote batch
MAX_PEERS = 1024                # directory peers per machine
MAX_SESSIONS = 1024             # live + pending sessions per machine
MAX_KNOWN_DEFINITIONS = 16_384  # gossiped tool definitions
MAX_CACHE_ENTRIES = 1024        # read-tool result cache
MAX_HISTORY_LIMIT = 1_000_000
MAX_RECURSION_BUDGET = 10_000
MAX_STREAM_ITEMS = 100_000      # items per channel stream
MAX_QUEUE_SIZE = 4096           # stream backpressure queue
MAX_LEDGER_BYTES = 256 * 1024 * 1024
MAX_LEDGER_ENTRIES = 1_000_000
MAX_STATE_BYTES = 16 * 1024 * 1024
MAX_IDENTITY_OBSERVATIONS = 10_000
MAX_ENCYCLOPEDIA_ENTRIES = 100_000
MAX_ENCYCLOPEDIA_FIELD_CHARS = 100_000
MAX_VM_PROGRAM = 100_000        # instructions
MAX_VM_STEPS = 10_000_000
MAX_ASSEMBLY_CHARS = 1_000_000
MAX_FIELD_CELLS = 1_000_000     # pheromone size*size*channels
MAX_ND_DIMS = 1024
MAX_FLOW_EVENTS = 100_000
MAX_BASED_DIGITS = 4096         # digits in a BasedValue spelling
MAX_TIMEOUT_SECONDS = 3600.0

# -- identity / trust / abuse controls ------------------------------------
MAX_TRUST_PINS = 4096
MAX_REVOCATIONS = 4096
MAX_REPLAY_NONCES = 1_000_000
MAX_REPLAY_WINDOW_SECONDS = 86_400.0
MAX_RATE_BUCKETS = 4096         # per-peer and per-tool, each
MAX_CIRCUIT_PEERS = 4096
MAX_KEY_CACHE_FILES = 1024      # openssl key-file cache entries

# -- sealed / session ------------------------------------------------------
MAX_SEALED_PLAINTEXT_BYTES = 16 * 1024 * 1024
MAX_SEALED_CIPHERTEXT_BYTES = 16 * 1024 * 1024
MAX_AAD_BYTES = 1_000_000
MAX_PADDING_BYTES = 16 * 1024 * 1024
MAX_SESSION_ID_CHARS = 128
MAX_SESSION_CAPABILITIES = 32
MAX_CAPABILITY_CHARS = 64
MAX_SESSION_SEQ = 2 ** 63 - 1
MAX_SESSION_EPOCH = 2 ** 31 - 1
MAX_SESSION_MESSAGES = 10_000_000
MAX_SESSION_AGE_SECONDS = 31_536_000.0

# -- persisted security state ----------------------------------------------
MAX_KEY_FILE_BYTES = 1_000_000  # identity.json / encryption.json
MAX_STORE_FILE_BYTES = 256 * 1024 * 1024
MAX_QUARANTINE_ENTRIES = 10_000
MAX_TRACKER_ID_CHARS = 128
MAX_TRACKER_NONCE_PARTS = 8
MAX_TRACKER_NONCE_PART_CHARS = 256
MAX_CAPABILITY_REVOCATIONS = 100_000


class LimitsError(ValueError):
    """A resource bound was exceeded.  Carries a stable ``code``;
    callers translate it into their module's error type."""

    code = "too_large"

    def __init__(self, message="", code=None):
        super().__init__(message)
        if code:
            self.code = code


def check_json(value, *, max_depth=MAX_CANONICAL_DEPTH,
               max_nodes=MAX_CANONICAL_NODES,
               max_total_chars=MAX_CANONICAL_BYTES,
               max_string_chars=MAX_CANONICAL_BYTES,
               max_key_chars=MAX_KEY_CHARS,
               max_int_bits=MAX_INT_BITS):
    """Iteratively verify ``value`` is bounded JSON data.

    Refuses (``LimitsError``) on: nesting past ``max_depth``, more
    than ``max_nodes`` values, strings/keys whose total length
    exceeds ``max_total_chars``, a single string/key past its cap,
    integers past ``max_int_bits``, non-finite floats, non-string
    dict keys, and non-JSON types.  The walk is iterative and
    counts every visit, so cyclic or heavily shared (DAG) input
    hits the node/depth cap instead of exhausting the stack or
    expanding exponentially in a later ``json.dumps``.  Returns
    ``value`` unchanged on success.
    """
    nodes = 0
    total_chars = 0
    stack = [(value, 0)]
    pop = stack.pop
    append = stack.append
    isfinite = math.isfinite
    while stack:
        item, depth = pop()
        nodes += 1
        if nodes > max_nodes:
            raise LimitsError(
                f"value exceeds {max_nodes} JSON nodes",
                code="too_large")
        if depth > max_depth:
            raise LimitsError(
                f"value nested deeper than {max_depth}",
                code="too_deep")
        kind = type(item)
        if kind is dict:
            child_depth = depth + 1
            for key, sub in item.items():
                if type(key) is not str:
                    if not isinstance(key, str):
                        raise LimitsError(
                            "object keys must be strings",
                            code="bad_envelope")
                key_len = len(key)
                if key_len > max_key_chars:
                    raise LimitsError(
                        "object key too long", code="too_large")
                total_chars += key_len
                if total_chars > max_total_chars:
                    raise LimitsError(
                        "value exceeds total size bound",
                        code="too_large")
                append((sub, child_depth))
        elif kind is str:
            item_len = len(item)
            if item_len > max_string_chars:
                raise LimitsError("string too long", code="too_large")
            total_chars += item_len
            if total_chars > max_total_chars:
                raise LimitsError(
                    "value exceeds total size bound",
                    code="too_large")
        elif kind is int:
            if item.bit_length() > max_int_bits:
                raise LimitsError("integer too large", code="too_large")
        elif kind is list or kind is tuple:
            child_depth = depth + 1
            for sub in item:
                append((sub, child_depth))
        elif kind is bool or item is None:
            pass
        elif kind is float:
            if not isfinite(item):
                raise LimitsError(
                    "numbers must be finite", code="bad_envelope")
        elif isinstance(item, dict):
            child_depth = depth + 1
            for key, sub in item.items():
                if not isinstance(key, str):
                    raise LimitsError(
                        "object keys must be strings",
                        code="bad_envelope")
                key_len = len(key)
                if key_len > max_key_chars:
                    raise LimitsError(
                        "object key too long", code="too_large")
                total_chars += key_len
                if total_chars > max_total_chars:
                    raise LimitsError(
                        "value exceeds total size bound",
                        code="too_large")
                append((sub, child_depth))
        elif isinstance(item, (list, tuple)):
            child_depth = depth + 1
            for sub in item:
                append((sub, child_depth))
        elif isinstance(item, str):
            item_len = len(item)
            if item_len > max_string_chars:
                raise LimitsError("string too long", code="too_large")
            total_chars += item_len
            if total_chars > max_total_chars:
                raise LimitsError(
                    "value exceeds total size bound", code="too_large")
        elif isinstance(item, bool) or item is None:
            pass
        elif isinstance(item, int):
            if item.bit_length() > max_int_bits:
                raise LimitsError("integer too large", code="too_large")
        elif isinstance(item, float):
            if not isfinite(item):
                raise LimitsError(
                    "numbers must be finite", code="bad_envelope")
        else:
            raise LimitsError(
                f"value is not JSON data: {type(item).__name__}",
                code="bad_envelope")
    return value


def read_capped(path, max_bytes, *, binary=False):
    """Read a whole file, refusing before allocation when the
    on-disk size exceeds ``max_bytes``.  Raises ``LimitsError``
    (code ``too_large``) for oversize; ``OSError`` propagates for
    unreadable files so callers can map it to their own code."""
    size = os.path.getsize(path)
    if size > max_bytes:
        raise LimitsError(
            f"file exceeds {max_bytes} bytes", code="too_large")
    mode = "rb" if binary else "r"
    kwargs = {} if binary else {"encoding": "utf-8"}
    chunks = []
    total = 0
    with open(path, mode, **kwargs) as handle:
        while total <= max_bytes:
            # Never request max_bytes+1 at once: a huge cap must
            # not become a huge allocation for a tiny file.
            chunk = handle.read(min(1024 * 1024,
                                    max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    data = (b"" if binary else "").join(chunks)
    if len(data) > max_bytes:  # grew between stat and read
        raise LimitsError(
            f"file exceeds {max_bytes} bytes", code="too_large")
    return data


def atomic_write_bytes(path, data, *, mode=0o600):
    """Write ``data`` to ``path`` atomically: temp file in the same
    directory, fsync, ``os.replace``, best-effort directory fsync.
    A crash or disk-full leaves either the old complete file or the
    new complete file -- never a torn one.  ``OSError`` propagates
    and the temp file is removed."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".hum-tmp-")
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
        tmp = None
    finally:
        if fd is not None:
            os.close(fd)
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    try:
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass  # directory fsync is best-effort on some platforms
    return path


__all__ = [name for name in dir() if name.startswith("MAX_")] + [
    "LimitsError", "check_json", "read_capped", "atomic_write_bytes"]
