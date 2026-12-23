"""Error registry + monotonic time discipline (draft).

Rules: every refusal/error code has a stable numeric id, severity, and
retryability. Free-text codes outside the registry are refused in strict
mode. Deadlines/TTLs use ONLY monotonic nanoseconds; wall time is for
audit display and never extends or shortens a deadline (clock-skew safe).
A monotonic clock never moves backward: negative advances, and any
non-integer / non-finite (NaN, inf) time value, are refused outright --
a NaN ttl must never silently become "never expires".
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE -- MIT.
"""
import math
import threading
import time
from fractions import Fraction
from types import MappingProxyType

__all__ = ["REGISTRY", "BY_ID", "UnknownErrorCode", "lookup",
           "code_for_id", "finite_number", "MonotonicClock", "Deadline"]

# id, severity (info|warn|error|fatal), retryable, phase
REGISTRY = {
    "ok": (0, "info", False, "commit"),
    "unknown_tool": (1, "error", False, "prepare"),
    "bad_args": (2, "error", False, "prepare"),
    "guard_failed": (3, "warn", True, "prepare"),        # state may change
    "guard_failed_commit": (4, "warn", True, "commit"),  # TOCTOU re-check
    "cap_exceeded": (5, "error", False, "prepare"),
    "approval_required": (6, "warn", True, "prepare"),
    "approval_expired": (7, "warn", True, "commit"),
    "approval_replayed": (8, "error", False, "commit"),
    "approval_args_mismatch": (9, "error", False, "commit"),
    "undeclared_error": (10, "fatal", False, "commit"),
    "schema_mismatch": (11, "error", False, "frame"),
    "unknown_critical_extension": (12, "error", False, "frame"),
    "frame_truncated": (13, "error", True, "frame"),
    "frame_oversize": (14, "error", False, "frame"),
    "frame_bad_magic": (15, "error", False, "frame"),
    "unsupported_version": (16, "error", False, "frame"),
    "non_canonical": (17, "error", False, "frame"),
    "decimal_inexact": (18, "error", False, "compile"),
    "stale_lock": (19, "warn", True, "lock"),
    "lock_held": (20, "warn", True, "lock"),
    "not_owner": (21, "error", False, "lock"),
    "timeout": (22, "warn", True, "commit"),
    # Round-3 additions; ids are append-only, never renumbered.
    "stale_snapshot": (23, "warn", True, "commit"),
    "non_finite": (24, "error", False, "prepare"),
    # Round-4 additions; ids are append-only, never renumbered.
    "bad_policy": (25, "error", False, "prepare"),
    "clock_rewind": (26, "error", False, "commit"),
    "reentrant_commit": (27, "error", False, "commit"),
    "execution_failed": (28, "fatal", False, "commit"),
    "malformed_guard": (29, "error", False, "prepare"),
    "malformed_cap": (30, "error", False, "prepare"),
    # Round-5 additions: every code the binary/frame/decimal drafts
    # emit is registered here (they previously refused with codes a
    # strict peer would itself refuse as undeclared). Append-only.
    "bad_binary_frame": (31, "error", False, "frame"),
    "binary_bad_tag": (32, "error", False, "frame"),
    "binary_bad_utf8": (33, "error", False, "frame"),
    "binary_float": (34, "error", False, "frame"),
    "binary_int_range": (35, "error", False, "frame"),
    "binary_noncanonical": (36, "error", False, "frame"),
    "binary_too_deep": (37, "error", False, "frame"),
    "binary_too_large": (38, "error", False, "frame"),
    "binary_trailing": (39, "error", False, "frame"),
    # Retryable like frame_truncated: the same value, delivered
    # whole, may succeed. (Root registry marks it non-retryable;
    # that disagreement is an open taxonomy item, not silent.)
    "binary_truncated": (40, "error", True, "frame"),
    "binary_type": (41, "error", False, "frame"),
}
# Ids are a stable taxonomy: unique and contiguous, checked at import,
# and the maps are frozen so a caller cannot renumber or collide ids
# at runtime and desync REGISTRY from BY_ID.
_ids = [v[0] for v in REGISTRY.values()]
if sorted(_ids) != list(range(len(_ids))):
    raise ValueError("error registry ids must be unique/contiguous")
BY_ID = MappingProxyType({v[0]: k for k, v in REGISTRY.items()})
REGISTRY = MappingProxyType(REGISTRY)

class UnknownErrorCode(ValueError): pass

def lookup(code):
    # Type-strict: an unhashable / non-string code is a structured
    # UnknownErrorCode, never a TypeError crash or an == match.
    if type(code) is not str or code not in REGISTRY:
        raise UnknownErrorCode(repr(code)[:80])
    i, sev, retry, phase = REGISTRY[code]
    return {"code": code, "id": i, "severity": sev, "retryable": retry, "phase": phase}

def code_for_id(i):
    # True == 1 and 1.0 == 1 must not alias a registry id.
    if type(i) is not int or i not in BY_ID:
        raise UnknownErrorCode(f"id {i!r}"[:80])
    return BY_ID[i]

def _check_ns(value, what):
    """Time values are exact integers. bool/float/NaN/inf refuse."""
    if type(value) is not int:
        raise ValueError(f"{what} must be integer nanoseconds, "
                         f"got {type(value).__name__}")
    return value

def finite_number(value):
    """True only for int/Fraction/finite float (never bool/NaN/inf)."""
    if type(value) is int:
        return True
    if type(value) is float:
        return math.isfinite(value)
    # Exact type, not a class-name string a spoof class could claim.
    return type(value) is Fraction

class MonotonicClock:
    """Injectable monotonic ns clock. Wall clock is separate, display-only.

    Fake clocks (tests) hold a fixed value moved by advance().
    real() reads time.monotonic_ns() on EVERY call — a snapshot
    taken at construction would freeze every deadline forever.
    """
    def __init__(self, start_ns=0, wall_ns=0, _real=False):
        if type(_real) is not bool:
            raise ValueError("_real must be bool")
        self._mono = _check_ns(start_ns, 'start_ns')
        self._wall = _check_ns(wall_ns, 'wall_ns')
        self._real = _real
        self._lock = threading.Lock()
        self._last_seen = None  # high-water mark, real clocks included
    def now_ns(self):
        with self._lock:
            value = time.monotonic_ns() if self._real else self._mono
            _check_ns(value, "now_ns")
            # A monotonic source that reports a smaller value than one
            # already handed out is broken/hostile: never hand out a
            # rewound time (it would resurrect expired deadlines).
            if self._last_seen is not None and value < self._last_seen:
                value = self._last_seen
            self._last_seen = value
            return value
    def wall_ns(self):
        return time.time_ns() if self._real else self._wall
    def advance(self, ns):
        if self._real: raise ValueError("cannot advance a real clock")
        _check_ns(ns, "advance")
        if ns < 0: raise ValueError("monotonic clock cannot move backward")
        with self._lock:
            self._mono += ns; self._wall += ns
    def wall_jump(self, ns):
        if self._real: raise ValueError("cannot jump a real clock")
        with self._lock:
            self._wall += _check_ns(ns, "wall_jump")  # skew: never deadlines
    @staticmethod
    def real(): return MonotonicClock(_real=True)

def _clock_now(clock):
    """Validated reading from any duck-typed clock: exact int ns.
    A float/bool/NaN reading is refused, never compared."""
    try:
        now = clock.now_ns()
    except AttributeError:
        raise ValueError("clock must provide now_ns()")
    return _check_ns(now, "clock.now_ns()")

class Deadline:
    MAX_TTL_NS = 1 << 62
    def __init__(self, clock, ttl_ns):
        _check_ns(ttl_ns, "ttl_ns")
        if ttl_ns < 0: raise ValueError("negative ttl")
        if ttl_ns > self.MAX_TTL_NS:
            raise ValueError("ttl_ns beyond sane bound — a deadline "
                             "that never expires is not a deadline")
        if type(clock) is not MonotonicClock:
            raise ValueError("Deadline requires a MonotonicClock "
                             "(exact type): a duck-typed clock can "
                             "rewind past an unobserved expiry and "
                             "resurrect the deadline")
        self.clock = clock
        self.issued_ns = _clock_now(clock)
        if self.issued_ns < 0:
            raise ValueError("clock start must be >= 0")
        self.at = self.issued_ns + ttl_ns
        self._expired = ttl_ns == 0
        self._high = self.issued_ns  # own high-water mark: a
        # duck-typed clock rewinding past an unobserved expiry
        # cannot resurrect this deadline.
        self._lock = threading.Lock()
    def _now(self):
        now = _clock_now(self.clock)
        if now > self._high:
            self._high = now
        return self._high
    def expired(self):
        # Latched: once expired, a rewound clock cannot resurrect it.
        with self._lock:
            if self._expired:
                return True
            try:
                now = self._now()
            except (ValueError, TypeError, AttributeError):
                self._expired = True  # broken clock: fail closed
                return True
            if now >= self.at:
                self._expired = True
            return self._expired
    def remaining_ns(self):
        if self.expired():
            return 0
        try:
            return max(0, self.at - self._now())
        except (ValueError, TypeError, AttributeError):
            return 0  # broken clock: fail closed
    def age_ns(self):
        try:
            return max(0, self._now() - self.issued_ns)
        except (ValueError, TypeError, AttributeError):
            return self.at - self.issued_ns  # broken: fully aged
