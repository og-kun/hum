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
import time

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
}
BY_ID = {v[0]: k for k, v in REGISTRY.items()}

class UnknownErrorCode(ValueError): pass

def lookup(code):
    if code not in REGISTRY: raise UnknownErrorCode(code)
    i, sev, retry, phase = REGISTRY[code]
    return {"code": code, "id": i, "severity": sev, "retryable": retry, "phase": phase}

def code_for_id(i):
    if i not in BY_ID: raise UnknownErrorCode(f"id {i}")
    return BY_ID[i]

def _check_ns(value, what):
    """Time values are exact integers. bool/float/NaN/inf refuse."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{what} must be integer nanoseconds, "
                         f"got {type(value).__name__}")
    return value

def finite_number(value):
    """True only for int/Fraction/finite float (never bool/NaN/inf)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return type(value).__name__ == "Fraction"

class MonotonicClock:
    """Injectable monotonic ns clock. Wall clock is separate, display-only.

    Fake clocks (tests) hold a fixed value moved by advance().
    real() reads time.monotonic_ns() on EVERY call — a snapshot
    taken at construction would freeze every deadline forever.
    """
    def __init__(self, start_ns=0, wall_ns=0, _real=False):
        self._mono = _check_ns(start_ns, 'start_ns')
        self._wall = _check_ns(wall_ns, 'wall_ns')
        self._real = _real
    def now_ns(self):
        return time.monotonic_ns() if self._real else self._mono
    def wall_ns(self):
        return time.time_ns() if self._real else self._wall
    def advance(self, ns):
        if self._real: raise ValueError("cannot advance a real clock")
        _check_ns(ns, "advance")
        if ns < 0: raise ValueError("monotonic clock cannot move backward")
        self._mono += ns; self._wall += ns
    def wall_jump(self, ns):
        if self._real: raise ValueError("cannot jump a real clock")
        self._wall += _check_ns(ns, "wall_jump")  # skew: never deadlines
    @staticmethod
    def real(): return MonotonicClock(_real=True)

class Deadline:
    def __init__(self, clock, ttl_ns):
        _check_ns(ttl_ns, "ttl_ns")
        if ttl_ns < 0: raise ValueError("negative ttl")
        self.clock, self.at = clock, clock.now_ns() + ttl_ns
        self.issued_ns = clock.now_ns()
    def expired(self): return self.clock.now_ns() >= self.at
    def remaining_ns(self): return max(0, self.at - self.clock.now_ns())
    def age_ns(self): return self.clock.now_ns() - self.issued_ns
