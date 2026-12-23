"""Error registry + monotonic time discipline (draft).

Rules: every refusal/error code has a stable numeric id, severity, and
retryability. Free-text codes outside the registry are refused in strict
mode. Deadlines/TTLs use ONLY monotonic nanoseconds; wall time is for
audit display and never extends or shortens a deadline (clock-skew safe).
"""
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

class MonotonicClock:
    """Injectable monotonic ns clock. Wall clock is separate, display-only.

    Fake clocks (tests) hold a fixed value moved by advance().
    real() reads time.monotonic_ns() on EVERY call — a snapshot
    taken at construction would freeze every deadline forever.
    """
    def __init__(self, start_ns=0, wall_ns=0, _real=False):
        self._mono, self._wall, self._real = start_ns, wall_ns, _real
    def now_ns(self):
        return time.monotonic_ns() if self._real else self._mono
    def wall_ns(self):
        return time.time_ns() if self._real else self._wall
    def advance(self, ns):
        if self._real: raise ValueError("cannot advance a real clock")
        self._mono += ns; self._wall += ns
    def wall_jump(self, ns):
        if self._real: raise ValueError("cannot jump a real clock")
        self._wall += ns  # skew: must not affect deadlines
    @staticmethod
    def real(): return MonotonicClock(_real=True)

class Deadline:
    def __init__(self, clock, ttl_ns):
        if ttl_ns < 0: raise ValueError("negative ttl")
        self.clock, self.at = clock, clock.now_ns() + ttl_ns
    def expired(self): return self.clock.now_ns() >= self.at
    def remaining_ns(self): return max(0, self.at - self.clock.now_ns())
