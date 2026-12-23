"""TOCTOU closure + concurrency locks (draft reference).

Two-phase gate: prepare() checks guards/caps against state S1 and binds
an approval token to (tool, args-hash, manifest-hash, monotonic expiry).
commit() RE-VALIDATES args, guards, and caps against fresh state S2 at
the moment of execution — a guard that passed at prepare and fails at
commit refuses `guard_failed_commit`, the body never runs, and the
approval is consumed (single-use: no replay probing). Approval binds
exact args; different args refuse `approval_args_mismatch`. Expiry is
monotonic-only. Every phase audits exactly once, hash-chained.

Locks: first-opener exclusivity. The first opener is owner generation 0;
later openers are subordinate (read, never kick/rotate/outlive). Owner
close cascades to all subordinates. Stale-lock release uses monotonic
TTL only — wall-clock jumps cannot steal or extend a lock.
"""
import hashlib, json, secrets, threading
from hum_errors import MonotonicClock, Deadline

def _hash(obj): return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()

class Audit:
    def __init__(self): self.entries, self._prev = [], "0" * 64
    def record(self, phase, tool, code, args_hash):
        e = {"seq": len(self.entries), "phase": phase, "tool": tool,
             "code": code, "args_sha256": args_hash, "prev": self._prev}
        e["hash"] = _hash(e); self._prev = e["hash"]; self.entries.append(e); return e
    def verify(self):
        prev = "0" * 64
        for e in self.entries:
            if e["prev"] != prev: return False
            body = {k: v for k, v in e.items() if k != "hash"}
            if _hash(body) != e["hash"]: return False
            prev = e["hash"]
        return True

class TwoPhaseGate:
    """check(tool,args,state)->code|None supplied by harness (guards/caps/
    bad_args/unknown ordering lives there, e.g. humc.simulate_call)."""
    def __init__(self, check, clock=None, audit=None, ttl_ns=300_000_000_000,
                 owner=None, approve=None):
        """owner: identity that must approve prepare (exact match).
        approve: callable(tool, args, approver)->bool, harness-verified
        owner approval (e.g. signature check). One of the two is
        required for write tools; prepare without owner approval
        refuses approval_required — a token is never minted for an
        unapproved write. Read tools need no approval."""
        self.check, self.clock = check, clock or MonotonicClock.real()
        self.audit, self.ttl_ns = audit or Audit(), ttl_ns
        self.owner, self.approve = owner, approve
        self._tokens, self._lock = {}, threading.Lock()
        self._commit_lock = threading.RLock()

    def prepare(self, tool, args, state, manifest_hash="",
                effect="write", approver=None):
        ah = _hash(args)
        if effect == "write":
            ok = False
            if self.approve is not None:
                ok = bool(self.approve(tool, args, approver))
            elif self.owner is not None:
                ok = approver is not None and approver == self.owner
            if not ok:
                self.audit.record("prepare", tool, "approval_required", ah)
                return None, "approval_required"
        code = self.check(tool, args, state)
        if code:
            self.audit.record("prepare", tool, code, ah); return None, code
        token = secrets.token_hex(16)
        with self._lock:
            self._tokens[token] = {"tool": tool, "args_hash": ah,
                "manifest_hash": manifest_hash, "used": False,
                "deadline": Deadline(self.clock, self.ttl_ns)}
        self.audit.record("prepare", tool, "ok", ah)
        return token, "ok"

    def commit(self, token, tool, args, fresh_state, execute, manifest_hash=""):
        ah = _hash(args)
        with self._lock:
            rec = self._tokens.get(token)
            if rec is None or rec["used"]:
                self.audit.record("commit", tool, "approval_replayed", ah)
                return False, "approval_replayed"
            rec["used"] = True  # consumed on any commit attempt
        if rec["deadline"].expired():
            self.audit.record("commit", tool, "approval_expired", ah)
            return False, "approval_expired"
        if rec["tool"] != tool or rec["args_hash"] != ah or rec["manifest_hash"] != manifest_hash:
            self.audit.record("commit", tool, "approval_args_mismatch", ah)
            return False, "approval_args_mismatch"
        with self._commit_lock:
            state = fresh_state() if callable(fresh_state) else fresh_state
            code = self.check(tool, args, state)  # TOCTOU re-evaluation
            if code:
                out = "guard_failed_commit" if code == "guard_failed" else code
                self.audit.record("commit", tool, out, ah); return False, out
            result = execute()
        self.audit.record("commit", tool, "ok", ah)
        return True, result

class LockManager:
    """First-opener exclusivity with monotonic stale TTL."""
    def __init__(self, clock=None, ttl_ns=60_000_000_000):
        self.clock, self.ttl_ns = clock or MonotonicClock.real(), ttl_ns
        self._lock = threading.Lock(); self.owner = None
        self.subordinates, self._deadline = set(), None; self.generation = 0

    def _expire_stale(self):
        if self.owner is not None and self._deadline and self._deadline.expired():
            self.owner, self.subordinates = None, set(); self.generation += 1
            return True
        return False

    def open(self, session):
        with self._lock:
            stale = self._expire_stale()
            if self.owner is None:
                self.owner = session; self._deadline = Deadline(self.clock, self.ttl_ns)
                return ("owner", "stale_lock" if stale else "ok")
            if session == self.owner: return ("owner", "ok")
            self.subordinates.add(session); return ("subordinate", "lock_held")

    def heartbeat(self, session):
        with self._lock:
            if session != self.owner: return "not_owner"
            self._deadline = Deadline(self.clock, self.ttl_ns); return "ok"

    def kick(self, session, target):
        with self._lock:
            if session != self.owner: return "not_owner"
            self.subordinates.discard(target); return "ok"

    def close(self, session):
        """Owner close cascades; subordinate close removes only itself."""
        with self._lock:
            if session == self.owner:
                closed = {self.owner} | self.subordinates
                self.owner, self.subordinates = None, set(); self.generation += 1
                return closed
            self.subordinates.discard(session); return {session}
