"""TOCTOU closure + concurrency locks (draft reference).

Two-phase gate: prepare() checks guards/caps against state S1 and binds
an approval token to (tool, args-hash, manifest-hash, policy-hash,
state-snapshot version, monotonic expiry). commit() RE-VALIDATES args,
guards, and caps against fresh state S2 at the moment of execution — a
guard that passed at prepare and fails at commit refuses
`guard_failed_commit`, the body never runs, and the approval is
consumed (single-use: no replay probing). Approval binds exact args;
different args refuse `approval_args_mismatch`. Expiry is
monotonic-only and is re-checked after fresh state is resolved, at the
execution moment — a slow state fetch cannot outlive the token.
Every phase audits exactly once, hash-chained.

Auth is derived from POLICY, never the caller: the gate is constructed
with the compiled policy (doc or tool->entry mapping); effect and
approval mode come from there. There is no caller `effect=` parameter
to downgrade a write to a read, and no caller boolean. A write needs
an approval grant verified by an authority object (duck-typed:
verify_and_consume(grant, tool, args_hash, mode) -> (ok, reason),
e.g. humc.OwnerAuthority) or, for harness-asserted identity, an
approver exactly matching the policy owner. Unknown tool, missing
policy entry, or a write with no approval binding refuse fail-closed.

Stale snapshots: prepare records the state snapshot version and the
monotonic time it was observed. A snapshot already older than
max_snapshot_age_ns at prepare, a commit whose fresh state version is
older than the prepared version (state went backward), a commit that
omits the version prepare bound, or a snapshot older than the max age
at commit all refuse `stale_snapshot`. Token expiry and snapshot age
are monotonic; wall-clock jumps neither expire nor extend either.

Locks: first-opener exclusivity. The first opener is owner generation 0;
later openers are subordinate (read, never kick/rotate/outlive). Owner
close cascades to all subordinates. Stale-lock release uses monotonic
TTL only — wall-clock jumps cannot steal or extend a lock.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, json, math, secrets, threading
from fractions import Fraction
from hum_errors import MonotonicClock, Deadline

def _canon(obj):
    if isinstance(obj, Fraction):
        return {"$rational": [obj.numerator, obj.denominator]}
    if isinstance(obj, float) and not math.isfinite(obj):
        return {"$non_finite": "nan" if math.isnan(obj) else "inf"}
    if isinstance(obj, dict):
        return {str(k): _canon(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_canon(v) for v in obj]
    return obj

def _hash(obj):
    return hashlib.sha256(json.dumps(
        _canon(obj), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode()).hexdigest()

def _has_non_finite(obj):
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_non_finite(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_has_non_finite(v) for v in obj)
    return False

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

def _normalize_policy(policy):
    """Accept a compiled doc or {tool: entry}. Returns
    ({tool: {effect, approval}}, owner). Entries get complete
    defaults; a .san register forces write whatever effect claims."""
    if policy is None:
        return {}, None, _hash({})
    owner = policy.get("owner") if isinstance(policy, dict) else None
    entries = {}
    if isinstance(policy, dict) and "tools" in policy:
        pol = policy.get("policy", {})
        for t in policy["tools"]:
            entry = dict(pol.get(t["name"], {}))
            entry.setdefault("approval", None)
            entry["effect"] = ("write" if t.get("register") == ".san"
                               or t.get("effect") == "write"
                               else t.get("effect", "read"))
            entries[t["name"]] = entry
        return entries, owner, _hash(policy)
    elif isinstance(policy, dict):
        for name, entry in policy.items():
            entry = dict(entry or {})
            entry.setdefault("approval", None)
            entry.setdefault("effect", "write")  # fail closed default
            entries[name] = entry
    return entries, owner, _hash(entries)

class TwoPhaseGate:
    """check(tool,args,state)->code|None supplied by harness (guards/caps/
    bad_args/unknown ordering lives there, e.g. humc.simulate_call)."""
    def __init__(self, check, clock=None, audit=None, ttl_ns=300_000_000_000,
                 policy=None, authority=None, owner=None,
                 max_snapshot_age_ns=None):
        """policy: compiled doc or {tool:{effect,approval}} — the ONLY
        source of effect/approval requirements. authority: grant
        verifier (see module docstring). owner: policy owner identity
        override for harness-asserted approver matching.
        max_snapshot_age_ns: defaults to ttl_ns."""
        if isinstance(ttl_ns, bool) or not isinstance(ttl_ns, int) or ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive integer ns")
        if max_snapshot_age_ns is None:
            max_snapshot_age_ns = ttl_ns
        if (isinstance(max_snapshot_age_ns, bool)
                or not isinstance(max_snapshot_age_ns, int)
                or max_snapshot_age_ns <= 0):
            raise ValueError("max_snapshot_age_ns must be positive int ns")
        self.check, self.clock = check, clock or MonotonicClock.real()
        self.audit, self.ttl_ns = audit or Audit(), ttl_ns
        self.max_snapshot_age_ns = max_snapshot_age_ns
        self.policy, policy_owner, self.manifest_hash = \
            _normalize_policy(policy)
        self.authority = authority
        self.owner = owner if owner is not None else policy_owner
        self._last_committed_version = None
        self._tokens, self._lock = {}, threading.Lock()
        self._commit_lock = threading.RLock()

    def _policy_for(self, tool):
        return self.policy.get(tool)

    def prepare(self, tool, args, state, manifest_hash="",
                approval=None, approver=None, state_version=None,
                state_observed_ns=None):
        ah = _hash(args)
        if manifest_hash and manifest_hash != self.manifest_hash:
            # Manifest is authenticated at gate construction; a caller
            # naming a different manifest gets no token.
            self.audit.record("prepare", tool,
                              "approval_args_mismatch", ah)
            return None, "approval_args_mismatch"
        entry = self._policy_for(tool)
        if entry is None:
            # No policy, no prepare: effect/approval cannot be derived,
            # and guessing "read" would let a write through unapproved.
            self.audit.record("prepare", tool, "unknown_tool", ah)
            return None, "unknown_tool"
        if _has_non_finite(args) or _has_non_finite(state):
            self.audit.record("prepare", tool, "non_finite", ah)
            return None, "non_finite"
        now = self.clock.now_ns()
        if state_observed_ns is not None:
            if (isinstance(state_observed_ns, bool)
                    or not isinstance(state_observed_ns, int)
                    or state_observed_ns > now
                    or now - state_observed_ns > self.max_snapshot_age_ns):
                self.audit.record("prepare", tool, "stale_snapshot", ah)
                return None, "stale_snapshot"
        if state_version is not None and (
                isinstance(state_version, bool)
                or not isinstance(state_version, int) or state_version < 0):
            self.audit.record("prepare", tool, "stale_snapshot", ah)
            return None, "stale_snapshot"
        if entry["effect"] == "write":
            mode = entry.get("approval")
            ok = False
            if mode and self.authority is not None and approval is not None:
                ok, _reason = self.authority.verify_and_consume(
                    approval, tool, ah, mode,
                    manifest_hash=self.manifest_hash)
            elif mode and self.owner is not None:
                # Harness-asserted identity: approver must be the
                # policy owner, from the authenticated transport.
                ok = approver is not None and approver == self.owner
            if not ok:
                self.audit.record("prepare", tool, "approval_required", ah)
                return None, "approval_required"
        code = self.check(tool, args, state)
        if code:
            self.audit.record("prepare", tool, code, ah); return None, code
        token = secrets.token_hex(16)
        with self._lock:
            self._tokens[token] = {
                "tool": tool, "args_hash": ah,
                "manifest_hash": self.manifest_hash,
                "policy_hash": _hash(entry),
                "state_version": state_version,
                "state_observed_ns": (state_observed_ns
                                      if state_observed_ns is not None
                                      else now),
                "used": False,
                "deadline": Deadline(self.clock, self.ttl_ns)}
        self.audit.record("prepare", tool, "ok", ah)
        return token, "ok"

    def commit(self, token, tool, args, fresh_state, execute,
               manifest_hash="", state_version=None,
               current_policy_hash=None):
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
        if rec["tool"] != tool or rec["args_hash"] != ah \
                or (manifest_hash
                    and rec["manifest_hash"] != manifest_hash):
            self.audit.record("commit", tool, "approval_args_mismatch", ah)
            return False, "approval_args_mismatch"
        entry = self._policy_for(tool)
        if entry is None or _hash(entry) != rec["policy_hash"] or (
                current_policy_hash is not None
                and current_policy_hash != rec["policy_hash"]):
            # Policy changed under the token: the approval was for a
            # different policy than the one now in force.
            self.audit.record("commit", tool, "approval_args_mismatch", ah)
            return False, "approval_args_mismatch"
        if rec["state_version"] is not None:
            if state_version is None or isinstance(state_version, bool) \
                    or not isinstance(state_version, int) \
                    or state_version < rec["state_version"]:
                self.audit.record("commit", tool, "stale_snapshot", ah)
                return False, "stale_snapshot"
        with self._commit_lock:
            # Two operations prepared against the same snapshot must
            # not both commit against it: once a version has been
            # committed, that snapshot (or older) is stale for every
            # later commit. Fresh state must advance the version.
            if state_version is not None \
                    and self._last_committed_version is not None \
                    and state_version <= self._last_committed_version:
                self.audit.record("commit", tool, "stale_snapshot", ah)
                return False, "stale_snapshot"
            state = fresh_state() if callable(fresh_state) else fresh_state
            # Expiry + snapshot age enforced at the execution moment,
            # after fresh state resolution, monotonic only.
            if rec["deadline"].expired():
                self.audit.record("commit", tool, "approval_expired", ah)
                return False, "approval_expired"
            if (self.clock.now_ns() - rec["state_observed_ns"]
                    > self.max_snapshot_age_ns):
                self.audit.record("commit", tool, "stale_snapshot", ah)
                return False, "stale_snapshot"
            if _has_non_finite(state):
                self.audit.record("commit", tool, "non_finite", ah)
                return False, "non_finite"
            code = self.check(tool, args, state)  # TOCTOU re-evaluation
            if code:
                out = "guard_failed_commit" if code == "guard_failed" else code
                self.audit.record("commit", tool, out, ah); return False, out
            result = execute()
            if state_version is not None:
                self._last_committed_version = state_version
        self.audit.record("commit", tool, "ok", ah)
        return True, result

class LockManager:
    """First-opener exclusivity with monotonic stale TTL."""
    def __init__(self, clock=None, ttl_ns=60_000_000_000):
        if isinstance(ttl_ns, bool) or not isinstance(ttl_ns, int) or ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive integer ns")
        self.clock, self.ttl_ns = clock or MonotonicClock.real(), ttl_ns
        self._lock = threading.Lock(); self.owner = None
        self.subordinates, self._deadline = set(), None; self.generation = 0

    def _expire_stale(self):
        if self.owner is not None and self._deadline and self._deadline.expired():
            self.owner, self.subordinates = None, set(); self.generation += 1
            return True
        return False

    def open(self, session):
        if session is None:
            return ("refused", "not_owner")
        with self._lock:
            stale = self._expire_stale()
            if self.owner is None:
                self.owner = session; self._deadline = Deadline(self.clock, self.ttl_ns)
                return ("owner", "stale_lock" if stale else "ok")
            if session == self.owner: return ("owner", "ok")
            self.subordinates.add(session); return ("subordinate", "lock_held")

    def heartbeat(self, session):
        with self._lock:
            self._expire_stale()
            if session != self.owner: return "not_owner"
            self._deadline = Deadline(self.clock, self.ttl_ns); return "ok"

    def kick(self, session, target):
        with self._lock:
            self._expire_stale()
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
