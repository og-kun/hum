"""TOCTOU closure + concurrency locks (draft reference).

Two-phase gate: prepare() checks guards/caps against state S1 and binds
an approval token to (tool, args-hash, manifest-hash, policy-hash,
state-snapshot version, monotonic expiry). commit() RE-VALIDATES args,
guards, and caps against fresh state S2 at the moment of execution — a
guard that passed at prepare and fails at commit refuses
`guard_failed_commit` and the body never runs. Approval binds exact
args (type-tagged hash: {1:"a"} != {"1":"a"}, tuple != list,
Fraction != {"$rational":[...]}); different args refuse
`approval_args_mismatch`. Expiry is monotonic-only and is re-checked
after fresh state is resolved, at the execution moment — a slow state
fetch cannot outlive the token. Every phase audits exactly once,
hash-chained, under a lock.

Single-use consumption is consistent: a guard/check failure does NOT
consume — not the approval grant at prepare (verify-without-consume,
then consume only once prepare's checks pass), and not the commit
token at commit (guard/stale/non-finite failures leave it usable
until expiry). Consumption happens on the success path: the grant
when prepare succeeds, the token (and the snapshot version) reserved
immediately before execute() runs. Mismatch/expiry are terminal and
consume. Commit is non-reentrant: execute()/check()/fresh_state()
calling commit again refuses `reentrant_commit`, and an execute()
exception audits `execution_failed` with the version already
reserved, so a same-snapshot retry cannot double-spend.

Auth is derived from POLICY, never the caller: the gate is constructed
with the compiled policy (doc or tool->entry mapping); effect and
approval mode come from there, validated strictly (unknown/duplicate
tools, unknown effects, register/effect downgrades refuse at
construction). There is no caller `effect=` parameter to downgrade a
write to a read, and no caller boolean. A write — or any tool with an
approval binding — needs approval: if an authority is configured, an
approval GRANT verified by it (duck-typed verify+consume, or
verify_and_consume, e.g. humc.OwnerAuthority) is the ONLY path; the
approver-string fallback is unavailable when an authority exists.
Without an authority, an approver exactly matching the policy owner
(harness-asserted identity) is accepted. Unknown tool, missing policy
entry, or a write with no approval binding refuse fail-closed.

Stale snapshots: prepare records the state snapshot version and the
monotonic time it was observed. A snapshot already older than
max_snapshot_age_ns at prepare, a commit whose fresh state version is
older than the prepared version (state went backward), a commit that
omits the version prepare bound, or a snapshot older than the max age
at commit all refuse `stale_snapshot`. Token expiry and snapshot age
are monotonic; wall-clock jumps neither expire nor extend either,
and a rewound/malformed clock reading refuses `clock_rewind`.

Locks: first-opener exclusivity, type-strict identity (1, True, 1.0
and "1" are four different sessions). The first opener is owner
generation 0; later openers are subordinate (read, never
kick/rotate/outlive). Owner close cascades to all subordinates;
closing after expiry cascades nothing (the lock already lapsed).
Stale-lock release uses monotonic TTL only — wall-clock jumps cannot
steal or extend a lock.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
import hashlib, json, math, re, secrets, threading
from fractions import Fraction
from hum_error_registry import MonotonicClock, Deadline

EFFECTS = ("read", "write", "channel")
REGISTERS = (".san", ".kun", ".chan", ".hum")
REGISTER_EFFECT = {".san": "write", ".kun": "read", ".chan": "channel"}
APPROVAL_MODES = ("exact-args single-use", "exact-args", "each-time")
_CODE = re.compile(r"^[a-z][a-z0-9_]*$")

def _canon(obj, _seen=None, _depth=0):
    """Type-tagged exact canonical form. Mirrors humc._tagged_canon
    exactly — the manifest hash must agree across both modules.
    Circular/set/bytes/custom raise ValueError."""
    if _depth > 100:
        raise ValueError("value nested too deep")
    if obj is None:
        return ["null"]
    if isinstance(obj, bool):
        return ["bool", obj]
    if isinstance(obj, int):
        return ["int", str(obj)]
    if isinstance(obj, Fraction):
        return ["fraction", str(obj.numerator), str(obj.denominator)]
    if isinstance(obj, float):
        if not math.isfinite(obj):
            return ["non_finite", "nan" if math.isnan(obj)
                    else ("inf" if obj > 0 else "-inf")]
        return ["float", obj.hex()]
    if isinstance(obj, str):
        obj.encode("utf-8", "strict")
        return ["str", obj]
    if isinstance(obj, (list, tuple, dict)):
        if _seen is None:
            _seen = set()
        if id(obj) in _seen:
            raise ValueError("circular value refused")
        _seen.add(id(obj))
        try:
            if isinstance(obj, list):
                return ["list", [_canon(v, _seen, _depth + 1)
                                  for v in obj]]
            if isinstance(obj, tuple):
                return ["tuple", [_canon(v, _seen, _depth + 1)
                                   for v in obj]]
            items = []
            for k, v in obj.items():
                if not (k is None or isinstance(
                        k, (str, int, bool, float, Fraction))):
                    raise ValueError(
                        f"unsupported dict key {type(k).__name__}")
                items.append([_canon(k, _seen, _depth + 1),
                              _canon(v, _seen, _depth + 1)])
            items.sort(key=lambda kv: json.dumps(kv[0], sort_keys=True))
            return ["dict", items]
        finally:
            _seen.discard(id(obj))
    raise ValueError(f"non-JSON value {type(obj).__name__} refused")

def _hash(obj):
    return hashlib.sha256(json.dumps(
        _canon(obj), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode()).hexdigest()

def _exact_error(obj, _seen=None, _depth=0):
    """None if exact-args data, else reason ('non_finite' distinct
    so callers can keep that code)."""
    if _depth > 100:
        return "nested too deep"
    if obj is None or isinstance(obj, (bool, int, Fraction)):
        return None
    if isinstance(obj, float):
        return None if math.isfinite(obj) else "non_finite"
    if isinstance(obj, str):
        try:
            obj.encode("utf-8", "strict")
        except UnicodeEncodeError:
            return "string is not utf-8"
        return None
    if isinstance(obj, (list, tuple, dict)):
        if _seen is None:
            _seen = set()
        if id(obj) in _seen:
            return "circular value"
        _seen.add(id(obj))
        try:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if not (k is None or isinstance(k, (str, int, bool))):
                        return f"bad dict key {type(k).__name__}"
                    err = _exact_error(v, _seen, _depth + 1)
                    if err:
                        return err
                return None
            for v in obj:
                err = _exact_error(v, _seen, _depth + 1)
                if err:
                    return err
            return None
        finally:
            _seen.discard(id(obj))
    return f"non-JSON value {type(obj).__name__}"

def _has_non_finite(obj, _seen=None):
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, (dict, list, tuple)):
        if _seen is None:
            _seen = set()
        if id(obj) in _seen:
            return False
        _seen.add(id(obj))
        try:
            values = obj.values() if isinstance(obj, dict) else obj
            return any(_has_non_finite(v, _seen) for v in values)
        finally:
            _seen.discard(id(obj))
    return False

class Audit:
    """Hash-chained audit, thread-safe: seq/prev/hash/append are
    one locked step, so concurrent phases cannot fork the chain."""
    def __init__(self):
        self.entries, self._prev = [], "0" * 64
        self._lock = threading.Lock()
    def record(self, phase, tool, code, args_hash):
        with self._lock:
            e = {"seq": len(self.entries), "phase": str(phase),
                 "tool": tool if isinstance(tool, str) else repr(tool),
                 "code": code if isinstance(code, str) else "bad_policy",
                 "args_sha256": args_hash, "prev": self._prev}
            e["hash"] = _hash(e)
            self._prev = e["hash"]
            self.entries.append(e)
            return e
    def verify(self):
        with self._lock:
            entries = list(self.entries)
        prev = "0" * 64
        for i, e in enumerate(entries):
            if e.get("seq") != i or e.get("prev") != prev:
                return False
            body = {k: v for k, v in e.items() if k != "hash"}
            try:
                if _hash(body) != e.get("hash"):
                    return False
            except ValueError:
                return False
            prev = e["hash"]
        return True

def _validate_entry(name, entry, register=None, effect=None):
    if not isinstance(entry, dict):
        raise ValueError(f"policy entry for {name} must be an object")
    entry = dict(entry)
    approval = entry.get("approval")
    if approval is not None and approval not in APPROVAL_MODES:
        raise ValueError(f"unknown approval mode for {name}: "
                         f"{approval!r}")
    entry["approval"] = approval
    reg = register if register is not None else entry.get("register")
    eff = effect if effect is not None else entry.get("effect")
    if reg is not None and reg not in REGISTERS:
        raise ValueError(f"unknown register for {name}: {reg!r}")
    if eff is not None and eff not in EFFECTS:
        raise ValueError(f"unknown effect for {name}: {eff!r} "
                         "— refuse, never guess read")
    if reg in REGISTER_EFFECT:
        if eff is not None and eff != REGISTER_EFFECT[reg]:
            raise ValueError(
                f"{name} register {reg} means "
                f"{REGISTER_EFFECT[reg]}, not {eff} — downgrade "
                "refused")
        eff = REGISTER_EFFECT[reg]
    if eff is None:
        eff = "write"  # fail-closed default for bare mappings
    entry["effect"] = eff
    if reg is not None:
        entry["register"] = reg
    return entry

def _normalize_policy(policy):
    """Accept a compiled doc or {tool: entry}. Returns
    ({tool: entry}, owner, manifest_hash). Strict: duplicate or
    malformed tools, unknown effects/registers/approval modes,
    register/effect downgrades, and missing/extra policy entries
    raise ValueError at construction — a gate that cannot derive
    privilege exactly must not run at all."""
    if policy is None:
        return {}, None, _hash({})
    if not isinstance(policy, dict):
        raise ValueError("policy must be a compiled doc or "
                         "{tool: entry} mapping")
    owner = policy.get("owner")
    if owner is not None and (not isinstance(owner, str) or not owner):
        raise ValueError("policy owner must be a name or None")
    entries = {}
    if "tools" in policy:
        tools, pol = policy["tools"], policy.get("policy")
        if not isinstance(tools, list) or not isinstance(pol, dict):
            raise ValueError("compiled doc needs tools list and "
                             "policy object")
        names = []
        for t in tools:
            if not isinstance(t, dict) \
                    or not isinstance(t.get("name"), str) \
                    or not t["name"]:
                raise ValueError("malformed tool entry in policy doc")
            names.append(t["name"])
        if len(set(names)) != len(names):
            raise ValueError("duplicate tool names in policy doc "
                             "— a read must not shadow a write")
        if set(pol) != set(names):
            raise ValueError("policy keys must match tool names "
                             "exactly (missing entry drops "
                             "guards/caps/approval)")
        for t in tools:
            entries[t["name"]] = _validate_entry(
                t["name"], pol[t["name"]],
                register=t.get("register"), effect=t.get("effect"))
        return entries, owner, _hash(policy)
    for name, entry in policy.items():
        if name == "owner":
            continue
        if not isinstance(name, str) or not name:
            raise ValueError("policy tool names must be names")
        entries[name] = _validate_entry(name, entry or {})
    return entries, owner, _hash(entries)

class TwoPhaseGate:
    """check(tool,args,state)->code|None supplied by harness (guards/caps/
    bad_args/unknown ordering lives there, e.g. humc.simulate_call)."""
    def __init__(self, check, clock=None, audit=None, ttl_ns=300_000_000_000,
                 policy=None, authority=None, owner=None,
                 max_snapshot_age_ns=None):
        """policy: compiled doc or {tool:{effect,approval}} — the ONLY
        source of effect/approval requirements. authority: grant
        verifier (see module docstring); when set, grants are the
        only approval path. owner: policy owner identity override
        for harness-asserted approver matching (no-authority mode).
        max_snapshot_age_ns: defaults to ttl_ns."""
        if not callable(check):
            raise ValueError("check must be callable")
        if isinstance(ttl_ns, bool) or not isinstance(ttl_ns, int) or ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive integer ns")
        if max_snapshot_age_ns is None:
            max_snapshot_age_ns = ttl_ns
        if (isinstance(max_snapshot_age_ns, bool)
                or not isinstance(max_snapshot_age_ns, int)
                or max_snapshot_age_ns <= 0):
            raise ValueError("max_snapshot_age_ns must be positive int ns")
        if authority is not None and not (
                callable(getattr(authority, "verify_and_consume", None))
                or (callable(getattr(authority, "verify", None))
                    and callable(getattr(authority, "consume", None)))):
            raise ValueError("authority must provide verify+consume "
                             "or verify_and_consume")
        if owner is not None and (not isinstance(owner, str)
                                  or not owner):
            raise ValueError("owner must be a name or None")
        self.check, self.clock = check, clock or MonotonicClock.real()
        if not callable(getattr(self.clock, "now_ns", None)):
            raise ValueError("clock must provide now_ns()")
        self.audit, self.ttl_ns = audit or Audit(), ttl_ns
        self.max_snapshot_age_ns = max_snapshot_age_ns
        self.policy, policy_owner, self.manifest_hash = \
            _normalize_policy(policy)
        self.authority = authority
        self.owner = owner if owner is not None else policy_owner
        self._last_committed_version = None
        self._tokens, self._lock = {}, threading.Lock()
        self._commit_lock = threading.Lock()  # non-reentrant by design
        self._commit_owner = None
        self._last_now = None
        self._now_lock = threading.Lock()

    def _now(self):
        """Validated monotonic reading; None on malformed/rewind."""
        try:
            now = self.clock.now_ns()
        except Exception:
            return None
        if isinstance(now, bool) or not isinstance(now, int):
            return None
        with self._now_lock:
            if self._last_now is not None and now < self._last_now:
                return None
            self._last_now = now
        return now

    def _policy_for(self, tool):
        return self.policy.get(tool) if isinstance(tool, str) else None

    def _run_check(self, tool, args, state):
        """(code|None, error_code|None): check exceptions and
        malformed return codes refuse structured, never propagate
        into an unaudited crash."""
        try:
            code = self.check(tool, args, state)
        except Exception:
            return None, "execution_failed"
        if code is None:
            return None, None
        if not isinstance(code, str) or not _CODE.match(code):
            return None, "bad_policy"
        return code, None

    def prepare(self, tool, args, state, manifest_hash="",
                approval=None, approver=None, state_version=None,
                state_observed_ns=None):
        def refuse(code):
            self.audit.record("prepare", tool, code, ah)
            return None, code
        err = _exact_error(args)
        ah = _hash(args) if err is None else hashlib.sha256(
            f"non-exact-args:{type(args).__name__}".encode()
        ).hexdigest()
        if err is not None:
            return refuse("non_finite" if err == "non_finite"
                          else "bad_args")
        if not isinstance(manifest_hash, str):
            return refuse("approval_args_mismatch")
        if manifest_hash and manifest_hash != self.manifest_hash:
            # Manifest is authenticated at gate construction; a caller
            # naming a different manifest gets no token. The grant
            # is not consumed by this refusal.
            return refuse("approval_args_mismatch")
        entry = self._policy_for(tool)
        if entry is None:
            # No policy, no prepare: effect/approval cannot be derived,
            # and guessing "read" would let a write through unapproved.
            return refuse("unknown_tool")
        if _has_non_finite(state):
            return refuse("non_finite")
        now = self._now()
        if now is None:
            return refuse("clock_rewind")
        if state_observed_ns is not None:
            if (isinstance(state_observed_ns, bool)
                    or not isinstance(state_observed_ns, int)
                    or state_observed_ns > now
                    or now - state_observed_ns > self.max_snapshot_age_ns):
                return refuse("stale_snapshot")
        if state_version is not None and (
                isinstance(state_version, bool)
                or not isinstance(state_version, int) or state_version < 0):
            return refuse("stale_snapshot")
        try:
            deadline = Deadline(self.clock, self.ttl_ns)
        except (ValueError, TypeError, AttributeError):
            return refuse("clock_rewind")
        approval_required = entry["effect"] == "write" \
            or entry.get("approval") is not None
        consume_grant = None
        if approval_required:
            mode = entry.get("approval")
            if not mode or mode not in APPROVAL_MODES:
                return refuse("approval_required")
            if self.authority is not None:
                # Authority configured: grant or nothing. The
                # approver-string fallback does not exist here,
                # even if approver names the owner.
                if approval is None:
                    return refuse("approval_required")
                verify = getattr(self.authority, "verify", None)
                consume = getattr(self.authority, "consume", None)
                if callable(verify) and callable(consume):
                    # Peek now, consume only after checks pass:
                    # a guard failure must not spend the grant.
                    try:
                        ok, _ = verify(
                            approval, tool, ah, mode,
                            manifest_hash=self.manifest_hash)
                    except Exception:
                        ok = False
                    if not ok:
                        return refuse("approval_required")
                    consume_grant = lambda: consume(
                        approval, tool, ah, mode,
                        manifest_hash=self.manifest_hash)
                else:
                    # verify_and_consume-only authority: defer the
                    # whole verification until after the check, so
                    # a guard failure still does not consume.
                    consume_grant = lambda: \
                        self.authority.verify_and_consume(
                            approval, tool, ah, mode,
                            manifest_hash=self.manifest_hash)
            elif self.owner is not None:
                # Harness-asserted identity (no authority): approver
                # must be the policy owner, type-strict, from the
                # authenticated transport.
                if not (isinstance(approver, str)
                        and approver == self.owner):
                    return refuse("approval_required")
            else:
                return refuse("approval_required")
        code, error = self._run_check(tool, args, state)
        if error is not None:
            return refuse(error)
        if code:
            return refuse(code)  # grant not consumed
        if consume_grant is not None:
            try:
                ok, _ = consume_grant()
            except Exception:
                ok = False
            if not ok:
                return refuse("approval_required")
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
                "deadline": deadline}
        self.audit.record("prepare", tool, "ok", ah)
        return token, "ok"

    def commit(self, token, tool, args, fresh_state, execute,
               manifest_hash="", state_version=None,
               current_policy_hash=None):
        err = _exact_error(args)
        ah = _hash(args) if err is None else hashlib.sha256(
            f"non-exact-args:{type(args).__name__}".encode()
        ).hexdigest()
        if threading.get_ident() == self._commit_owner:
            # execute/check/fresh_state reentering commit: refuse
            # instead of deadlocking on the non-reentrant lock or
            # double-committing the same snapshot. The outer
            # commit (and its token) is unaffected.
            self.audit.record("commit", tool, "reentrant_commit", ah)
            return False, "reentrant_commit"
        if err is not None:
            code = "non_finite" if err == "non_finite" else "bad_args"
            self.audit.record("commit", tool, code, ah)
            return False, code
        with self._commit_lock:
            self._commit_owner = threading.get_ident()
            try:
                return self._commit_locked(
                    token, tool, args, ah, fresh_state, execute,
                    manifest_hash, state_version, current_policy_hash)
            finally:
                self._commit_owner = None

    def _commit_locked(self, token, tool, args, ah, fresh_state,
                       execute, manifest_hash, state_version,
                       current_policy_hash):
        def refuse(code, consume=False):
            if consume and rec is not None:
                with self._lock:
                    rec["used"] = True
            self.audit.record("commit", tool, code, ah)
            return False, code
        with self._lock:
            rec = self._tokens.get(token) \
                if isinstance(token, str) else None
        if rec is None or rec["used"]:
            return refuse("approval_replayed")
        if rec["deadline"].expired():
            return refuse("approval_expired", consume=True)
        if not isinstance(manifest_hash, str) \
                or rec["tool"] != tool or rec["args_hash"] != ah \
                or (manifest_hash
                    and rec["manifest_hash"] != manifest_hash):
            return refuse("approval_args_mismatch", consume=True)
        entry = self._policy_for(tool)
        if entry is None or _hash(entry) != rec["policy_hash"] or (
                current_policy_hash is not None
                and current_policy_hash != rec["policy_hash"]):
            # Policy changed under the token: the approval was for a
            # different policy than the one now in force.
            return refuse("approval_args_mismatch", consume=True)
        if rec["state_version"] is not None:
            if state_version is None or isinstance(state_version, bool) \
                    or not isinstance(state_version, int) \
                    or state_version < rec["state_version"]:
                return refuse("stale_snapshot")
        if state_version is not None and (
                isinstance(state_version, bool)
                or not isinstance(state_version, int)
                or state_version < 0):
            return refuse("stale_snapshot")
        # Two operations prepared against the same snapshot must
        # not both commit against it: once a version has been
        # committed (reserved before execute), that snapshot (or
        # older) is stale for every later commit.
        if state_version is not None \
                and self._last_committed_version is not None \
                and state_version <= self._last_committed_version:
            return refuse("stale_snapshot")
        if not callable(execute):
            return refuse("execution_failed")
        try:
            state = fresh_state() if callable(fresh_state) \
                else fresh_state
        except Exception:
            return refuse("execution_failed")
        # Expiry + snapshot age enforced at the execution moment,
        # after fresh state resolution, monotonic only.
        if rec["deadline"].expired():
            return refuse("approval_expired", consume=True)
        now = self._now()
        if now is None:
            return refuse("clock_rewind")
        if now - rec["state_observed_ns"] > self.max_snapshot_age_ns:
            return refuse("stale_snapshot")
        if _has_non_finite(state):
            return refuse("non_finite")
        code, error = self._run_check(tool, args, state)
        if error is not None:
            return refuse(error)
        if code:
            out = "guard_failed_commit" if code == "guard_failed" \
                else code
            return refuse(out)  # token not consumed: retryable
        # Reserve BEFORE execute: token spent and snapshot version
        # claimed, so reentrancy, exceptions, and racing commits
        # cannot double-spend this snapshot.
        with self._lock:
            if rec["used"]:
                return refuse("approval_replayed")
            rec["used"] = True
        if state_version is not None:
            self._last_committed_version = state_version
        try:
            result = execute()
        except Exception:
            self.audit.record("commit", tool, "execution_failed", ah)
            return False, "execution_failed"
        self.audit.record("commit", tool, "ok", ah)
        return True, result

def _session_key(session):
    """Type-strict session identity, or None if unusable. 1, True,
    1.0 and "1" are distinct; unhashable/NaN identities refuse."""
    if session is None:
        return None
    if isinstance(session, float) and not math.isfinite(session):
        return None
    try:
        hash(session)
    except TypeError:
        return None
    if session != session:  # NaN-like
        return None
    return (type(session), session)

class LockManager:
    """First-opener exclusivity with monotonic stale TTL."""
    def __init__(self, clock=None, ttl_ns=60_000_000_000):
        if isinstance(ttl_ns, bool) or not isinstance(ttl_ns, int) or ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive integer ns")
        self.clock, self.ttl_ns = clock or MonotonicClock.real(), ttl_ns
        self._lock = threading.Lock()
        self.owner = None
        self._owner_key = None
        self.subordinates = set()
        self._sub_keys = {}  # session key -> session
        self._deadline = None
        self.generation = 0

    def _expire_stale(self):
        if self._owner_key is not None and self._deadline \
                and self._deadline.expired():
            self.owner, self._owner_key = None, None
            self.subordinates, self._sub_keys = set(), {}
            self._deadline = None
            self.generation += 1
            return True
        return False

    def open(self, session):
        key = _session_key(session)
        if key is None:
            return ("refused", "not_owner")
        with self._lock:
            stale = self._expire_stale()
            if self._owner_key is None:
                self.owner, self._owner_key = session, key
                self._deadline = Deadline(self.clock, self.ttl_ns)
                return ("owner", "stale_lock" if stale else "ok")
            if key == self._owner_key:
                return ("owner", "ok")
            self.subordinates.add(session)
            self._sub_keys[key] = session
            return ("subordinate", "lock_held")

    def heartbeat(self, session):
        key = _session_key(session)
        with self._lock:
            self._expire_stale()
            if key is None or self._owner_key is None \
                    or key != self._owner_key:
                return "not_owner"
            self._deadline = Deadline(self.clock, self.ttl_ns)
            return "ok"

    def kick(self, session, target):
        key, target_key = _session_key(session), _session_key(target)
        with self._lock:
            self._expire_stale()
            if key is None or self._owner_key is None \
                    or key != self._owner_key:
                return "not_owner"
            if target_key is not None \
                    and target_key in self._sub_keys:
                self.subordinates.discard(
                    self._sub_keys.pop(target_key))
            return "ok"

    def close(self, session):
        """Owner close cascades; subordinate close removes only
        itself. Closing after the TTL expired cascades nothing —
        the lock (and its subordinates) already lapsed."""
        key = _session_key(session)
        if key is None:
            return set()
        with self._lock:
            self._expire_stale()
            if self._owner_key is not None and key == self._owner_key:
                closed = {self.owner} | self.subordinates
                self.owner, self._owner_key = None, None
                self.subordinates, self._sub_keys = set(), {}
                self._deadline = None
                self.generation += 1
                return closed
            if key in self._sub_keys:
                self.subordinates.discard(self._sub_keys.pop(key))
            return {session}
