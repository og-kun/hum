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
fetch or a slow guard check cannot outlive the token. Every phase
audits exactly once, HMAC hash-chained, under a lock; exported logs
verify against an anchored head/length (Audit.export/verify).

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
tools/fields, unknown effects/registers/envelope versions,
register/effect downgrades and conflicts refuse at construction;
policy/owner/authority are frozen thereafter, so later mutation
of the source doc or gate surface cannot downgrade a write). There is no caller `effect=` parameter to downgrade a
write to a read, and no caller boolean. A write — or any tool with an
approval binding — needs approval: if an authority is configured, an
approval GRANT verified by it (duck-typed verify+consume, or
verify_and_consume, e.g. humc.OwnerAuthority) is the ONLY path; the
approver-string fallback is unavailable when an authority exists.
Without an authority, an approver exactly matching the policy owner
(harness-asserted identity) is accepted. Optional
transport_verify binds either path to an authenticated transport
identity (with an authority, the grant's approver must present it).
DurableRateCounter persists calls-cap windows across restarts in an
HMAC-bound store, fail-closed on corruption or wall-clock rewind. Unknown tool, missing policy
entry, or a write with no approval binding refuse fail-closed.

Stale snapshots: a state-dependent write (write effect whose guards
reference state.*) MUST carry an authoritative state_version at
prepare AND commit — unversioned entry refuses stale_snapshot, so
two approved deductions against one balance cannot both execute.
Prepare records the state snapshot version and the
monotonic time it was observed. A prepared token's deadline never
exceeds the original approval grant's expiry: token TTL is capped
at grant expiry, and an authority whose grant expiry cannot be
authenticated refuses approval_required. A snapshot already older than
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
import hashlib, hmac, json, math, os, re, secrets, tempfile
import threading, time
from fractions import Fraction
from hum_error_registry import MonotonicClock, Deadline
try:
    import fcntl
except ImportError:  # non-POSIX: thread lock only (documented)
    fcntl = None

EFFECTS = ("read", "write", "channel")
REGISTERS = (".san", ".kun", ".chan", ".hum")
REGISTER_EFFECT = {".kun": "read", ".chan": "channel"}  # .san: any effect, approval-gated
APPROVAL_MODES = ("exact-args single-use", "exact-args", "each-time")
_CODE = re.compile(r"^[a-z][a-z0-9_]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# Resource bounds: exact data is hashed by traversal, so a shared-DAG
# value ([x, x] nested) would otherwise expand exponentially, and a
# huge int crashes int->str conversion. Both refuse structured.
_MAX_NODES = 100_000
_MAX_INT_BITS = 4096
_MAX_STR = 1_000_000

def _spend(budget, obj=None):
    budget[0] -= 1
    if isinstance(obj, str):
        budget[0] -= len(obj) // 4096
    if budget[0] < 0:
        raise ValueError("value too large (node budget)")

def _canon(obj, _seen=None, _depth=0, _budget=None):
    """Type-tagged exact canonical form. Mirrors humc._tagged_canon
    exactly — the manifest hash must agree across both modules.
    Circular/set/bytes/custom raise ValueError."""
    if _budget is None:
        _budget = [_MAX_NODES]
    _spend(_budget, obj)
    if _depth > 100:
        raise ValueError("value nested too deep")
    if obj is None:
        return ["null"]
    if isinstance(obj, bool):
        return ["bool", obj]
    if isinstance(obj, int):
        if obj.bit_length() > _MAX_INT_BITS:
            raise ValueError("integer too large")
        return ["int", str(obj)]
    if isinstance(obj, Fraction):
        if (obj.numerator.bit_length() > _MAX_INT_BITS
                or obj.denominator.bit_length() > _MAX_INT_BITS):
            raise ValueError("fraction too large")
        return ["fraction", str(obj.numerator), str(obj.denominator)]
    if isinstance(obj, float):
        if not math.isfinite(obj):
            return ["non_finite", "nan" if math.isnan(obj)
                    else ("inf" if obj > 0 else "-inf")]
        return ["float", obj.hex()]
    if isinstance(obj, str):
        if len(obj) > _MAX_STR:
            raise ValueError("string too large")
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
                return ["list", [_canon(v, _seen, _depth + 1, _budget)
                                  for v in obj]]
            if isinstance(obj, tuple):
                return ["tuple", [_canon(v, _seen, _depth + 1, _budget)
                                   for v in obj]]
            items = []
            for k, v in obj.items():
                if not (k is None or isinstance(
                        k, (str, int, bool, float, Fraction))):
                    raise ValueError(
                        f"unsupported dict key {type(k).__name__}")
                items.append([_canon(k, _seen, _depth + 1, _budget),
                              _canon(v, _seen, _depth + 1, _budget)])
            items.sort(key=lambda kv: json.dumps(kv[0], sort_keys=True))
            return ["dict", items]
        finally:
            _seen.discard(id(obj))
    raise ValueError(f"non-JSON value {type(obj).__name__} refused")

def _hash(obj):
    return hashlib.sha256(json.dumps(
        _canon(obj), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode()).hexdigest()

def _exact_error(obj, _seen=None, _depth=0, _budget=None):
    """None if exact-args data, else reason ('non_finite' distinct
    so callers can keep that code). Node/int/string budgets refuse
    shared-DAG expansion and huge-int conversion crashes."""
    if _budget is None:
        _budget = [_MAX_NODES]
    _budget[0] -= 1 + (len(obj) // 4096 if isinstance(obj, str) else 0)
    if _budget[0] < 0:
        return "value too large"
    if _depth > 100:
        return "nested too deep"
    if obj is None or isinstance(obj, bool):
        return None
    if isinstance(obj, int):
        return None if obj.bit_length() <= _MAX_INT_BITS \
            else "integer too large"
    if isinstance(obj, Fraction):
        return None if (obj.numerator.bit_length() <= _MAX_INT_BITS
                        and obj.denominator.bit_length()
                        <= _MAX_INT_BITS) else "fraction too large"
    if isinstance(obj, float):
        return None if math.isfinite(obj) else "non_finite"
    if isinstance(obj, str):
        if len(obj) > _MAX_STR:
            return "string too large"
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
                    if isinstance(k, int) and not isinstance(k, bool) \
                            and k.bit_length() > _MAX_INT_BITS:
                        return "integer key too large"
                    if isinstance(k, str) and len(k) > _MAX_STR:
                        return "string key too large"
                    err = _exact_error(v, _seen, _depth + 1, _budget)
                    if err:
                        return err
                return None
            for v in obj:
                err = _exact_error(v, _seen, _depth + 1, _budget)
                if err:
                    return err
            return None
        finally:
            _seen.discard(id(obj))
    return f"non-JSON value {type(obj).__name__}"

def _copy_exact(obj, _depth=0, _budget=None):
    """Deep copy of exact/policy data (dict/list/tuple/scalars),
    preserving tuple-vs-list and dict key types. Raises ValueError
    on custom/set/bytes/circular content. Used so check() and
    source-doc mutation cannot rewrite approved args or policy."""
    if _budget is None:
        _budget = [_MAX_NODES]
    _spend(_budget, obj)
    if _depth > 100:
        raise ValueError("value nested too deep")
    if obj is None or isinstance(obj, (bool, int, float, str, Fraction)):
        return obj
    if isinstance(obj, list):
        return [_copy_exact(v, _depth + 1, _budget) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_copy_exact(v, _depth + 1, _budget) for v in obj)
    if isinstance(obj, dict):
        return {k: _copy_exact(v, _depth + 1, _budget) for k, v in obj.items()}
    raise ValueError(f"non-exact value {type(obj).__name__} refused")

def _has_non_finite(obj):
    """Iterative scan (keys and values, sets included): a deeply
    nested or huge state refuses instead of RecursionError, and a
    NaN dict key is non-finite state, not a free pass."""
    stack, seen, budget = [obj], set(), _MAX_NODES
    while stack:
        cur = stack.pop()
        budget -= 1
        if budget < 0:
            return True
        if isinstance(cur, float):
            if not math.isfinite(cur):
                return True
        elif isinstance(cur, (dict, list, tuple, set, frozenset)):
            if id(cur) in seen:
                continue
            seen.add(id(cur))
            if isinstance(cur, dict):
                stack.extend(cur.keys())
                stack.extend(cur.values())
            else:
                stack.extend(cur)
    return False

def _audit_text(value, fallback):
    """Audit field as safe text: non-strings become their type name
    (never repr() — a hostile __repr__ must not crash or leak into
    the log), surrogates are escaped, overlong names are hashed so
    truncation cannot alias two tools."""
    if not isinstance(value, str):
        return fallback
    text = value.encode("utf-8", "backslashreplace").decode("utf-8")
    if len(text) > 1024:
        return "sha256:" + hashlib.sha256(text.encode()).hexdigest()
    return text

class Audit:
    """Hash-chained audit, thread-safe and HMAC-bound: seq/prev/
    hash/append are one locked step, so concurrent phases cannot
    fork the chain, and an exported log cannot be rewritten or
    truncated undetectably — verify() checks the live head/length,
    and verify(exported, expected_head, expected_len) anchors an
    export. The HMAC key is per-instance random unless the harness
    supplies one (then a second Audit(key=...) can verify exports).
    In-process code holding the object can still append via
    record(); the key protects the log at rest / in transit, which
    is where audit forgery happens."""
    def __init__(self, key=None, log_id=None):
        if key is None:
            key = secrets.token_bytes(32)
        elif isinstance(key, str):
            key = key.encode("utf-8", "strict")
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValueError("audit key must be >=16 bytes")
        self._key = bytes(key)
        self._log_id = log_id or secrets.token_hex(8)
        self._entries, self._prev = [], "0" * 64
        self._lock = threading.Lock()

    @property
    def entries(self):
        with self._lock:
            return [dict(e) for e in self._entries]

    @property
    def head(self):
        with self._lock:
            return self._prev

    def __len__(self):
        with self._lock:
            return len(self._entries)

    def export(self):
        """(entries copy, head, length) — anchor head+length
        outside the log; verify() against them detects truncation
        and rewriting of the exported copy."""
        with self._lock:
            return ([dict(e) for e in self._entries],
                    self._prev, len(self._entries))

    def _mac(self, body):
        return hmac.new(self._key,
                        b".hum/audit/v1\x00" + self._log_id.encode() + b"\x00" + json.dumps(
                            _canon(body), sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=False).encode(),
                        hashlib.sha256).hexdigest()

    def record(self, phase, tool, code, args_hash):
        with self._lock:
            e = {"seq": len(self._entries),
                 "phase": _audit_text(phase, "unknown"),
                 "tool": _audit_text(tool, type(tool).__name__),
                 "code": code if isinstance(code, str)
                         and _CODE.match(code) else "bad_policy",
                 "args_sha256": _audit_text(args_hash, "unknown"),
                 "prev": self._prev}
            e["hash"] = self._mac(e)
            self._prev = e["hash"]
            self._entries.append(e)
            return dict(e)

    def verify(self, entries=None, expected_head=None,
               expected_len=None):
        """True only for an exact, HMAC-valid chain. Malformed
        input of any shape is False, never an exception. With no
        arguments the live log is checked against its own head and
        length, so truncation is detected; for an exported log
        pass expected_head/expected_len from export()."""
        _external = entries is not None
        if entries is None:
            entries, live_head, live_len = self.export()
            if expected_head is None:
                expected_head = live_head
            if expected_len is None:
                expected_len = live_len
        if _external and (expected_head is None
                          or expected_len is None):
            return False  # unanchored export: truncation verifies
        if not isinstance(entries, list):
            return False
        if expected_len is not None and (
                isinstance(expected_len, bool)
                or not isinstance(expected_len, int)
                or expected_len != len(entries)):
            return False
        if expected_head is not None and not (
                isinstance(expected_head, str)
                and _HEX64.match(expected_head)):
            return False
        prev = "0" * 64
        for i, e in enumerate(entries):
            if not isinstance(e, dict) or set(e) != {
                    "seq", "phase", "tool", "code", "args_sha256",
                    "prev", "hash"}:
                return False
            if isinstance(e["seq"], bool) or e["seq"] != i \
                    or e["prev"] != prev:
                return False
            if not all(isinstance(e[k], str) for k in
                       ("phase", "tool", "code", "args_sha256")) \
                    or not _CODE.match(e["code"]) \
                    or not isinstance(e["hash"], str) \
                    or not _HEX64.match(e["hash"]):
                return False
            body = {k: v for k, v in e.items() if k != "hash"}
            try:
                if not hmac.compare_digest(self._mac(body),
                                           e["hash"]):
                    return False
            except (ValueError, TypeError):
                return False
            prev = e["hash"]
        return expected_head is None or prev == expected_head

_ENTRY_KEYS = {"approval", "caps", "guards", "logos_params",
               "errors", "register", "effect", "effect_override",
               "stateless"}
_TOOL_KEYS = {"name", "language", "register", "effect", "params",
              "returns", "doc", "rhythm", "layers"}
_DOC_KEYS = {"hum", "agent", "owner", "default_approval",
             "tools", "policy"}

def _validate_entry(name, entry, register=None, effect=None):
    if not isinstance(entry, dict):
        raise ValueError(f"policy entry for {name} must be an object")
    unknown = set(entry) - _ENTRY_KEYS
    if unknown:
        # A typo'd field ("approvall") must not silently drop an
        # approval binding: refuse to guess unrecognized semantics.
        raise ValueError(f"policy entry for {name} has unknown "
                         f"field(s) {sorted(map(str, unknown))}")
    for field in ("guards", "caps", "logos_params"):
        if field in entry and not isinstance(entry[field], list):
            raise ValueError(f"policy {field} for {name} must be "
                             "a list")
    if entry.get("errors") is not None and not isinstance(
            entry["errors"], dict):
        raise ValueError(f"policy errors for {name} must be an "
                         "object or null")
    # Conflicting declarations refuse: the weaker of tool-entry vs
    # policy-entry register/effect must never win by precedence.
    if register is not None and entry.get("register") is not None \
            and entry["register"] != register:
        raise ValueError(f"{name} register declared as both "
                         f"{register} and {entry['register']}")
    if effect is not None and entry.get("effect") is not None \
            and entry["effect"] != effect:
        raise ValueError(f"{name} effect declared as both "
                         f"{effect} and {entry['effect']}")
    entry = _copy_exact(entry)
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
    malformed tools, unknown fields/effects/registers/approval
    modes, unknown envelope versions, register/effect downgrades
    or conflicts, and missing/extra policy entries raise
    ValueError at construction — a gate that cannot derive
    privilege exactly must not run at all. Entries are deep-copied:
    later mutation of the source doc cannot rewrite the policy
    this gate enforces (the manifest hash was taken over it)."""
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
        unknown = set(policy) - _DOC_KEYS
        if unknown:
            raise ValueError("policy doc has unknown field(s) "
                             f"{sorted(map(str, unknown))}")
        if policy.get("hum") not in (None, "0.1", "0.2"):
            raise ValueError(f"unknown hum version "
                             f"{policy.get('hum')!r} — refuse to "
                             "apply known semantics to an unknown "
                             "envelope")
        default_approval = policy.get("default_approval")
        if default_approval is not None and \
                default_approval not in APPROVAL_MODES:
            raise ValueError(f"bad default_approval "
                             f"{default_approval!r}")
        agent = policy.get("agent")
        if agent is not None:
            if not isinstance(agent, dict) or \
                    set(agent) - {"name", "base"}:
                raise ValueError("policy agent must be an object "
                                 "with name/base only")
            if agent.get("name") is not None and not isinstance(
                    agent["name"], str):
                raise ValueError("policy agent name must be a string")
            base = agent.get("base", 9)
            if not (base == "logos" or (isinstance(base, int)
                    and not isinstance(base, bool)
                    and 2 <= base <= 36)):
                raise ValueError(f"bad agent base {base!r}")
        tools, pol = policy["tools"], policy.get("policy")
        if not isinstance(tools, list) or not tools \
                or not isinstance(pol, dict):
            raise ValueError("compiled doc needs tools list and "
                             "policy object")
        names = []
        for t in tools:
            if not isinstance(t, dict) \
                    or not isinstance(t.get("name"), str) \
                    or not t["name"]:
                raise ValueError("malformed tool entry in policy doc")
            if set(t) - _TOOL_KEYS:
                raise ValueError(f"tool {t['name']} has unknown "
                                 "field(s)")
            if t.get("register") not in REGISTERS \
                    or t.get("effect") not in EFFECTS:
                raise ValueError(f"tool {t['name']} must declare a "
                                 "known register and effect")
            names.append(t["name"])
        if len(set(names)) != len(names):
            raise ValueError("duplicate tool names in policy doc "
                             "— a read must not shadow a write")
        if set(pol) != set(names):
            raise ValueError("policy keys must match tool names "
                             "exactly (missing entry drops "
                             "guards/caps/approval)")
        _rank = {None: 0, "exact-args": 2, "each-time": 3,
                 "exact-args single-use": 3}
        for t in tools:
            entries[t["name"]] = _validate_entry(
                t["name"], pol[t["name"]],
                register=t.get("register"), effect=t.get("effect"))
            # Owner default_approval floor applies to hand-built
            # docs too, not only compiler output.
            _e = entries[t["name"]]
            if default_approval is not None and (
                    _e["effect"] == "write"
                    or _e.get("register") == ".san"):
                if _e.get("approval") is None:
                    _e["approval"] = default_approval
                elif _rank[_e["approval"]] < _rank[default_approval]:
                    raise ValueError(
                        f"{t['name']} approval weaker than owner "
                        "default_approval floor — downgrade refused")
        return entries, owner, _hash(policy)
    for name, entry in policy.items():
        if name == "owner":
            continue
        if not isinstance(name, str) or not name:
            raise ValueError("policy tool names must be names")
        entries[name] = _validate_entry(name, entry)
    return entries, owner, _hash(entries)


class LocalAssertedTransport:
    """Explicit local/test transport attestation (round 7): the
    approver string is harness-asserted, NOT authenticated. Naming
    it is the point — omission no longer selects it silently."""
    def __call__(self, approver, tool, args_hash):
        return isinstance(approver, str) and bool(approver)

class Snapshot:
    """Store-issued, content-bound snapshot capability. Frozen;
    MAC binds (store_id, version, state_hash, observed_ns)."""
    __slots__ = ("store_id", "version", "state_hash", "observed_ns",
                 "state", "_mac")
    def __init__(self, store_id, version, state_hash, observed_ns,
                 state, mac):
        object.__setattr__(self, "store_id", store_id)
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "state_hash", state_hash)
        object.__setattr__(self, "observed_ns", observed_ns)
        object.__setattr__(self, "state", state)
        object.__setattr__(self, "_mac", mac)
    def __setattr__(self, k, v):
        raise AttributeError("Snapshot is frozen")

class SnapshotStore:
    """Authoritative store issuing CAS snapshots (round 7).
    issue(state) binds version+content+observed under HMAC;
    cas(snapshot) atomically consumes that version once, across
    tools sharing this store (domain = store_id). Caller-minted
    ints / lied-about state cannot verify. In-process reference:
    cross-process stores must persist consumed state durably."""
    def __init__(self, key=None, store_id=None, clock=None):
        if key is None:
            key = secrets.token_bytes(32)
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValueError("snapshot store key must be >=16 bytes")
        self._key = bytes(key)
        self.store_id = store_id or secrets.token_hex(8)
        self._clock = clock
        self._version = 0
        self._consumed = set()
        self._lock = threading.Lock()
    def _mac(self, version, state_hash, observed_ns):
        msg = _hash([self.store_id, version, state_hash,
                     observed_ns]).encode()
        return hmac.new(self._key, b".hum/snapshot/v1\x00" + msg,
                        hashlib.sha256).hexdigest()
    def issue(self, state, observed_ns=None):
        if _has_non_finite(state) or _exact_error(state) is not None:
            raise ValueError("snapshot state must be exact/finite")
        if observed_ns is None:
            observed_ns = self._clock.now_ns() if self._clock else 0
        if type(observed_ns) is not int or observed_ns < 0:
            raise ValueError("observed_ns must be int >= 0")
        with self._lock:
            self._version += 1
            version = self._version
        state_copy = _copy_exact(state)
        sh = _hash(state_copy)
        return Snapshot(self.store_id, version, sh, observed_ns,
                        state_copy, self._mac(version, sh, observed_ns))
    def verify(self, snap, state=None):
        if type(snap) is not Snapshot:
            return False
        if snap.store_id != self.store_id or type(snap.version) is not int:
            return False
        if not hmac.compare_digest(
                self._mac(snap.version, snap.state_hash,
                          snap.observed_ns), snap._mac):
            return False
        if state is not None:
            try:
                return _hash(state) == snap.state_hash
            except (ValueError, TypeError):
                return False
        return True
    def cas(self, snap):
        if not self.verify(snap):
            return False
        with self._lock:
            if snap.version in self._consumed:
                return False
            self._consumed.add(snap.version)
            return True


class TwoPhaseGate:
    """check(tool,args,state)->code|None supplied by harness (guards/caps/
    bad_args/unknown ordering lives there, e.g. humc.simulate_call).

    Policy, owner, manifest hash, authority, check, clock and audit
    are frozen at construction (read-only properties; policy returns
    a copy): mutating the source doc, gate.policy, or the entry a
    check() callback can reach cannot downgrade a write to a read
    under an already-taken manifest hash. To change policy, build a
    new gate. check() receives deep copies of args/state, so guard
    evaluation cannot rewrite the approved args execute() reads.
    Expiry and snapshot age are re-validated after check() at
    commit, at the execution moment: a slow guard check cannot
    outlive the token any more than a slow state fetch can."""
    def __init__(self, check, clock=None, audit=None, ttl_ns=300_000_000_000,
                 policy=None, authority=None, owner=None,
                 max_snapshot_age_ns=None, transport_verify=None,
                 snapshot_store=None,
                 allow_asserted_state_version=False,
                 rate_state=None):
        """policy: compiled doc or {tool:{effect,approval}} — the ONLY
        source of effect/approval requirements. authority: grant
        verifier (see module docstring); when set, grants are the
        only approval path, and an authority exposing owner_id must
        agree with the policy owner. owner: harness-asserted owner
        identity for no-authority mode; it must agree with the
        policy owner when both are present (no silent override).
        transport_verify(approver, tool, args_hash)->bool: optional
        authenticated-transport binding. When set, approval requires
        an approver identity the transport authenticates — in
        no-authority mode as the approver, with an authority as the
        grant's approver presenting it (a stolen bearer grant alone
        is not enough). max_snapshot_age_ns: defaults to ttl_ns."""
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
        if transport_verify is not None and not callable(transport_verify):
            raise ValueError("transport_verify must be callable")
        if audit is not None and not all(callable(
                getattr(audit, m, None))
                for m in ("record", "export", "verify")):
            raise ValueError("audit must provide record/export/verify")
        self._check = check
        self._clock = clock or MonotonicClock.real()
        if not callable(getattr(self._clock, "now_ns", None)):
            raise ValueError("clock must provide now_ns()")
        self._audit, self._ttl_ns = audit or Audit(), ttl_ns
        self._max_snapshot_age_ns = max_snapshot_age_ns
        self._policy, policy_owner, self._manifest_hash = \
            _normalize_policy(policy)
        self._entry_hashes = {name: _hash(entry)
                              for name, entry in self._policy.items()}
        if owner is not None and policy_owner is not None \
                and owner != policy_owner:
            raise ValueError("owner conflicts with policy owner — "
                             "refuse to silently rebind approval")
        try:
            authority_owner = getattr(authority, "owner_id", None) \
                if authority is not None else None
        except Exception:
            raise ValueError("authority owner_id unreadable")
        if authority_owner is not None:
            if not isinstance(authority_owner, str) \
                    or not authority_owner:
                raise ValueError("authority owner_id must be a name")
            if policy_owner is not None \
                    and authority_owner != policy_owner:
                raise ValueError("authority owner does not match "
                                 "policy owner")
            if owner is not None and authority_owner != owner:
                raise ValueError("authority owner does not match "
                                 "owner")
        self._authority = authority
        self._transport_verify = transport_verify
        self._owner = owner if owner is not None else (
            policy_owner if policy_owner is not None
            else authority_owner)
        _approval_required = any(
            e.get("effect") == "write" or e.get("register") == ".san"
            or e.get("approval") is not None
            for e in self._policy.values())
        if _approval_required and transport_verify is None:
            raise ValueError(
                "approval-required policy needs transport_verify "
                "or explicit LocalAssertedTransport() — omission "
                "no longer selects asserted identity")
        _calls = [c for e in self._policy.values()
                  for c in (e.get("caps") or [])
                  if isinstance(c, dict) and c.get("kind") == "calls"]
        if _calls and rate_state is None:
            raise ValueError(
                "policy declares calls caps but no rate_state: "
                "gate enforces rate itself (round 7)")
        if rate_state is not None and not all(callable(
                getattr(rate_state, m, None))
                for m in ("reserve", "refund")):
            raise ValueError("rate_state must provide reserve/refund")
        self._rate_state = rate_state
        self._snapshot_store = snapshot_store or SnapshotStore(
            clock=self._clock)
        self._allow_asserted = allow_asserted_state_version is True
        self._last_committed_version = None
        self._tokens, self._lock = {}, threading.Lock()
        self._commit_lock = threading.Lock()  # non-reentrant by design
        self._commit_owner = None
        self._last_now = None
        self._now_lock = threading.Lock()

    # Frozen construction surface (see class docstring).
    @property
    def check(self):
        return self._check

    @property
    def clock(self):
        return self._clock

    @property
    def audit(self):
        return self._audit

    @property
    def ttl_ns(self):
        return self._ttl_ns

    @property
    def max_snapshot_age_ns(self):
        return self._max_snapshot_age_ns

    @property
    def policy(self):
        return _copy_exact(self._policy)

    @property
    def manifest_hash(self):
        return self._manifest_hash

    @property
    def authority(self):
        return self._authority

    @property
    def owner(self):
        return self._owner

    @property
    def snapshot_store(self):
        return self._snapshot_store

    def _now(self):
        """Validated monotonic reading; None on malformed/rewind."""
        try:
            now = self._clock.now_ns()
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
        """Frozen entry copy, or None for unknown tool / an entry
        whose hash no longer matches construction (tampered)."""
        if not isinstance(tool, str):
            return None
        entry = self._policy.get(tool)
        if entry is None:
            return None
        try:
            if _hash(entry) != self._entry_hashes.get(tool):
                return None
        except ValueError:
            return None
        return _copy_exact(entry)

    @staticmethod
    def _state_dependent_write(entry):
        if entry.get("stateless") is True:
            return False
        return (entry.get("effect") != "read"
                or entry.get("register") == ".san"
                or entry.get("approval") is not None)

    def _snapshot_ok(self, snap_or_version, state):
        if type(snap_or_version) is Snapshot:
            if not self._snapshot_store.verify(snap_or_version, state):
                return False, None, None
            return True, snap_or_version.version, snap_or_version.observed_ns
        if self._allow_asserted and snap_or_version is None:
            # Explicit legacy mode only: caller asserts state with
            # no version at all. Never the default.
            return True, 0, None
        if self._allow_asserted and type(snap_or_version) is int \
                and snap_or_version >= 0:
            return True, snap_or_version, None
        return False, None, None

    def _run_check(self, tool, args, state):
        """(code|None, error_code|None): check exceptions and
        malformed/reserved return codes refuse structured, never
        propagate into an unaudited crash. Args/state are deep
        copies where exact, so check cannot mutate approved data."""
        try:
            args_copy = _copy_exact(args)
        except ValueError:
            args_copy = args
        try:
            state_copy = _copy_exact(state) \
                if isinstance(state, (dict, list, tuple)) else state
        except ValueError:
            state_copy = state
        try:
            code = self._check(tool, args_copy, state_copy)
        except Exception:
            return None, "execution_failed"
        if code is None:
            return None, None
        if not isinstance(code, str) or not _CODE.match(code) \
                or code == "ok":
            # "ok" is the gate's own success code; a check returning
            # it as a refusal would read as success with no token.
            return None, "bad_policy"
        return code, None

    def _transport_ok(self, approver, tool, ah):
        if self._transport_verify is None:
            return True
        if not isinstance(approver, str) or not approver:
            return False
        try:
            return self._transport_verify(approver, tool, ah) is True
        except Exception:
            return False

    def prepare(self, tool, args, state, manifest_hash="",
                approval=None, approver=None, state_version=None,
                state_observed_ns=None):
        def refuse(code):
            self._audit.record("prepare", tool, code, ah)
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
        if manifest_hash and manifest_hash != self._manifest_hash:
            # Manifest is authenticated at gate construction; a caller
            # naming a different manifest gets no token. The grant
            # is not consumed by this refusal.
            return refuse("approval_args_mismatch")
        entry = self._policy_for(tool)
        if entry is None:
            # No policy, no prepare: effect/approval cannot be derived,
            # and guessing "read" would let a write through unapproved.
            return refuse("unknown_tool")
        _snap = state_version if type(state_version) is Snapshot else None
        _snap_ok, _snap_version, _snap_observed = (True, None, None)
        if self._state_dependent_write(entry) or _snap is not None:
            _snap_ok, _snap_version, _snap_observed = \
                self._snapshot_ok(state_version, state)
            if not _snap_ok:
                return refuse("stale_snapshot")
        if _snap_observed is not None:
            state_observed_ns = _snap_observed
        if _has_non_finite(state):
            return refuse("non_finite")
        now = self._now()
        if now is None:
            return refuse("clock_rewind")
        if state_observed_ns is not None:
            if (isinstance(state_observed_ns, bool)
                    or not isinstance(state_observed_ns, int)
                    or state_observed_ns > now
                    or now - state_observed_ns > self._max_snapshot_age_ns):
                return refuse("stale_snapshot")
        approval_required = entry["effect"] == "write" \
            or entry.get("register") == ".san" \
            or entry.get("approval") is not None
        consume_grant = None
        grant_expires_ns = None
        if approval_required:
            mode = entry.get("approval")
            if not mode or mode not in APPROVAL_MODES:
                return refuse("approval_required")
            if self._authority is not None:
                # Authority configured: grant or nothing. The
                # approver-string fallback does not exist here,
                # even if approver names the owner.
                if approval is None:
                    return refuse("approval_required")
                try:
                    grant_approver = getattr(approval, "approver",
                                             None)
                except Exception:
                    grant_approver = None
                if not isinstance(self._transport_verify,
                                  LocalAssertedTransport) and (
                        approver != grant_approver
                        or not self._transport_ok(approver, tool, ah)):
                    # Bearer grant must be presented by its approver
                    # over the authenticated transport.
                    return refuse("approval_required")
                verify = getattr(self._authority, "verify", None)
                consume = getattr(self._authority, "consume", None)
                if callable(verify) and callable(consume):
                    # Peek now, consume only after checks pass:
                    # a guard failure must not spend the grant.
                    try:
                        ok, _ = verify(
                            approval, tool, ah, mode,
                            manifest_hash=self._manifest_hash)
                    except Exception:
                        ok = False
                    if not ok:
                        return refuse("approval_required")
                    consume_grant = lambda: consume(
                        approval, tool, ah, mode,
                        manifest_hash=self._manifest_hash)
                else:
                    # verify_and_consume-only authority: defer the
                    # whole verification until after the check, so
                    # a guard failure still does not consume.
                    consume_grant = lambda: \
                        self._authority.verify_and_consume(
                            approval, tool, ah, mode,
                            manifest_hash=self._manifest_hash)
                try:
                    grant_expires_ns = getattr(approval, "expires_ns",
                                               None)
                except Exception:
                    grant_expires_ns = None
                if isinstance(grant_expires_ns, bool) \
                        or not isinstance(grant_expires_ns, int):
                    return refuse("approval_required")
            elif self._owner is not None:
                # Harness-asserted identity (no authority): approver
                # must be the policy owner, type-strict, from the
                # authenticated transport.
                if not (isinstance(approver, str)
                        and approver == self._owner
                        and self._transport_ok(approver, tool, ah)):
                    return refuse("approval_required")
            else:
                return refuse("approval_required")
        code, error = self._run_check(tool, args, state)
        if error is not None:
            return refuse(error)
        if code:
            return refuse(code)  # grant not consumed
        # Re-validate after check: policy untouched, clock sane,
        # snapshot still fresh — before spending the grant.
        if self._policy_for(tool) is None:
            return refuse("bad_policy")
        now_after = self._now()
        if now_after is None:
            return refuse("clock_rewind")
        observed = state_observed_ns if state_observed_ns is not None \
            else now
        if now_after - observed > self._max_snapshot_age_ns:
            return refuse("stale_snapshot")
        _calls = [c for c in (entry.get("caps") or [])
                  if isinstance(c, dict) and c.get("kind") == "calls"]
        _rate_lease = None
        if _calls:
            _rate_now = now_after / 1e9
            try:
                _violated = self._rate_state.reserve(
                    tool, _calls, _rate_now)
            except Exception:
                _violated = _calls[0]
            if _violated is not None:
                return refuse("cap_exceeded")
            _rate_lease = (tool, _calls, _rate_now)
        if consume_grant is not None:
            try:
                ok, _ = consume_grant()
            except Exception:
                ok = False
            if not ok:
                if _rate_lease:
                    try: self._rate_state.refund(_rate_lease[0], _rate_lease[2], _rate_lease[1])
                    except Exception: pass
                return refuse("approval_required")
        # Deadline runs from mint but NEVER past the original
        # grant expiry: a grant with 10ns left cannot mint a
        # 100ns token that executes after the approval died.
        ttl_ns = self._ttl_ns
        if grant_expires_ns is not None:
            now_mint = self._now()
            if now_mint is None:
                return refuse("clock_rewind")
            ttl_ns = min(ttl_ns, grant_expires_ns - now_mint)
            if ttl_ns <= 0:
                return refuse("approval_expired")
        try:
            deadline = Deadline(self._clock, ttl_ns)
        except (ValueError, TypeError, AttributeError):
            return refuse("clock_rewind")
        with self._lock:
            if len(self._tokens) > 1024:
                # Prune spent/expired tokens so prepare spam cannot
                # grow memory without bound; replaying a pruned
                # token still refuses approval_replayed.
                self._tokens = {
                    t: r for t, r in self._tokens.items()
                    if not r["used"] and not r["deadline"].expired()}
            token = secrets.token_hex(16)
            while token in self._tokens:
                token = secrets.token_hex(16)
            self._tokens[token] = {
                "tool": tool, "args_hash": ah,
                "manifest_hash": self._manifest_hash,
                "policy_hash": _hash(entry),
                "state_version": _snap_version,
                "snapshot": _snap,
                "approver": approver,
                "rate_lease": _rate_lease,
                "state_observed_ns": observed,
                "used": False,
                "deadline": deadline}
        self._audit.record("prepare", tool, "ok", ah)
        return token, "ok"

    def commit(self, token, tool, args, fresh_state, execute,
               manifest_hash="", state_version=None,
               current_policy_hash=None, presenter=None):
        err = _exact_error(args)
        ah = _hash(args) if err is None else hashlib.sha256(
            f"non-exact-args:{type(args).__name__}".encode()
        ).hexdigest()
        if threading.get_ident() == self._commit_owner:
            # execute/check/fresh_state reentering commit: refuse
            # instead of deadlocking on the non-reentrant lock or
            # double-committing the same snapshot. The outer
            # commit (and its token) is unaffected.
            self._audit.record("commit", tool, "reentrant_commit", ah)
            return False, "reentrant_commit"
        if err is not None:
            code = "non_finite" if err == "non_finite" else "bad_args"
            self._audit.record("commit", tool, code, ah)
            return False, code
        with self._commit_lock:
            self._commit_owner = threading.get_ident()
            try:
                return self._commit_locked(
                    token, tool, args, ah, fresh_state, execute,
                    manifest_hash, state_version, current_policy_hash,
                    presenter)
            finally:
                self._commit_owner = None

    def _commit_locked(self, token, tool, args, ah, fresh_state,
                       execute, manifest_hash, state_version,
                       current_policy_hash, presenter=None):
        def refuse(code, consume=False):
            if rec is not None and rec.get("rate_lease") and consume:
                _l = rec["rate_lease"]; rec["rate_lease"] = None
                try: self._rate_state.refund(_l[0], _l[2], _l[1])
                except Exception: pass
            if consume and rec is not None:
                with self._lock:
                    rec["used"] = True
            self._audit.record("commit", tool, code, ah)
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
        _snap = state_version if type(state_version) is Snapshot else None
        if self._state_dependent_write(entry):
            if rec.get("snapshot") is not None:
                # Exact snapshot, content-bound: newer authentic
                # state is context drift, not a free upgrade.
                if _snap is None or _snap.version != rec["state_version"] \
                        or _snap.store_id != rec["snapshot"].store_id:
                    return refuse("stale_snapshot")
            elif not self._allow_asserted or not (
                    state_version is None
                    or type(state_version) is int):
                return refuse("stale_snapshot")
            elif type(state_version) is int and \
                    state_version < rec["state_version"]:
                return refuse("stale_snapshot")
            if self._allow_asserted and rec.get("snapshot") is None \
                    and self._last_committed_version is not None \
                    and type(state_version) is int \
                    and state_version <= self._last_committed_version:
                return refuse("stale_snapshot")
        # Presenter re-verification (non-local transport): commit
        # token alone is not bearer authority.
        if rec.get("approver") is not None and not isinstance(
                self._transport_verify, LocalAssertedTransport):
            if presenter != rec["approver"] or not self._transport_ok(
                    presenter, tool, ah):
                return refuse("approval_required")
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
        if now - rec["state_observed_ns"] > self._max_snapshot_age_ns:
            return refuse("stale_snapshot")
        if _has_non_finite(state):
            return refuse("non_finite")
        if rec.get("snapshot") is not None and not \
                self._snapshot_store.verify(rec["snapshot"], state):
            return refuse("stale_snapshot")
        code, error = self._run_check(tool, args, state)
        if error is not None:
            return refuse(error)
        if code:
            out = "guard_failed_commit" if code == "guard_failed" \
                else code
            return refuse(out)  # token not consumed: retryable
        # Execution-moment re-validation after check(): a slow or
        # clock-advancing guard check cannot outlive the token,
        # age the snapshot past its bound, or rewrite policy.
        if rec["deadline"].expired():
            return refuse("approval_expired", consume=True)
        now = self._now()
        if now is None:
            return refuse("clock_rewind")
        if now - rec["state_observed_ns"] > self._max_snapshot_age_ns:
            return refuse("stale_snapshot")
        entry_after = self._policy_for(tool)
        if entry_after is None or _hash(entry_after) != rec["policy_hash"]:
            return refuse("approval_args_mismatch", consume=True)
        # Reserve BEFORE execute: token spent and snapshot version
        # claimed, so reentrancy, exceptions, and racing commits
        # cannot double-spend this snapshot.
        with self._lock:
            if rec["used"]:
                return refuse("approval_replayed")
            rec["used"] = True
        if self._state_dependent_write(entry):
            if rec.get("snapshot") is not None:
                if not self._snapshot_store.cas(rec["snapshot"]):
                    return refuse("stale_snapshot")
            elif type(state_version) is int:
                self._last_committed_version = state_version
        try:
            # Hand execute() the gate's validated args copy when it
            # accepts an argument, so what runs is what was
            # approved — not a caller dict mutated after prepare.
            try:
                import inspect as _inspect
                _n = len([q for q in _inspect.signature(
                    execute).parameters.values()
                    if q.kind in (q.POSITIONAL_ONLY,
                                  q.POSITIONAL_OR_KEYWORD)])
            except (TypeError, ValueError):
                _n = 0
            result = execute(_copy_exact(args)) if _n >= 1 \
                else execute()
        except Exception:
            self._audit.record("commit", tool, "execution_failed", ah)
            return False, "execution_failed"
        self._audit.record("commit", tool, "ok", ah)
        return True, result

def _session_key(session):
    """Type-strict session identity, or None if unusable. 1, True,
    1.0 and "1" are distinct; unhashable/NaN identities and objects
    whose __hash__/__eq__ raise refuse structured, never crash."""
    if session is None:
        return None
    if isinstance(session, float) and not math.isfinite(session):
        return None
    try:
        hash(session)
        neq = session != session  # NaN-like
    except Exception:
        return None
    if neq is not False:
        return None
    return (type(session), session)

def _key_eq(a, b):
    try:
        return a is not None and b is not None and a == b
    except Exception:
        return False

class LockManager:
    """First-opener exclusivity with monotonic stale TTL. A broken
    clock refuses structured (never grants ownership on a deadline
    that cannot be computed)."""
    def __init__(self, clock=None, ttl_ns=60_000_000_000):
        if isinstance(ttl_ns, bool) or not isinstance(ttl_ns, int) or ttl_ns <= 0:
            raise ValueError("ttl_ns must be positive integer ns")
        self._clock = clock or MonotonicClock.real()
        if not callable(getattr(self._clock, "now_ns", None)):
            raise ValueError("clock must provide now_ns()")
        self._ttl_ns = ttl_ns
        self._lock = threading.Lock()
        self._owner = None
        self._owner_key = None
        self._subordinates = set()
        self._sub_keys = {}  # session key -> session
        self._deadline = None
        self._generation = 0

    @property
    def clock(self):
        return self._clock

    @property
    def ttl_ns(self):
        return self._ttl_ns

    @property
    def owner(self):
        with self._lock:
            self._expire_stale()
            return self._owner

    @property
    def subordinates(self):
        with self._lock:
            self._expire_stale()
            return set(self._subordinates)

    @property
    def generation(self):
        with self._lock:
            return self._generation

    def _expire_stale(self):
        if self._owner_key is not None and self._deadline \
                and self._deadline.expired():
            self._owner, self._owner_key = None, None
            self._subordinates, self._sub_keys = set(), {}
            self._deadline = None
            self._generation += 1
            return True
        return False

    def _new_deadline(self):
        try:
            return Deadline(self._clock, self._ttl_ns)
        except (ValueError, TypeError, AttributeError):
            return None

    def open(self, session):
        key = _session_key(session)
        if key is None:
            return ("refused", "not_owner")
        with self._lock:
            stale = self._expire_stale()
            if self._owner_key is None:
                deadline = self._new_deadline()
                if deadline is None:
                    return ("refused", "not_owner")
                self._owner, self._owner_key = session, key
                self._deadline = deadline
                return ("owner", "stale_lock" if stale else "ok")
            if _key_eq(key, self._owner_key):
                return ("owner", "ok")
            try:
                self._subordinates.add(session)
                self._sub_keys[key] = session
            except Exception:
                return ("refused", "not_owner")
            return ("subordinate", "lock_held")

    def heartbeat(self, session):
        key = _session_key(session)
        with self._lock:
            self._expire_stale()
            if key is None or self._owner_key is None \
                    or not _key_eq(key, self._owner_key):
                return "not_owner"
            deadline = self._new_deadline()
            if deadline is None:
                return "not_owner"
            self._deadline = deadline
            return "ok"

    def kick(self, session, target):
        key, target_key = _session_key(session), _session_key(target)
        with self._lock:
            self._expire_stale()
            if key is None or self._owner_key is None \
                    or not _key_eq(key, self._owner_key):
                return "not_owner"
            if target_key is not None:
                try:
                    if target_key in self._sub_keys:
                        self._subordinates.discard(
                            self._sub_keys.pop(target_key))
                except Exception:
                    pass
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
            if self._owner_key is not None \
                    and _key_eq(key, self._owner_key):
                closed = {self._owner} | self._subordinates
                self._owner, self._owner_key = None, None
                self._subordinates, self._sub_keys = set(), {}
                self._deadline = None
                self._generation += 1
                return closed
            try:
                if key in self._sub_keys:
                    self._subordinates.discard(self._sub_keys.pop(key))
            except Exception:
                pass
            return {session}

_RATE_WINDOWS = {"hour": 3600.0, "day": 86400.0}

class DurableRateCounter:
    """Restart-surviving calls-cap counter (drop-in for the
    in-memory RateCounter interface: reserve/refund/count/last_now).

    Window accounting uses a WALL clock (monotonic timestamps do
    not survive reboot), persisted to an HMAC-bound JSON store:
    every reserve reloads, checks, appends and atomically persists
    (tmp + fsync + rename + dir fsync, 0600) under a thread lock
    and, on POSIX, an flock on a sidecar lock file, so concurrent
    processes cannot both take the last slot. Corruption, tampering
    (wrong key), a rewound wall clock (below the persisted
    high-water mark), or a failed write all refuse fail-closed —
    a spent slot is never resurrected by deleting or editing the
    store unless the editor holds the key. The key must come from
    the harness's secret store, never from the store file itself.
    `now` arguments keep the monotonic-seconds interface (rewind
    refused in-process); the wall clock is the durable authority,
    so it must be trusted (NTP-disciplined): a far-future jump is
    accepted once and then poisons earlier times, exactly like the
    monotonic counter. Key rotation is not supported: rotating the
    key invalidates the store (fail-closed) by design."""
    def __init__(self, path, key, wall_clock=None, anchor_path=None):
        if isinstance(key, str):
            key = key.encode("utf-8", "strict")
        if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
            raise ValueError("rate store key must be >=16 bytes")
        self._key = bytes(key)
        self._path = os.fspath(path)
        if not isinstance(self._path, str) or not self._path:
            raise ValueError("rate store path must be a file path")
        parent = os.path.dirname(os.path.abspath(self._path))
        if not os.path.isdir(parent):
            raise ValueError("rate store directory does not exist")
        if os.path.isdir(self._path):
            raise ValueError("rate store path is a directory")
        self._wall_clock = wall_clock or time.time
        if not callable(self._wall_clock):
            raise ValueError("wall_clock must be callable")
        self._lock = threading.Lock()
        self.last_now = None
        self._pending = []
        self._anchor_path = anchor_path
        self._generation = 0
        self._store_id = None
        with self._locked():
            self._hits, self._high_water = self._load()

    # -- store plumbing ------------------------------------------------
    def _locked(self):
        counter = self

        class _Guard:
            def __enter__(self):
                counter._lock.acquire()
                self._fh = None
                if fcntl is not None:
                    try:
                        self._fh = open(counter._path + ".lock", "a+")
                        fcntl.flock(self._fh, fcntl.LOCK_EX)
                    except OSError:
                        if self._fh is not None:
                            self._fh.close()
                        counter._lock.release()
                        raise
                return self

            def __exit__(self, *exc):
                try:
                    if self._fh is not None:
                        fcntl.flock(self._fh, fcntl.LOCK_UN)
                        self._fh.close()
                finally:
                    counter._lock.release()
                return False

        return _Guard()

    def _mac(self, body):
        return hmac.new(self._key,
                        b".hum/rate-store/v1\x00" + json.dumps(
                            body, sort_keys=True,
                            separators=(",", ":")).encode(),
                        hashlib.sha256).hexdigest()

    def _anchor(self):
        if not self._anchor_path:
            return None
        try:
            with open(self._anchor_path, "rb") as fh:
                data = json.loads(fh.read().decode())
        except FileNotFoundError:
            return None
        except (ValueError, UnicodeDecodeError, OSError):
            raise ValueError("rate anchor corrupt")
        if not isinstance(data, dict) or set(data) != {
                "store_id", "generation", "head", "mac"}:
            raise ValueError("rate anchor corrupt: shape")
        body = {k: data[k] for k in ("store_id", "generation", "head")}
        if not hmac.compare_digest(self._mac(body), data["mac"]):
            raise ValueError("rate anchor corrupt: HMAC")
        return data

    def _load(self):
        """Missing store is empty ONLY if no anchor exists; with an
        anchor, deletion/rollback/clone refuse (generation/head/
        store_id must match or be exactly one ahead: crash case)."""
        anchor = self._anchor()
        try:
            with open(self._path, "rb") as fh:
                raw = fh.read()
        except FileNotFoundError:
            if anchor is not None:
                raise ValueError("rate store deleted (anchor exists)")
            return {}, None
        try:
            data = json.loads(raw.decode("utf-8", "strict"))
        except (ValueError, UnicodeDecodeError):
            raise ValueError("rate store corrupt: not JSON")
        if isinstance(data, dict) and data.get("v") == 1:
            # v1 migration: verify then treat as generation 0.
            if set(data) != {"v", "high_water", "hits", "mac"}:
                raise ValueError("rate store corrupt: bad shape")
            body = {k: data[k] for k in ("v", "high_water", "hits")}
            if not hmac.compare_digest(self._mac(body), data["mac"]):
                raise ValueError("rate store corrupt: HMAC mismatch")
            data = {"v": 2, "store_id": "legacy", "generation": 0,
                    "prev": "0" * 64, "high_water": data["high_water"],
                    "hits": data["hits"], "mac": data["mac"]}
            # fall through with legacy mac already verified
            self._store_id, self._generation = "legacy", 0
            self._prev_head = data["mac"]
            return self._hits_from(data), data["high_water"]
        if not isinstance(data, dict) or set(data) != {
                "v", "store_id", "generation", "prev", "high_water",
                "hits", "mac"} or data["v"] != 2 \
                or not isinstance(data["mac"], str) \
                or type(data["generation"]) is not int \
                or data["generation"] < 0:
            raise ValueError("rate store corrupt: bad shape")
        body = {k: data[k] for k in data if k != "mac"}
        if not hmac.compare_digest(self._mac(body), data["mac"]):
            raise ValueError("rate store corrupt: HMAC mismatch")
        if anchor is not None:
            if data["store_id"] != anchor["store_id"] or \
                    data["generation"] < anchor["generation"] or \
                    (data["generation"] == anchor["generation"]
                     and data["mac"] != anchor["head"]) or \
                    data["generation"] > anchor["generation"] + 1:
                raise ValueError("rate store rollback/clone refused")
        self._store_id = data["store_id"]
        self._generation = data["generation"]
        self._prev_head = data["mac"]
        return self._hits_from(data), data["high_water"]

    def _hits_from(self, data):
        high = data["high_water"]
        if high is not None and not self._is_wall(high):
            raise ValueError("rate store corrupt: bad high-water")
        if not isinstance(data["hits"], list):
            raise ValueError("rate store corrupt: bad hits")
        hits = {}
        for row in data["hits"]:
            if not (isinstance(row, list) and len(row) == 3
                    and isinstance(row[0], str)
                    and row[1] in _RATE_WINDOWS
                    and isinstance(row[2], list)
                    and all(self._is_wall(t) for t in row[2])):
                raise ValueError("rate store corrupt: bad hit row")
            hits[(row[0], row[1])] = sorted(float(t) for t in row[2])
        return hits

    def _persist(self, hits, high_water):
        if self._store_id is None:
            self._store_id = secrets.token_hex(8)
            self._generation = 0
            self._prev_head = "0" * 64
        self._generation += 1
        body = {"v": 2, "store_id": self._store_id,
                "generation": self._generation,
                "prev": getattr(self, "_prev_head", "0" * 64),
                "high_water": high_water,
                "hits": [[tool, per, list(ts)]
                         for (tool, per), ts in sorted(hits.items())
                         if ts]}
        mac = self._mac(body)
        data = {**body, "mac": mac}
        parent = os.path.dirname(os.path.abspath(self._path))
        fd, tmp = tempfile.mkstemp(dir=parent, prefix=".rate-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, sort_keys=True,
                          separators=(",", ":"))
                fh.flush(); os.fsync(fh.fileno())
            os.replace(tmp, self._path)
            dir_fd = os.open(parent, os.O_RDONLY)
            try: os.fsync(dir_fd)
            finally: os.close(dir_fd)
        except BaseException:
            try: os.unlink(tmp)
            except OSError: pass
            raise
        self._prev_head = mac
        if self._anchor_path:
            abody = {"store_id": self._store_id,
                     "generation": self._generation, "head": mac}
            adata = {**abody, "mac": self._mac(abody)}
            aparent = os.path.dirname(os.path.abspath(self._anchor_path))
            fd, tmp = tempfile.mkstemp(dir=aparent, prefix=".anchor-")
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(adata, fh, sort_keys=True)
                    fh.flush(); os.fsync(fh.fileno())
                os.replace(tmp, self._anchor_path)
            except BaseException:
                try: os.unlink(tmp)
                except OSError: pass
                raise

    @staticmethod
    def _is_wall(value):
        return isinstance(value, (int, float)) \
            and not isinstance(value, bool) and math.isfinite(value)

    def _wall_now(self):
        try:
            wall = self._wall_clock()
        except Exception:
            return None
        return float(wall) if self._is_wall(wall) else None

    # -- RateCounter interface -----------------------------------------
    def reserve(self, tool, caps, now):
        """Reserve one slot against every calls cap; violated cap
        dict or None. All-or-nothing, persisted before success."""
        bad = {"kind": "calls", "max": 0, "per": None}
        if not isinstance(tool, str) or not isinstance(caps, list):
            return bad
        calls = [c for c in caps if isinstance(c, dict)
                 and c.get("kind") == "calls"]
        if len(calls) != len([c for c in caps
                              if isinstance(c, dict)]):
            return bad
        if not calls:
            return None
        if not self._is_wall(now):
            return calls[0]
        for cap in calls:
            if cap.get("per") not in _RATE_WINDOWS \
                    or not isinstance(cap.get("max"), int) \
                    or isinstance(cap.get("max"), bool) \
                    or cap["max"] < 0:
                return cap
        try:
            with self._locked():
                if self.last_now is not None and now < self.last_now:
                    return calls[0]
                try:
                    hits, high = self._load()
                except (ValueError, OSError):
                    return calls[0]  # corrupt store: fail closed
                wall = self._wall_now()
                if wall is None or (high is not None and wall < high):
                    return calls[0]  # wall rewind: never resurrect
                self.last_now = now
                windows = {}
                for cap in calls:
                    window = _RATE_WINDOWS[cap["per"]]
                    kept = [t for t in hits.get((tool, cap["per"]), [])
                            if t > wall - window]
                    windows[cap["per"]] = kept
                    if len(kept) >= cap["max"]:
                        return cap
                for per, kept in windows.items():
                    kept.append(wall)
                    hits[(tool, per)] = kept
                # Prune hits older than the longest window so the
                # store cannot grow without bound.
                cutoff = wall - max(_RATE_WINDOWS.values())
                hits = {k: [t for t in ts if t > cutoff]
                        for k, ts in hits.items()}
                try:
                    self._persist(hits, wall)
                except OSError:
                    return calls[0]
                self._hits, self._high_water = hits, wall
                for per in windows:
                    self._pending.append((tool, per, wall))
                return None
        except OSError:
            return calls[0]

    def refund(self, tool, now, caps=None):
        """Return one reserved slot (approval refused after
        reserve). Persisted; a failed write leaves the slot spent
        (fail-closed), never duplicated."""
        if caps:
            keys = list({(tool, c["per"]) for c in caps
                         if isinstance(c, dict)
                         and c.get("kind") == "calls"
                         and c.get("per") in _RATE_WINDOWS})
        else:
            keys = None
        try:
            with self._locked():
                try:
                    hits, high = self._load()
                except (ValueError, OSError):
                    return
                if keys is None:
                    keys = [k for k in hits if k[0] == tool]
                changed = False
                for key in keys:
                    ts = hits.get(key)
                    if not ts:
                        continue
                    # Prefer the exact reservation made here; after
                    # a restart, refund the newest hit for the tool.
                    stamp = None
                    for i in range(len(self._pending) - 1, -1, -1):
                        if self._pending[i][:2] == key:
                            stamp = self._pending.pop(i)[2]
                            break
                    if stamp is None:
                        continue  # no receipt: bare refund refused
                    if stamp not in ts:
                        continue
                    ts.remove(stamp)
                    changed = True
                if changed:
                    try:
                        self._persist(hits, high)
                    except OSError:
                        return
                    self._hits = hits
        except OSError:
            return

    def count(self, tool, per, now):
        if per not in _RATE_WINDOWS:
            raise ValueError(f"bad rate window {per!r}")
        if not self._is_wall(now):
            raise ValueError("now must be finite monotonic seconds")
        with self._locked():
            hits, high = self._load()
            wall = self._wall_now()
            if wall is None or (high is not None and wall < high):
                raise ValueError("wall clock rewound — fail closed")
            window = _RATE_WINDOWS[per]
            return sum(1 for t in hits.get((tool, per), [])
                       if t > wall - window)
