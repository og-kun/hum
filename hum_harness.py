"""Rogue-agent harness orchestration layer for .hum (v3.2).

The harness in the mandate: many agents, one spine. This module
coordinates *registered* agents and *registered* tools only. It
never executes manifest, task, signal, or vote content; it never
takes autonomous external action; and every mutation it performs
locally is a write under the constitutional spine:

- Manifests/tasks/signals/votes are data, never code. A task names
  a tool the owner already registered (on the owner's ``Hum``
  harness or ``Machine``); execution is the owner-supplied executor
  callable, which in production is that harness's own ``call`` --
  so strict binding, sentinel quarantine, capability gate, owner
  approval for ``.san``/write tools, and audit all still apply
  underneath. This layer adds coordination, not a side door.
- Owner approval for writes. Registering/revoking an agent,
  creating/delegating a task, posting/merging signals, and
  casting/importing votes require an approver callable returning
  True. No approver (or a refusal, or an approver that raises)
  refuses the write fail-closed (``approval_required`` /
  ``approval_error``), exactly as the core harness behaves.
  Reads (schedule, tally, board snapshot, verification) need no
  approval and are still audited where they decide something.
- Capability attenuation. A delegated task carries a narrowed
  capability token minted by ``hum_capability.delegate`` -- scope,
  effects, registers, expiry, use budget, and depth can only
  shrink, checked at mint time and again by attenuation/chain
  verification here. Task budget and logical expiry narrow the
  same way: a child may never outspend or outlive its parent.
- Identity-bound agents. An agent record binds a name to a
  ``hum_identity.MachineIdentity`` public record (fingerprint
  pinned) and is signed by that identity -- proof of possession
  at registration. Results and votes are signed envelopes verified
  against the pinned fingerprint; a signer that is not the
  registered agent refuses (``agent_identity_mismatch``).
- No wall-clock authority. Expiry, signal decay, and quorum
  deadlines are logical ticks the caller supplies. Nothing here
  reads the system clock for a decision.
- No hand-rolled crypto. Signatures reuse ``MachineIdentity``
  (Ed25519 via OpenSSL when available, HMAC-SHA256 pairwise
  otherwise -- HMAC verification needs the peer secret shared out
  of band and reports unverifiable, never pretend-verified).
  Hashes are SHA-256 (hashlib) over strict canonical JSON
  (``hum_capability.canonical_bytes``), domain-separated per
  record kind.
- Audited. Every mutation and every refusal that reaches a gate
  appends ``{seq, kind, name, detail}`` to the audit log, with
  payloads identified by hash, never raw argument values.
- Defensive only. Equivocation detection, budget exhaustion, and
  cycle refusal protect the owner's own swarm. Nothing here
  intercepts, hijacks, or masks third-party streams, and a quorum
  result is a local decision record, not consensus over anyone
  else's substrate.

Honest limits (full list in SPEC-v3.2-harness.md): budgets and
use-counts are only as strong as the state the owner shares --
two partitioned harnesses can each spend a parent budget the
other already spent, and the merge detects overspend after the
fact rather than preventing it across the partition (the same
honest shape as bundle custody and INFRAS flow conservation).
Quorum voting is m-of-n signed votes with equivocation
*detection*; it is not Byzantine consensus and does not make a
decision true, only attributable. Signal decay is linear in
logical ticks with integer milliunit strength, deliberately
simple and deterministic; richer diffusion belongs to the
pheromone field in the core, not to this board.
"""
from __future__ import annotations

import copy
import hashlib
import re
import secrets
import threading

try:
    from hum import HumError
    from hum_capability import (
        CapabilityError, canonical_bytes, check_attenuation,
        delegate as _cap_delegate, is_tool_name, validate_token,
        verify_chain)
    from hum_identity import MachineIdentity
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum import HumError
    from .hum_capability import (
        CapabilityError, canonical_bytes, check_attenuation,
        delegate as _cap_delegate, is_tool_name, validate_token,
        verify_chain)
    from .hum_identity import MachineIdentity

HARNESS_VERSION = "1"
AGENT_FORMAT = "hum-harness-agent/1"
TASK_FORMAT = "hum-harness-task/1"
RESULT_FORMAT = "hum-harness-result/1"
SIGNAL_FORMAT = "hum-harness-signal/1"
VOTE_FORMAT = "hum-harness-vote/1"
QUORUM_FORMAT = "hum-harness-quorum/1"
BOARD_FORMAT = "hum-harness-board/1"

TASK_STATUSES = ("pending", "completed", "failed", "blocked",
                 "skipped")
RESULT_STATUSES = ("completed", "failed")
EFFECTS = ("read", "write", "channel")
REGISTERS = (".san", ".kun", ".chan", ".hum")
IDENTITY_BACKENDS = ("ed25519-openssl", "hmac")

# Resource caps: hostile input must not allocate unboundedly.
MAX_AGENTS = 4096
MAX_TASKS = 16384
MAX_DEPENDENCIES = 256
MAX_SIGNALS = 65536
MAX_VOTES = 16384
MAX_NAME_LEN = 128
MAX_CHANNEL_LEN = 128
MAX_KIND_LEN = 64
MAX_ROLES = 32
MAX_TOOLS_PER_AGENT = 1024
MAX_BUDGET = 10 ** 12
MAX_LOGICAL = 10 ** 15
MAX_STRENGTH_MILLI = 1_000_000
MAX_PAYLOAD_BYTES = 65536
MAX_AUDIT_ENTRIES = 100_000

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_CHANNEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[0-9a-f]{32,64}$")

_AGENT_DOMAIN = b"hum-harness-agent-v1\0"
_TASK_DOMAIN = b"hum-harness-task-v1\0"
_RESULT_DOMAIN = b"hum-harness-result-v1\0"
_SIGNAL_DOMAIN = b"hum-harness-signal-v1\0"
_VOTE_DOMAIN = b"hum-harness-vote-v1\0"
_HASH_DOMAIN = b"hum-harness-hash-v1\0"

_AGENT_FIELDS = frozenset({
    "format", "name", "identity", "tools", "roles", "status",
    "registered_logical", "sig"})
_TASK_FIELDS = frozenset({
    "format", "task_id", "title", "tool", "args", "effect",
    "register", "assignee", "delegator", "parent_task",
    "dependencies", "budget", "cost", "created_logical",
    "expires_logical", "capability_chain", "status", "sig"})
_RESULT_FIELDS = frozenset({
    "format", "task_id", "agent", "status", "output", "error",
    "output_hash", "logical_tick", "capability_token_id",
    "signer", "sig"})
_SIGNAL_FIELDS = frozenset({
    "format", "signal_id", "channel", "kind", "strength_milli",
    "decay_per_tick_milli", "created_logical", "expires_logical",
    "payload", "author", "sig"})
_VOTE_FIELDS = frozenset({
    "format", "proposal_id", "voter", "choice", "logical_tick",
    "signer", "sig"})


class HarnessError(HumError):
    """Structured harness failure: stable machine-readable code."""
    code = "harness_error"


def _bad(message, code="harness_error", hint=None):
    raise HarnessError(message, code=code, hint=hint)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_name(v):
    return isinstance(v, str) and 0 < len(v) <= MAX_NAME_LEN \
        and bool(_NAME_RE.match(v))


def _check_logical(v, what="logical tick"):
    if not _is_int(v) or not 0 <= v <= MAX_LOGICAL:
        _bad(f"{what} out of bounds", code="bad_task")
    return v


def hash_value(value) -> str:
    """SHA-256 of the canonical form, domain-separated."""
    return hashlib.sha256(
        _HASH_DOMAIN + canonical_bytes(value)).hexdigest()


def _identity_record(value, what="identity"):
    if isinstance(value, MachineIdentity):
        value = value.public_record()
    if not isinstance(value, dict) \
            or set(value) != {"name", "backend", "fingerprint",
                              "public_key"}:
        _bad(f"{what} record malformed", code="bad_agent")
    if not _is_name(value["name"]) \
            or value["backend"] not in IDENTITY_BACKENDS \
            or not isinstance(value["fingerprint"], str) \
            or not _HEX64_RE.match(value["fingerprint"]) \
            or not (value["public_key"] is None
                    or isinstance(value["public_key"], str)):
        _bad(f"{what} record malformed", code="bad_agent")
    if value["backend"] == "ed25519-openssl" \
            and not value["public_key"]:
        _bad(f"{what} record missing public key", code="bad_agent")
    return copy.deepcopy(value)


def _peer_secret(peer_secrets, record):
    if not isinstance(peer_secrets, dict):
        return None
    if record["fingerprint"] in peer_secrets:
        return peer_secrets[record["fingerprint"]]
    return peer_secrets.get(record["name"])


def _sign(identity, domain, body):
    return identity.sign(domain + canonical_bytes(body))


def _verify(record, domain, body, sig, peer_secrets=None):
    """True only on a real verification. HMAC without the pairwise
    secret is unverifiable and returns False, never pretend-True."""
    try:
        return MachineIdentity.verify(
            record, domain + canonical_bytes(body), sig,
            peer_secret=_peer_secret(peer_secrets, record))
    except Exception:
        return False


def _body(record, sig_field="sig"):
    return {k: v for k, v in record.items() if k != sig_field}


class _Spine:
    """Shared owner-approval + audit behaviour for every harness
    component. Writes require an approver returning True; absent,
    refusing, or raising approvers refuse fail-closed."""

    def __init__(self, approver=None, audit=None):
        self.approver = approver
        self._audit_sink = audit
        self.audit_log = []
        self._audit_seq = 0
        self._lock = threading.RLock()

    def _audit(self, kind, name, detail=None):
        with self._lock:
            self._audit_seq += 1
            entry = {"seq": self._audit_seq, "kind": kind,
                     "name": name, "detail": detail or {}}
            if len(self.audit_log) < MAX_AUDIT_ENTRIES:
                self.audit_log.append(entry)
            sink = self._audit_sink
            if callable(sink):
                sink(copy.deepcopy(entry))
            elif isinstance(sink, list):
                sink.append(copy.deepcopy(entry))
            return entry

    def _approve(self, action, detail):
        """Owner approval gate for a local write. Audited either
        way; refusal raises before any state changes."""
        if self.approver is None:
            self._audit("approval_denied", action,
                        {"code": "approval_required",
                         "detail_hash": hash_value(detail)})
            _bad(f"{action}: owner approval required (no approver "
                 f"configured)", code="approval_required",
                 hint="Configure an approver callable; harness "
                      "writes never proceed unapproved.")
        try:
            ok = bool(self.approver(action, copy.deepcopy(detail)))
        except Exception as e:
            self._audit("approval_denied", action,
                        {"code": "approval_error",
                         "error": type(e).__name__})
            _bad(f"{action}: approver failed closed "
                 f"({type(e).__name__})", code="approval_error",
                 hint="Fix the approver, do not bypass it.")
        if not ok:
            self._audit("approval_denied", action,
                        {"code": "approval_required",
                         "detail_hash": hash_value(detail)})
            _bad(f"{action}: owner approval refused",
                 code="approval_required")
        self._audit("approval_granted", action,
                    {"detail_hash": hash_value(detail)})


# ---------------------------------------------------------------------------
# Agent registry: identity-bound agent records.
# ---------------------------------------------------------------------------

def make_agent_record(identity, tools=(), roles=(),
                      registered_logical=0) -> dict:
    """A signed agent record: name pinned to the identity
    fingerprint, declared tool names, roles. Signing is proof of
    possession of the identity at registration time."""
    if not isinstance(identity, MachineIdentity):
        _bad("agent registration requires a MachineIdentity",
             code="bad_agent",
             hint="A bare public record cannot prove possession; "
                  "register with the identity or import a signed "
                  "record.")
    _check_logical(registered_logical, "registered_logical")
    tools = list(tools or ())
    roles = list(roles or ())
    if len(tools) > MAX_TOOLS_PER_AGENT \
            or not all(is_tool_name(t) for t in tools) \
            or len(set(tools)) != len(tools):
        _bad("agent tools malformed", code="bad_agent")
    if len(roles) > MAX_ROLES \
            or not all(_is_name(r) for r in roles) \
            or len(set(roles)) != len(roles):
        _bad("agent roles malformed", code="bad_agent")
    record = {
        "format": AGENT_FORMAT,
        "name": identity.name,
        "identity": identity.public_record(),
        "tools": sorted(tools),
        "roles": sorted(roles),
        "status": "active",
        "registered_logical": registered_logical,
    }
    record["sig"] = _sign(identity, _AGENT_DOMAIN, record)
    return validate_agent_record(record)


def validate_agent_record(record) -> dict:
    if not isinstance(record, dict) \
            or set(record) != _AGENT_FIELDS:
        _bad("agent record field set wrong", code="bad_agent")
    if record["format"] != AGENT_FORMAT:
        _bad("unknown agent record format", code="bad_agent")
    if not _is_name(record["name"]):
        _bad("agent name malformed", code="bad_agent")
    identity = _identity_record(record["identity"])
    if identity["name"] != record["name"]:
        _bad("agent name does not match identity name",
             code="agent_identity_mismatch")
    if record["status"] not in ("active", "revoked"):
        _bad("agent status unknown", code="bad_agent")
    _check_logical(record["registered_logical"],
                   "registered_logical")
    tools, roles = record["tools"], record["roles"]
    if not isinstance(tools, list) \
            or len(tools) > MAX_TOOLS_PER_AGENT \
            or not all(is_tool_name(t) for t in tools) \
            or tools != sorted(set(tools)):
        _bad("agent tools malformed", code="bad_agent")
    if not isinstance(roles, list) or len(roles) > MAX_ROLES \
            or not all(_is_name(r) for r in roles) \
            or roles != sorted(set(roles)):
        _bad("agent roles malformed", code="bad_agent")
    if not isinstance(record["sig"], str) or not record["sig"]:
        _bad("agent record unsigned", code="bad_agent")
    return record


class AgentRegistry(_Spine):
    """Identity-bound registry of agents the owner coordinates.
    Registration/revocation are owner-approved writes; lookups
    are reads. A name pins to one fingerprint: re-registering the
    identical record is idempotent, a different fingerprint under
    a known name refuses (``duplicate_agent`` /
    ``agent_identity_mismatch``) -- identity rotation is an
    explicit owner act, never a silent swap."""

    def __init__(self, approver=None, audit=None,
                 peer_secrets=None):
        super().__init__(approver=approver, audit=audit)
        self.peer_secrets = peer_secrets
        self._agents = {}

    def register_agent(self, identity, tools=(), roles=(),
                       registered_logical=0) -> dict:
        record = make_agent_record(identity, tools, roles,
                                   registered_logical)
        return self._admit(record, verify=True)

    def import_agent(self, record, peer_secrets=None) -> dict:
        """Admit a signed agent record minted elsewhere. The
        signature must verify against the record's own identity
        (Ed25519 always; HMAC needs the pairwise secret)."""
        validate_agent_record(record)
        secrets_map = peer_secrets if peer_secrets is not None \
            else self.peer_secrets
        if not _verify(record["identity"], _AGENT_DOMAIN,
                       _body(record), record["sig"], secrets_map):
            _bad("agent record signature does not verify",
                 code="agent_identity_mismatch")
        return self._admit(copy.deepcopy(record), verify=False)

    def _admit(self, record, verify):
        name = record["name"]
        existing = self._agents.get(name)
        if existing is not None:
            if existing == record:
                return copy.deepcopy(existing)
            if existing["identity"]["fingerprint"] != \
                    record["identity"]["fingerprint"]:
                self._audit("agent_refused", name,
                            {"code": "agent_identity_mismatch"})
                _bad(f"agent {name!r} already pinned to a "
                     f"different identity",
                     code="agent_identity_mismatch",
                     hint="Revoke the old record explicitly "
                          "before pinning a new identity.")
            _bad(f"agent {name!r} already registered with "
                 f"different tools/roles", code="duplicate_agent")
        if len(self._agents) >= MAX_AGENTS:
            _bad("agent registry full", code="too_many_peers")
        self._approve("harness.register_agent",
                      {"agent": name,
                       "fingerprint":
                           record["identity"]["fingerprint"],
                       "tools": record["tools"]})
        self._agents[name] = copy.deepcopy(record)
        self._audit("agent_registered", name,
                    {"fingerprint":
                         record["identity"]["fingerprint"],
                     "tools": record["tools"]})
        return copy.deepcopy(record)

    def revoke_agent(self, name) -> dict:
        record = self.get(name)
        if record["status"] == "revoked":
            return record
        self._approve("harness.revoke_agent", {"agent": name})
        self._agents[name]["status"] = "revoked"
        self._audit("agent_revoked", name, {})
        return copy.deepcopy(self._agents[name])

    def get(self, name) -> dict:
        record = self._agents.get(name)
        if record is None:
            _bad(f"unknown agent: {name!r}", code="unknown_agent")
        return copy.deepcopy(record)

    def find(self, name):
        record = self._agents.get(name)
        return copy.deepcopy(record) if record else None

    def require_active(self, name) -> dict:
        record = self.get(name)
        if record["status"] != "active":
            _bad(f"agent {name!r} is revoked", code="unknown_agent",
                 hint="A revoked agent may not be delegated to, "
                      "vote, or attest results.")
        return record

    def list_agents(self) -> list:
        return [copy.deepcopy(self._agents[n])
                for n in sorted(self._agents)]

    def __len__(self):
        return len(self._agents)

    def __contains__(self, name):
        return name in self._agents


# ---------------------------------------------------------------------------
# Tasks: delegation with capability attenuation, budget, expiry.
# ---------------------------------------------------------------------------

def _validate_chain(chain, trusted_roots=None, peer_secrets=None):
    """Structural + attenuation validation of a capability chain;
    full signature/root verification when trusted roots are
    configured. Returns the leaf token or None."""
    if chain is None:
        return None
    if not isinstance(chain, list) or not chain \
            or len(chain) > 17:
        _bad("capability chain malformed", code="bad_delegation")
    try:
        for token in chain:
            validate_token(token)
        for parent, child in zip(chain, chain[1:]):
            check_attenuation(parent, child)
            if child["parent"]["token_id"] != parent["token_id"]:
                _bad("capability chain link broken",
                     code="bad_delegation")
        if trusted_roots is not None:
            verify_chain(chain, trusted_roots,
                         peer_secrets=peer_secrets)
    except CapabilityError as e:
        # Attenuation widening keeps its precise widening_* code.
        _bad(str(e), code=e.code, hint=e.hint)
    return chain[-1]


def _token_expiry(token):
    for caveat in token["caveats"]:
        if caveat["kind"] == "expires_logical":
            return caveat["value"]
    return None


def _token_uses(token):
    for caveat in token["caveats"]:
        if caveat["kind"] == "max_uses":
            return caveat["value"]
    return None


def make_task(*, title, tool, assignee, budget, expires_logical,
              args=None, effect="read", register=".kun",
              delegator=None, parent_task=None, dependencies=(),
              cost=1, created_logical=0, capability_chain=None,
              task_id=None, signer=None, _validate=True) -> dict:
    """Build (and optionally sign) a task record. Signing by the
    delegator identity binds the delegation; unsigned tasks are
    local owner-created records and are labelled as such by the
    absent signer (``sig`` is None)."""
    if not isinstance(title, str) or not 0 < len(title) <= 256:
        _bad("task title malformed", code="bad_task")
    if not is_tool_name(tool):
        _bad("task tool malformed", code="bad_task")
    if not _is_name(assignee):
        _bad("task assignee malformed", code="bad_task")
    if delegator is not None and not _is_name(delegator):
        _bad("task delegator malformed", code="bad_task")
    if effect not in EFFECTS:
        _bad("task effect unknown", code="bad_task")
    if register not in REGISTERS:
        _bad("task register unknown", code="bad_task")
    if effect == "write" and register == ".kun":
        _bad("a write task may not ride the .kun read register",
             code="bad_task",
             hint="Writes are .san: declared, owner-approved, "
                  "fail-closed.")
    if not _is_int(budget) or not 0 <= budget <= MAX_BUDGET:
        _bad("task budget out of bounds", code="bad_task")
    if not _is_int(cost) or not 0 <= cost <= MAX_BUDGET:
        _bad("task cost out of bounds", code="bad_task")
    _check_logical(created_logical, "created_logical")
    _check_logical(expires_logical, "expires_logical")
    if expires_logical < created_logical:
        _bad("task expires before it is created", code="bad_task")
    dependencies = list(dependencies or ())
    if len(dependencies) > MAX_DEPENDENCIES \
            or not all(isinstance(d, str) and _ID_RE.match(d)
                       for d in dependencies) \
            or len(set(dependencies)) != len(dependencies):
        _bad("task dependencies malformed", code="bad_task")
    if parent_task is not None and not (
            isinstance(parent_task, str)
            and _ID_RE.match(parent_task)):
        _bad("parent task id malformed", code="bad_task")
    if args is None:
        args = {}
    if not isinstance(args, dict) \
            or len(canonical_bytes(args)) > MAX_PAYLOAD_BYTES:
        _bad("task args malformed or too large", code="bad_task")
    if task_id is None:
        task_id = secrets.token_hex(16)
    if not isinstance(task_id, str) or not _ID_RE.match(task_id):
        _bad("task id malformed", code="bad_task")
    if task_id in dependencies:
        _bad("task depends on itself", code="task_cycle")
    chain = copy.deepcopy(capability_chain) \
        if capability_chain is not None else None
    leaf = _validate_chain(chain) if chain is not None else None
    if leaf is not None:
        if leaf["subject"]["name"] != assignee:
            _bad("capability leaf subject is not the assignee",
                 code="bad_delegation")
        token_expiry = _token_expiry(leaf)
        if token_expiry is not None \
                and expires_logical > token_expiry:
            _bad("task expiry outlives its capability token",
                 code="bad_delegation")
        uses = _token_uses(leaf)
        if uses is not None and budget > uses:
            _bad("task budget exceeds capability use budget",
                 code="bad_delegation")
    task = {
        "format": TASK_FORMAT,
        "task_id": task_id,
        "title": title,
        "tool": tool,
        "args": copy.deepcopy(args),
        "effect": effect,
        "register": register,
        "assignee": assignee,
        "delegator": delegator,
        "parent_task": parent_task,
        "dependencies": sorted(dependencies),
        "budget": budget,
        "cost": cost,
        "created_logical": created_logical,
        "expires_logical": expires_logical,
        "capability_chain": chain,
        "status": "pending",
        "sig": None,
    }
    if signer is not None:
        if not isinstance(signer, MachineIdentity):
            _bad("task signer must be a MachineIdentity",
                 code="bad_task")
        if delegator is not None and signer.name != delegator:
            _bad("task signer is not the delegator",
                 code="agent_identity_mismatch")
        task["sig"] = {
            "signer": signer.public_record(),
            "signature": _sign(signer, _TASK_DOMAIN, _body(task)),
        }
    return validate_task(task) if _validate else task


def validate_task(task) -> dict:
    if not isinstance(task, dict) or set(task) != _TASK_FIELDS:
        _bad("task field set wrong", code="bad_task")
    if task["format"] != TASK_FORMAT:
        _bad("unknown task format", code="bad_task")
    # Re-run construction checks without minting a new id/signature.
    probe = {k: task[k] for k in (
        "title", "tool", "assignee", "budget", "expires_logical",
        "args", "effect", "register", "delegator", "parent_task",
        "dependencies", "cost", "created_logical",
        "capability_chain", "task_id")}
    rebuilt = make_task(_validate=False, **probe)
    for field in ("title", "tool", "assignee", "budget",
                  "expires_logical", "effect", "register",
                  "delegator", "parent_task", "cost",
                  "created_logical", "task_id"):
        if rebuilt[field] != task[field]:
            _bad(f"task field {field} non-canonical",
                 code="bad_task")
    if rebuilt["dependencies"] != task["dependencies"]:
        _bad("task dependencies non-canonical", code="bad_task")
    if task["status"] not in TASK_STATUSES:
        _bad("task status unknown", code="bad_task")
    sig = task["sig"]
    if sig is not None:
        if not isinstance(sig, dict) \
                or set(sig) != {"signer", "signature"}:
            _bad("task signature record malformed", code="bad_task")
        _identity_record(sig["signer"], "task signer")
        if not isinstance(sig["signature"], str) \
                or not sig["signature"]:
            _bad("task signature malformed", code="bad_task")
    return task


def verify_task_signature(task, peer_secrets=None) -> bool:
    validate_task(task)
    if task["sig"] is None:
        return False
    return _verify(task["sig"]["signer"], _TASK_DOMAIN,
                   _body(task), task["sig"]["signature"],
                   peer_secrets)


class TaskGraph(_Spine):
    """Deterministic task graph: dependencies, lexicographic
    Kahn scheduling, cycle refusal, budget/expiry enforcement,
    failure propagation. Execution delegates to an owner-supplied
    executor -- this class never runs task content itself."""

    def __init__(self, approver=None, audit=None, registry=None,
                 trusted_roots=None, peer_secrets=None):
        super().__init__(approver=approver, audit=audit)
        self.registry = registry
        self.trusted_roots = trusted_roots
        self.peer_secrets = peer_secrets
        self._tasks = {}
        self._budget_spent = {}

    # -- admission ---------------------------------------------------
    def add_task(self, task) -> dict:
        validate_task(task)
        task_id = task["task_id"]
        existing = self._tasks.get(task_id)
        if existing is not None:
            if existing == task:
                return copy.deepcopy(existing)
            _bad(f"task {task_id} already exists with different "
                 f"content", code="duplicate_task")
        if len(self._tasks) >= MAX_TASKS:
            _bad("task graph full", code="too_large")
        if self.registry is not None:
            self.registry.require_active(task["assignee"])
        if task["capability_chain"] is not None:
            _validate_chain(task["capability_chain"],
                            self.trusted_roots, self.peer_secrets)
        # Cycle check with the candidate included, before approval
        # is spent and before any state changes.
        candidate = dict(self._tasks)
        candidate[task_id] = task
        self._check_acyclic(candidate)
        self._approve("harness.add_task",
                      {"task_id": task_id, "tool": task["tool"],
                       "assignee": task["assignee"],
                       "budget": task["budget"],
                       "effect": task["effect"]})
        self._tasks[task_id] = copy.deepcopy(task)
        self._budget_spent.setdefault(task_id, 0)
        self._audit("task_added", task_id,
                    {"tool": task["tool"],
                     "assignee": task["assignee"],
                     "args_hash": hash_value(task["args"])})
        return copy.deepcopy(task)

    def create_task(self, **kwargs) -> dict:
        return self.add_task(make_task(**kwargs))

    def delegate_task(self, parent_task_id, delegator_identity,
                      *, assignee, title, tool, budget,
                      expires_logical, args=None, effect=None,
                      register=None, scope=None, effects=None,
                      registers=None, max_uses=None,
                      dependencies=(), cost=1, created_logical=0,
                      task_id=None) -> dict:
        """Delegate a child task from a parent task. The child
        carries a capability token narrowed by
        ``hum_capability.delegate`` from the parent's leaf token,
        a budget no larger than the parent's *remaining* budget
        (deducted on delegation), and an expiry no later than the
        parent's. Any widening refuses before state changes."""
        parent = self.get(parent_task_id)
        if not isinstance(delegator_identity, MachineIdentity):
            _bad("delegator must be a MachineIdentity",
                 code="bad_delegation")
        if delegator_identity.name != parent["assignee"]:
            _bad("only the parent assignee may delegate it",
                 code="bad_delegation")
        if self.registry is not None:
            record = self.registry.require_active(assignee)
            if tool not in record["tools"] and record["tools"]:
                _bad(f"agent {assignee!r} does not declare tool "
                     f"{tool!r}", code="bad_delegation")
        chain = parent["capability_chain"]
        if not chain:
            _bad("parent task carries no capability chain to "
                 "attenuate", code="bad_delegation",
                 hint="Root tasks that will delegate must be "
                      "created with a capability_chain whose leaf "
                      "subject is the assignee.")
        remaining = parent["budget"] \
            - self._budget_spent.get(parent_task_id, 0)
        if not _is_int(budget) or budget < 0:
            _bad("child budget malformed", code="bad_task")
        if budget > remaining:
            self._audit("delegation_refused", parent_task_id,
                        {"code": "budget_exhausted",
                         "requested": budget,
                         "remaining": remaining})
            _bad(f"child budget {budget} exceeds parent "
                 f"remaining budget {remaining}",
                 code="budget_exhausted")
        if expires_logical > parent["expires_logical"]:
            _bad("child expiry outlives parent task",
                 code="bad_delegation")
        try:
            child_token = _cap_delegate(
                chain[-1], delegator_identity,
                _subject_record(assignee, self.registry),
                scope=scope, effects=effects,
                registers=registers,
                expires_logical=expires_logical,
                max_uses=max_uses if max_uses is not None
                else budget,
                peer_secrets=self.peer_secrets)
        except CapabilityError as e:
            self._audit("delegation_refused", parent_task_id,
                        {"code": e.code})
            _bad(str(e), code=e.code, hint=e.hint)
        child = make_task(
            title=title, tool=tool, assignee=assignee,
            budget=budget, expires_logical=expires_logical,
            args=args,
            effect=effect if effect is not None
            else parent["effect"],
            register=register if register is not None
            else parent["register"],
            delegator=delegator_identity.name,
            parent_task=parent_task_id,
            dependencies=dependencies, cost=cost,
            created_logical=created_logical,
            capability_chain=list(chain) + [child_token],
            task_id=task_id, signer=delegator_identity)
        admitted = self.add_task(child)
        # Deduct only after admission (approval included) succeeds.
        self._budget_spent[parent_task_id] = \
            self._budget_spent.get(parent_task_id, 0) + budget
        self._audit("task_delegated", admitted["task_id"],
                    {"parent_task": parent_task_id,
                     "assignee": assignee, "budget": budget,
                     "capability_token_id":
                         child_token["token_id"]})
        return admitted

    # -- queries -------------------------------------------------------
    def get(self, task_id) -> dict:
        task = self._tasks.get(task_id)
        if task is None:
            _bad(f"unknown task: {task_id!r}", code="unknown_task")
        return copy.deepcopy(task)

    def list_tasks(self) -> list:
        return [copy.deepcopy(self._tasks[t])
                for t in sorted(self._tasks)]

    def remaining_budget(self, task_id) -> int:
        task = self.get(task_id)
        return task["budget"] - self._budget_spent.get(task_id, 0)

    def _check_acyclic(self, tasks):
        # Iterative DFS, deterministic order; unknown dependency
        # ids are leaves here (schedule refuses them precisely).
        WHITE, GREY, BLACK = 0, 1, 2
        colour = {t: WHITE for t in tasks}
        for root in sorted(tasks):
            if colour[root] != WHITE:
                continue
            stack = [(root, iter(sorted(
                tasks[root]["dependencies"])))]
            colour[root] = GREY
            path = [root]
            while stack:
                node, deps = stack[-1]
                advanced = False
                for dep in deps:
                    if dep not in tasks:
                        continue
                    if colour[dep] == GREY:
                        _bad("task dependency cycle: "
                             + " -> ".join(path + [dep]),
                             code="task_cycle")
                    if colour[dep] == WHITE:
                        colour[dep] = GREY
                        stack.append((dep, iter(sorted(
                            tasks[dep]["dependencies"]))))
                        path.append(dep)
                        advanced = True
                        break
                if not advanced:
                    colour[node] = BLACK
                    stack.pop()
                    path.pop()

    def schedule(self) -> list:
        """Deterministic topological order (Kahn, lexicographic
        tie-break on task_id). Same graph, same order, always."""
        for task in self._tasks.values():
            for dep in task["dependencies"]:
                if dep not in self._tasks:
                    _bad(f"task {task['task_id']} depends on "
                         f"unknown task {dep}",
                         code="unknown_task")
        self._check_acyclic(self._tasks)
        indegree = {t: 0 for t in self._tasks}
        dependents = {t: [] for t in self._tasks}
        for task in self._tasks.values():
            for dep in task["dependencies"]:
                indegree[task["task_id"]] += 1
                dependents[dep].append(task["task_id"])
        ready = sorted(t for t, d in indegree.items() if d == 0)
        order = []
        while ready:
            node = ready.pop(0)
            order.append(node)
            for child in sorted(dependents[node]):
                indegree[child] -= 1
                if indegree[child] == 0:
                    ready.append(child)
            ready.sort()
        if len(order) != len(self._tasks):  # pragma: no cover
            _bad("task dependency cycle", code="task_cycle")
        return order

    # -- execution -----------------------------------------------------
    def execute(self, executor, logical_now, signer_for=None,
                only=None) -> dict:
        """Run tasks in schedule order through ``executor(task)``.

        The executor is owner-supplied and is where registered
        tools actually run (in production, the owner's ``Hum``
        harness ``call`` -- approval, sentinel, capability gate,
        and audit underneath). This method enforces the graph
        rules around it: expiry, budget, write approval at the
        harness layer, and failure propagation (dependents of a
        failed/blocked task are ``blocked`` with
        ``task_dependency_failed`` and never execute; independent
        tasks still run). Returns {task_id: result_record};
        results are signed when ``signer_for(assignee)`` yields
        that agent's MachineIdentity."""
        _check_logical(logical_now)
        if not callable(executor):
            _bad("executor must be callable", code="bad_task")
        order = self.schedule()
        if only is not None:
            wanted = set(only)
            order = [t for t in order if t in wanted]
        results = {}
        status = {}
        for task_id in order:
            task = self._tasks[task_id]
            failed_deps = [d for d in task["dependencies"]
                           if status.get(d) != "completed"
                           and d in results]
            if failed_deps:
                result = _unsigned_result(
                    task, "failed", None,
                    {"error": "dependency did not complete: "
                              + ", ".join(sorted(failed_deps)),
                     "code": "task_dependency_failed"},
                    logical_now)
                results[task_id] = result
                status[task_id] = "blocked"
                self._tasks[task_id]["status"] = "blocked"
                self._audit("task_blocked", task_id,
                            {"code": "task_dependency_failed",
                             "dependencies": sorted(failed_deps)})
                continue
            if logical_now > task["expires_logical"]:
                result = self._finish(
                    task, "failed", None,
                    {"error": "task expired at logical "
                              f"{task['expires_logical']}",
                     "code": "task_expired"},
                    logical_now, signer_for)
                results[task_id] = result
                status[task_id] = "failed"
                continue
            if task["cost"] > self.remaining_budget(task_id):
                result = self._finish(
                    task, "failed", None,
                    {"error": "task budget exhausted",
                     "code": "budget_exhausted"},
                    logical_now, signer_for)
                results[task_id] = result
                status[task_id] = "failed"
                self._audit("task_refused", task_id,
                            {"code": "budget_exhausted",
                             "cost": task["cost"],
                             "remaining":
                                 self.remaining_budget(task_id)})
                continue
            if task["effect"] in ("write", "channel"):
                # Harness-layer owner approval for writes, in
                # addition to whatever the executor's own spine
                # requires. Refusal is a task failure, audited,
                # and propagates to dependents.
                try:
                    self._approve(
                        "harness.execute_write_task",
                        {"task_id": task_id, "tool": task["tool"],
                         "assignee": task["assignee"],
                         "args_hash": hash_value(task["args"])})
                except HarnessError as e:
                    result = self._finish(
                        task, "failed", None,
                        {"error": str(e), "code": e.code},
                        logical_now, signer_for)
                    results[task_id] = result
                    status[task_id] = "failed"
                    continue
            self._budget_spent[task_id] = \
                self._budget_spent.get(task_id, 0) + task["cost"]
            try:
                output = executor(copy.deepcopy(task))
                canonical_bytes(output)
            except Exception as e:
                code = getattr(e, "code", None)
                if not isinstance(code, str) or not code:
                    code = "tool_error"
                result = self._finish(
                    task, "failed", None,
                    {"error": f"{type(e).__name__}: {e}"[:512],
                     "code": code},
                    logical_now, signer_for)
                results[task_id] = result
                status[task_id] = "failed"
                continue
            result = self._finish(task, "completed", output, None,
                                  logical_now, signer_for)
            results[task_id] = result
            status[task_id] = "completed"
        return results

    def _finish(self, task, status, output, error, logical_now,
                signer_for):
        signer = signer_for(task["assignee"]) \
            if callable(signer_for) else None
        if signer is not None:
            result = make_result(signer, task, status, output,
                                 error, logical_now)
        else:
            result = _unsigned_result(task, status, output, error,
                                      logical_now)
        self._tasks[task["task_id"]]["status"] = status
        self._audit("task_" + status, task["task_id"],
                    {"agent": task["assignee"],
                     "output_hash": result["output_hash"],
                     "signed": signer is not None})
        return result

    def __len__(self):
        return len(self._tasks)

    def __contains__(self, task_id):
        return task_id in self._tasks


def _subject_record(assignee, registry):
    if registry is not None:
        return registry.require_active(assignee)["identity"]
    _bad("delegation requires a registry to bind the assignee "
         "identity", code="bad_delegation")


# ---------------------------------------------------------------------------
# Result attestation: signed result envelopes.
# ---------------------------------------------------------------------------

def _result_body(task, status, output, error, logical_tick,
                 signer_record):
    if status not in RESULT_STATUSES:
        _bad("result status unknown", code="bad_result")
    _check_logical(logical_tick)
    if status == "completed" and error is not None:
        _bad("completed result carries an error", code="bad_result")
    if status == "failed":
        if not isinstance(error, dict) \
                or set(error) - {"error", "code", "hint"} \
                or not isinstance(error.get("error"), str) \
                or not isinstance(error.get("code"), str):
            _bad("failed result needs a structured error",
                 code="bad_result")
        output = None
    if output is not None \
            and len(canonical_bytes(output)) > MAX_PAYLOAD_BYTES:
        _bad("result output too large", code="bad_result")
    chain = task.get("capability_chain") if isinstance(task, dict) \
        else None
    return {
        "format": RESULT_FORMAT,
        "task_id": task["task_id"],
        "agent": task["assignee"],
        "status": status,
        "output": copy.deepcopy(output),
        "error": copy.deepcopy(error),
        "output_hash": hash_value(output),
        "logical_tick": logical_tick,
        "capability_token_id":
            chain[-1]["token_id"] if chain else None,
        "signer": signer_record,
    }


def make_result(identity, task, status, output=None, error=None,
                logical_tick=0) -> dict:
    """A signed result envelope attesting ``task``'s outcome.
    The signer must be the task's assignee."""
    validate_task(task)
    if not isinstance(identity, MachineIdentity):
        _bad("result signer must be a MachineIdentity",
             code="bad_result")
    if identity.name != task["assignee"]:
        _bad("result signer is not the task assignee",
             code="agent_identity_mismatch")
    body = _result_body(task, status, output, error, logical_tick,
                        identity.public_record())
    body["sig"] = _sign(identity, _RESULT_DOMAIN, body)
    return validate_result(body)


def _unsigned_result(task, status, output, error, logical_tick):
    body = _result_body(task, status, output, error, logical_tick,
                        None)
    body["sig"] = None
    return validate_result(body)


def validate_result(result) -> dict:
    if not isinstance(result, dict) \
            or set(result) != _RESULT_FIELDS:
        _bad("result field set wrong", code="bad_result")
    if result["format"] != RESULT_FORMAT:
        _bad("unknown result format", code="bad_result")
    if not isinstance(result["task_id"], str) \
            or not _ID_RE.match(result["task_id"]):
        _bad("result task id malformed", code="bad_result")
    if not _is_name(result["agent"]):
        _bad("result agent malformed", code="bad_result")
    if result["status"] not in RESULT_STATUSES:
        _bad("result status unknown", code="bad_result")
    _check_logical(result["logical_tick"])
    if result["output_hash"] != hash_value(result["output"]):
        _bad("result output hash mismatch", code="bad_result")
    if result["capability_token_id"] is not None and not (
            isinstance(result["capability_token_id"], str)
            and _ID_RE.match(result["capability_token_id"])):
        _bad("result capability token id malformed",
             code="bad_result")
    if (result["signer"] is None) != (result["sig"] is None):
        _bad("result signer/signature presence mismatch",
             code="bad_result")
    if result["signer"] is not None:
        signer = _identity_record(result["signer"], "result signer")
        if signer["name"] != result["agent"]:
            _bad("result signer is not the agent",
                 code="agent_identity_mismatch")
        if not isinstance(result["sig"], str) or not result["sig"]:
            _bad("result signature malformed", code="bad_result")
    # Re-run the body rules (status/error/output shape).
    _result_body({"task_id": result["task_id"],
                  "assignee": result["agent"],
                  "capability_chain":
                      [{"token_id": result["capability_token_id"]}]
                      if result["capability_token_id"] else None},
                 result["status"], result["output"],
                 result["error"], result["logical_tick"],
                 result["signer"])
    return result


def verify_result(result, registry=None, peer_secrets=None,
                  expected_task=None) -> bool:
    """Verify a signed result envelope. Raises
    ``result_attestation_invalid`` (or ``unknown_agent`` /
    ``agent_identity_mismatch``) on any failure -- an unsigned or
    unverifiable result never verifies."""
    validate_result(result)
    if result["sig"] is None:
        _bad("result is unsigned; no attestation to verify",
             code="result_attestation_invalid")
    if expected_task is not None:
        validate_task(expected_task)
        if result["task_id"] != expected_task["task_id"] \
                or result["agent"] != expected_task["assignee"]:
            _bad("result does not attest the expected task",
                 code="result_attestation_invalid")
        chain = expected_task.get("capability_chain")
        expected_token = chain[-1]["token_id"] if chain else None
        if result["capability_token_id"] != expected_token:
            _bad("result capability token does not match task",
                 code="result_attestation_invalid")
    if registry is not None:
        record = registry.get(result["agent"])
        if record["identity"]["fingerprint"] != \
                result["signer"]["fingerprint"]:
            _bad("result signer fingerprint is not the "
                 "registered agent identity",
                 code="agent_identity_mismatch")
    if not _verify(result["signer"], _RESULT_DOMAIN,
                   _body(result), result["sig"], peer_secrets):
        _bad("result signature does not verify",
             code="result_attestation_invalid")
    return True


# ---------------------------------------------------------------------------
# Swarm stigmergy: decaying signal board, logical-clock decay.
# ---------------------------------------------------------------------------

def make_signal(identity, channel, kind, strength_milli,
                created_logical, expires_logical,
                decay_per_tick_milli=0, payload=None) -> dict:
    """A signed pheromone-style signal. Strength and decay are
    integer milliunits; decay is linear in logical ticks, so
    every peer computes the identical effective strength from the
    identical record -- no wall clock, no floats."""
    if not isinstance(identity, MachineIdentity):
        _bad("signal author must be a MachineIdentity",
             code="bad_signal")
    if not isinstance(channel, str) \
            or len(channel) > MAX_CHANNEL_LEN \
            or not _CHANNEL_RE.match(channel):
        _bad("signal channel malformed", code="bad_signal")
    if not isinstance(kind, str) or len(kind) > MAX_KIND_LEN \
            or not _NAME_RE.match(kind):
        _bad("signal kind malformed", code="bad_signal")
    if not _is_int(strength_milli) \
            or not 0 < strength_milli <= MAX_STRENGTH_MILLI:
        _bad("signal strength out of bounds", code="bad_signal")
    if not _is_int(decay_per_tick_milli) \
            or not 0 <= decay_per_tick_milli <= MAX_STRENGTH_MILLI:
        _bad("signal decay out of bounds", code="bad_signal")
    _check_logical(created_logical, "created_logical")
    _check_logical(expires_logical, "expires_logical")
    if expires_logical < created_logical:
        _bad("signal expires before creation", code="bad_signal")
    if payload is None:
        payload = {}
    if not isinstance(payload, dict) \
            or len(canonical_bytes(payload)) > MAX_PAYLOAD_BYTES:
        _bad("signal payload malformed or too large",
             code="bad_signal")
    body = {
        "format": SIGNAL_FORMAT,
        "channel": channel,
        "kind": kind,
        "strength_milli": strength_milli,
        "decay_per_tick_milli": decay_per_tick_milli,
        "created_logical": created_logical,
        "expires_logical": expires_logical,
        "payload": copy.deepcopy(payload),
        "author": identity.public_record(),
    }
    body["sig"] = _sign(identity, _SIGNAL_DOMAIN, body)
    body["signal_id"] = hash_value(body)
    # Canonical field order is irrelevant (canonical JSON sorts),
    # but keep the record shape exact for validation.
    signal = {k: body[k] for k in (
        "format", "signal_id", "channel", "kind",
        "strength_milli", "decay_per_tick_milli",
        "created_logical", "expires_logical", "payload",
        "author", "sig")}
    return validate_signal(signal)


def validate_signal(signal) -> dict:
    if not isinstance(signal, dict) \
            or set(signal) != _SIGNAL_FIELDS:
        _bad("signal field set wrong", code="bad_signal")
    if signal["format"] != SIGNAL_FORMAT:
        _bad("unknown signal format", code="bad_signal")
    body = {k: signal[k] for k in signal if k != "signal_id"}
    if signal["signal_id"] != hash_value(body):
        _bad("signal id does not match content", code="bad_signal")
    # Re-run shape rules via a probe author check.
    if not isinstance(signal["channel"], str) \
            or len(signal["channel"]) > MAX_CHANNEL_LEN \
            or not _CHANNEL_RE.match(signal["channel"]):
        _bad("signal channel malformed", code="bad_signal")
    if not isinstance(signal["kind"], str) \
            or len(signal["kind"]) > MAX_KIND_LEN \
            or not _NAME_RE.match(signal["kind"]):
        _bad("signal kind malformed", code="bad_signal")
    if not _is_int(signal["strength_milli"]) \
            or not 0 < signal["strength_milli"] \
            <= MAX_STRENGTH_MILLI:
        _bad("signal strength out of bounds", code="bad_signal")
    if not _is_int(signal["decay_per_tick_milli"]) \
            or not 0 <= signal["decay_per_tick_milli"] \
            <= MAX_STRENGTH_MILLI:
        _bad("signal decay out of bounds", code="bad_signal")
    _check_logical(signal["created_logical"], "created_logical")
    _check_logical(signal["expires_logical"], "expires_logical")
    if signal["expires_logical"] < signal["created_logical"]:
        _bad("signal expires before creation", code="bad_signal")
    if not isinstance(signal["payload"], dict) \
            or len(canonical_bytes(signal["payload"])) \
            > MAX_PAYLOAD_BYTES:
        _bad("signal payload malformed", code="bad_signal")
    _identity_record(signal["author"], "signal author")
    if not isinstance(signal["sig"], str) or not signal["sig"]:
        _bad("signal unsigned", code="bad_signal")
    return signal


def effective_strength(signal, logical_now) -> int:
    """Decayed strength in milliunits at a logical tick. Zero
    before creation, after expiry, or once decay consumes it."""
    validate_signal(signal)
    _check_logical(logical_now)
    if logical_now < signal["created_logical"] \
            or logical_now > signal["expires_logical"]:
        return 0
    age = logical_now - signal["created_logical"]
    return max(0, signal["strength_milli"]
               - signal["decay_per_tick_milli"] * age)


def verify_signal(signal, peer_secrets=None) -> bool:
    validate_signal(signal)
    body = {k: signal[k] for k in signal
            if k not in ("signal_id", "sig")}
    return _verify(signal["author"], _SIGNAL_DOMAIN, body,
                   signal["sig"], peer_secrets)


class SignalBoard(_Spine):
    """Pheromone-style decaying signal board. Posting and merging
    are owner-approved writes; snapshots are reads. Merge is set
    union by content-addressed signal_id with signature
    verification of every new signal -- commutative, idempotent,
    partition-tolerant, and fail-closed (one unverifiable signal
    refuses the whole merge, no partial state)."""

    def __init__(self, approver=None, audit=None, registry=None,
                 peer_secrets=None, node="harness"):
        super().__init__(approver=approver, audit=audit)
        self.registry = registry
        self.peer_secrets = peer_secrets
        self.node = node
        self._signals = {}

    def post(self, identity, channel, kind, strength_milli,
             created_logical, expires_logical,
             decay_per_tick_milli=0, payload=None) -> dict:
        signal = make_signal(
            identity, channel, kind, strength_milli,
            created_logical, expires_logical,
            decay_per_tick_milli, payload)
        self._admit([signal], "harness.post_signal")
        return copy.deepcopy(signal)

    def merge(self, signals, peer_secrets=None) -> dict:
        if not isinstance(signals, (list, tuple)) \
                or len(signals) > MAX_SIGNALS:
            _bad("signal merge batch malformed", code="bad_signal")
        return self._admit(list(signals), "harness.merge_signals",
                           peer_secrets=peer_secrets)

    def _admit(self, signals, action, peer_secrets=None):
        secrets_map = peer_secrets if peer_secrets is not None \
            else self.peer_secrets
        new = {}
        duplicates = 0
        for signal in signals:
            validate_signal(signal)
            sid = signal["signal_id"]
            if sid in self._signals or sid in new:
                duplicates += 1
                continue
            if not verify_signal(signal, secrets_map):
                self._audit("signal_refused", sid,
                            {"code": "bad_signal"})
                _bad("signal signature does not verify",
                     code="bad_signal")
            if self.registry is not None:
                record = self.registry.find(
                    signal["author"]["name"])
                if record is not None and record["identity"][
                        "fingerprint"] != signal["author"][
                        "fingerprint"]:
                    _bad("signal author fingerprint is not the "
                         "registered agent identity",
                         code="agent_identity_mismatch")
            new[sid] = copy.deepcopy(signal)
        if len(self._signals) + len(new) > MAX_SIGNALS:
            _bad("signal board full", code="too_large")
        if new:
            self._approve(action,
                          {"new_signals": len(new),
                           "channels": sorted(
                               {s["channel"]
                                for s in new.values()})})
            self._signals.update(new)
            self._audit("signals_merged", action,
                        {"added": len(new),
                         "duplicates": duplicates})
        return {"added": len(new), "duplicates": duplicates,
                "total": len(self._signals)}

    def snapshot(self, logical_now, channel=None) -> list:
        """Live signals at a logical tick, strongest first,
        deterministic tie-break (channel, kind, signal_id).
        Each entry carries its effective strength; the stored
        record is never mutated by decay."""
        _check_logical(logical_now)
        out = []
        for signal in self._signals.values():
            if channel is not None \
                    and signal["channel"] != channel:
                continue
            strength = effective_strength(signal, logical_now)
            if strength <= 0:
                continue
            entry = copy.deepcopy(signal)
            entry["effective_strength_milli"] = strength
            out.append(entry)
        out.sort(key=lambda s: (-s["effective_strength_milli"],
                                s["channel"], s["kind"],
                                s["signal_id"]))
        return out

    def export(self) -> dict:
        return {"format": BOARD_FORMAT, "node": self.node,
                "signals": [copy.deepcopy(self._signals[s])
                            for s in sorted(self._signals)]}

    def export_bundle(self, destination, logical_now,
                      identity=None, max_hops=64) -> dict:
        """Export the board as a DTN bundle (hum_bundle) with a
        logical-clock stamp -- store-carry-forward across a
        partition, no wall clock."""
        from hum_bundle import make_bundle
        _check_logical(logical_now)
        payload = {"hum": "0.2", "from": self.node,
                   "tool": "harness.signal_merge",
                   "args": {"board": self.export()},
                   "register": ".san", "base": 9}
        created = {"node": self.node, "lamport": logical_now,
                   "vector": {self.node: logical_now}}
        return make_bundle(self.node, destination, payload,
                           created=created, max_hops=max_hops,
                           identity=identity)

    def import_bundle(self, bundle, peer_secrets=None) -> dict:
        """Merge a board carried in a DTN bundle. Bundle integrity
        (content id, size) is validated by hum_bundle; every new
        signal signature is verified here; owner approval gates
        the merge write."""
        from hum_bundle import validate_bundle
        validate_bundle(bundle)
        payload = bundle.get("payload") or {}
        board = (payload.get("args") or {}).get("board") \
            if isinstance(payload, dict) else None
        if payload.get("tool") != "harness.signal_merge" \
                or not isinstance(board, dict) \
                or board.get("format") != BOARD_FORMAT \
                or not isinstance(board.get("signals"), list):
            _bad("bundle does not carry a harness signal board",
                 code="bad_signal")
        return self.merge(board["signals"],
                          peer_secrets=peer_secrets)

    def __len__(self):
        return len(self._signals)


# ---------------------------------------------------------------------------
# Quorum voting: m-of-n signed votes, equivocation detection.
# ---------------------------------------------------------------------------

def make_vote(identity, proposal_id, choice, logical_tick=0) -> dict:
    if not isinstance(identity, MachineIdentity):
        _bad("voter must be a MachineIdentity", code="bad_vote")
    if not isinstance(proposal_id, str) \
            or not 0 < len(proposal_id) <= 256:
        _bad("proposal id malformed", code="bad_vote")
    if not isinstance(choice, str) or not 0 < len(choice) <= 128:
        _bad("vote choice malformed", code="bad_vote")
    _check_logical(logical_tick)
    body = {
        "format": VOTE_FORMAT,
        "proposal_id": proposal_id,
        "voter": identity.name,
        "choice": choice,
        "logical_tick": logical_tick,
        "signer": identity.public_record(),
    }
    body["sig"] = _sign(identity, _VOTE_DOMAIN, body)
    return validate_vote(body)


def validate_vote(vote) -> dict:
    if not isinstance(vote, dict) or set(vote) != _VOTE_FIELDS:
        _bad("vote field set wrong", code="bad_vote")
    if vote["format"] != VOTE_FORMAT:
        _bad("unknown vote format", code="bad_vote")
    if not isinstance(vote["proposal_id"], str) \
            or not 0 < len(vote["proposal_id"]) <= 256:
        _bad("proposal id malformed", code="bad_vote")
    if not _is_name(vote["voter"]):
        _bad("voter malformed", code="bad_vote")
    if not isinstance(vote["choice"], str) \
            or not 0 < len(vote["choice"]) <= 128:
        _bad("vote choice malformed", code="bad_vote")
    _check_logical(vote["logical_tick"])
    signer = _identity_record(vote["signer"], "vote signer")
    if signer["name"] != vote["voter"]:
        _bad("vote signer is not the voter",
             code="agent_identity_mismatch")
    if not isinstance(vote["sig"], str) or not vote["sig"]:
        _bad("vote unsigned", code="bad_vote")
    return vote


def verify_vote(vote, peer_secrets=None) -> bool:
    validate_vote(vote)
    return _verify(vote["signer"], _VOTE_DOMAIN, _body(vote),
                   vote["sig"], peer_secrets)


class Quorum(_Spine):
    """m-of-n signed votes over one proposal, with equivocation
    detection. Eligible voters are a fixed roster of agent names
    (registry-bound when a registry is supplied). A voter signing
    two different choices is equivocation: both votes are kept as
    evidence, the voter is excluded from the tally, and
    ``tally`` reports it -- detection and attribution, honestly
    not Byzantine consensus."""

    def __init__(self, proposal_id, voters, threshold,
                 approver=None, audit=None, registry=None,
                 peer_secrets=None, deadline_logical=None):
        super().__init__(approver=approver, audit=audit)
        if not isinstance(proposal_id, str) \
                or not 0 < len(proposal_id) <= 256:
            _bad("proposal id malformed", code="bad_quorum")
        voters = list(voters or ())
        if not voters or len(voters) > MAX_AGENTS \
                or not all(_is_name(v) for v in voters) \
                or len(set(voters)) != len(voters):
            _bad("quorum voter roster malformed", code="bad_quorum")
        if not _is_int(threshold) \
                or not 1 <= threshold <= len(voters):
            _bad("quorum threshold out of bounds",
                 code="bad_quorum")
        if deadline_logical is not None:
            _check_logical(deadline_logical, "deadline_logical")
        self.proposal_id = proposal_id
        self.voters = sorted(voters)
        self.threshold = threshold
        self.registry = registry
        self.peer_secrets = peer_secrets
        self.deadline_logical = deadline_logical
        self._votes = {}          # voter -> [vote, ...] evidence
        if registry is not None:
            for voter in self.voters:
                registry.require_active(voter)

    def cast(self, identity, choice, logical_tick=0) -> dict:
        vote = make_vote(identity, self.proposal_id, choice,
                         logical_tick)
        return self._admit(vote)

    def import_vote(self, vote, peer_secrets=None) -> dict:
        validate_vote(vote)
        secrets_map = peer_secrets if peer_secrets is not None \
            else self.peer_secrets
        if not verify_vote(vote, secrets_map):
            _bad("vote signature does not verify", code="bad_vote")
        return self._admit(copy.deepcopy(vote), verified=True)

    def _admit(self, vote, verified=False):
        if vote["proposal_id"] != self.proposal_id:
            _bad("vote is for a different proposal",
                 code="bad_vote")
        if vote["voter"] not in self.voters:
            _bad(f"voter {vote['voter']!r} is not on the quorum "
                 f"roster", code="bad_vote")
        if self.deadline_logical is not None \
                and vote["logical_tick"] > self.deadline_logical:
            _bad("vote cast after the quorum deadline",
                 code="bad_vote")
        if self.registry is not None:
            record = self.registry.require_active(vote["voter"])
            if record["identity"]["fingerprint"] != \
                    vote["signer"]["fingerprint"]:
                _bad("vote signer fingerprint is not the "
                     "registered agent identity",
                     code="agent_identity_mismatch")
        if not verified and not verify_vote(
                vote, self.peer_secrets):
            _bad("vote signature does not verify", code="bad_vote")
        existing = self._votes.get(vote["voter"], [])
        if any(v == vote for v in existing):
            return {"status": "duplicate",
                    "voter": vote["voter"],
                    "choice": vote["choice"]}
        if existing and all(v["choice"] == vote["choice"]
                            for v in existing):
            _bad(f"voter {vote['voter']!r} already voted "
                 f"{vote['choice']!r}", code="duplicate_vote")
        if sum(len(v) for v in self._votes.values()) >= MAX_VOTES:
            _bad("quorum vote store full", code="too_large")
        self._approve("harness.cast_vote",
                      {"proposal_id": self.proposal_id,
                       "voter": vote["voter"],
                       "choice": vote["choice"]})
        self._votes.setdefault(vote["voter"], []).append(
            copy.deepcopy(vote))
        if len({v["choice"]
                for v in self._votes[vote["voter"]]}) > 1:
            self._audit("equivocation_detected", vote["voter"],
                        {"code": "equivocation_detected",
                         "proposal_id": self.proposal_id,
                         "choices": sorted(
                             {v["choice"] for v in
                              self._votes[vote["voter"]]})})
            return {"status": "equivocation",
                    "voter": vote["voter"],
                    "choice": vote["choice"],
                    "code": "equivocation_detected"}
        self._audit("vote_cast", vote["voter"],
                    {"proposal_id": self.proposal_id,
                     "choice": vote["choice"]})
        return {"status": "counted", "voter": vote["voter"],
                "choice": vote["choice"]}

    def equivocations(self) -> list:
        out = []
        for voter in sorted(self._votes):
            choices = sorted({v["choice"]
                              for v in self._votes[voter]})
            if len(choices) > 1:
                out.append({
                    "voter": voter, "choices": choices,
                    "code": "equivocation_detected",
                    "evidence": copy.deepcopy(
                        self._votes[voter])})
        return out

    def tally(self) -> dict:
        """Deterministic tally. Equivocating voters are excluded;
        a choice reaches quorum at ``threshold`` counted votes.
        ``decision`` is the winning choice or None -- never a
        guess between tied sub-threshold choices."""
        counts = {}
        counted = []
        excluded = []
        for voter in sorted(self._votes):
            choices = {v["choice"] for v in self._votes[voter]}
            if len(choices) > 1:
                excluded.append(voter)
                continue
            choice = next(iter(choices))
            counts[choice] = counts.get(choice, 0) + 1
            counted.append(voter)
        winners = sorted(c for c, n in counts.items()
                         if n >= self.threshold)
        decision = winners[0] if len(winners) == 1 else None
        return {
            "format": QUORUM_FORMAT,
            "proposal_id": self.proposal_id,
            "threshold": self.threshold,
            "roster": list(self.voters),
            "counts": {c: counts[c] for c in sorted(counts)},
            "counted_voters": counted,
            "equivocating_voters": excluded,
            "decision": decision,
            "quorum_reached": decision is not None,
        }

    def require_decision(self) -> str:
        tally = self.tally()
        if tally["equivocating_voters"]:
            self._audit("quorum_refused", self.proposal_id,
                        {"code": "equivocation_detected",
                         "voters": tally["equivocating_voters"]})
        if not tally["quorum_reached"]:
            _bad(f"quorum not reached for "
                 f"{self.proposal_id!r}: {tally['counts']} "
                 f"(threshold {self.threshold})",
                 code="quorum_not_reached")
        return tally["decision"]


# ---------------------------------------------------------------------------
# Facade: one harness coordinating registry + graph + board + quorums.
# ---------------------------------------------------------------------------

class Harness(_Spine):
    """The orchestration layer as one object: an agent registry,
    a task graph, a signal board, and quorums, sharing one owner
    approver and one audit log. Local agent identities the owner
    operates may be held (``hold_identity``) so delegated results
    can be attested; identities are never serialised by this
    module. Execution still runs only through the owner's
    executor / registered tools."""

    def __init__(self, approver=None, audit=None,
                 trusted_roots=None, peer_secrets=None,
                 node="harness"):
        super().__init__(approver=approver, audit=audit)
        self.node = node
        self.peer_secrets = peer_secrets
        self.registry = AgentRegistry(
            approver=approver, audit=self._forward_audit,
            peer_secrets=peer_secrets)
        self.graph = TaskGraph(
            approver=approver, audit=self._forward_audit,
            registry=self.registry, trusted_roots=trusted_roots,
            peer_secrets=peer_secrets)
        self.board = SignalBoard(
            approver=approver, audit=self._forward_audit,
            registry=self.registry, peer_secrets=peer_secrets,
            node=node)
        self._quorums = {}
        self._identities = {}

    def _forward_audit(self, entry):
        # Components audit with their own sequence; the facade
        # log records the same event under the facade sequence.
        self._audit(entry["kind"], entry["name"], entry["detail"])

    # -- agents ---------------------------------------------------------
    def register_agent(self, identity, tools=(), roles=(),
                       registered_logical=0, hold=True) -> dict:
        record = self.registry.register_agent(
            identity, tools, roles, registered_logical)
        if hold and isinstance(identity, MachineIdentity):
            self._identities[identity.name] = identity
        return record

    def hold_identity(self, identity):
        if not isinstance(identity, MachineIdentity):
            _bad("held identity must be a MachineIdentity",
                 code="bad_agent")
        record = self.registry.require_active(identity.name)
        if record["identity"]["fingerprint"] != \
                identity.fingerprint:
            _bad("held identity does not match the registered "
                 "agent", code="agent_identity_mismatch")
        self._identities[identity.name] = identity

    def signer_for(self, agent_name):
        return self._identities.get(agent_name)

    # -- tasks ------------------------------------------------------------
    def create_task(self, **kwargs) -> dict:
        return self.graph.create_task(**kwargs)

    def delegate_task(self, parent_task_id, delegator_name,
                      **kwargs) -> dict:
        identity = self._identities.get(delegator_name)
        if identity is None:
            _bad(f"no held identity for delegator "
                 f"{delegator_name!r}; delegation must be signed "
                 f"by the parent assignee",
                 code="bad_delegation")
        return self.graph.delegate_task(
            parent_task_id, identity, **kwargs)

    def execute(self, executor, logical_now, only=None) -> dict:
        return self.graph.execute(
            executor, logical_now, signer_for=self.signer_for,
            only=only)

    def verify_result(self, result, expected_task=None) -> bool:
        return verify_result(
            result, registry=self.registry,
            peer_secrets=self.peer_secrets,
            expected_task=expected_task)

    # -- signals ------------------------------------------------------------
    def post_signal(self, agent_name, channel, kind,
                    strength_milli, created_logical,
                    expires_logical, decay_per_tick_milli=0,
                    payload=None) -> dict:
        identity = self._identities.get(agent_name)
        if identity is None:
            _bad(f"no held identity for agent {agent_name!r}",
                 code="bad_signal")
        return self.board.post(
            identity, channel, kind, strength_milli,
            created_logical, expires_logical,
            decay_per_tick_milli, payload)

    # -- quorums ------------------------------------------------------------
    def open_quorum(self, proposal_id, voters, threshold,
                    deadline_logical=None) -> Quorum:
        if proposal_id in self._quorums:
            _bad(f"quorum {proposal_id!r} already open",
                 code="bad_quorum")
        quorum = Quorum(
            proposal_id, voters, threshold,
            approver=self.approver, audit=self._forward_audit,
            registry=self.registry,
            peer_secrets=self.peer_secrets,
            deadline_logical=deadline_logical)
        self._quorums[proposal_id] = quorum
        self._audit("quorum_opened", proposal_id,
                    {"voters": quorum.voters,
                     "threshold": threshold})
        return quorum

    def quorum(self, proposal_id) -> Quorum:
        quorum = self._quorums.get(proposal_id)
        if quorum is None:
            _bad(f"unknown quorum: {proposal_id!r}",
                 code="bad_quorum")
        return quorum


__all__ = [
    "HARNESS_VERSION", "AGENT_FORMAT", "TASK_FORMAT",
    "RESULT_FORMAT", "SIGNAL_FORMAT", "VOTE_FORMAT",
    "QUORUM_FORMAT", "BOARD_FORMAT", "TASK_STATUSES",
    "RESULT_STATUSES", "HarnessError", "hash_value",
    "make_agent_record", "validate_agent_record", "AgentRegistry",
    "make_task", "validate_task", "verify_task_signature",
    "TaskGraph", "make_result", "validate_result",
    "verify_result", "make_signal", "validate_signal",
    "effective_strength", "verify_signal", "SignalBoard",
    "make_vote", "validate_vote", "verify_vote", "Quorum",
    "Harness",
]
