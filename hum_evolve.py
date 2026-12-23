"""Recursive self-improvement inside the spine for .hum (v3.3).

The harness improving the harness, safely. An :class:`Evolver`
holds the owner's harness components -- manifests, policies,
prompts-as-data, and tool registrations -- as versioned *data*,
and runs every change through one cycle:

    propose -> probe (sandbox) -> owner approval -> apply
    rollback to any prior version, at any time, owner-approved

Constitutional invariants, unchanged by evolution:

- Proposals are data, never code. Nothing in this module executes,
  imports, or evaluates proposal content. A manifest component is
  parsed (data), a policy component is JSON-parsed (data), a
  prompt is text, a tool registration is a declaration record.
  Applying a proposal changes stored bytes and nothing else; what
  the owner later does with those bytes runs through the owner's
  own spine, as always.
- Owner approval is never bypassed. Apply and rollback are
  ``.san`` writes: no approver, a refusal, or an approver that
  raises refuses before any state changes, exactly as the core
  harness behaves. A capability token never substitutes for
  approval, a passing probe never substitutes for approval, and
  evolution has no code path that changes the approver, mints or
  widens a capability, or edits the audit log. A policy component
  that *says* approval is off is inert text: nothing here reads
  policy content to grant anything.
- Probing precedes approval. A proposal is first applied to a
  sandboxed deep copy of the component state and scored against a
  declarative, owner-supplied task suite (contains / equals /
  manifest-tool / JSON-value checks with integer weights). The
  real state hash is verified unchanged across the probe. Only a
  stored, passing probe report bound to the exact proposal, base
  version, and candidate hash lets apply even ask for approval;
  a fabricated or failed report refuses (``probe_required`` /
  ``probe_failed``).
- Proposers are capability-attenuated. A proposal carries a
  capability chain whose leaf subject is the proposer, whose
  scope covers ``evolve.propose`` (and nothing here ever widens
  it), with the write effect on the ``.san`` register, an expiry
  no earlier than the proposal's, and a use budget no smaller
  than the proposal budget. Attenuation is re-verified link by
  link. When bound to a ``hum_harness.Harness``, proposing
  delegates a child task through the harness instead: the child
  token is narrowed by ``hum_capability.delegate``, its budget is
  deducted from the parent task's remaining budget, and its
  expiry may not outlive the parent -- budget and expiry enforced
  by harness delegation, widening refused with the capability
  layer's precise ``widening_*`` codes.
- History is hash-chained and append-only. Every applied version
  (genesis, apply, rollback) records the full component state,
  its state hash, the previous version's hash, and its own hash
  over domain-separated canonical JSON. Rollback appends a new
  version whose component bytes are byte-identical to the target
  version's; history is never truncated or rewritten. A tampered
  history refuses (``history_tampered``) before any further
  write. Apply is atomic: the candidate state is built and
  validated beside the live state and swapped in under a lock in
  one step; every refusal leaves the live bytes untouched.
- Reserved surface. The ``evolve.*`` tools are the spine's own:
  a manifest or tool-registration component may not redefine one
  with a different register or effect (``bad_component``), so a
  proposal cannot re-declare ``evolve.apply`` as an unapproved
  read.
- No wall-clock authority, no hand-rolled crypto. Expiry is
  logical ticks; hashes are SHA-256 (hashlib) over strict
  canonical JSON (``hum_capability.canonical_bytes``),
  domain-separated per record kind; proposal signatures reuse
  ``hum_identity.MachineIdentity`` (Ed25519 via OpenSSL when
  available, HMAC-SHA256 pairwise otherwise, unverifiable
  reported as unverifiable, never pretend-verified).
- Audited. Every proposal, probe, approval grant/denial, apply,
  rollback, and gate refusal appends to the audit log with
  payloads identified by hash, never raw content.

Self-description: :func:`self_description` generates the .hum
manifest describing .hum itself -- evolve tools, registers,
effects, modules, protocol versions, machine capabilities, error
registry, schemas -- from the owning registries, drift-tested
against the tree. :func:`self_handshake` lets a machine handshake
with itself and enumerate its own surface (the core ``Machine``
refuses to peer with itself; this is the honest self-check that
replaces that refusal for introspection, granting nothing).

Honest limits (full list in SPEC-v3.3-evolve.md): the probe suite
is only as meaningful as the checks the owner writes -- a passing
probe proves the declared checks, not that the change is wise,
which is why approval still gates apply. Probe scoring is
declarative data checking, deliberately not execution of the
candidate harness; owners who want behavioural probing run their
own executor against a sandboxed copy and encode the outcome as
suite checks. Budgets and use-counts are only as strong as the
state the owner shares, the same honest shape as harness
accounting. Component contents are stored in memory in this
layer; persisting the exported history is the owner's act, and
reloading it re-verifies the whole chain fail-closed.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets
import threading

try:
    import hum as _hum
    from hum import HumError, Param, ToolDef
    from hum_capability import (
        CapabilityError, canonical_bytes, check_attenuation,
        is_tool_name, scope_matches, validate_token, verify_chain)
    from hum_identity import MachineIdentity
except ImportError:  # pragma: no cover - package-relative fallback
    from . import hum as _hum
    from .hum import HumError, Param, ToolDef
    from .hum_capability import (
        CapabilityError, canonical_bytes, check_attenuation,
        is_tool_name, scope_matches, validate_token, verify_chain)
    from .hum_identity import MachineIdentity

EVOLVE_VERSION = "1"
PROPOSAL_FORMAT = "hum-evolve-proposal/1"
PROBE_FORMAT = "hum-evolve-probe/1"
PROBE_SUITE_FORMAT = "hum-evolve-probe-suite/1"
VERSION_FORMAT = "hum-evolve-version/1"
SELF_DESCRIPTION_FORMAT = "hum-self-description/1"
SELF_HANDSHAKE_FORMAT = "hum-self-handshake/1"

COMPONENT_KINDS = ("manifest", "policy", "prompt",
                   "tool_registration")
OPERATIONS = ("upsert", "delete")
PROPOSAL_STATUSES = ("proposed", "probed_pass", "probed_fail",
                     "applied")
PROBE_TASK_KINDS = ("contains", "not_contains", "equals",
                    "exists", "absent", "manifest_tool",
                    "json_equals")
REGISTERS = (".san", ".kun", ".chan", ".hum")
EFFECTS = ("read", "write", "channel")
REGISTER_GLOSSES = {
    ".san": "humble-stateful write: declared, owner-approved, "
            "fail-closed, audited",
    ".kun": "direct/fast read: no mutation, audited",
    ".chan": "receiving/channel: streams and subscriptions, "
             "audited; a channel that writes stays .san",
    ".hum": "combined composition: harness over harness, "
            "recursively",
}
# Machine capabilities, mirrored from hum.Machine and drift-tested
# against a live instance (test_hum_v33.py).
MACHINE_CAPABILITIES = ("sealed-v1", "session-v1", "session-v2",
                        "padding", "sealed-stream",
                        "alg-negotiation-v1", "pq-exchange-v1")
EVOLVE_CAPABILITIES = ("evolve-proposal/1", "evolve-probe/1",
                       "evolve-version/1", "self-description/1",
                       "self-handshake/1")
# Public modules, drift-tested against the tree and the README
# module index. hum_evolve describes itself as one of them.
MODULES = (
    "hum", "hum_adapters", "hum_algorithms", "hum_binary",
    "hum_bundle", "hum_capability", "hum_codegen", "hum_compile",
    "hum_conformance", "hum_crypto", "hum_deploy", "hum_errors",
    "hum_evolve",
    "hum_fuzz", "hum_grammar", "hum_harness", "hum_harness2",
    "hum_identity", "hum_infras", "hum_ir", "hum_limits",
    "hum_mcp", "hum_migrate", "hum_observability", "hum_rosetta",
    "hum_routing", "hum_sandbox", "hum_schema", "hum_session",
)

# Resource caps: hostile input must not allocate unboundedly.
MAX_COMPONENTS = 1024
MAX_CONTENT_BYTES = 262144
MAX_PROPOSALS = 4096
MAX_VERSIONS = 16384
MAX_SUITE_TASKS = 256
MAX_TASK_WEIGHT = 1000
MAX_NAME_LEN = 128
MAX_RATIONALE_LEN = 512
MAX_BUDGET = 10 ** 12
MAX_LOGICAL = 10 ** 15
MAX_AUDIT_ENTRIES = 100_000

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[0-9a-f]{32,64}$")
_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TYPE_NAME_RE = re.compile(r"^[\w.\[\]]+$")

_PROPOSAL_DOMAIN = b"hum-evolve-proposal-v1\0"
_PROBE_DOMAIN = b"hum-evolve-probe-v1\0"
_VERSION_DOMAIN = b"hum-evolve-version-v1\0"
_STATE_DOMAIN = b"hum-evolve-state-v1\0"
_CONTENT_DOMAIN = b"hum-evolve-content-v1\0"
_HASH_DOMAIN = b"hum-evolve-hash-v1\0"
_GENESIS_PREV = "0" * 64

_PROPOSAL_FIELDS = frozenset({
    "format", "proposal_id", "proposer", "component", "kind",
    "operation", "base_version", "base_hash", "content",
    "content_hash", "rationale", "created_logical",
    "expires_logical", "budget", "capability_chain", "task_id",
    "sig"})
_PROBE_FIELDS = frozenset({
    "format", "proposal_id", "suite_name", "suite_hash",
    "base_version", "candidate_hash", "baseline_score_milli",
    "candidate_score_milli", "threshold_milli", "min_gain_milli",
    "passed", "results", "logical_tick", "probe_hash"})
_VERSION_FIELDS = frozenset({
    "format", "version", "parent_version", "prev_hash",
    "state_hash", "components", "change", "logical_tick", "hash"})


def _tool(name, register, effect, params, doc):
    tool = ToolDef(name=name, language="hum", register=register,
                   effect=effect,
                   params=[Param(name=p, type=t) for p, t in params],
                   returns="object", doc=doc)
    tool.layers = _hum.suggest_layers(tool)
    return tool


# The evolve surface as data. Docs carry the effect verb so the
# manifest round-trips through parse_manifest with identical
# semantics (inference reads the verbiage): write tools say
# "write", read tools say "read" and no write/channel verb.
EVOLVE_TOOLS = (
    _tool("evolve.propose", ".san", "write",
          (("component", "string"), ("kind", "string"),
           ("content", "string")),
          "create a write proposal as data for probing"),
    _tool("evolve.probe", ".kun", "read",
          (("proposal_id", "string"), ("suite", "object"),
           ("logical_now", "integer")),
          "read a scored sandbox probe of a proposal"),
    _tool("evolve.apply", ".san", "write",
          (("proposal_id", "string"), ("probe_hash", "string"),
           ("logical_now", "integer")),
          "write an approved probed proposal as a new version"),
    _tool("evolve.rollback", ".san", "write",
          (("version", "integer"), ("logical_now", "integer")),
          "write a restored prior version byte-identical"),
    _tool("evolve.describe", ".kun", "read", (),
          "read the self description of this surface"),
    _tool("evolve.history", ".kun", "read", (),
          "read the hash-chained version history summary"),
    _tool("evolve.handshake", ".hum", "read", (),
          "read a self handshake enumerating this surface"),
)
# Tools installable as Hum callables; evolve.propose is API-only
# because it is identity- and capability-bearing (a JSON call
# cannot carry a MachineIdentity), and is labelled as such.
_HUM_CALLABLE = frozenset({
    "evolve.probe", "evolve.apply", "evolve.rollback",
    "evolve.describe", "evolve.history", "evolve.handshake"})
RESERVED_TOOLS = {t.name: (t.register, t.effect)
                  for t in EVOLVE_TOOLS}


class EvolveError(HumError):
    """Structured evolve failure: stable machine-readable code."""
    code = "evolve_error"


def _bad(message, code="evolve_error", hint=None):
    raise EvolveError(message, code=code, hint=hint)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_name(v):
    return isinstance(v, str) and 0 < len(v) <= MAX_NAME_LEN \
        and bool(_NAME_RE.match(v)) \
        and ".." not in v.split("/")


def _check_logical(v, what="logical tick", code="bad_proposal"):
    if not _is_int(v) or not 0 <= v <= MAX_LOGICAL:
        _bad(f"{what} out of bounds", code=code)
    return v


def hash_value(value) -> str:
    """SHA-256 of the canonical form, domain-separated."""
    return hashlib.sha256(
        _HASH_DOMAIN + canonical_bytes(value)).hexdigest()


def content_hash(content: str) -> str:
    return hashlib.sha256(
        _CONTENT_DOMAIN + content.encode("utf-8")).hexdigest()


def _identity_record(value, what="identity"):
    if isinstance(value, MachineIdentity):
        value = value.public_record()
    if not isinstance(value, dict) \
            or set(value) != {"name", "backend", "fingerprint",
                              "public_key"}:
        _bad(f"{what} record malformed", code="bad_proposal")
    if not _is_name(value["name"]) \
            or value["backend"] not in ("ed25519-openssl", "hmac") \
            or not isinstance(value["fingerprint"], str) \
            or not _HEX64_RE.match(value["fingerprint"]) \
            or not (value["public_key"] is None
                    or isinstance(value["public_key"], str)):
        _bad(f"{what} record malformed", code="bad_proposal")
    if value["backend"] == "ed25519-openssl" \
            and not value["public_key"]:
        _bad(f"{what} record missing public key",
             code="bad_proposal")
    return copy.deepcopy(value)


def _peer_secret(peer_secrets, record):
    if not isinstance(peer_secrets, dict):
        return None
    if record["fingerprint"] in peer_secrets:
        return peer_secrets[record["fingerprint"]]
    return peer_secrets.get(record["name"])


# ---------------------------------------------------------------------------
# Components: the versioned data the harness improves.
# ---------------------------------------------------------------------------

def validate_component(name, kind, content) -> dict:
    """Validate one component's data shape. Parsing is not
    execution: manifest text is parsed into definitions, policy
    and tool-registration text is JSON-parsed, prompts are text.
    Returns the canonical component record."""
    if not _is_name(name):
        _bad(f"component name malformed: {name!r}",
             code="bad_component")
    if kind not in COMPONENT_KINDS:
        _bad(f"component kind unknown: {kind!r}",
             code="bad_component",
             hint="Kinds: " + ", ".join(COMPONENT_KINDS))
    if not isinstance(content, str) or "\x00" in content \
            or len(content.encode("utf-8")) > MAX_CONTENT_BYTES:
        _bad("component content malformed or too large",
             code="bad_component")
    if kind == "manifest":
        try:
            tools = _hum.parse_manifest(content)
        except HumError as e:
            _bad(f"manifest component does not parse: {e}",
                 code="bad_component")
        if not tools:
            _bad("manifest component declares no tools",
                 code="bad_component")
        for tool in tools:
            reserved = RESERVED_TOOLS.get(tool.name)
            if reserved is not None and reserved != (
                    tool.register, tool.effect):
                _bad(f"manifest component redefines reserved "
                     f"tool {tool.name} as {tool.register}/"
                     f"{tool.effect}; the spine surface is not "
                     f"evolvable", code="bad_component")
    elif kind == "policy":
        try:
            value = json.loads(content)
        except ValueError:
            _bad("policy component is not JSON",
                 code="bad_component")
        if not isinstance(value, dict):
            _bad("policy component must be a JSON object",
                 code="bad_component")
        try:
            canonical_bytes(value)
        except CapabilityError:
            _bad("policy component is not canonicalizable JSON",
                 code="bad_component")
    elif kind == "tool_registration":
        try:
            value = json.loads(content)
        except ValueError:
            _bad("tool registration component is not JSON",
                 code="bad_component")
        _validate_tool_registration(value)
    # prompt: bounded text, already checked. Prompts are data.
    return {"kind": kind, "content": content,
            "content_hash": content_hash(content)}


def _validate_tool_registration(value):
    fields = {"tool", "register", "effect", "params",
              "returns", "doc"}
    if not isinstance(value, dict) or set(value) != fields:
        _bad("tool registration field set wrong",
             code="bad_component")
    if not is_tool_name(value["tool"]):
        _bad("tool registration tool name malformed",
             code="bad_component")
    if value["register"] not in REGISTERS \
            or value["effect"] not in EFFECTS:
        _bad("tool registration register/effect unknown",
             code="bad_component")
    if value["effect"] == "write" and value["register"] != ".san":
        _bad("a write tool registration must ride .san",
             code="bad_component",
             hint="Writes are declared and owner-approved; "
                  "evolution cannot re-register one as a read.")
    if value["effect"] == "channel" \
            and value["register"] != ".chan":
        _bad("a channel tool registration must ride .chan",
             code="bad_component")
    reserved = RESERVED_TOOLS.get(value["tool"])
    if reserved is not None and reserved != (
            value["register"], value["effect"]):
        _bad(f"tool registration redefines reserved tool "
             f"{value['tool']}; the spine surface is not "
             f"evolvable", code="bad_component")
    params = value["params"]
    if not isinstance(params, list) or len(params) > 64:
        _bad("tool registration params malformed",
             code="bad_component")
    seen = set()
    for param in params:
        if not isinstance(param, dict) \
                or set(param) != {"name", "type", "required"} \
                or not isinstance(param["name"], str) \
                or not _PARAM_NAME_RE.match(param["name"]) \
                or param["name"] in seen \
                or not isinstance(param["type"], str) \
                or not _TYPE_NAME_RE.match(param["type"]) \
                or not isinstance(param["required"], bool):
            _bad("tool registration param malformed",
                 code="bad_component")
        seen.add(param["name"])
    if not isinstance(value["returns"], str) \
            or not _TYPE_NAME_RE.match(value["returns"]) \
            or not isinstance(value["doc"], str) \
            or len(value["doc"]) > 4096 \
            or any(c in value["doc"] for c in "{}") \
            or len(value["doc"].splitlines()) > 1:
        _bad("tool registration returns/doc malformed",
             code="bad_component")


def _validate_components(components) -> dict:
    """Normalise {name: {kind, content}} to canonical records."""
    if components is None:
        components = {}
    if not isinstance(components, dict) \
            or len(components) > MAX_COMPONENTS:
        _bad("components malformed or too many",
             code="bad_component")
    out = {}
    for name in sorted(components):
        entry = components[name]
        if not isinstance(entry, dict) \
                or not set(entry) <= {"kind", "content",
                                      "content_hash"} \
                or "kind" not in entry or "content" not in entry:
            _bad(f"component {name!r} malformed",
                 code="bad_component")
        record = validate_component(name, entry["kind"],
                                    entry["content"])
        if "content_hash" in entry \
                and entry["content_hash"] != record["content_hash"]:
            _bad(f"component {name!r} content hash mismatch",
                 code="bad_component")
        out[name] = record
    return out


def state_bytes(components) -> bytes:
    """Canonical bytes of a component state: the byte identity
    rollback restores and refusals preserve."""
    records = _validate_components(components)
    return canonical_bytes(
        {name: {"kind": r["kind"], "content": r["content"]}
         for name, r in records.items()})


def state_hash(components) -> str:
    return hashlib.sha256(
        _STATE_DOMAIN + state_bytes(components)).hexdigest()


# ---------------------------------------------------------------------------
# Proposals: signed, capability-attenuated data.
# ---------------------------------------------------------------------------

def _chain_leaf(chain, trusted_roots=None, peer_secrets=None):
    """Structural + attenuation validation of a capability chain;
    full signature/root verification when trusted roots are
    configured. Returns the leaf token. Widening keeps the
    capability layer's precise widening_* code."""
    if not isinstance(chain, list) or not chain or len(chain) > 17:
        _bad("capability chain malformed", code="bad_proposal")
    try:
        for token in chain:
            validate_token(token)
        for parent, child in zip(chain, chain[1:]):
            check_attenuation(parent, child)
            if child["parent"]["token_id"] != parent["token_id"]:
                _bad("capability chain link broken",
                     code="bad_proposal")
        if trusted_roots is not None:
            verify_chain(chain, trusted_roots,
                         peer_secrets=peer_secrets)
    except CapabilityError as e:
        _bad(str(e), code=e.code, hint=e.hint)
    return chain[-1]


def _caveat(token, kind):
    for caveat in token["caveats"]:
        if caveat["kind"] == kind:
            return caveat["value"]
    return None


def _check_proposer_token(proposal, trusted_roots=None,
                          peer_secrets=None):
    """The proposer's attenuated token must cover exactly the
    propose act: scope evolve.propose, write effect, .san
    register, expiry and use budget covering the proposal. It
    grants nothing else here, and apply never consults it --
    approval is the owner's, not the token's."""
    leaf = _chain_leaf(proposal["capability_chain"],
                       trusted_roots, peer_secrets)
    subject = leaf["subject"]
    proposer = proposal["proposer"]
    if subject["name"] != proposer["name"] \
            or subject["fingerprint"] != proposer["fingerprint"]:
        _bad("capability leaf subject is not the proposer",
             code="bad_proposal")
    if not any(scope_matches(p, "evolve.propose")
               for p in leaf["scope"]):
        _bad("proposer token scope does not cover evolve.propose",
             code="scope_denied")
    if "write" not in leaf["effects"]:
        _bad("proposer token does not grant the write effect",
             code="effect_denied")
    if ".san" not in leaf["registers"]:
        _bad("proposer token does not grant the .san register",
             code="register_denied")
    token_expiry = _caveat(leaf, "expires_logical")
    if token_expiry is not None \
            and proposal["expires_logical"] > token_expiry:
        _bad("proposal expiry outlives its capability token",
             code="bad_proposal")
    not_before = _caveat(leaf, "not_before_logical")
    if not_before is not None \
            and proposal["created_logical"] < not_before:
        _bad("proposal predates its capability token",
             code="bad_proposal")
    uses = _caveat(leaf, "max_uses")
    if uses is not None and proposal["budget"] > uses:
        _bad("proposal budget exceeds capability use budget",
             code="budget_exhausted")
    return leaf


def make_proposal(proposer_identity, *, component, kind,
                  base_version, base_hash, expires_logical, budget,
                  capability_chain, operation="upsert",
                  content=None, rationale="", created_logical=0,
                  proposal_id=None, task_id=None) -> dict:
    """Build and sign a proposal record. Signing binds the
    proposer identity to the exact data; the record is still
    only data -- admission, probing, approval, and apply are
    separate gates in :class:`Evolver`."""
    if not isinstance(proposer_identity, MachineIdentity):
        _bad("proposer must be a MachineIdentity",
             code="bad_proposal",
             hint="A bare public record cannot prove possession; "
                  "propose with the identity or import a signed "
                  "proposal.")
    if proposal_id is None:
        proposal_id = secrets.token_hex(16)
    proposal = {
        "format": PROPOSAL_FORMAT,
        "proposal_id": proposal_id,
        "proposer": proposer_identity.public_record(),
        "component": component,
        "kind": kind,
        "operation": operation,
        "base_version": base_version,
        "base_hash": base_hash,
        "content": content,
        "content_hash": (content_hash(content)
                         if isinstance(content, str) else None),
        "rationale": rationale,
        "created_logical": created_logical,
        "expires_logical": expires_logical,
        "budget": budget,
        "capability_chain": copy.deepcopy(capability_chain),
        "task_id": task_id,
        "sig": None,
    }
    body = {k: v for k, v in proposal.items() if k != "sig"}
    proposal["sig"] = {
        "signer": proposer_identity.public_record(),
        "signature": proposer_identity.sign(
            _PROPOSAL_DOMAIN + canonical_bytes(body)),
    }
    return validate_proposal(proposal)


def validate_proposal(proposal) -> dict:
    if not isinstance(proposal, dict) \
            or set(proposal) != _PROPOSAL_FIELDS:
        _bad("proposal field set wrong", code="bad_proposal")
    if proposal["format"] != PROPOSAL_FORMAT:
        _bad("unknown proposal format", code="bad_proposal")
    if not isinstance(proposal["proposal_id"], str) \
            or not _ID_RE.match(proposal["proposal_id"]):
        _bad("proposal id malformed", code="bad_proposal")
    proposer = _identity_record(proposal["proposer"], "proposer")
    if not _is_name(proposal["component"]):
        _bad("proposal component name malformed",
             code="bad_proposal")
    if proposal["kind"] not in COMPONENT_KINDS:
        _bad("proposal kind unknown", code="bad_proposal")
    if proposal["operation"] not in OPERATIONS:
        _bad("proposal operation unknown", code="bad_proposal")
    if not _is_int(proposal["base_version"]) \
            or not 0 <= proposal["base_version"] <= MAX_VERSIONS:
        _bad("proposal base_version out of bounds",
             code="bad_proposal")
    if proposal["base_hash"] is not None and not (
            isinstance(proposal["base_hash"], str)
            and _HEX64_RE.match(proposal["base_hash"])):
        _bad("proposal base_hash malformed", code="bad_proposal")
    if proposal["operation"] == "upsert":
        # Content validity is component validity (data parsing).
        record = validate_component(proposal["component"],
                                    proposal["kind"],
                                    proposal["content"])
        if proposal["content_hash"] != record["content_hash"]:
            _bad("proposal content hash mismatch",
                 code="bad_proposal")
    else:
        if proposal["content"] is not None \
                or proposal["content_hash"] is not None:
            _bad("a delete proposal carries no content",
                 code="bad_proposal")
        if proposal["base_hash"] is None:
            _bad("a delete proposal must name its base hash",
                 code="bad_proposal")
    if not isinstance(proposal["rationale"], str) \
            or len(proposal["rationale"]) > MAX_RATIONALE_LEN:
        _bad("proposal rationale malformed", code="bad_proposal")
    _check_logical(proposal["created_logical"], "created_logical")
    _check_logical(proposal["expires_logical"], "expires_logical")
    if proposal["expires_logical"] < proposal["created_logical"]:
        _bad("proposal expires before it is created",
             code="bad_proposal")
    if not _is_int(proposal["budget"]) \
            or not 2 <= proposal["budget"] <= MAX_BUDGET:
        _bad("proposal budget out of bounds (a full cycle needs "
             "at least probe + apply)", code="bad_proposal")
    if proposal["task_id"] is not None and not (
            isinstance(proposal["task_id"], str)
            and _ID_RE.match(proposal["task_id"])):
        _bad("proposal task_id malformed", code="bad_proposal")
    sig = proposal["sig"]
    if not isinstance(sig, dict) \
            or set(sig) != {"signer", "signature"}:
        _bad("proposal signature record malformed",
             code="bad_proposal")
    signer = _identity_record(sig["signer"], "proposal signer")
    if signer["name"] != proposer["name"] \
            or signer["fingerprint"] != proposer["fingerprint"]:
        _bad("proposal signer is not the proposer",
             code="bad_proposal")
    if not isinstance(sig["signature"], str) \
            or not sig["signature"]:
        _bad("proposal unsigned", code="bad_proposal")
    # Chain structure/attenuation is part of validity; scope and
    # budget coverage are admission checks (_check_proposer_token).
    _chain_leaf(proposal["capability_chain"])
    return proposal


def verify_proposal_signature(proposal, peer_secrets=None) -> bool:
    """True only on a real verification. HMAC without the
    pairwise secret is unverifiable and returns False."""
    validate_proposal(proposal)
    body = {k: v for k, v in proposal.items() if k != "sig"}
    try:
        return MachineIdentity.verify(
            proposal["sig"]["signer"],
            _PROPOSAL_DOMAIN + canonical_bytes(body),
            proposal["sig"]["signature"],
            peer_secret=_peer_secret(peer_secrets,
                                     proposal["sig"]["signer"]))
    except Exception:
        return False


def _candidate_components(components, proposal) -> dict:
    """The sandboxed candidate state: proposal applied to a deep
    copy. The live state is never touched here."""
    candidate = copy.deepcopy(components)
    name = proposal["component"]
    if proposal["operation"] == "delete":
        candidate.pop(name, None)
    else:
        candidate[name] = validate_component(
            name, proposal["kind"], proposal["content"])
    return _validate_components(candidate)


# ---------------------------------------------------------------------------
# Probe suites: declarative scored checks over component data.
# ---------------------------------------------------------------------------

_TASK_EXTRA_FIELDS = {
    "contains": {"needle"},
    "not_contains": {"needle"},
    "equals": {"value"},
    "exists": set(),
    "absent": set(),
    "manifest_tool": {"tool", "register", "effect"},
    "json_equals": {"path", "value"},
}


def validate_probe_suite(suite) -> dict:
    if not isinstance(suite, dict) or set(suite) != {
            "format", "name", "threshold_milli",
            "min_gain_milli", "tasks"}:
        _bad("probe suite field set wrong", code="bad_probe")
    if suite["format"] != PROBE_SUITE_FORMAT:
        _bad("unknown probe suite format", code="bad_probe")
    if not _is_name(suite["name"]):
        _bad("probe suite name malformed", code="bad_probe")
    for field in ("threshold_milli", "min_gain_milli"):
        if not _is_int(suite[field]) \
                or not 0 <= suite[field] <= 1000:
            _bad(f"probe suite {field} out of bounds",
                 code="bad_probe")
    tasks = suite["tasks"]
    if not isinstance(tasks, list) or not tasks \
            or len(tasks) > MAX_SUITE_TASKS:
        _bad("probe suite tasks malformed", code="bad_probe")
    seen = set()
    for task in tasks:
        if not isinstance(task, dict) \
                or task.get("kind") not in PROBE_TASK_KINDS:
            _bad("probe task kind unknown", code="bad_probe")
        expected = {"name", "kind", "component", "weight"} \
            | _TASK_EXTRA_FIELDS[task["kind"]]
        if set(task) != expected:
            _bad("probe task field set wrong", code="bad_probe")
        if not _is_name(task["name"]) or task["name"] in seen:
            _bad("probe task name malformed or duplicated",
                 code="bad_probe")
        seen.add(task["name"])
        if not _is_name(task["component"]):
            _bad("probe task component malformed",
                 code="bad_probe")
        if not _is_int(task["weight"]) \
                or not 1 <= task["weight"] <= MAX_TASK_WEIGHT:
            _bad("probe task weight out of bounds",
                 code="bad_probe")
        kind = task["kind"]
        if kind in ("contains", "not_contains"):
            if not isinstance(task["needle"], str) \
                    or not task["needle"] \
                    or len(task["needle"]) > 4096:
                _bad("probe task needle malformed",
                     code="bad_probe")
        elif kind == "equals":
            if not isinstance(task["value"], str) \
                    or len(task["value"].encode("utf-8")) \
                    > MAX_CONTENT_BYTES:
                _bad("probe task value malformed",
                     code="bad_probe")
        elif kind == "manifest_tool":
            if not is_tool_name(task["tool"]) \
                    or task["register"] not in REGISTERS + (None,) \
                    or task["effect"] not in EFFECTS + (None,):
                _bad("probe task manifest_tool malformed",
                     code="bad_probe")
        elif kind == "json_equals":
            path = task["path"]
            if not isinstance(path, list) or len(path) > 16 \
                    or not all(isinstance(p, str) and len(p) <= 128
                               or _is_int(p) and 0 <= p <= 100000
                               for p in path):
                _bad("probe task path malformed", code="bad_probe")
            try:
                canonical_bytes(task["value"])
            except CapabilityError:
                _bad("probe task value not canonicalizable",
                     code="bad_probe")
    return suite


def make_probe_suite(name, tasks, threshold_milli=1000,
                     min_gain_milli=0) -> dict:
    suite = {"format": PROBE_SUITE_FORMAT, "name": name,
             "threshold_milli": threshold_milli,
             "min_gain_milli": min_gain_milli,
             "tasks": copy.deepcopy(tasks)}
    return validate_probe_suite(suite)


def _task_passes(task, components) -> bool:
    entry = components.get(task["component"])
    kind = task["kind"]
    if kind == "exists":
        return entry is not None
    if kind == "absent":
        return entry is None
    if kind == "not_contains":
        return entry is None or task["needle"] not in entry["content"]
    if entry is None:
        return False
    content = entry["content"]
    if kind == "contains":
        return task["needle"] in content
    if kind == "equals":
        return content == task["value"]
    if kind == "manifest_tool":
        if entry["kind"] != "manifest":
            return False
        for tool in _hum.parse_manifest(content):
            if tool.name == task["tool"] \
                    and task["register"] in (None, tool.register) \
                    and task["effect"] in (None, tool.effect):
                return True
        return False
    if kind == "json_equals":
        if entry["kind"] not in ("policy", "tool_registration"):
            return False
        try:
            value = json.loads(content)
        except ValueError:
            return False
        for step in task["path"]:
            if isinstance(step, str) and isinstance(value, dict) \
                    and step in value:
                value = value[step]
            elif _is_int(step) and isinstance(value, list) \
                    and step < len(value):
                value = value[step]
            else:
                return False
        return canonical_bytes(value) == canonical_bytes(task["value"])
    return False  # pragma: no cover - kinds are closed


def score_components(components, suite) -> dict:
    """Score a component state against a probe suite. Integer
    milliunit score (earned weight * 1000 // total weight), no
    floats, deterministic on every peer."""
    validate_probe_suite(suite)
    records = _validate_components(components)
    results = []
    earned = 0
    total = 0
    for task in suite["tasks"]:
        passed = _task_passes(task, records)
        total += task["weight"]
        if passed:
            earned += task["weight"]
        results.append({"task": task["name"], "passed": passed,
                        "weight": task["weight"]})
    return {"score_milli": earned * 1000 // total,
            "earned": earned, "total": total, "results": results}


# ---------------------------------------------------------------------------
# Version history: hash-chained, append-only.
# ---------------------------------------------------------------------------

def _version_record(version, parent_version, prev_hash, components,
                    change, logical_tick) -> dict:
    record = {
        "format": VERSION_FORMAT,
        "version": version,
        "parent_version": parent_version,
        "prev_hash": prev_hash,
        "state_hash": state_hash(components),
        "components": copy.deepcopy(components),
        "change": copy.deepcopy(change),
        "logical_tick": logical_tick,
    }
    record["hash"] = hashlib.sha256(
        _VERSION_DOMAIN + canonical_bytes(record)).hexdigest()
    return record


def validate_history(records) -> list:
    """Verify a full version history: exact fields, sequential
    versions, prev-hash linkage, state-hash and record-hash
    agreement, component validity. Any disagreement is
    ``history_tampered`` -- detected, never repaired silently."""
    if not isinstance(records, list) or not records \
            or len(records) > MAX_VERSIONS:
        _bad("history malformed or empty", code="history_tampered")
    prev_hash = _GENESIS_PREV
    for index, record in enumerate(records):
        def tampered(message):
            _bad(f"history version {index}: {message}",
                 code="history_tampered")
        if not isinstance(record, dict) \
                or set(record) != _VERSION_FIELDS:
            tampered("field set wrong")
        if record["format"] != VERSION_FORMAT:
            tampered("unknown format")
        if record["version"] != index:
            tampered("versions are not sequential")
        if record["parent_version"] != (
                None if index == 0 else index - 1):
            tampered("parent linkage broken")
        if record["prev_hash"] != prev_hash:
            tampered("prev_hash linkage broken")
        if not _is_int(record["logical_tick"]) \
                or not 0 <= record["logical_tick"] <= MAX_LOGICAL:
            tampered("logical_tick out of bounds")
        change = record["change"]
        if not isinstance(change, dict) or set(change) != {
                "kind", "proposal_id", "component",
                "source_version", "rationale"} \
                or change["kind"] not in (
                    "genesis", "apply", "rollback"):
            tampered("change record malformed")
        try:
            components = _validate_components(record["components"])
        except EvolveError:
            tampered("components invalid")
        if components != record["components"]:
            tampered("components non-canonical")
        if record["state_hash"] != state_hash(components):
            tampered("state_hash mismatch")
        body = {k: v for k, v in record.items() if k != "hash"}
        expected = hashlib.sha256(
            _VERSION_DOMAIN + canonical_bytes(body)).hexdigest()
        if record["hash"] != expected:
            tampered("record hash mismatch")
        prev_hash = record["hash"]
    return records


class Evolver:
    """The improvement cycle over one component state.

    ``approver(action, detail) -> bool`` is the owner gate for
    apply/rollback (``.san`` writes); absent, refusing, or
    raising approvers refuse fail-closed. ``audit`` is an
    optional callable or list receiving every audit entry.
    ``harness`` optionally binds proposing to ``hum_harness``
    delegation (budget deducted, expiry narrowed, token
    attenuated by the harness). ``history`` optionally reloads
    an exported history, re-verified in full before use.
    """

    def __init__(self, initial_components=None, approver=None,
                 audit=None, harness=None, trusted_roots=None,
                 peer_secrets=None, history=None,
                 genesis_logical=0):
        self.approver = approver
        self._audit_sink = audit
        self.audit_log = []
        self._audit_seq = 0
        self._lock = threading.RLock()
        self.harness = harness
        self.trusted_roots = trusted_roots
        self.peer_secrets = peer_secrets
        self._proposals = {}
        self._probe_reports = {}
        if history is not None:
            if initial_components is not None:
                _bad("pass initial_components or history, not both",
                     code="bad_component")
            self._history = copy.deepcopy(validate_history(history))
        else:
            _check_logical(genesis_logical, "genesis_logical",
                           code="bad_component")
            components = _validate_components(initial_components)
            self._history = [_version_record(
                0, None, _GENESIS_PREV, components,
                {"kind": "genesis", "proposal_id": None,
                 "component": None, "source_version": None,
                 "rationale": ""}, genesis_logical)]
        self._audit("evolver_opened", "evolve",
                    {"version": self.version,
                     "state_hash": self.current_state_hash()})

    # -- spine: audit + owner approval ------------------------------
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
        """Owner approval gate for a .san write. Audited either
        way; refusal raises before any state changes. Evolution
        never bypasses this: probe success and capability tokens
        are evidence for the owner, not substitutes."""
        if self.approver is None:
            self._audit("approval_denied", action,
                        {"code": "approval_required",
                         "detail_hash": hash_value(detail)})
            _bad(f"{action}: owner approval required (no approver "
                 f"configured)", code="approval_required",
                 hint="Configure an approver callable; evolve "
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

    # -- state accessors (reads) --------------------------------------
    @property
    def version(self) -> int:
        return self._history[-1]["version"]

    def components(self) -> dict:
        return copy.deepcopy(self._history[-1]["components"])

    def component(self, name) -> dict:
        entry = self._history[-1]["components"].get(name)
        if entry is None:
            _bad(f"unknown component: {name!r}",
                 code="unknown_component")
        return copy.deepcopy(entry)

    def current_state_bytes(self) -> bytes:
        return state_bytes(self._history[-1]["components"])

    def current_state_hash(self) -> str:
        return self._history[-1]["state_hash"]

    def history(self) -> list:
        return copy.deepcopy(self._history)

    def history_summary(self) -> list:
        return [{"version": r["version"], "hash": r["hash"],
                 "state_hash": r["state_hash"],
                 "change": copy.deepcopy(r["change"]),
                 "logical_tick": r["logical_tick"]}
                for r in self._history]

    def verify_history(self, records=None) -> bool:
        validate_history(
            self._history if records is None else records)
        return True

    def proposal(self, proposal_id) -> dict:
        entry = self._proposals.get(proposal_id)
        if entry is None:
            _bad(f"unknown proposal: {proposal_id!r}",
                 code="unknown_proposal")
        return copy.deepcopy(entry["record"])

    def proposal_status(self, proposal_id) -> dict:
        entry = self._proposals.get(proposal_id)
        if entry is None:
            _bad(f"unknown proposal: {proposal_id!r}",
                 code="unknown_proposal")
        return {"proposal_id": proposal_id,
                "status": entry["status"],
                "spent": entry["spent"],
                "budget": entry["record"]["budget"],
                "applied_version": entry["applied_version"]}

    # -- propose --------------------------------------------------------
    def _check_admissible(self, proposal):
        """Base-state checks shared by propose/import: the
        proposal must be against the current version, name the
        current component hash, and actually change something."""
        if proposal["base_version"] != self.version:
            _bad(f"proposal base version "
                 f"{proposal['base_version']} is not current "
                 f"version {self.version}", code="proposal_stale")
        current = self._history[-1]["components"].get(
            proposal["component"])
        if proposal["operation"] == "delete":
            if current is None:
                _bad(f"cannot delete unknown component "
                     f"{proposal['component']!r}",
                     code="unknown_component")
            if current["kind"] != proposal["kind"]:
                _bad("delete kind does not match the component",
                     code="bad_proposal")
            if current["content_hash"] != proposal["base_hash"]:
                _bad("proposal base hash is stale",
                     code="proposal_stale")
        else:
            if current is None:
                if proposal["base_hash"] is not None:
                    _bad("new component proposal must have a null "
                         "base hash", code="bad_proposal")
                if len(self._history[-1]["components"]) \
                        >= MAX_COMPONENTS:
                    _bad("component store full", code="too_large")
            else:
                if current["kind"] != proposal["kind"]:
                    _bad("component kind cannot change by "
                         "proposal; delete and re-propose",
                         code="bad_proposal")
                if current["content_hash"] != proposal["base_hash"]:
                    _bad("proposal base hash is stale",
                         code="proposal_stale")
                if current["content"] == proposal["content"]:
                    _bad("proposal is a no-op: content identical "
                         "to current", code="bad_proposal")

    def _admit(self, proposal):
        validate_proposal(proposal)
        _check_proposer_token(proposal, self.trusted_roots,
                              self.peer_secrets)
        if not verify_proposal_signature(proposal,
                                         self.peer_secrets):
            _bad("proposal signature does not verify (or is "
                 "unverifiable without the pairwise secret)",
                 code="bad_proposal")
        existing = self._proposals.get(proposal["proposal_id"])
        if existing is not None:
            if existing["record"] == proposal:
                return copy.deepcopy(proposal)
            _bad("proposal id already exists with different "
                 "content", code="duplicate_proposal")
        if len(self._proposals) >= MAX_PROPOSALS:
            _bad("proposal store full", code="too_large")
        self._check_admissible(proposal)
        self._proposals[proposal["proposal_id"]] = {
            "record": copy.deepcopy(proposal),
            "status": "proposed", "spent": 0,
            "applied_version": None}
        self._audit("proposal_admitted", proposal["proposal_id"],
                    {"component": proposal["component"],
                     "kind": proposal["kind"],
                     "operation": proposal["operation"],
                     "proposer": proposal["proposer"]["name"],
                     "content_hash": proposal["content_hash"],
                     "base_version": proposal["base_version"],
                     "budget": proposal["budget"],
                     "task_id": proposal["task_id"]})
        return copy.deepcopy(proposal)

    def propose(self, proposer_identity, *, component, kind,
                expires_logical, budget, operation="upsert",
                content=None, rationale="", created_logical=0,
                capability_chain=None, proposal_id=None,
                parent_task_id=None, delegator_name=None) -> dict:
        """Submit a proposal as data. No state changes and no
        owner approval is requested yet -- probing comes first,
        approval gates apply. Capability/budget/expiry are
        enforced here: directly from the supplied chain, or via
        harness delegation when ``parent_task_id`` is given (the
        child task's attenuated token, deducted budget, and
        narrowed expiry become the proposal's)."""
        with self._lock:
            self.verify_history()
            current = self._history[-1]["components"].get(component)
            base_hash = (current["content_hash"]
                         if current is not None else None)
            # Validate the change itself before any budget is
            # spent on delegation: malformed data is free to
            # refuse, and refusing it must not burn parent budget.
            if not _is_int(budget) \
                    or not 2 <= budget <= MAX_BUDGET:
                _bad("proposal budget out of bounds (a full "
                     "cycle needs at least probe + apply)",
                     code="bad_proposal")
            _check_logical(created_logical, "created_logical")
            _check_logical(expires_logical, "expires_logical")
            if expires_logical < created_logical:
                _bad("proposal expires before it is created",
                     code="bad_proposal")
            if not isinstance(rationale, str) \
                    or len(rationale) > MAX_RATIONALE_LEN:
                _bad("proposal rationale malformed",
                     code="bad_proposal")
            probe_record = {
                "component": component, "kind": kind,
                "operation": operation, "content": content,
                "base_version": self.version,
                "base_hash": base_hash}
            if operation == "upsert":
                validate_component(component, kind, content)
            self._check_admissible(
                dict(probe_record, content_hash=None))
            task_id = None
            if parent_task_id is not None:
                if self.harness is None:
                    _bad("parent_task_id given but no harness is "
                         "bound to this evolver",
                         code="bad_proposal")
                if capability_chain is not None:
                    _bad("pass capability_chain or parent_task_id, "
                         "not both", code="bad_proposal")
                if not isinstance(proposer_identity,
                                  MachineIdentity):
                    _bad("proposer must be a MachineIdentity",
                         code="bad_proposal")
                # Harness delegation: attenuation, budget
                # deduction, and expiry narrowing are enforced by
                # hum_harness; widening refuses there with the
                # capability layer's widening_* codes.
                child = self.harness.delegate_task(
                    parent_task_id,
                    delegator_name or proposer_identity.name,
                    assignee=proposer_identity.name,
                    title=f"evolve.propose {component}",
                    tool="evolve.propose", budget=budget,
                    expires_logical=expires_logical,
                    args={"component": component, "kind": kind,
                          "operation": operation,
                          "content_hash": (
                              content_hash(content)
                              if isinstance(content, str)
                              else None)},
                    effect="write", register=".san",
                    scope=["evolve.propose"], effects=["write"],
                    registers=[".san"], max_uses=budget,
                    created_logical=created_logical)
                capability_chain = child["capability_chain"]
                task_id = child["task_id"]
            if capability_chain is None:
                _bad("a proposal needs an attenuated capability "
                     "chain or harness delegation",
                     code="bad_proposal",
                     hint="Mint/delegate a token covering "
                          "evolve.propose, write, .san.")
            proposal = make_proposal(
                proposer_identity, component=component, kind=kind,
                base_version=self.version, base_hash=base_hash,
                expires_logical=expires_logical, budget=budget,
                capability_chain=capability_chain,
                operation=operation, content=content,
                rationale=rationale,
                created_logical=created_logical,
                proposal_id=proposal_id, task_id=task_id)
            return self._admit(proposal)

    def import_proposal(self, proposal) -> dict:
        """Admit a signed proposal record minted elsewhere.
        Signature, attenuation, scope, budget, and base-state
        checks are identical to local proposing."""
        with self._lock:
            self.verify_history()
            return self._admit(copy.deepcopy(proposal))

    # -- probe (sandbox) ------------------------------------------------
    def probe(self, proposal_id, suite, logical_now) -> dict:
        """Score the proposal in a sandbox: candidate state is a
        deep copy, the live state hash is verified unchanged,
        and nothing is applied. Costs 1 budget unit. Returns the
        stored probe report; a failing probe is a report with
        ``passed`` false, and apply will refuse it."""
        with self._lock:
            self.verify_history()
            _check_logical(logical_now, code="bad_probe")
            entry = self._proposals.get(proposal_id)
            if entry is None:
                _bad(f"unknown proposal: {proposal_id!r}",
                     code="unknown_proposal")
            proposal = entry["record"]
            if entry["status"] == "applied":
                _bad("proposal already applied", code="bad_probe")
            if logical_now > proposal["expires_logical"]:
                self._audit("probe_refused", proposal_id,
                            {"code": "proposal_expired"})
                _bad("proposal expired before probing",
                     code="proposal_expired")
            if proposal["base_version"] != self.version:
                _bad("proposal base version is stale; re-propose "
                     "against the current version",
                     code="proposal_stale")
            if entry["spent"] + 1 > proposal["budget"]:
                _bad("proposal budget exhausted by probing",
                     code="budget_exhausted")
            validate_probe_suite(suite)
            before_hash = self.current_state_hash()
            baseline = score_components(
                self._history[-1]["components"], suite)
            candidate = _candidate_components(
                self._history[-1]["components"], proposal)
            scored = score_components(candidate, suite)
            if self.current_state_hash() != before_hash:
                _bad("sandbox probe mutated live state",
                     code="evolve_error")
            passed = scored["score_milli"] \
                >= suite["threshold_milli"] and \
                scored["score_milli"] >= baseline["score_milli"] \
                + suite["min_gain_milli"]
            report = {
                "format": PROBE_FORMAT,
                "proposal_id": proposal_id,
                "suite_name": suite["name"],
                "suite_hash": hash_value(suite),
                "base_version": proposal["base_version"],
                "candidate_hash": state_hash(candidate),
                "baseline_score_milli": baseline["score_milli"],
                "candidate_score_milli": scored["score_milli"],
                "threshold_milli": suite["threshold_milli"],
                "min_gain_milli": suite["min_gain_milli"],
                "passed": passed,
                "results": scored["results"],
                "logical_tick": logical_now,
            }
            report["probe_hash"] = hashlib.sha256(
                _PROBE_DOMAIN + canonical_bytes(report)).hexdigest()
            entry["spent"] += 1
            entry["status"] = "probed_pass" if passed \
                else "probed_fail"
            self._probe_reports[report["probe_hash"]] = \
                copy.deepcopy(report)
            self._audit("proposal_probed", proposal_id,
                        {"suite": suite["name"],
                         "suite_hash": report["suite_hash"],
                         "baseline_score_milli":
                             baseline["score_milli"],
                         "candidate_score_milli":
                             scored["score_milli"],
                         "passed": passed,
                         "probe_hash": report["probe_hash"]})
            return copy.deepcopy(report)

    # -- apply / rollback (.san writes) ---------------------------------
    def _append_version(self, components, change, logical_tick):
        """Atomic swap: candidate already built and validated;
        the new record is appended under the lock in one step."""
        if len(self._history) >= MAX_VERSIONS:
            _bad("version history full", code="too_large")
        record = _version_record(
            self.version + 1, self.version,
            self._history[-1]["hash"], components, change,
            logical_tick)
        validate_history(self._history + [record])
        self._history.append(record)
        return copy.deepcopy(record)

    def apply(self, proposal_id, probe_hash, logical_now) -> dict:
        """Apply a probed proposal as a new version. Order of
        gates: history integrity, expiry, staleness, stored
        passing probe bound to this exact candidate, budget --
        and only then owner approval, requested with the probe
        evidence in the approval detail. Every refusal leaves
        the live state byte-identical."""
        with self._lock:
            self.verify_history()
            _check_logical(logical_now)
            entry = self._proposals.get(proposal_id)
            if entry is None:
                _bad(f"unknown proposal: {proposal_id!r}",
                     code="unknown_proposal")
            proposal = entry["record"]
            if entry["status"] == "applied":
                _bad("proposal already applied",
                     code="bad_proposal")
            if logical_now > proposal["expires_logical"]:
                self._audit("apply_refused", proposal_id,
                            {"code": "proposal_expired"})
                _bad("proposal expired before apply",
                     code="proposal_expired")
            if proposal["base_version"] != self.version:
                _bad("proposal base version is stale; re-propose "
                     "and re-probe against the current version",
                     code="proposal_stale")
            self._check_admissible(proposal)
            report = self._probe_reports.get(probe_hash) \
                if isinstance(probe_hash, str) else None
            if report is None \
                    or report["proposal_id"] != proposal_id:
                self._audit("apply_refused", proposal_id,
                            {"code": "probe_required"})
                _bad("no stored probe report for this proposal; "
                     "probe in the sandbox before approval is "
                     "requested", code="probe_required")
            candidate = _candidate_components(
                self._history[-1]["components"], proposal)
            if report["candidate_hash"] != state_hash(candidate) \
                    or report["base_version"] != self.version:
                _bad("probe report does not bind this candidate",
                     code="probe_failed")
            if not report["passed"]:
                self._audit("apply_refused", proposal_id,
                            {"code": "probe_failed",
                             "candidate_score_milli":
                                 report["candidate_score_milli"]})
                _bad("probe failed; the proposal is rejected "
                     "before approval is requested",
                     code="probe_failed",
                     hint="Revise the proposal or the suite; a "
                          "failed probe cannot be approved over.")
            if entry["spent"] + 1 > proposal["budget"]:
                _bad("proposal budget exhausted before apply",
                     code="budget_exhausted")
            self._approve("evolve.apply", {
                "register": ".san", "effect": "write",
                "proposal_id": proposal_id,
                "component": proposal["component"],
                "kind": proposal["kind"],
                "operation": proposal["operation"],
                "proposer": proposal["proposer"]["name"],
                "content_hash": proposal["content_hash"],
                "base_version": proposal["base_version"],
                "candidate_hash": report["candidate_hash"],
                "probe_hash": probe_hash,
                "baseline_score_milli":
                    report["baseline_score_milli"],
                "candidate_score_milli":
                    report["candidate_score_milli"],
                "rationale": proposal["rationale"]})
            record = self._append_version(candidate, {
                "kind": "apply", "proposal_id": proposal_id,
                "component": proposal["component"],
                "source_version": None,
                "rationale": proposal["rationale"]}, logical_now)
            entry["spent"] += 1
            entry["status"] = "applied"
            entry["applied_version"] = record["version"]
            self._audit("proposal_applied", proposal_id,
                        {"version": record["version"],
                         "state_hash": record["state_hash"],
                         "component": proposal["component"]})
            return record

    def rollback(self, target_version, logical_now,
                 rationale="") -> dict:
        """Roll back to any prior version: appends a new version
        whose component bytes are byte-identical to the target's.
        History grows; nothing is truncated. Owner approval
        required, as for every .san write."""
        with self._lock:
            self.verify_history()
            _check_logical(logical_now)
            if not _is_int(target_version) \
                    or not 0 <= target_version <= self.version:
                _bad(f"unknown version: {target_version!r}",
                     code="unknown_version")
            if target_version == self.version:
                _bad("rollback target is the current version; "
                     "nothing to restore", code="evolve_error")
            if not isinstance(rationale, str) \
                    or len(rationale) > MAX_RATIONALE_LEN:
                _bad("rollback rationale malformed",
                     code="bad_proposal")
            target = self._history[target_version]
            candidate = copy.deepcopy(target["components"])
            self._approve("evolve.rollback", {
                "register": ".san", "effect": "write",
                "from_version": self.version,
                "to_version": target_version,
                "target_state_hash": target["state_hash"],
                "rationale": rationale})
            record = self._append_version(candidate, {
                "kind": "rollback", "proposal_id": None,
                "component": None,
                "source_version": target_version,
                "rationale": rationale}, logical_now)
            self._audit("rolled_back", "evolve.rollback",
                        {"from_version": record["parent_version"],
                         "to_version": target_version,
                         "version": record["version"],
                         "state_hash": record["state_hash"]})
            return record


# ---------------------------------------------------------------------------
# Self-description: .hum describing .hum, generated from registries.
# ---------------------------------------------------------------------------

def self_manifest() -> str:
    """The evolve surface as a .hum manifest (data). Round-trips
    through parse_manifest with identical tool semantics."""
    return _hum.render_manifest(list(EVOLVE_TOOLS))


def _schema_filenames():
    # Lazy: hum_schema imports this module for the evolve schema
    # constants, so importing it at module load would cycle. By
    # call time both are loaded; the fallback names exactly the
    # schemas this module owns.
    try:
        import hum_schema
        return sorted(hum_schema.build_schemas())
    except Exception:  # pragma: no cover - partial install
        return ["evolve-probe.schema.json",
                "evolve-proposal.schema.json",
                "evolve-self-description.schema.json",
                "evolve-version.schema.json"]


def self_description() -> dict:
    """Generate the self-description record from the owning
    registries: evolve tools (semantics + how each is callable),
    registers and effects, modules, protocol versions, machine
    and evolve capabilities, component kinds, the error-code
    registry, and the schema set. Drift-tested against the tree;
    a machine enumerates its own surface from this record."""
    try:
        from hum_errors import ERROR_CODES
    except ImportError:  # pragma: no cover
        from .hum_errors import ERROR_CODES
    tools = []
    for tool in EVOLVE_TOOLS:
        entry = _hum.tool_semantics(tool)
        entry["callable_via"] = "hum" \
            if tool.name in _HUM_CALLABLE else "api"
        tools.append(entry)
    manifest = self_manifest()
    record = {
        "format": SELF_DESCRIPTION_FORMAT,
        "name": "hum",
        "version": _hum.__version__,
        "spec_version": _hum.SPEC_VERSION,
        "envelope_version": _hum.ENVELOPE_VERSION,
        "registers": list(REGISTERS),
        "register_glosses": dict(REGISTER_GLOSSES),
        "effects": list(EFFECTS),
        "tools": tools,
        "manifest": manifest,
        "manifest_hash": _hum.manifest_hash(list(EVOLVE_TOOLS)),
        "modules": list(MODULES),
        "component_kinds": list(COMPONENT_KINDS),
        "capabilities": {
            "machine": list(MACHINE_CAPABILITIES),
            "evolve": list(EVOLVE_CAPABILITIES),
            "protocol_versions": {
                name: list(versions) for name, versions
                in _hum.PROTOCOL_VERSIONS.items()},
        },
        "error_codes": list(ERROR_CODES),
        "schemas": _schema_filenames(),
        "spine": {
            "manifests_are_data": True,
            "registered_tools_only": True,
            "owner_approval_for_writes": True,
            "approval_bypassed_by_evolution": False,
            "fail_closed": True,
            "audited": True,
            "defensive_only": True,
        },
    }
    record["description_hash"] = hash_value(record)
    return record


_SELF_DESCRIPTION_FIELDS = frozenset({
    "format", "name", "version", "spec_version",
    "envelope_version", "registers", "register_glosses",
    "effects", "tools", "manifest", "manifest_hash", "modules",
    "component_kinds", "capabilities", "error_codes", "schemas",
    "spine", "description_hash"})


def validate_self_description(record) -> dict:
    """Structural validation only: exact field set, known format,
    hash agreement. Drift against this build is
    :func:`verify_self_description`."""
    if not isinstance(record, dict) \
            or set(record) != _SELF_DESCRIPTION_FIELDS:
        _bad("self-description field set wrong",
             code="bad_self_description")
    if record["format"] != SELF_DESCRIPTION_FORMAT \
            or record["name"] != "hum":
        _bad("unknown self-description format",
             code="bad_self_description")
    body = {k: v for k, v in record.items()
            if k != "description_hash"}
    try:
        expected = hash_value(body)
    except CapabilityError:
        _bad("self-description is not canonicalizable",
             code="bad_self_description")
    if record["description_hash"] != expected:
        _bad("self-description hash mismatch",
             code="bad_self_description")
    return record


def verify_self_description(record) -> bool:
    """True when the record is exactly what this build generates.
    A well-formed record from another build or a hand-edited one
    refuses ``self_description_drift`` naming the drifted fields:
    drift is detected, never silently accepted."""
    validate_self_description(record)
    expected = self_description()
    if record != expected:
        drifted = sorted(
            k for k in expected if record.get(k) != expected[k])
        _bad("self-description drifted from this build in: "
             + ", ".join(drifted), code="self_description_drift",
             hint="Regenerate with hum_evolve.self_description(); "
                  "a peer on another version negotiates versions "
                  "instead of claiming this surface.")
    return True


def self_handshake(machine=None, evolver=None) -> dict:
    """A machine handshakes with itself and enumerates its own
    surface. The core Machine refuses to peer with itself (a
    peer relationship with oneself would be theatre); this is
    the introspection path: the machine's own handshake manifest
    negotiated against the generated self-description manifest,
    granting nothing and changing nothing."""
    if machine is None:
        machine = _hum.Machine("hum-self")
    manifest_record = machine.handshake_manifest()
    description = self_description()
    negotiation = machine.negotiate(description["manifest"])
    installed = sorted(set(manifest_record["tools"])
                       & {t.name for t in EVOLVE_TOOLS})
    record = {
        "format": SELF_HANDSHAKE_FORMAT,
        "machine": manifest_record["machine"],
        "version": manifest_record["version"],
        "spec_version": manifest_record["spec_version"],
        "envelope_version": manifest_record["hum"],
        "manifest_hash": manifest_record["manifest_hash"],
        "self_manifest_hash": description["manifest_hash"],
        "description_hash": description["description_hash"],
        "tools": sorted(manifest_record["tools"]),
        "evolve_tools_installed": installed,
        "evolve_tools_described": [t.name for t in EVOLVE_TOOLS],
        "registers": list(REGISTERS),
        "capabilities": list(manifest_record["capabilities"]),
        "negotiation": negotiation,
        # Compatible with itself means same build and spec; the
        # negotiation's shared-tool list separately reports which
        # evolve tools are actually installed (empty on a bare
        # machine is enumeration, not incompatibility).
        "compatible": manifest_record["version"]
        == description["version"]
        and manifest_record["spec_version"]
        == description["spec_version"],
    }
    if evolver is not None:
        record["evolver_version"] = evolver.version
        record["evolver_state_hash"] = evolver.current_state_hash()
    return record


def install_evolve_tools(target, evolver) -> list:
    """Register the Hum-callable evolve tools on a ``Hum`` harness
    or ``Machine``. Write tools (apply/rollback) are .san: the
    target's approver gates the call and the evolver's approver
    gates the write -- two owner gates, either refusal stops it.
    ``evolve.propose`` stays API-only (identity-bearing) and is
    labelled so in the self-description. Returns tool names."""
    hum_harness = target.hum if isinstance(target, _hum.Machine) \
        else target
    if not isinstance(hum_harness, _hum.Hum):
        _bad("install target must be a Hum harness or Machine",
             code="evolve_error")

    def evolve_probe(proposal_id: str, suite: dict,
                     logical_now: int):
        """read a scored sandbox probe of a proposal"""
        return evolver.probe(proposal_id, suite, logical_now)

    def evolve_apply(proposal_id: str, probe_hash: str,
                     logical_now: int):
        """write an approved probed proposal as a new version"""
        return evolver.apply(proposal_id, probe_hash, logical_now)

    def evolve_rollback(version: int, logical_now: int):
        """write a restored prior version byte-identical"""
        return evolver.rollback(version, logical_now)

    def evolve_describe():
        """read the self description of this surface"""
        return self_description()

    def evolve_history():
        """read the hash-chained version history summary"""
        return {"versions": evolver.history_summary(),
                "current_version": evolver.version,
                "state_hash": evolver.current_state_hash()}

    def evolve_handshake():
        """read a self handshake enumerating this surface"""
        machine = target if isinstance(target, _hum.Machine) \
            else None
        return self_handshake(machine, evolver=evolver)

    callables = {
        "evolve.probe": evolve_probe,
        "evolve.apply": evolve_apply,
        "evolve.rollback": evolve_rollback,
        "evolve.describe": evolve_describe,
        "evolve.history": evolve_history,
        "evolve.handshake": evolve_handshake,
    }
    installed = []
    for tool in EVOLVE_TOOLS:
        if tool.name not in callables:
            continue
        hum_harness.register(callables[tool.name],
                             tool=copy.deepcopy(tool))
        installed.append(tool.name)
    if isinstance(target, _hum.Machine):
        target.identity.hold(sorted(hum_harness.tools))
    return installed


__all__ = [
    "EVOLVE_VERSION", "PROPOSAL_FORMAT", "PROBE_FORMAT",
    "PROBE_SUITE_FORMAT", "VERSION_FORMAT",
    "SELF_DESCRIPTION_FORMAT", "SELF_HANDSHAKE_FORMAT",
    "COMPONENT_KINDS", "OPERATIONS", "PROPOSAL_STATUSES",
    "PROBE_TASK_KINDS", "REGISTERS", "EFFECTS",
    "REGISTER_GLOSSES", "MACHINE_CAPABILITIES",
    "EVOLVE_CAPABILITIES", "MODULES", "EVOLVE_TOOLS",
    "RESERVED_TOOLS", "EvolveError", "hash_value", "content_hash",
    "validate_component", "state_bytes", "state_hash",
    "make_proposal", "validate_proposal",
    "verify_proposal_signature", "validate_probe_suite",
    "make_probe_suite", "score_components", "validate_history",
    "Evolver", "self_manifest", "self_description",
    "validate_self_description", "verify_self_description",
    "self_handshake", "install_evolve_tools",
]
