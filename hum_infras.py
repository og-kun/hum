"""INFRAS design-layer prototype for .hum (v2.7) -- TESTNET ONLY.

INFRAS (short for infrastructure) is the design in
SPEC-v2.7-infras.md: a space-infrastructure-forward, perfectly and
easily auditable public-funds ledger that could one day let anyone
trace public money end to end (appropriation -> agency -> program
-> disbursement), usable for social services, commodities, and
utilities, and delay-tolerant enough for interplanetary latency.

HARD LIMIT, stated in code as in the spec: this module is a
workspace-only design prototype and testnet. It is NOT a token
launch, NOT a sale, NOT a mainnet, and makes NO promise of value,
return, or redeemability for anything. Amounts are integer
testnet accounting units with no monetary value. Nothing here is
an offering of any kind. Any future real deployment would be a
separate, explicit owner decision under applicable law, with
independent security review -- none of which this prototype
claims or substitutes for.

What is implemented (existing primitives only, no hand-rolled
cryptography, no invented zero-knowledge):

- Append-only, hash-chained audit entries forming a hash-linked
  DAG (a linear chain when unpartitioned; explicit ``merge``
  entries join partition forks without rewriting history).
  Integrity is SHA-256 (hashlib) over canonical JSON
  (``hum_capability.canonical_bytes``); author signatures reuse
  ``hum_identity.MachineIdentity`` (Ed25519 via OpenSSL, or HMAC
  where verification needs the pairwise secret -- reported as
  ``unverifiable``, never pretend-verified).
- Merkle inclusion proofs over the canonically ordered entries,
  verifiable by the standalone functions in this module (and
  re-implementable from SPEC-v2.7-infras.md alone) without
  trusting or even holding the whole ledger.
- Public-funds flow entries: appropriation, allocation, and
  disbursement entries linked by ``flow_id`` + ``flow_parent``,
  with agency and program in the clear (agencies and governments
  are fully auditable) and the recipient represented only by a
  salted hash commitment plus a nullifier (citizens receiving
  social services are NOT exposed). Conservation is checked:
  children of a flow entry may not exceed its amount, locally at
  append time and again as a conflict check after a partition
  merge, where prevention across a partition is impossible and
  honest detection is the guarantee.
- Selective disclosure by opening: whoever holds the commitment
  opening (recipient identifier + salt) can prove to a chosen
  auditor that a disbursement was theirs; the public entry alone
  does not reveal it. This is hash-based commitment, not ZK:
  amount, agency, program, and timing remain public, and the
  spec marks the slot where real zero-knowledge amount/eligibility
  proofs would be needed.
- Double-disbursement detection: a nullifier (derived from an
  entitlement secret and a scope) may appear in at most one
  disbursement; duplicates are refused locally and flagged as
  conflicts after a merge. Disbursement ids are likewise unique.
- Delay-tolerant segment export/import over the DTN bundle layer
  (``hum_bundle``): ledger segments ride inside bundles with
  logical-clock stamps; no wall clock is read for any decision.
  Partition merge is set union plus deterministic canonical
  ordering plus conflict detection; finality is reported in
  levels (provisional / partition-final / anchored) from signed
  checkpoints and witness countersignatures. This is a finality
  *reporting* prototype, not a consensus protocol -- the
  consensus choice is an open question in the spec.
- Commodity/utility metering hooks: signed meter-reading entries
  (meter represented by commitment, monotonic counter, quantity,
  unit) as ledger inputs an auditor can total per program.
- Capability-gated writes through the .hum spine: every local
  append and import requires owner approval (an approver callable
  that must return True; absent approver = refused, fail-closed)
  and, when a policy decision point is configured, an attenuable
  capability token authorising ``infras.append`` / ``infras.import``
  as a ``.san`` write. Every gate decision is audited by hash,
  never by raw recipient data (which never enters this module).

The constitutional spine is unchanged: manifests are data, only
registered tools run, writes require owner approval, every call
is audited, everything fails closed, defensive only, identity
outside self.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import secrets

try:
    from hum import HumError
    from hum_capability import canonical_bytes
    from hum_identity import MachineIdentity
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum import HumError
    from .hum_capability import canonical_bytes
    from .hum_identity import MachineIdentity

INFRAS_VERSION = "1"
LEDGER_FORMAT = "hum-infras-ledger/1"
SEGMENT_FORMAT = "hum-infras-segment/1"
PROOF_FORMAT = "hum-infras-merkle-proof/1"
CHECKPOINT_FORMAT = "hum-infras-checkpoint/1"
TESTNET_LABEL = ("INFRAS TESTNET PROTOTYPE -- no token launch, "
                 "no sale, no mainnet, no value")
TESTNET_UNIT = "testnet-unit"

ENTRY_KINDS = ("appropriation", "allocation", "disbursement",
               "metering", "correction", "merge")
FINALITY_LEVELS = ("provisional", "partition-final", "anchored")

GENESIS_PARENTS = []
MAX_NAME_LEN = 128
MAX_MEMO_LEN = 512
MAX_AMOUNT_MINOR = 2 ** 63 - 1
MAX_QUANTITY = 2 ** 63 - 1
MAX_PARENTS = 64
MAX_SEGMENT_ENTRIES = 4096
MAX_LEDGER_ENTRIES = 1_000_000
MIN_SALT_BYTES = 16
MAX_SALT_BYTES = 64

_ENTRY_FIELDS = frozenset((
    "hum_infras", "testnet", "kind", "height", "parents", "node",
    "lamport", "flow_id", "flow_parent", "agency", "program",
    "amount_minor", "unit", "recipient_commitment", "nullifier",
    "disbursement_id", "meter", "target_hash", "memo", "author",
    "author_sig", "entry_hash"))
_METER_FIELDS = frozenset((
    "meter_commitment", "quantity", "unit", "counter"))
_AUTHOR_FIELDS = frozenset((
    "name", "backend", "fingerprint", "public_key"))

_SIGN_DOMAIN = b"hum-infras-entry-v1\0"
_HASH_DOMAIN = b"hum-infras-entry-hash-v1\0"
_LEAF_DOMAIN = b"hum-infras-merkle-leaf-v1\0"
_NODE_DOMAIN = b"hum-infras-merkle-node-v1\0"
_EMPTY_ROOT_DOMAIN = b"hum-infras-merkle-empty-v1\0"
_CHECKPOINT_DOMAIN = b"hum-infras-checkpoint-v1\0"
_COMMITMENT_DOMAINS = {
    "recipient": b"hum-infras-recipient-commitment-v1\0",
    "meter": b"hum-infras-meter-commitment-v1\0",
}
_NULLIFIER_DOMAIN = b"hum-infras-nullifier-v1\0"


class InfrasError(HumError):
    """Structured INFRAS failure with a stable machine-readable
    code, in the .hum error convention."""
    code = "infras_error"


def _bad(message, code="bad_entry"):
    raise InfrasError(message, code=code)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_hex64(v):
    return (isinstance(v, str) and len(v) == 64
            and all(c in "0123456789abcdef" for c in v))


def _is_name(v):
    return (isinstance(v, str) and 0 < len(v) <= MAX_NAME_LEN
            and v == v.strip() and "\x00" not in v
            and all(ord(c) >= 32 and ord(c) != 127 for c in v))


# ---------------------------------------------------------------------------
# Commitments and nullifiers (salted hashes; existing primitives only)
# ---------------------------------------------------------------------------

def _salt_bytes(salt):
    if salt is None:
        return secrets.token_bytes(32)
    if isinstance(salt, str):
        try:
            salt = bytes.fromhex(salt)
        except ValueError:
            _bad("salt must be bytes or hex", code="bad_salt")
    if not isinstance(salt, (bytes, bytearray)) \
            or not MIN_SALT_BYTES <= len(salt) <= MAX_SALT_BYTES:
        _bad(f"salt must be {MIN_SALT_BYTES}..{MAX_SALT_BYTES} bytes",
             code="bad_salt")
    return bytes(salt)


def make_commitment(kind, identifier, salt=None):
    """Salted hash commitment to a private identifier.

    ``kind`` is ``"recipient"`` or ``"meter"`` (domain-separated).
    Returns ``(commitment_hex, opening)`` where ``opening`` holds
    the identifier and salt and must be kept private by its holder;
    the commitment alone reveals neither (SHA-256 preimage
    resistance plus a >=128-bit salt defeats dictionary guessing
    of low-entropy identifiers). This is a commitment, not
    encryption and not zero-knowledge: see SPEC-v2.7-infras.md
    for exactly what it does and does not hide.
    """
    if kind not in _COMMITMENT_DOMAINS:
        _bad(f"unknown commitment kind: {kind!r}",
             code="bad_commitment_kind")
    if not _is_name(identifier):
        _bad("identifier must be a non-empty name",
             code="bad_identifier")
    salt_b = _salt_bytes(salt)
    digest = hashlib.sha256(
        _COMMITMENT_DOMAINS[kind] + salt_b + b"\0"
        + identifier.encode("utf-8")).hexdigest()
    opening = {"kind": kind, "identifier": identifier,
               "salt_hex": salt_b.hex()}
    return digest, opening


def make_recipient_commitment(recipient_id, salt=None):
    """Commitment for a citizen receiving a disbursement. The
    recipient identifier itself never enters a ledger entry."""
    return make_commitment("recipient", recipient_id, salt=salt)


def make_meter_commitment(meter_id, salt=None):
    """Commitment for a household/commodity meter, so metering
    entries do not expose which household a reading came from."""
    return make_commitment("meter", meter_id, salt=salt)


def verify_commitment_opening(commitment, kind, identifier, salt):
    """Selective disclosure check: True iff ``identifier`` + salt
    open ``commitment``. A holder can prove this to one chosen
    auditor without the public ledger revealing it to everyone."""
    if not _is_hex64(commitment) or kind not in _COMMITMENT_DOMAINS \
            or not _is_name(identifier):
        return False
    try:
        salt_b = _salt_bytes(salt)
    except InfrasError:
        return False
    digest = hashlib.sha256(
        _COMMITMENT_DOMAINS[kind] + salt_b + b"\0"
        + identifier.encode("utf-8")).hexdigest()
    return hmac.compare_digest(digest, commitment)


def make_nullifier(entitlement_secret, scope):
    """Nullifier for one entitlement in one scope (e.g. a program
    period). The same entitlement claimed twice in the same scope
    yields the same nullifier -- which is what makes a double
    disbursement detectable -- while different scopes unlink.
    ``entitlement_secret`` (>=16 bytes) stays with the holder /
    issuing agency process and never enters a ledger entry."""
    if isinstance(entitlement_secret, str):
        entitlement_secret = entitlement_secret.encode("utf-8")
    if not isinstance(entitlement_secret, (bytes, bytearray)) \
            or len(entitlement_secret) < MIN_SALT_BYTES:
        _bad("entitlement secret must be at least 16 bytes",
             code="bad_secret")
    if not _is_name(scope):
        _bad("nullifier scope must be a non-empty name",
             code="bad_scope")
    return hashlib.sha256(
        _NULLIFIER_DOMAIN + bytes(entitlement_secret) + b"\0"
        + scope.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Entry structure, hashing, signing
# ---------------------------------------------------------------------------

def signing_bytes(entry):
    """Domain-separated canonical bytes the author signature
    covers: every field except ``author_sig`` and ``entry_hash``."""
    body = {k: v for k, v in entry.items()
            if k not in ("author_sig", "entry_hash")}
    return _SIGN_DOMAIN + canonical_bytes(body)


def entry_hash_of(entry):
    """SHA-256 over the canonical entry including its signature,
    excluding only ``entry_hash`` itself. Any field edit --
    amount, agency, commitment, parent, signature -- changes it."""
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(
        _HASH_DOMAIN + canonical_bytes(body)).hexdigest()


def _validate_author(author):
    if not isinstance(author, dict) \
            or set(author) != _AUTHOR_FIELDS:
        _bad("author record malformed", code="bad_author")
    if not _is_name(author["name"]):
        _bad("author name invalid", code="bad_author")
    if author["backend"] not in ("ed25519-openssl", "hmac"):
        _bad("author backend invalid", code="bad_author")
    if not _is_hex64(author["fingerprint"]):
        _bad("author fingerprint invalid", code="bad_author")
    pk = author["public_key"]
    if pk is not None and not (isinstance(pk, str)
                               and 0 < len(pk) <= 8192):
        _bad("author public key invalid", code="bad_author")
    if author["backend"] == "ed25519-openssl" and not pk:
        _bad("ed25519 author must carry a public key",
             code="bad_author")


def validate_entry(entry):
    """Strict structural validation. Raises InfrasError with a
    stable code; returns the entry unchanged on success. Unknown
    fields, unknown versions, non-testnet entries, and kind/field
    mismatches all fail closed. This checks shape only -- hash
    and signature are ``verify_entry``."""
    if not isinstance(entry, dict):
        _bad("entry must be a JSON object")
    unknown = set(entry) - _ENTRY_FIELDS
    missing = _ENTRY_FIELDS - set(entry)
    if unknown or missing:
        _bad(f"entry fields wrong: unknown={sorted(unknown)} "
             f"missing={sorted(missing)}", code="bad_entry_fields")
    if entry["hum_infras"] != INFRAS_VERSION:
        _bad(f"unknown hum_infras version: {entry['hum_infras']!r}",
             code="bad_infras_version")
    if entry["testnet"] is not True:
        _bad("entry is not labelled testnet; refused",
             code="not_testnet")
    kind = entry["kind"]
    if kind not in ENTRY_KINDS:
        _bad(f"unknown entry kind: {kind!r}", code="bad_entry_kind")
    if not _is_int(entry["height"]) or entry["height"] < 0:
        _bad("height must be a non-negative integer")
    parents = entry["parents"]
    if not isinstance(parents, list) \
            or len(parents) > MAX_PARENTS \
            or any(not _is_hex64(p) for p in parents) \
            or parents != sorted(set(parents)):
        _bad("parents must be a sorted unique list of hashes")
    if entry["height"] == 0 and parents:
        _bad("height-0 entry must have no parents")
    if entry["height"] > 0 and not parents:
        _bad("non-genesis entry must name its parents")
    if kind == "merge" and len(parents) < 2:
        _bad("merge entry must join at least two heads",
             code="bad_merge")
    if not _is_name(entry["node"]):
        _bad("node must be a non-empty name")
    if not _is_int(entry["lamport"]) or entry["lamport"] < 0:
        _bad("lamport must be a non-negative integer")
    if not _is_name(entry["flow_id"]):
        _bad("flow_id must be a non-empty name")
    fp = entry["flow_parent"]
    if fp is not None and not _is_hex64(fp):
        _bad("flow_parent must be a hash or null")
    if not _is_name(entry["agency"]) \
            or not _is_name(entry["program"]):
        _bad("agency and program must be non-empty names")
    amount = entry["amount_minor"]
    if not _is_int(amount) or not 0 <= amount <= MAX_AMOUNT_MINOR:
        _bad("amount_minor out of range", code="bad_amount")
    if not _is_name(entry["unit"]):
        _bad("unit must be a non-empty name")
    for field in ("recipient_commitment", "nullifier",
                  "target_hash"):
        if entry[field] is not None and not _is_hex64(entry[field]):
            _bad(f"{field} must be a hash or null")
    if entry["disbursement_id"] is not None \
            and not _is_name(entry["disbursement_id"]):
        _bad("disbursement_id must be a name or null")
    memo = entry["memo"]
    if not isinstance(memo, str) or len(memo) > MAX_MEMO_LEN \
            or "\x00" in memo:
        _bad("memo out of bounds", code="bad_memo")
    meter = entry["meter"]
    if meter is not None:
        if not isinstance(meter, dict) \
                or set(meter) != _METER_FIELDS:
            _bad("meter record malformed", code="bad_meter")
        if not _is_hex64(meter["meter_commitment"]):
            _bad("meter_commitment must be a hash", code="bad_meter")
        if not _is_int(meter["quantity"]) \
                or not 0 <= meter["quantity"] <= MAX_QUANTITY:
            _bad("meter quantity out of range", code="bad_meter")
        if not _is_name(meter["unit"]):
            _bad("meter unit must be a non-empty name",
                 code="bad_meter")
        if not _is_int(meter["counter"]) or meter["counter"] < 0:
            _bad("meter counter must be a non-negative integer",
                 code="bad_meter")
    # Kind/field discipline: exactly the fields each kind means.
    if kind == "appropriation":
        if amount == 0 or fp is not None \
                or entry["recipient_commitment"] is not None \
                or entry["nullifier"] is not None \
                or entry["disbursement_id"] is not None \
                or meter is not None \
                or entry["target_hash"] is not None:
            _bad("appropriation fields inconsistent",
                 code="bad_entry_kind_fields")
    elif kind == "allocation":
        if amount == 0 or fp is None \
                or entry["recipient_commitment"] is not None \
                or entry["nullifier"] is not None \
                or entry["disbursement_id"] is not None \
                or meter is not None \
                or entry["target_hash"] is not None:
            _bad("allocation fields inconsistent",
                 code="bad_entry_kind_fields")
    elif kind == "disbursement":
        if amount == 0 or fp is None \
                or entry["recipient_commitment"] is None \
                or entry["nullifier"] is None \
                or entry["disbursement_id"] is None \
                or meter is not None \
                or entry["target_hash"] is not None:
            _bad("disbursement fields inconsistent",
                 code="bad_entry_kind_fields")
    elif kind == "metering":
        if amount != 0 or fp is not None or meter is None \
                or entry["recipient_commitment"] is not None \
                or entry["nullifier"] is not None \
                or entry["disbursement_id"] is not None \
                or entry["target_hash"] is not None \
                or entry["unit"] != meter["unit"]:
            _bad("metering fields inconsistent",
                 code="bad_entry_kind_fields")
    elif kind == "correction":
        if amount != 0 or entry["target_hash"] is None or not memo \
                or meter is not None \
                or entry["recipient_commitment"] is not None \
                or entry["nullifier"] is not None \
                or entry["disbursement_id"] is not None:
            _bad("correction fields inconsistent",
                 code="bad_entry_kind_fields")
    elif kind == "merge":
        if amount != 0 or fp is not None or meter is not None \
                or entry["recipient_commitment"] is not None \
                or entry["nullifier"] is not None \
                or entry["disbursement_id"] is not None \
                or entry["target_hash"] is not None:
            _bad("merge fields inconsistent",
                 code="bad_entry_kind_fields")
    _validate_author(entry["author"])
    sig = entry["author_sig"]
    if not isinstance(sig, str) or not 0 < len(sig) <= 8192:
        _bad("author_sig malformed", code="bad_signature")
    if not _is_hex64(entry["entry_hash"]):
        _bad("entry_hash must be a hash")
    return entry


def verify_entry(entry, peer_secrets=None):
    """Standalone integrity check of one entry. Returns a report:
    ``hash_ok``, ``signature`` in {verified, invalid,
    unverifiable}, and ``ok`` (hash ok AND signature verified).
    HMAC-backend authors are ``unverifiable`` without the pairwise
    secret in ``peer_secrets`` (keyed by author name) -- reported
    honestly, never counted as verified."""
    report = {"entry_hash": None, "hash_ok": False,
              "signature": "invalid", "ok": False, "errors": []}
    try:
        validate_entry(entry)
    except InfrasError as e:
        report["errors"].append(e.code)
        return report
    report["entry_hash"] = entry["entry_hash"]
    try:
        report["hash_ok"] = hmac.compare_digest(
            entry_hash_of(entry), entry["entry_hash"])
    except Exception:
        report["hash_ok"] = False
    if not report["hash_ok"]:
        report["errors"].append("hash_mismatch")
    author = entry["author"]
    secret = None
    if peer_secrets:
        secret = peer_secrets.get(author["name"])
    if author["backend"] == "hmac" and secret is None:
        report["signature"] = "unverifiable"
        report["errors"].append("signature_unverifiable")
    else:
        try:
            ok = MachineIdentity.verify(
                author, signing_bytes(entry), entry["author_sig"],
                peer_secret=secret)
        except Exception:
            ok = False
        report["signature"] = "verified" if ok else "invalid"
        if not ok:
            report["errors"].append("signature_invalid")
    report["ok"] = report["hash_ok"] \
        and report["signature"] == "verified"
    return report


# ---------------------------------------------------------------------------
# Merkle tree over canonically ordered entry hashes
# ---------------------------------------------------------------------------

def canonical_order(entries):
    """Deterministic order every honest verifier derives from the
    same entry set: (height, entry_hash). Parents always have a
    strictly smaller height, so this is a topological order."""
    return sorted(entries,
                  key=lambda e: (e["height"], e["entry_hash"]))


def _leaf_hash(entry_hash):
    return hashlib.sha256(
        _LEAF_DOMAIN + bytes.fromhex(entry_hash)).digest()


def _node_hash(left, right):
    return hashlib.sha256(_NODE_DOMAIN + left + right).digest()


def merkle_root(entry_hashes):
    """Merkle root (hex) over entry hashes in the given order.
    Odd levels duplicate their last node (specified in
    SPEC-v2.7-infras.md so independent verifiers agree)."""
    hashes = list(entry_hashes)
    for h in hashes:
        if not _is_hex64(h):
            _bad("merkle leaves must be entry hashes",
                 code="bad_merkle_leaf")
    if not hashes:
        return hashlib.sha256(_EMPTY_ROOT_DOMAIN).hexdigest()
    level = [_leaf_hash(h) for h in hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(_node_hash(left, right))
        level = nxt
    return level[0].hex()


def inclusion_proof(entry_hashes, entry_hash):
    """Merkle inclusion proof for one entry hash. The proof is
    plain JSON data a non-expert can carry to a standalone
    verifier: index, tree size, sibling hashes with sides, root."""
    hashes = list(entry_hashes)
    if entry_hash not in hashes:
        _bad("entry hash not in tree", code="not_in_tree")
    index = hashes.index(entry_hash)
    siblings = []
    level = [_leaf_hash(h) for h in hashes]
    idx = index
    while len(level) > 1:
        if idx % 2 == 0:
            sib = level[idx + 1] if idx + 1 < len(level) \
                else level[idx]
            siblings.append({"hash": sib.hex(), "side": "right"})
        else:
            siblings.append(
                {"hash": level[idx - 1].hex(), "side": "left"})
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(_node_hash(left, right))
        level = nxt
        idx //= 2
    return {"format": PROOF_FORMAT, "testnet": True,
            "entry_hash": entry_hash, "index": index,
            "tree_size": len(hashes), "siblings": siblings,
            "root": level[0].hex()}


def verify_inclusion_proof(entry_hash, proof, expected_root=None):
    """Standalone proof verification: recompute the root from the
    entry hash and siblings and compare. Needs no ledger, no
    trust in the prover, and (when ``expected_root`` is pinned
    from a checkpoint the verifier trusts) no trust in the proof's
    own root field either. Malformed proofs return False."""
    try:
        if not _is_hex64(entry_hash) or not isinstance(proof, dict):
            return False
        if proof.get("format") != PROOF_FORMAT \
                or proof.get("testnet") is not True \
                or proof.get("entry_hash") != entry_hash \
                or not _is_hex64(proof.get("root")) \
                or not _is_int(proof.get("index")) \
                or not _is_int(proof.get("tree_size")) \
                or not 0 <= proof["index"] < proof["tree_size"] \
                or not isinstance(proof.get("siblings"), list):
            return False
        # Sibling count must match the tree size exactly, and the
        # side sequence must match the index bits -- a proof for a
        # different position must not verify here.
        size = proof["tree_size"]
        depth = 0
        while size > 1:
            size = (size + 1) // 2
            depth += 1
        if len(proof["siblings"]) != depth:
            return False
        node = _leaf_hash(entry_hash)
        idx = proof["index"]
        for sib in proof["siblings"]:
            if not isinstance(sib, dict) \
                    or set(sib) != {"hash", "side"} \
                    or not _is_hex64(sib["hash"]):
                return False
            want_side = "right" if idx % 2 == 0 else "left"
            if sib["side"] != want_side:
                return False
            sib_bytes = bytes.fromhex(sib["hash"])
            node = _node_hash(node, sib_bytes) \
                if sib["side"] == "right" \
                else _node_hash(sib_bytes, node)
            idx //= 2
        if not hmac.compare_digest(node.hex(), proof["root"]):
            return False
        if expected_root is not None:
            return _is_hex64(expected_root) and hmac.compare_digest(
                proof["root"], expected_root)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Conflict detection and standalone whole-ledger verification
# ---------------------------------------------------------------------------

def detect_conflicts(entries):
    """Semantic conflicts in an entry set, as data. Prevention is
    possible locally; across a partition it is not, so merge-time
    detection -- double disbursement, flow overspend, meter
    counter reuse -- is the honest guarantee. Forks (multiple
    children of one parent) are reported as information, not
    conflicts: partitions are expected in a delay-tolerant system.
    """
    entries = list(entries)
    by_hash = {e["entry_hash"]: e for e in entries}
    conflicts = []

    def group(keyfn, kind_filter=None):
        groups = {}
        for e in entries:
            if kind_filter and e["kind"] not in kind_filter:
                continue
            key = keyfn(e)
            if key is not None:
                groups.setdefault(key, []).append(e["entry_hash"])
        return groups

    for nullifier, hashes in sorted(
            group(lambda e: e["nullifier"],
                  ("disbursement",)).items()):
        if len(hashes) > 1:
            conflicts.append({
                "kind": "double_disbursement",
                "nullifier": nullifier,
                "entries": sorted(hashes)})
    for disb_id, hashes in sorted(
            group(lambda e: e["disbursement_id"],
                  ("disbursement",)).items()):
        if len(hashes) > 1:
            conflicts.append({
                "kind": "duplicate_disbursement_id",
                "disbursement_id": disb_id,
                "entries": sorted(hashes)})
    # Flow conservation: children drawn on a flow entry may not
    # exceed that entry's amount; flow links must stay in-flow.
    children = {}
    for e in entries:
        if e["flow_parent"] is not None:
            children.setdefault(e["flow_parent"], []).append(e)
            parent = by_hash.get(e["flow_parent"])
            if parent is not None \
                    and parent["flow_id"] != e["flow_id"]:
                conflicts.append({
                    "kind": "flow_mismatch",
                    "entries": sorted(
                        [e["entry_hash"], parent["entry_hash"]])})
    for parent_hash, kids in sorted(children.items()):
        parent = by_hash.get(parent_hash)
        if parent is None:
            continue
        drawn = sum(k["amount_minor"] for k in kids)
        if drawn > parent["amount_minor"]:
            conflicts.append({
                "kind": "flow_overspend",
                "flow_parent": parent_hash,
                "flow_id": parent["flow_id"],
                "available_minor": parent["amount_minor"],
                "drawn_minor": drawn,
                "entries": sorted(k["entry_hash"] for k in kids)})
    meter_seen = {}
    for e in entries:
        if e["kind"] == "metering":
            key = (e["meter"]["meter_commitment"],
                   e["meter"]["counter"])
            meter_seen.setdefault(key, []).append(e["entry_hash"])
    for (commitment, counter), hashes in sorted(meter_seen.items()):
        if len(hashes) > 1:
            conflicts.append({
                "kind": "meter_counter_reuse",
                "meter_commitment": commitment,
                "counter": counter,
                "entries": sorted(hashes)})
    return conflicts


def ledger_heads(entries):
    """Hashes no other entry names as a parent, sorted."""
    referenced = set()
    for e in entries:
        referenced.update(e["parents"])
    return sorted(e["entry_hash"] for e in entries
                  if e["entry_hash"] not in referenced)


def verify_entries(entries, peer_secrets=None):
    """Standalone verification of an exported entry set -- the
    code path a non-expert auditor runs. Checks structure, hash,
    signature, parent existence and heights, duplicate hashes,
    then reports semantic conflicts separately from integrity
    errors. ``ok`` means integrity holds; conflicts can exist in
    an integrity-valid ledger after a partition merge and must be
    resolved by governance (correction entries), not by rewriting.
    """
    entries = list(entries)
    errors = []
    seen = set()
    by_hash = {}
    for e in entries:
        if not isinstance(e, dict) \
                or not _is_hex64(e.get("entry_hash")):
            errors.append({"entry_hash": None,
                           "code": "bad_entry"})
            continue
        if e["entry_hash"] in seen:
            errors.append({"entry_hash": e["entry_hash"],
                           "code": "duplicate_entry"})
            continue
        seen.add(e["entry_hash"])
        by_hash[e["entry_hash"]] = e
        report = verify_entry(e, peer_secrets=peer_secrets)
        for code in report["errors"]:
            errors.append({"entry_hash": e["entry_hash"],
                           "code": code})
    for e in by_hash.values():
        for parent in e["parents"]:
            p = by_hash.get(parent)
            if p is None:
                errors.append({"entry_hash": e["entry_hash"],
                               "code": "missing_parent"})
            elif e["height"] <= p["height"]:
                errors.append({"entry_hash": e["entry_hash"],
                               "code": "height_not_after_parent"})
        if e["parents"]:
            known = [by_hash[p]["height"] for p in e["parents"]
                     if p in by_hash]
            if len(known) == len(e["parents"]) \
                    and e["height"] != max(known) + 1:
                errors.append({"entry_hash": e["entry_hash"],
                               "code": "height_mismatch"})
        if e["flow_parent"] is not None \
                and e["flow_parent"] not in by_hash:
            errors.append({"entry_hash": e["entry_hash"],
                           "code": "missing_flow_parent"})
        if e["target_hash"] is not None \
                and e["target_hash"] not in by_hash:
            errors.append({"entry_hash": e["entry_hash"],
                           "code": "missing_correction_target"})
    ordered = canonical_order(by_hash.values())
    hashes = [e["entry_hash"] for e in ordered]
    return {
        "format": LEDGER_FORMAT, "testnet": True,
        "label": TESTNET_LABEL,
        "ok": not errors,
        "entries": len(by_hash),
        "errors": errors,
        "conflicts": detect_conflicts(by_hash.values()),
        "heads": ledger_heads(by_hash.values()),
        "merkle_root": merkle_root(hashes),
        "ordered_hashes": hashes,
    }


# ---------------------------------------------------------------------------
# Checkpoints and finality levels (reporting prototype, not consensus)
# ---------------------------------------------------------------------------

def _checkpoint_core(checkpoint):
    return {k: v for k, v in checkpoint.items()
            if k not in ("author_sig", "witness_sigs")}


def verify_checkpoint(checkpoint, peer_secrets=None,
                      witness_threshold=2):
    """Verify a signed checkpoint and classify finality.

    - ``provisional``: checkpoint invalid or below witness
      threshold (entries under it are local claims only).
    - ``partition-final``: author signature valid and at least
      ``witness_threshold`` distinct witness countersignatures
      verify -- final within the witnessing partition, honestly
      not global.
    - ``anchored``: partition-final AND the checkpoint joins two
      or more previously separate heads (``merged_heads >= 2``),
      i.e. the partitions have seen each other.

    This classifies evidence; it is not a consensus protocol and
    claims no Byzantine fault tolerance. Consensus choice is an
    open question for the owner in SPEC-v2.7-infras.md.
    """
    report = {"valid": False, "finality": "provisional",
              "witnesses_verified": 0, "errors": []}
    try:
        if not isinstance(checkpoint, dict) \
                or checkpoint.get("format") != CHECKPOINT_FORMAT \
                or checkpoint.get("testnet") is not True \
                or not _is_hex64(checkpoint.get("merkle_root")) \
                or not _is_int(checkpoint.get("tree_size")) \
                or checkpoint["tree_size"] < 0 \
                or not isinstance(checkpoint.get("heads"), list) \
                or any(not _is_hex64(h)
                       for h in checkpoint["heads"]) \
                or not _is_int(checkpoint.get("merged_heads")):
            report["errors"].append("bad_checkpoint")
            return report
        _validate_author(checkpoint["author"])
        core = _CHECKPOINT_DOMAIN + canonical_bytes(
            _checkpoint_core(checkpoint))
        author = checkpoint["author"]
        secret = (peer_secrets or {}).get(author["name"])
        if author["backend"] == "hmac" and secret is None:
            report["errors"].append("signature_unverifiable")
            return report
        if not MachineIdentity.verify(
                author, core, checkpoint.get("author_sig"),
                peer_secret=secret):
            report["errors"].append("signature_invalid")
            return report
        seen_witnesses = set()
        for witness in checkpoint.get("witness_sigs", []):
            if not isinstance(witness, dict) \
                    or set(witness) != {"witness", "sig"}:
                continue
            record = witness["witness"]
            try:
                _validate_author(record)
            except InfrasError:
                continue
            fingerprint = record["fingerprint"]
            if fingerprint in seen_witnesses \
                    or fingerprint == author["fingerprint"]:
                continue
            wsecret = (peer_secrets or {}).get(record["name"])
            if record["backend"] == "hmac" and wsecret is None:
                continue
            if MachineIdentity.verify(
                    record, core, witness["sig"],
                    peer_secret=wsecret):
                seen_witnesses.add(fingerprint)
        report["witnesses_verified"] = len(seen_witnesses)
        report["valid"] = True
        if len(seen_witnesses) >= witness_threshold:
            report["finality"] = "anchored" \
                if checkpoint["merged_heads"] >= 2 \
                else "partition-final"
        return report
    except Exception:
        report["errors"].append("bad_checkpoint")
        return report


# ---------------------------------------------------------------------------
# DTN bundle transport of ledger segments
# ---------------------------------------------------------------------------

def segment_to_bundle(segment, source, destination, created,
                      identity=None):
    """Wrap a ledger segment in a hum_bundle DTN bundle. The
    segment rides as the bundle payload object; bundle integrity,
    logical-clock stamps, custody, and lifetime budgets are the
    bundle layer's (SPEC-v1.2-bundle.md). Oversize segments fail
    closed at the bundle payload cap -- split the segment."""
    from hum_bundle import make_bundle
    validate_segment(segment)
    payload = {"hum_infras_segment": copy.deepcopy(segment)}
    return make_bundle(source, destination, payload,
                       created=created, identity=identity)


def bundle_to_segment(bundle):
    """Extract and validate the segment from a DTN bundle.
    Bundle validation (content-addressed id, structure) runs
    first; anything else fails closed."""
    from hum_bundle import validate_bundle
    validate_bundle(bundle)
    payload = bundle.get("payload")
    if not isinstance(payload, dict) \
            or set(payload) != {"hum_infras_segment"}:
        _bad("bundle payload is not an INFRAS segment",
             code="bad_segment_bundle")
    segment = payload["hum_infras_segment"]
    validate_segment(segment)
    return copy.deepcopy(segment)


def validate_segment(segment):
    if not isinstance(segment, dict) \
            or segment.get("format") != SEGMENT_FORMAT \
            or segment.get("testnet") is not True \
            or not _is_name(segment.get("source_node")) \
            or not isinstance(segment.get("entries"), list) \
            or len(segment["entries"]) > MAX_SEGMENT_ENTRIES:
        _bad("segment malformed", code="bad_segment")
    for entry in segment["entries"]:
        validate_entry(entry)
    return segment


# ---------------------------------------------------------------------------
# The ledger
# ---------------------------------------------------------------------------

class InfrasLedger:
    """One node's testnet INFRAS ledger.

    Writes go through the .hum spine: ``approver`` (owner
    approval callable) is required for every append and import --
    no approver, no write, fail-closed. When ``pdp`` (a
    ``hum_capability.PolicyDecisionPoint``) is configured, a
    capability chain authorising the write is additionally
    required. Every gate decision lands in ``audit_log`` by hash.

    ``peer_secrets`` maps HMAC author names to pairwise secrets
    for verifying imported HMAC-signed entries; Ed25519 entries
    verify from their embedded public key. Imported entries whose
    signature cannot be verified are refused, never silently
    accepted.
    """

    def __init__(self, node, author_identity, approver=None,
                 pdp=None, capability_chain=None,
                 subject_identity=None, audience=None,
                 logical_now=0, peer_secrets=None):
        if not _is_name(node):
            _bad("node must be a non-empty name", code="bad_node")
        if not isinstance(author_identity, MachineIdentity):
            _bad("author_identity must be a MachineIdentity",
                 code="bad_author")
        self.node = node
        self.author_identity = author_identity
        self.approver = approver
        self.pdp = pdp
        self.capability_chain = capability_chain
        self.subject_identity = subject_identity
        self.audience = audience
        self._logical_now = logical_now
        self.peer_secrets = dict(peer_secrets or {})
        self._entries = {}
        self._lamport = 0
        self.audit_log = []

    # -- gate ------------------------------------------------------
    def _now(self):
        now = self._logical_now() if callable(self._logical_now) \
            else self._logical_now
        if not _is_int(now) or now < 0:
            _bad("logical_now must be a non-negative tick",
                 code="bad_logical_now")
        return now

    def _gate(self, tool, args, summary):
        """Owner approval, then capability (when configured).
        Audits allow and deny alike; raises on deny. Approval is
        asked first so a refused write never consumes a
        capability use."""
        request_hash = hashlib.sha256(
            b"hum-infras-gate-v1\0" + canonical_bytes(
                {"tool": tool, "args": args})).hexdigest()

        def audit(decision, code):
            self.audit_log.append({
                "kind": "infras_write", "tool": tool,
                "decision": decision, "code": code,
                "request_hash": request_hash,
                "node": self.node})

        if self.approver is None:
            audit("deny", "approval_required")
            _bad("owner approval required: no approver configured",
                 code="approval_required")
        try:
            approved = self.approver(copy.deepcopy(summary))
        except Exception:
            approved = False
        if approved is not True:
            audit("deny", "approval_denied")
            _bad("owner approval denied", code="approval_denied")
        if self.pdp is not None:
            if not self.capability_chain \
                    or self.subject_identity is None \
                    or self.audience is None:
                audit("deny", "capability_required")
                _bad("capability gate configured but chain, "
                     "subject, or audience missing",
                     code="capability_required")
            from hum_capability import make_proof
            audience = self.audience
            if isinstance(audience, MachineIdentity):
                audience = {"name": audience.name,
                            "fingerprint": audience.fingerprint}
            now = self._now()
            request = {
                "tool": tool, "effect": "write",
                "register": ".san", "args": dict(args),
                "audience": audience,
                "presenter": {
                    "name": self.subject_identity.name,
                    "fingerprint":
                        self.subject_identity.fingerprint}}
            try:
                request["proof"] = make_proof(
                    self.subject_identity, self.capability_chain,
                    request, now)
            except Exception:
                pass  # authorize denies with the precise code
            decision = self.pdp.authorize(
                self.capability_chain, request, now)
            self.audit_log.append(decision.audit)
            if not decision.allow:
                audit("deny", decision.code)
                _bad(f"capability denied: {decision.code}",
                     code=decision.code)
        audit("allow", "allowed")

    # -- reads -----------------------------------------------------
    def entries(self):
        return [copy.deepcopy(e) for e in
                canonical_order(self._entries.values())]

    def get(self, entry_hash):
        entry = self._entries.get(entry_hash)
        return copy.deepcopy(entry) if entry is not None else None

    def heads(self):
        return ledger_heads(self._entries.values())

    def merkle_root(self):
        return merkle_root(
            [e["entry_hash"] for e in self.entries()])

    def proof_for(self, entry_hash):
        hashes = [e["entry_hash"] for e in self.entries()]
        return inclusion_proof(hashes, entry_hash)

    def conflicts(self):
        return detect_conflicts(self._entries.values())

    def verify(self):
        return verify_entries(self._entries.values(),
                              peer_secrets=self.peer_secrets)

    def trace_flow(self, flow_id):
        """All entries of one public-funds flow in canonical
        order: appropriation -> allocation(s) -> disbursement(s),
        the end-to-end trace an auditor follows."""
        return [e for e in self.entries()
                if e["flow_id"] == flow_id]

    def flow_totals(self, flow_id):
        totals = {kind: 0 for kind in ENTRY_KINDS}
        counts = {kind: 0 for kind in ENTRY_KINDS}
        for e in self.trace_flow(flow_id):
            totals[e["kind"]] += e["amount_minor"]
            counts[e["kind"]] += 1
        return {"flow_id": flow_id, "amounts_minor": totals,
                "counts": counts, "unit": TESTNET_UNIT,
                "testnet": True}

    def metering_totals(self, program=None):
        """Total signed meter quantities per (program, unit)."""
        totals = {}
        for e in self.entries():
            if e["kind"] != "metering":
                continue
            if program is not None and e["program"] != program:
                continue
            key = (e["program"], e["meter"]["unit"])
            totals[key] = totals.get(key, 0) \
                + e["meter"]["quantity"]
        return [{"program": p, "unit": u, "quantity": q}
                for (p, u), q in sorted(totals.items())]

    # -- local appends ----------------------------------------------
    def _check_flow_parent(self, kind, flow_id, flow_parent,
                           agency, program, amount):
        if flow_parent is None:
            return
        parent = self._entries.get(flow_parent)
        if parent is None:
            _bad("flow_parent not in ledger",
                 code="missing_flow_parent")
        if parent["flow_id"] != flow_id:
            _bad("flow_parent belongs to a different flow",
                 code="flow_mismatch")
        if parent["agency"] != agency:
            _bad("agency must match the flow parent agency",
                 code="agency_mismatch")
        if kind == "disbursement" \
                and parent["program"] != program:
            _bad("disbursement program must match its allocation",
                 code="program_mismatch")
        drawn = sum(e["amount_minor"]
                    for e in self._entries.values()
                    if e["flow_parent"] == flow_parent)
        if drawn + amount > parent["amount_minor"]:
            _bad("flow overspend refused: children would exceed "
                 "the parent amount", code="flow_overspend")

    def _append(self, kind, flow_id, agency, program, amount_minor,
                unit=TESTNET_UNIT, flow_parent=None,
                recipient_commitment=None, nullifier=None,
                disbursement_id=None, meter=None, target_hash=None,
                memo=""):
        if len(self._entries) >= MAX_LEDGER_ENTRIES:
            _bad("ledger entry cap reached", code="ledger_full")
        heads = self.heads()
        if len(heads) > 1 and kind != "merge":
            _bad("ledger has multiple heads after a partition "
                 "merge; append a merge entry first",
                 code="merge_required")
        if kind == "merge" and len(heads) < 2:
            _bad("merge requires at least two heads",
                 code="bad_merge")
        parents = heads if heads else []
        height = 0 if not parents else max(
            self._entries[h]["height"] for h in parents) + 1
        self._check_flow_parent(kind, flow_id, flow_parent,
                                agency, program, amount_minor)
        if kind == "disbursement":
            for e in self._entries.values():
                if e["nullifier"] == nullifier:
                    _bad("double disbursement refused: nullifier "
                         "already present",
                         code="double_disbursement")
                if e["disbursement_id"] == disbursement_id:
                    _bad("duplicate disbursement_id refused",
                         code="duplicate_disbursement_id")
        if kind == "metering":
            for e in self._entries.values():
                if e["kind"] == "metering" \
                        and e["meter"]["meter_commitment"] \
                        == meter["meter_commitment"] \
                        and e["meter"]["counter"] \
                        >= meter["counter"]:
                    _bad("meter counter must strictly increase; "
                         "reuse/regression refused",
                         code="meter_counter_reuse")
        if kind == "correction" \
                and target_hash not in self._entries:
            _bad("correction target not in ledger",
                 code="missing_correction_target")
        summary = {"tool": "infras.append", "kind": kind,
                   "flow_id": flow_id, "agency": agency,
                   "program": program,
                   "amount_minor": amount_minor, "unit": unit,
                   "testnet": True, "label": TESTNET_LABEL}
        entry = {
            "hum_infras": INFRAS_VERSION, "testnet": True,
            "kind": kind, "height": height, "parents": parents,
            "node": self.node, "lamport": self._lamport + 1,
            "flow_id": flow_id, "flow_parent": flow_parent,
            "agency": agency, "program": program,
            "amount_minor": amount_minor, "unit": unit,
            "recipient_commitment": recipient_commitment,
            "nullifier": nullifier,
            "disbursement_id": disbursement_id,
            "meter": copy.deepcopy(meter),
            "target_hash": target_hash, "memo": memo,
            "author": self.author_identity.public_record(),
            "author_sig": "pending", "entry_hash": "0" * 64}
        # Shape-validate the draft before the gate so an invalid
        # write never consumes owner approval or a capability use.
        validate_entry(entry)
        self._gate("infras.append",
                   {"kind": kind, "agency": agency,
                    "program": program,
                    "amount_minor": amount_minor},
                   summary)
        self._lamport += 1
        entry["author_sig"] = self.author_identity.sign(
            signing_bytes(entry))
        entry["entry_hash"] = entry_hash_of(entry)
        validate_entry(entry)
        self._entries[entry["entry_hash"]] = entry
        return copy.deepcopy(entry)

    def append_appropriation(self, flow_id, agency, program,
                             amount_minor, memo=""):
        """Public money enters the trace: a legislature (agency
        field names the appropriating authority's receiving
        agency) appropriates testnet units to a program."""
        return self._append("appropriation", flow_id, agency,
                            program, amount_minor, memo=memo)

    def append_allocation(self, flow_id, flow_parent, agency,
                          program, amount_minor, memo=""):
        return self._append("allocation", flow_id, agency,
                            program, amount_minor,
                            flow_parent=flow_parent, memo=memo)

    def append_disbursement(self, flow_id, flow_parent, agency,
                            program, amount_minor,
                            recipient_commitment, nullifier,
                            disbursement_id, memo=""):
        """Disburse to a citizen represented only by commitment +
        nullifier. Recipient identity never enters this call."""
        return self._append(
            "disbursement", flow_id, agency, program, amount_minor,
            flow_parent=flow_parent,
            recipient_commitment=recipient_commitment,
            nullifier=nullifier, disbursement_id=disbursement_id,
            memo=memo)

    def append_metering(self, flow_id, agency, program,
                        meter_commitment, quantity, unit, counter,
                        memo=""):
        """Signed commodity/utility meter reading as a ledger
        input. The author identity is the meter/utility signer;
        the household is represented by commitment only."""
        meter = {"meter_commitment": meter_commitment,
                 "quantity": quantity, "unit": unit,
                 "counter": counter}
        return self._append("metering", flow_id, agency, program,
                            0, unit=unit, meter=meter, memo=memo)

    def append_correction(self, flow_id, agency, program,
                          target_hash, memo):
        """Corrections are new entries, never edits: name the
        target and state the reason in the public memo."""
        return self._append("correction", flow_id, agency,
                            program, 0, target_hash=target_hash,
                            memo=memo)

    def append_merge(self, flow_id, agency, program, memo=""):
        """Join partition heads into one head without rewriting
        any history. Conflicts, if any, remain visible in
        ``conflicts()`` for governance resolution."""
        return self._append("merge", flow_id, agency, program, 0,
                            memo=memo)

    # -- checkpoints --------------------------------------------------
    def make_checkpoint(self, witnesses=(), merged_heads=None):
        """Signed checkpoint over the current Merkle root and
        heads, countersigned by witness identities. See
        ``verify_checkpoint`` for finality classification."""
        heads = self.heads()
        checkpoint = {
            "format": CHECKPOINT_FORMAT, "testnet": True,
            "label": TESTNET_LABEL, "node": self.node,
            "merkle_root": self.merkle_root(),
            "tree_size": len(self._entries),
            "heads": heads,
            "merged_heads": len(heads) if merged_heads is None
            else merged_heads,
            "lamport": self._lamport,
            "author": self.author_identity.public_record()}
        core = _CHECKPOINT_DOMAIN + canonical_bytes(
            _checkpoint_core(checkpoint))
        checkpoint["author_sig"] = self.author_identity.sign(core)
        checkpoint["witness_sigs"] = [
            {"witness": w.public_record(), "sig": w.sign(core)}
            for w in witnesses]
        return checkpoint

    # -- DTN segment export/import ------------------------------------
    def export_segment(self, since_hashes=()):
        """Entries not in ``since_hashes`` (what the peer already
        has), in canonical order, capped per segment."""
        known = set(since_hashes)
        entries = [e for e in self.entries()
                   if e["entry_hash"] not in known]
        if len(entries) > MAX_SEGMENT_ENTRIES:
            _bad("segment too large; export in slices with "
                 "since_hashes", code="segment_too_large")
        return {"format": SEGMENT_FORMAT, "testnet": True,
                "label": TESTNET_LABEL, "source_node": self.node,
                "entries": entries,
                "heads": self.heads(),
                "merkle_root": self.merkle_root()}

    def import_segment(self, segment):
        """Merge a peer segment: set union, deterministic order,
        conflict detection. Every new entry must verify (hash +
        signature) and its parents must be known or in-segment;
        anything else refuses the whole import (fail-closed, no
        partial merge). Owner approval + capability gate apply,
        as for any write."""
        validate_segment(segment)
        incoming = {}
        for entry in segment["entries"]:
            h = entry["entry_hash"]
            if h in incoming and incoming[h] != entry:
                _bad("segment carries two different entries under "
                     "one hash", code="segment_conflict")
            incoming[h] = entry
        new_entries = {h: e for h, e in incoming.items()
                       if h not in self._entries}
        duplicates = len(incoming) - len(new_entries)
        # Verify before gating: never spend approval/capability
        # on a segment that cannot be accepted.
        known = set(self._entries) | set(incoming)
        for entry in new_entries.values():
            report = verify_entry(entry,
                                  peer_secrets=self.peer_secrets)
            if not report["ok"]:
                _bad(f"imported entry fails verification: "
                     f"{report['errors']}",
                     code="import_unverified")
            for parent in entry["parents"]:
                if parent not in known:
                    _bad("imported entry parent unknown",
                         code="missing_parent")
            if entry["flow_parent"] is not None \
                    and entry["flow_parent"] not in known:
                _bad("imported entry flow_parent unknown",
                     code="missing_flow_parent")
        summary = {"tool": "infras.import",
                   "source_node": segment["source_node"],
                   "new_entries": len(new_entries),
                   "duplicates": duplicates, "testnet": True,
                   "label": TESTNET_LABEL}
        self._gate("infras.import",
                   {"kind": "import",
                    "agency": segment["source_node"],
                    "program": "segment",
                    "amount_minor": len(new_entries)},
                   summary)
        for h, entry in new_entries.items():
            self._entries[h] = copy.deepcopy(entry)
            self._lamport = max(self._lamport, entry["lamport"])
        return {"added": len(new_entries),
                "duplicates": duplicates,
                "heads": self.heads(),
                "merkle_root": self.merkle_root(),
                "conflicts": self.conflicts(),
                "testnet": True}

    def export_bundle(self, destination, identity=None):
        """Export the full ledger segment as a DTN bundle with a
        logical-clock creation stamp (no wall clock)."""
        segment = self.export_segment()
        created = {"node": self.node, "lamport": self._lamport + 1,
                   "vector": {self.node: self._lamport}}
        return segment_to_bundle(segment, self.node, destination,
                                 created, identity=identity)

    def import_bundle(self, bundle):
        return self.import_segment(bundle_to_segment(bundle))


__all__ = [
    "INFRAS_VERSION", "LEDGER_FORMAT", "SEGMENT_FORMAT",
    "PROOF_FORMAT", "CHECKPOINT_FORMAT", "TESTNET_LABEL",
    "TESTNET_UNIT", "ENTRY_KINDS", "FINALITY_LEVELS",
    "InfrasError", "InfrasLedger",
    "make_commitment", "make_recipient_commitment",
    "make_meter_commitment", "verify_commitment_opening",
    "make_nullifier", "signing_bytes", "entry_hash_of",
    "validate_entry", "verify_entry", "canonical_order",
    "merkle_root", "inclusion_proof", "verify_inclusion_proof",
    "detect_conflicts", "ledger_heads", "verify_entries",
    "verify_checkpoint", "validate_segment", "segment_to_bundle",
    "bundle_to_segment",
]
