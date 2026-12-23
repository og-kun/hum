"""Migration translators and version negotiation for .hum (v1.8).

Historical forms that actually exist in this tree, and only those:

- **Envelope 0.1** (package 0.1.0; ``conformance/vectors.json``
  ``v01-legacy``, ``test_hum_v02``): ``{hum, from, tool, args,
  register, base, cell, identity}``, unsigned, no ts/nonce.
  Replies were ``{hum, from, tool, result, base, identity}`` or
  ``{hum, from, error}`` with no structured ``code``. Handshakes
  were ``{machine, base, tools, identity, hum: "0.1"}``.
- **Manifest v0** (``SPEC-v0.md``): register spelled with ``@``
  (``@san relay(...)``) instead of the current ``.san``. The
  current parser refuses the ``@`` form.
- **Bundle format "1" wrapping an envelope 0.1 payload**: the
  bundle layer is current, the payload may be legacy.

Bundle, capability-token, identity-record, session-hello,
algorithm-offer, sealed, binary, and Rosetta formats have only
ever shipped at version 1 in this tree; there is no historical
form to translate from, and this module does not invent one.
:func:`migrate_artifact` validates current forms as a no-op and
refuses unknown versions fail-closed (``migration_failed``).

Every translator is a pure function returning
``(artifact, MigrationReport)``. Lossy steps are listed in the
report, never silent. Untranslatable input raises
:class:`MigrationError` with a reason; nothing is guessed.
Signatures never survive translation: a signature covers the
version field, so a translated envelope is unsigned until its
owner re-signs it, and the report says so.

Deprecation policy (SPEC-v1.8.md section 12): a format version is
read for as long as it is listed in :data:`SUPPORTED_VERSIONS`.
Removing a version from the read set requires a major package
version, a migration note in the changelog, and the translator
for that version staying available for at least one further major
version. Senders always emit the current version; receivers
accept every supported version and refuse the rest fail-closed.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field

try:
    from hum import (ENVELOPE_VERSION, REGISTERS,
                     SUPPORTED_ENVELOPE_VERSIONS, HumError,
                     parse_manifest, render_manifest,
                     validate_envelope)
    from hum_algorithms import ALGORITHMS_VERSION, validate_offer
    from hum_binary import BINARY_VERSION, FRAME_VERSION
    from hum_bundle import BUNDLE_VERSION, bundle_id_of, validate_bundle
    from hum_capability import CAPABILITY_VERSION, validate_token
    from hum_crypto import SEALED_VERSION
    from hum_rosetta import ROSETTA_VERSION
    from hum_session import SESSION_VERSION
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum import (ENVELOPE_VERSION, REGISTERS,
                      SUPPORTED_ENVELOPE_VERSIONS, HumError,
                      parse_manifest, render_manifest,
                      validate_envelope)
    from .hum_algorithms import ALGORITHMS_VERSION, validate_offer
    from .hum_binary import BINARY_VERSION, FRAME_VERSION
    from .hum_bundle import BUNDLE_VERSION, bundle_id_of, validate_bundle
    from .hum_capability import CAPABILITY_VERSION, validate_token
    from .hum_crypto import SEALED_VERSION
    from .hum_rosetta import ROSETTA_VERSION
    from .hum_session import SESSION_VERSION

SPEC_VERSION = "3.0"

# Every versioned format, the versions this build reads, and the
# version it emits. Generated from the owning modules' constants;
# a drift test pins the literal values.
SUPPORTED_VERSIONS = {
    "spec": ("1.8", "3.0"),
    "envelope": tuple(SUPPORTED_ENVELOPE_VERSIONS),
    "bundle": (BUNDLE_VERSION,),
    "capability": (CAPABILITY_VERSION,),
    "binary": (str(BINARY_VERSION),),
    "binary_frame": (str(FRAME_VERSION),),
    "session": (str(SESSION_VERSION),),
    "sealed": (str(SEALED_VERSION),),
    "algorithms": (str(ALGORITHMS_VERSION),),
    "rosetta": (ROSETTA_VERSION,),
}

CURRENT_VERSIONS = {
    "spec": SPEC_VERSION,
    "envelope": ENVELOPE_VERSION,
    "bundle": BUNDLE_VERSION,
    "capability": CAPABILITY_VERSION,
    "binary": str(BINARY_VERSION),
    "binary_frame": str(FRAME_VERSION),
    "session": str(SESSION_VERSION),
    "sealed": str(SEALED_VERSION),
    "algorithms": str(ALGORITHMS_VERSION),
    "rosetta": ROSETTA_VERSION,
}

DEPRECATION_POLICY = {
    "read_while_supported": True,
    "removal_requires": "major package version + changelog "
                        "migration note",
    "translator_retained_after_removal": "at least one further "
                                         "major version",
    "senders_emit": "current version only",
    "unknown_version": "refused fail-closed, never guessed",
}


class MigrationError(HumError):
    """Untranslatable historical artifact. ``code`` is always
    ``migration_failed``; the message carries the reason."""
    code = "migration_failed"


@dataclass
class MigrationReport:
    """What a translator did. ``lossy`` lists every step that
    dropped or weakened information; empty means lossless."""
    artifact: str
    from_version: str
    to_version: str
    steps: list = field(default_factory=list)
    lossy: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    @property
    def lossless(self) -> bool:
        return not self.lossy

    def to_dict(self) -> dict:
        return {"artifact": self.artifact,
                "from_version": self.from_version,
                "to_version": self.to_version,
                "steps": list(self.steps),
                "lossy": list(self.lossy),
                "warnings": list(self.warnings),
                "lossless": self.lossless}


_SIGNATURE_FIELDS = ("sig", "sig_bin", "origin_sig", "hop_sigs")
_KNOWN_ENVELOPE_FIELDS = {
    "hum", "from", "tool", "args", "register", "base", "cell",
    "identity", "ts", "nonce", "sig", "sig_bin", "hops", "max_hops",
    "path", "origin", "origin_fingerprint", "origin_backend",
    "origin_public_key", "origin_sig", "origin_encryption_record",
    "recipient", "recipient_fingerprint", "padding", "sealed",
    "sealed_result", "sealed_item", "session_sealed", "hop_sigs",
    "result", "error", "code", "hint", "event", "executed",
}


def _drop_signatures(env: dict, report: MigrationReport) -> None:
    for name in _SIGNATURE_FIELDS:
        if name in env:
            del env[name]
            report.lossy.append(
                f"dropped {name}: signatures cover the version "
                f"field and cannot survive translation; the "
                f"translated envelope is unsigned until re-signed "
                f"by its owner")


def migrate_envelope(env):
    """Translate an envelope to the current version (0.2).

    0.1 -> 0.2 fills the documented defaults explicitly and drops
    signatures (lossy, reported). A 0.1 envelope carrying sealed or
    session-sealed payloads is untranslatable: the AAD binds the
    version field, so translation would silently break decryption
    -- refused instead. Current envelopes validate as a no-op.
    """
    if not isinstance(env, dict):
        raise MigrationError("envelope must be a JSON object",
                             code="migration_failed")
    version = env.get("hum")
    if version not in SUPPORTED_ENVELOPE_VERSIONS:
        raise MigrationError(
            f"no migration path from envelope version {version!r}; "
            f"supported: {list(SUPPORTED_ENVELOPE_VERSIONS)}",
            code="migration_failed")
    try:
        validate_envelope(env)
    except HumError as exc:
        raise MigrationError(
            f"envelope does not validate as {version}: {exc} "
            f"({exc.code})", code="migration_failed") from exc
    report = MigrationReport("envelope", str(version),
                             ENVELOPE_VERSION)
    if version == ENVELOPE_VERSION:
        report.steps.append("already current; validated, unchanged")
        return copy.deepcopy(env), report
    if env.get("sealed") or env.get("session_sealed"):
        raise MigrationError(
            "0.1 envelope carries a sealed/session payload whose "
            "AAD binds the version field; translation would break "
            "decryption -- re-seal under 0.2 instead",
            code="migration_failed")
    out = copy.deepcopy(env)
    out["hum"] = ENVELOPE_VERSION
    report.steps.append("hum: 0.1 -> 0.2")
    for name, default in (("args", {}), ("register", ".kun"),
                          ("base", 9)):
        if name not in out:
            out[name] = default
            report.steps.append(
                f"filled documented 0.1 default {name}={default!r}")
    _drop_signatures(out, report)
    unknown = sorted(set(out) - _KNOWN_ENVELOPE_FIELDS)
    if unknown:
        report.warnings.append(
            f"unknown fields preserved verbatim (must-ignore "
            f"class): {unknown}")
    validate_envelope(out)
    return out, report


def migrate_reply(reply):
    """Translate a reply envelope to the current version.

    A 0.1 error reply has no structured ``code``; migration adds
    ``code: "hum_error"`` and reports the loss -- the original
    refusal reason beyond the prose is unrecoverable.
    """
    if not isinstance(reply, dict):
        raise MigrationError("reply must be a JSON object",
                             code="migration_failed")
    version = reply.get("hum")
    if version not in SUPPORTED_ENVELOPE_VERSIONS:
        raise MigrationError(
            f"no migration path from reply version {version!r}",
            code="migration_failed")
    report = MigrationReport("reply", str(version), ENVELOPE_VERSION)
    if version == ENVELOPE_VERSION:
        report.steps.append("already current; unchanged")
        return copy.deepcopy(reply), report
    out = copy.deepcopy(reply)
    out["hum"] = ENVELOPE_VERSION
    report.steps.append("hum: 0.1 -> 0.2")
    if "error" in out and "code" not in out:
        out["code"] = "hum_error"
        report.lossy.append(
            "added code='hum_error': 0.1 error replies carried no "
            "structured code; the original refusal class is "
            "unrecoverable from prose")
    _drop_signatures(out, report)
    return out, report


def migrate_manifest_text(text):
    """Translate a manifest to the current text grammar.

    The v0 form (SPEC-v0.md) spells registers ``@san``/``@kun``/
    ``@chan``/``@hum``; the current form is ``.san`` etc. Mixed
    input is accepted line by line. Output is the canonical
    render of the parsed definitions, so the result is guaranteed
    to parse under the current grammar. Unparseable lines refuse
    the whole manifest, naming the line.
    """
    if not isinstance(text, str):
        raise MigrationError("manifest must be text",
                             code="migration_failed")
    report = MigrationReport("manifest", "v0/current", "current")
    lines = []
    converted = 0
    for raw in text.splitlines():
        stripped = raw.strip()
        replaced = raw
        for register in REGISTERS:
            legacy = "@" + register[1:]
            if stripped == legacy or stripped.startswith(legacy + " ") \
                    or stripped.startswith(legacy + "\t"):
                indent = raw[:len(raw) - len(raw.lstrip())]
                replaced = indent + register + stripped[len(legacy):]
                converted += 1
                break
        lines.append(replaced)
    if converted:
        report.steps.append(
            f"converted {converted} v0 '@register' line(s) to the "
            f"current '.register' spelling")
        report.from_version = "v0"
    else:
        report.from_version = "current"
    try:
        tools = parse_manifest("\n".join(lines))
    except HumError as exc:
        raise MigrationError(
            f"manifest does not parse after register conversion: "
            f"{exc}", code="migration_failed") from exc
    rendered = render_manifest(tools)
    if rendered.strip() != "\n".join(lines).strip():
        report.steps.append(
            "re-rendered canonically (parse -> render); tool "
            "names, registers, params, returns, and docs are "
            "preserved, whitespace/comments are not")
        report.lossy.append(
            "comments and original whitespace are not preserved "
            "by canonical rendering")
    return rendered, report


def migrate_handshake(record):
    """Normalise a handshake record to the current field shape.

    A 0.1 handshake ``{machine, base, tools, identity, hum}`` gains
    the current fields with truthful empty values: the peer still
    speaks envelope 0.1 (``supported_envelope_versions: ["0.1"]``),
    advertises no capabilities, and has no identity/encryption
    record or manifest -- none is invented. Each absence is
    reported as lossy relative to a current handshake.
    """
    if not isinstance(record, dict):
        raise MigrationError("handshake record must be a JSON object",
                             code="migration_failed")
    version = record.get("hum")
    if version == ENVELOPE_VERSION and "supported_envelope_versions" \
            in record:
        report = MigrationReport("handshake", version, version)
        report.steps.append("already current; unchanged")
        return copy.deepcopy(record), report
    if version not in SUPPORTED_ENVELOPE_VERSIONS:
        raise MigrationError(
            f"no migration path from handshake envelope version "
            f"{version!r}", code="migration_failed")
    if not isinstance(record.get("machine"), str) \
            or not record["machine"]:
        raise MigrationError("handshake record has no machine name",
                             code="migration_failed")
    report = MigrationReport("handshake", str(version),
                             ENVELOPE_VERSION)
    out = copy.deepcopy(record)
    out.setdefault("base", 9)
    out.setdefault("tools", [])
    out.setdefault("channels", [])
    out.setdefault("capabilities", [])
    out.setdefault("identity_record", None)
    out.setdefault("encryption_record", None)
    out.setdefault("revocations", [])
    out.setdefault("peer_records", [])
    out.setdefault("max_hops", 8)
    # Truthful version advertisement: a peer that only ever said
    # "0.1" is not upgraded by relabelling its record.
    out["supported_envelope_versions"] = [version]
    out["negotiated_envelope_version"] = version
    report.steps.append(
        "filled current handshake fields with empty/default values")
    report.steps.append(
        f"peer still speaks envelope {version}; record says so "
        f"instead of claiming {ENVELOPE_VERSION}")
    if not record.get("manifest"):
        report.lossy.append(
            "no manifest in the historical handshake; tool "
            "parameters/registers are unknown and were not invented")
    if not record.get("identity_record"):
        report.lossy.append(
            "no identity record; the peer cannot be pinned or "
            "identity-verified from this record")
    if not record.get("capabilities"):
        report.lossy.append(
            "no capabilities advertised; sealed/session features "
            "must be treated as unavailable")
    return out, report


def migrate_bundle(bundle):
    """Translate a bundle whose payload envelope is legacy.

    The bundle format itself is current ("1"); only the payload
    may need migration. Migrating the payload changes the
    immutable core, so ``bundle_id`` is recomputed and a core
    signature -- which covered the old core -- is dropped
    (lossy, reported). An unsigned bundle with a current payload
    is a validated no-op.
    """
    try:
        validate_bundle(bundle)
    except HumError as exc:
        raise MigrationError(
            f"bundle does not validate: {exc} ({exc.code})",
            code="migration_failed") from exc
    report = MigrationReport("bundle", BUNDLE_VERSION, BUNDLE_VERSION)
    payload = bundle.get("payload")
    if not isinstance(payload, dict) \
            or payload.get("hum") == ENVELOPE_VERSION:
        report.steps.append("bundle and payload already current; "
                            "validated, unchanged")
        return copy.deepcopy(bundle), report
    migrated_payload, payload_report = migrate_envelope(payload)
    out = copy.deepcopy(bundle)
    out["payload"] = migrated_payload
    from hum import _canonical
    out["payload_size"] = len(_canonical(migrated_payload))
    out["bundle_id"] = bundle_id_of(out)
    report.steps.append(
        f"payload envelope {payload_report.from_version} -> "
        f"{payload_report.to_version}; bundle_id recomputed over "
        f"the new core")
    report.lossy.extend(payload_report.lossy)
    report.warnings.extend(payload_report.warnings)
    if "sig" in out:
        del out["sig"]
        report.lossy.append(
            "dropped bundle core signature: it covered the "
            "pre-migration core; re-sign by the bundle owner")
    validate_bundle(out)
    return out, report


_CURRENT_ONLY = {
    # kind -> (version field, current version, validator or None)
    "capability-token": ("hum_capability", CAPABILITY_VERSION,
                         validate_token),
    "algorithm-offer": ("v", ALGORITHMS_VERSION, validate_offer),
    "session-hello": ("v", SESSION_VERSION, None),
    "identity-record": (None, None, None),
    "rosetta-manifest": ("hum_rosetta", ROSETTA_VERSION, None),
}


def migrate_artifact(kind, artifact):
    """Dispatching translator. Kinds with a historical form
    (envelope, reply, manifest, handshake, bundle) translate;
    kinds that have only ever shipped at their current version
    validate as a no-op and refuse unknown versions fail-closed.
    """
    if kind == "envelope":
        return migrate_envelope(artifact)
    if kind == "reply":
        return migrate_reply(artifact)
    if kind == "manifest":
        return migrate_manifest_text(artifact)
    if kind == "handshake":
        return migrate_handshake(artifact)
    if kind == "bundle":
        return migrate_bundle(artifact)
    if kind in _CURRENT_ONLY:
        version_field, current, validator = _CURRENT_ONLY[kind]
        if not isinstance(artifact, dict):
            raise MigrationError(f"{kind} must be a JSON object",
                                 code="migration_failed")
        version = artifact.get(version_field) \
            if version_field else current
        if version != current:
            raise MigrationError(
                f"no migration path from {kind} version "
                f"{version!r}: only version {current!r} has ever "
                f"shipped in this tree, and unknown versions are "
                f"refused, never guessed",
                code="migration_failed")
        if validator is not None:
            try:
                validator(artifact)
            except Exception as exc:  # structured refusal upstream
                code = getattr(exc, "code", "migration_failed")
                raise MigrationError(
                    f"{kind} does not validate: {exc} ({code})",
                    code="migration_failed") from exc
        report = MigrationReport(kind, str(current), str(current))
        report.steps.append("already current; validated, unchanged")
        return copy.deepcopy(artifact), report
    raise MigrationError(f"unknown artifact kind {kind!r}",
                         code="migration_failed")


def local_versions() -> dict:
    """This build's supported versions per format, as advertised
    in handshakes (``versions`` field) and consumed by
    :func:`negotiate_versions`."""
    return {name: list(versions)
            for name, versions in SUPPORTED_VERSIONS.items()}


def _as_version_list(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [v for v in value if isinstance(v, str)][:16]
    return []


def negotiate_versions(local, peer, required=("envelope",)):
    """Agree a common version per format, or fail closed.

    ``local``/``peer`` map format name -> supported version list
    (see :func:`local_versions`). Returns
    ``{"selected": {format: version-or-None}, "compatible": bool,
    "failures": [format, ...]}``. Selection is the highest local
    version the peer also supports (local order is oldest-first,
    so the last common entry wins). A required format with no
    common version raises :class:`MigrationError` with code
    ``version_not_negotiable`` -- peers never silently
    misinterpret each other. Optional formats with no common
    version select None and are listed in ``failures``; the
    feature is unavailable, explicitly.
    """
    if not isinstance(local, dict) or not isinstance(peer, dict):
        raise MigrationError(
            "version maps must be objects of format -> versions",
            code="version_not_negotiable")
    selected = {}
    failures = []
    for name in sorted(set(local) | set(peer)):
        local_versions_list = _as_version_list(local.get(name))
        peer_versions = _as_version_list(peer.get(name))
        common = [v for v in local_versions_list
                  if v in peer_versions]
        selected[name] = common[-1] if common else None
        if not common:
            failures.append(name)
    missing_required = [name for name in required
                        if not selected.get(name)]
    if missing_required:
        raise MigrationError(
            f"no common version for required format(s) "
            f"{missing_required}: local "
            f"{ {n: local.get(n) for n in missing_required} } vs "
            f"peer { {n: peer.get(n) for n in missing_required} }",
            code="version_not_negotiable")
    return {"selected": selected,
            "compatible": not failures,
            "failures": failures}


def negotiate_envelope_version(peer_record) -> str:
    """The envelope version to speak to a peer, from its handshake
    record. Current peers advertise
    ``supported_envelope_versions``; legacy peers advertise only
    ``hum``. No common version raises ``version_not_negotiable``;
    a record advertising nothing recognisable is refused, never
    assumed current.
    """
    if not isinstance(peer_record, dict):
        raise MigrationError("peer record must be a JSON object",
                             code="version_not_negotiable")
    peer_versions = _as_version_list(
        peer_record.get("supported_envelope_versions"))
    if not peer_versions and isinstance(peer_record.get("hum"), str):
        peer_versions = [peer_record["hum"]]
    if not peer_versions:
        raise MigrationError(
            "peer record advertises no envelope version; refusing "
            "to assume one", code="version_not_negotiable")
    result = negotiate_versions(
        {"envelope": list(SUPPORTED_ENVELOPE_VERSIONS)},
        {"envelope": peer_versions})
    return result["selected"]["envelope"]


__all__ = [
    "SPEC_VERSION", "SUPPORTED_VERSIONS", "CURRENT_VERSIONS",
    "DEPRECATION_POLICY", "MigrationError", "MigrationReport",
    "migrate_envelope", "migrate_reply", "migrate_manifest_text",
    "migrate_handshake", "migrate_bundle", "migrate_artifact",
    "local_versions", "negotiate_versions",
    "negotiate_envelope_version",
]
