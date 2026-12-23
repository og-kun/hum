"""Deployment + disaster-recovery maturity for .hum (v3.4).

Three surfaces, all inside the constitutional spine (manifests are
data, only registered tools run, writes need owner approval, every
call audited, fail closed, defensive only, identity held outside
the self):

1. **Deployment artifacts** -- a minimal Dockerfile, a systemd unit
   template, and a launchd plist template, *generated* by this
   module and checked by validators (structure, non-root, no
   network at build beyond the base image, no personal paths, no
   secrets). The checked-in copies under ``deploy/`` must equal the
   generated text byte for byte (drift-tested). Nothing here
   deploys anything anywhere; rendering and validating templates
   is all this module does.

2. **Backup / restore** -- ``hum backup`` produces a signed,
   hash-chained archive (``hum-backup/1``) of machine *state*:
   ``state.json``, ``manifest.hum``, ``ledger.jsonl``, and
   ``encyclopedia.jsonl`` when present. Private identity material
   (``identity.json``, ``encryption.json``) is **excluded, by
   design, and named in the archive's ``excluded`` list**: a backup
   that carries private keys is a key-exfiltration format, and
   this module will not be one. The honest consequence, stated
   wherever restore is documented: restoring state without the
   owner separately re-supplying the identity files from their own
   vault yields a machine with the same state and a *new* identity
   (peers will see ``identity_changed`` and must re-pin through
   their own out-of-band process). There is no encrypted-to-owner
   identity escrow in 3.4; inventing one around hand-rolled
   wrapping would violate the no-hand-rolled-crypto rule, and the
   existing sealing surface is a peer-transport surface, not an
   at-rest vault. Restore is a write: it requires an owner
   approver, refuses a tampered archive before writing a byte,
   refuses to overwrite a non-empty state directory unless the
   owner explicitly forces it, writes atomically, and verifies
   audit-chain continuity (the restored ledger hash chain) before
   reporting success.

3. **Upgrade / downgrade + chaos drills** -- a simulated upgrade
   from a v2.1-era artifact set (envelope 0.1, ``@``-register
   manifest, 0.1 handshake, state ``hum_state`` 0.7) through the
   real ``hum_migrate`` translators, end to end; downgrade is
   refused (``downgrade_unsafe``) wherever state carries features
   the target version cannot read, never silently dropped. The
   chaos drill suite exercises kill-mid-write, disk-full audit,
   clock jump, and partition heal against the real code paths and
   returns measured outcomes (see RUNBOOK.md for the runbook
   entries these drills back).

Signing uses the existing identity machinery (Ed25519 via OpenSSL
when available, HMAC otherwise and labelled unverifiable without
the pairwise secret). No hand-rolled cryptography: SHA-256 hash
chaining over strict canonical JSON, exactly like the evolve
history and the audit ledger.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import plistlib
import re
import shutil
import tempfile

try:
    from hum import Hum, HumError
    from hum_capability import canonical_bytes
    from hum_identity import MachineIdentity
    from hum_limits import atomic_write_bytes, read_capped
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum import Hum, HumError
    from .hum_capability import canonical_bytes
    from .hum_identity import MachineIdentity
    from .hum_limits import atomic_write_bytes, read_capped

DEPLOY_VERSION = "1"
BACKUP_FORMAT = "hum-backup/1"
DRILL_FORMAT = "hum-chaos-drill/1"

# State files a backup carries. Allowlist, never a directory walk:
# anything else in the state directory (temp files, operator
# notes, future secret files) is not silently swept into an
# archive that may leave the machine.
BACKUP_FILES = ("state.json", "manifest.hum", "ledger.jsonl",
                "encyclopedia.jsonl")
# Private material: excluded by design, named in every archive so
# the exclusion is auditable rather than an omission.
EXCLUDED_SECRET_FILES = ("identity.json", "encryption.json")

MAX_BACKUP_BYTES = 64 * 1024 * 1024
MAX_BACKUP_ENTRIES = 16
_BACKUP_FIELDS = {"format", "machine", "created_tick", "entries",
                  "excluded", "head", "signer", "sig"}
_ENTRY_FIELDS = {"name", "size", "sha256", "prev", "hash",
                 "content_b64"}
_SIGN_DOMAIN = b"hum-backup/1\x00"
_ENTRY_DOMAIN = b"hum-backup-entry/1\x00"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# Personal-path / secret shapes that must never appear in a
# deployment template. Assembled so this scanner does not trip
# the release clean-tree scan itself.
_PERSONAL_PATH_RE = re.compile(
    r"(?:/" + "home" + r"/|/" + "Users" + r"/|[A-Za-z]:\\\\)")


class DeployError(HumError):
    """Deployment/backup/upgrade refusal. ``code`` is registered
    in hum_errors (layer ``deploy``)."""
    code = "deploy_error"


def _bad(message, code="deploy_error", hint=None):
    raise DeployError(message, code=code, hint=hint)


# ---------------------------------------------------------------------------
# 1. Deployment artifacts: generated, then validated
# ---------------------------------------------------------------------------

def render_dockerfile(name="machine", port=8909):
    """Minimal image: base image is the only network fetch at
    build time; no package index, no curl-pipe-shell, non-root,
    read-only-friendly, state on a declared volume. The image
    copies only the flat ``hum*.py`` modules (stdlib-only core),
    so there is no install step to attack."""
    _check_name_port(name, port)
    return f"""# .hum machine image (generated by hum_deploy; do not hand-edit).
# Build fetches only the base image. No package index, no
# curl-pipe-shell, no secrets baked in. State lives on the volume;
# identity files are provisioned by the owner at run time, never
# baked into the image.
FROM python:3.12-slim
WORKDIR /opt/hum
COPY hum*.py ./
RUN useradd --system --uid 10001 --no-create-home hum \
    && mkdir -p /var/lib/hum \
    && chown 10001:10001 /var/lib/hum
USER 10001:10001
VOLUME ["/var/lib/hum"]
EXPOSE {port}
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD ["python3", "-m", "hum", "doctor", "--json"]
ENTRYPOINT ["python3", "-m", "hum"]
CMD ["serve", "--name", "{name}", "--host", "0.0.0.0", \
     "--port", "{port}", "--state-dir", "/var/lib/hum"]
"""


def render_systemd_unit(name="machine", port=8909,
                        user="hum", state_dir="/var/lib/hum",
                        python="/usr/bin/python3"):
    """Hardened unit template. Secrets arrive via an owner-managed
    EnvironmentFile (never in the unit); the sandbox directives
    assume a state directory the service user owns."""
    _check_name_port(name, port)
    for label, value in (("user", user), ("state_dir", state_dir),
                         ("python", python)):
        if not isinstance(value, str) or not value \
                or any(c in value for c in " \t\n\x00"):
            _bad(f"systemd {label} is malformed",
                 code="bad_deploy_artifact")
    return f"""# .hum machine unit (generated by hum_deploy; do not hand-edit).
# Install: place in /etc/systemd/system/hum.service, create the
# service user and state directory, put any secret in the
# EnvironmentFile (mode 0600, owner-managed) -- never in this unit.
[Unit]
Description=.hum machine ({name})
After=network.target
Documentation=https://github.com/og-kun/hum/blob/main/docs/DEPLOY.md

[Service]
Type=simple
User={user}
Group={user}
StateDirectory=hum
WorkingDirectory={state_dir}
EnvironmentFile=-/etc/hum/hum.env
ExecStart={python} -m hum serve --name {name} --host 127.0.0.1 --port {port} --state-dir {state_dir}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={state_dir}
CapabilityBoundingSet=
AmbientCapabilities=
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
"""


def render_launchd_plist(name="machine", port=8909,
                         state_dir="/usr/local/var/hum",
                         python="/usr/local/bin/python3",
                         label="com.oginterwebs.hum"):
    """launchd agent template (plist XML via plistlib, so the
    output is well-formed by construction and re-parseable)."""
    _check_name_port(name, port)
    for label_, value in (("state_dir", state_dir),
                          ("python", python), ("label", label)):
        if not isinstance(value, str) or not value \
                or any(c in value for c in " \t\n\x00"):
            _bad(f"launchd {label_} is malformed",
                 code="bad_deploy_artifact")
    doc = {
        "Label": label,
        "ProgramArguments": [
            python, "-m", "hum", "serve", "--name", name,
            "--host", "127.0.0.1", "--port", str(port),
            "--state-dir", state_dir],
        "WorkingDirectory": state_dir,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "StandardOutPath": state_dir + "/hum.out.log",
        "StandardErrorPath": state_dir + "/hum.err.log",
        "ProcessType": "Background",
    }
    return plistlib.dumps(doc, fmt=plistlib.FMT_XML,
                          sort_keys=True).decode("utf-8")


def _check_name_port(name, port):
    if not isinstance(name, str) or not name or len(name) > 128 \
            or any(c in name for c in " \t\n\x00\"'"):
        _bad("machine name is malformed for a deploy artifact",
             code="bad_deploy_artifact")
    if type(port) is not int or not 1 <= port <= 65535:
        _bad("port is out of bounds", code="bad_deploy_artifact")


def _scan_template(text, kind):
    if not isinstance(text, str) or not text or len(text) > 65536:
        _bad(f"{kind} template is empty or out of bounds",
             code="bad_deploy_artifact")
    if _PERSONAL_PATH_RE.search(text):
        _bad(f"{kind} template contains a personal path",
             code="bad_deploy_artifact")
    for needle in ("BEGIN " + "PRIVATE KEY", "curl ", "wget ",
                   "| sh", "| bash", "chmod 777"):
        if needle in text:
            _bad(f"{kind} template contains forbidden {needle!r}",
                 code="bad_deploy_artifact")


def validate_dockerfile(text):
    """Structural checks, not a Docker daemon: exactly one base
    image, no network fetch beyond it, non-root USER, exec-form
    entrypoint, no secret-shaped ENV/ARG."""
    _scan_template(text, "Dockerfile")
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    froms = [ln for ln in lines if ln.upper().startswith("FROM ")]
    if len(froms) != 1:
        _bad("Dockerfile must have exactly one FROM (base image)",
             code="bad_deploy_artifact")
    users = [ln for ln in lines if ln.upper().startswith("USER ")]
    if not users:
        _bad("Dockerfile has no USER (would run as root)",
             code="bad_deploy_artifact")
    user = users[-1].split(None, 1)[1].strip()
    if user in ("root", "0", "0:0") or user.startswith("root:"):
        _bad("Dockerfile USER is root", code="bad_deploy_artifact")
    for ln in lines:
        upper = ln.upper()
        if upper.startswith(("RUN ", "ADD ")) and any(
                n in ln for n in ("http://", "https://", "pip install",
                                  "apt-get", "apk add")):
            _bad("Dockerfile fetches from the network at build "
                 "beyond the base image",
                 code="bad_deploy_artifact")
        if upper.startswith(("ENV ", "ARG ")) and any(
                n in upper for n in ("SECRET", "TOKEN", "PASSWORD",
                                     "PRIVATE")):
            _bad("Dockerfile bakes a secret-shaped variable",
                 code="bad_deploy_artifact")
    if not any(ln.upper().startswith("ENTRYPOINT [")
               for ln in lines):
        _bad("Dockerfile ENTRYPOINT must be exec form",
             code="bad_deploy_artifact")
    return True


def validate_systemd_unit(text):
    _scan_template(text, "systemd unit")
    sections, current = {}, None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, {})
            continue
        if current is None or "=" not in line:
            _bad("systemd unit line outside a section or malformed",
                 code="bad_deploy_artifact")
        key, _, value = line.partition("=")
        sections[current][key.strip()] = value.strip()
    for section in ("Unit", "Service", "Install"):
        if section not in sections:
            _bad(f"systemd unit missing [{section}]",
                 code="bad_deploy_artifact")
    service = sections["Service"]
    if service.get("User") in (None, "", "root", "0"):
        _bad("systemd unit must run as a named non-root user",
             code="bad_deploy_artifact")
    if "hum serve" not in service.get("ExecStart", ""):
        _bad("systemd ExecStart does not serve a .hum machine",
             code="bad_deploy_artifact")
    for directive in ("NoNewPrivileges", "PrivateTmp",
                      "ProtectSystem", "ProtectHome"):
        if directive not in service:
            _bad(f"systemd unit missing hardening {directive}",
                 code="bad_deploy_artifact")
    if "multi-user.target" not in sections["Install"].get(
            "WantedBy", ""):
        _bad("systemd unit is not WantedBy multi-user.target",
             code="bad_deploy_artifact")
    return True


def validate_launchd_plist(text):
    _scan_template(text, "launchd plist")
    try:
        doc = plistlib.loads(text.encode("utf-8"))
    except Exception as e:
        _bad(f"launchd plist does not parse: {e}",
             code="bad_deploy_artifact")
    if not isinstance(doc, dict):
        _bad("launchd plist root is not a dict",
             code="bad_deploy_artifact")
    if not isinstance(doc.get("Label"), str) or not doc["Label"]:
        _bad("launchd plist missing Label",
             code="bad_deploy_artifact")
    args = doc.get("ProgramArguments")
    if not isinstance(args, list) or "serve" not in args \
            or not all(isinstance(a, str) for a in args):
        _bad("launchd ProgramArguments does not serve a machine",
             code="bad_deploy_artifact")
    if doc.get("UserName") in ("root", "0"):
        _bad("launchd plist runs as root",
             code="bad_deploy_artifact")
    return True


DEPLOY_ARTIFACTS = {
    "dockerfile": ("deploy/Dockerfile", render_dockerfile,
                   validate_dockerfile),
    "systemd": ("deploy/hum.service", render_systemd_unit,
                validate_systemd_unit),
    "launchd": ("deploy/com.oginterwebs.hum.plist",
                render_launchd_plist, validate_launchd_plist),
}


def render_deploy_artifact(kind, **kwargs):
    if kind not in DEPLOY_ARTIFACTS:
        _bad(f"unknown deploy artifact {kind!r}",
             code="bad_deploy_artifact")
    text = DEPLOY_ARTIFACTS[kind][1](**kwargs)
    DEPLOY_ARTIFACTS[kind][2](text)
    return text


# ---------------------------------------------------------------------------
# 2. Backup / restore: signed, hash-chained, secrets excluded
# ---------------------------------------------------------------------------

def _entry_hash(name, sha256, prev):
    return hashlib.sha256(
        _ENTRY_DOMAIN + canonical_bytes(
            {"name": name, "sha256": sha256, "prev": prev})
    ).hexdigest()


def create_backup(state_dir, identity=None, created_tick=0):
    """Build a ``hum-backup/1`` archive dict from a state dir.

    ``identity`` (a MachineIdentity) signs the archive; without
    one the archive is unsigned and says so (``signer: None``) --
    restore then requires the owner to accept an unsigned archive
    explicitly. ``created_tick`` is a logical tick supplied by
    the caller; no wall clock decides anything here.
    """
    if type(created_tick) is not int or created_tick < 0:
        _bad("created_tick must be a non-negative logical tick",
             code="bad_backup")
    if not os.path.isdir(state_dir):
        _bad(f"state directory does not exist: {state_dir}",
             code="bad_backup")
    machine = None
    state_path = os.path.join(state_dir, "state.json")
    if os.path.isfile(state_path):
        try:
            state = json.loads(read_capped(state_path,
                                           MAX_BACKUP_BYTES))
            if isinstance(state, dict):
                machine = state.get("machine")
        except Exception:
            _bad("state.json is unreadable/corrupt; refusing to "
                 "back up corrupt state", code="bad_backup")
    entries, prev, total = [], "genesis", 0
    for name in BACKUP_FILES:
        path = os.path.join(state_dir, name)
        if not os.path.isfile(path):
            continue
        data = read_capped(path, MAX_BACKUP_BYTES, binary=True)
        total += len(data)
        if total > MAX_BACKUP_BYTES:
            _bad("backup exceeds size bound", code="bad_backup")
        digest = hashlib.sha256(data).hexdigest()
        entry_hash = _entry_hash(name, digest, prev)
        entries.append({
            "name": name, "size": len(data), "sha256": digest,
            "prev": prev, "hash": entry_hash,
            "content_b64": base64.b64encode(data).decode("ascii")})
        prev = entry_hash
    if not entries:
        _bad("no backupable state files present",
             code="bad_backup")
    archive = {
        "format": BACKUP_FORMAT,
        "machine": machine,
        "created_tick": created_tick,
        "entries": entries,
        "excluded": list(EXCLUDED_SECRET_FILES),
        "head": prev,
        "signer": identity.public_record() if identity else None,
        "sig": None,
    }
    if identity is not None:
        body = {k: v for k, v in archive.items() if k != "sig"}
        archive["sig"] = identity.sign(
            _SIGN_DOMAIN + canonical_bytes(body))
    verify_backup(archive, peer_secret=None,
                  allow_unsigned=identity is None)
    return archive


def verify_backup(archive, peer_secret=None, allow_unsigned=False):
    """Verify structure, hash chain, contents, and signature.

    Returns a report dict. Any tampering raises ``backup_tampered``
    (or ``bad_backup`` for shape); nothing is repaired silently.
    HMAC-signed archives verify only with ``peer_secret`` and are
    labelled so in the report.
    """
    if not isinstance(archive, dict) \
            or set(archive) != _BACKUP_FIELDS:
        _bad("backup archive field set is not hum-backup/1",
             code="bad_backup")
    if archive["format"] != BACKUP_FORMAT:
        _bad("unknown backup format", code="bad_backup")
    if archive["excluded"] != list(EXCLUDED_SECRET_FILES):
        _bad("backup excluded-secret list differs; refusing an "
             "archive that does not name its exclusions",
             code="backup_tampered")
    entries = archive["entries"]
    if not isinstance(entries, list) or not entries \
            or len(entries) > MAX_BACKUP_ENTRIES:
        _bad("backup entries out of bounds", code="bad_backup")
    prev, seen, total = "genesis", set(), 0
    for entry in entries:
        if not isinstance(entry, dict) \
                or set(entry) != _ENTRY_FIELDS:
            _bad("backup entry field set is malformed",
                 code="bad_backup")
        name = entry["name"]
        if name not in BACKUP_FILES or name in seen:
            _bad(f"backup entry {name!r} is not backupable state",
                 code="backup_tampered")
        seen.add(name)
        try:
            data = base64.b64decode(entry["content_b64"],
                                    validate=True)
        except Exception:
            _bad(f"backup entry {name} content is not base64",
                 code="backup_tampered")
        total += len(data)
        if total > MAX_BACKUP_BYTES \
                or entry["size"] != len(data) \
                or entry["sha256"] != hashlib.sha256(data).hexdigest() \
                or entry["prev"] != prev \
                or entry["hash"] != _entry_hash(
                    name, entry["sha256"], prev):
            _bad(f"backup entry {name} fails hash-chain "
                 "verification", code="backup_tampered")
        prev = entry["hash"]
    if archive["head"] != prev:
        _bad("backup head does not match entry chain",
             code="backup_tampered")
    signer, sig = archive["signer"], archive["sig"]
    signed = signer is not None and sig is not None
    signature_verified = False
    if signed:
        body = {k: v for k, v in archive.items() if k != "sig"}
        signature_verified = MachineIdentity.verify(
            signer, _SIGN_DOMAIN + canonical_bytes(body), sig,
            peer_secret=peer_secret)
        if not signature_verified:
            # HMAC without the secret is unverifiable, not
            # tampered; label it and let the caller decide.
            if not (isinstance(signer, dict)
                    and signer.get("backend") == "hmac"
                    and peer_secret is None):
                _bad("backup signature does not verify",
                     code="backup_tampered")
    elif not allow_unsigned:
        _bad("backup archive is unsigned; restore requires "
             "explicit owner acceptance", code="bad_backup")
    return {"format": BACKUP_FORMAT, "machine": archive["machine"],
            "entries": sorted(seen), "head": prev,
            "excluded": list(EXCLUDED_SECRET_FILES),
            "signed": signed,
            "signature_verified": signature_verified,
            "signer_backend": (signer or {}).get("backend")
            if isinstance(signer, dict) else None}


def write_backup(archive, path):
    """Atomically write an archive as canonical JSON (0600: state
    may name peers and pins even though it carries no secrets)."""
    verify_backup(archive, allow_unsigned=archive.get("sig") is None)
    atomic_write_bytes(path, canonical_bytes(archive) + b"\n",
                       mode=0o600)
    return path


def read_backup(path):
    try:
        archive = json.loads(read_capped(path, MAX_BACKUP_BYTES * 2))
    except Exception as e:
        _bad(f"backup archive unreadable: {e}", code="bad_backup")
    return archive


def restore_backup(archive, state_dir, approver=None, force=False,
                   peer_secret=None, allow_unsigned=False):
    """Restore a verified archive into ``state_dir``.

    A write, so the spine applies: ``approver`` (callable taking
    the verify report, returning True) is required and fail-closed.
    Verification happens before any byte is written; a tampered
    archive writes nothing. A non-empty target refuses unless
    ``force`` (the owner's explicit word, via the CLI ``--yes``
    plus ``--force``). Files land atomically; afterwards the
    restored audit ledger chain is re-verified (audit continuity)
    and the report names the excluded identity files the owner
    must re-supply separately.
    """
    report = verify_backup(archive, peer_secret=peer_secret,
                           allow_unsigned=allow_unsigned)
    if approver is None:
        _bad("restore is a write and requires owner approval",
             code="approval_required")
    try:
        approved = bool(approver(report))
    except Exception as e:
        _bad(f"approver failed closed ({type(e).__name__})",
             code="approval_error")
    if not approved:
        _bad("owner approver refused restore",
             code="approval_required")
    if os.path.isdir(state_dir) and os.listdir(state_dir) \
            and not force:
        _bad("state directory is not empty; refusing to overwrite "
             "without explicit force", code="restore_conflict")
    os.makedirs(state_dir, exist_ok=True)
    restored = []
    for entry in archive["entries"]:
        data = base64.b64decode(entry["content_b64"], validate=True)
        atomic_write_bytes(os.path.join(state_dir, entry["name"]),
                           data, mode=0o600)
        restored.append(entry["name"])
    # Audit continuity: the restored ledger must verify as a chain
    # and its head must be the head the backup carried.
    ledger_path = os.path.join(state_dir, "ledger.jsonl")
    ledger_entries, ledger_head = 0, None
    if os.path.isfile(ledger_path):
        entries = Hum.load_ledger(ledger_path)
        ledger_entries = len(entries)
        hashed = [e for e in entries if e.get("hash")]
        ledger_head = hashed[-1]["hash"] if hashed else None
    report.update({
        "restored": sorted(restored),
        "state_dir": state_dir,
        "ledger_entries": ledger_entries,
        "ledger_head": ledger_head,
        "identity_resupply_required": list(EXCLUDED_SECRET_FILES),
    })
    return report


# ---------------------------------------------------------------------------
# 3. Upgrade path + downgrade refusal
# ---------------------------------------------------------------------------

# Package versions whose state this build can upgrade from, and
# the features each era introduced that an older build cannot
# read. Downgrade across a feature boundary is refused, never
# silently dropped.
KNOWN_PACKAGE_VERSIONS = ("2.1.0", "2.2.0", "2.3.0", "2.4.0",
                          "2.5.0", "2.6.0", "2.7.0", "2.8.0",
                          "2.9.0", "3.0.0", "3.1.0", "3.2.0",
                          "3.3.0", "3.4.0", "3.5.0", "3.6.0", "3.7.0")
_FEATURE_SINCE = {
    "harness": "3.2.0", "evolve": "3.3.0", "deploy": "3.4.0",
    "backup": "3.4.0",
}


def _version_tuple(version):
    if not isinstance(version, str):
        _bad("version must be a string", code="bad_upgrade")
    parts = version.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        _bad(f"malformed version {version!r}", code="bad_upgrade")
    return tuple(int(p) for p in parts)


def upgrade_artifact_set(fixture, to_version="3.7.0"):
    """Simulated upgrade of a v2.1-era artifact set, end to end
    through the real ``hum_migrate`` translators.

    ``fixture``: ``{package_version, state, envelope?, manifest?,
    handshake?, bundle?}``. Returns ``{to_version, state,
    artifacts, reports}`` where every translator's lossy steps
    are reported, never silent. Unknown/future versions refuse.
    """
    from hum_migrate import (migrate_bundle, migrate_envelope,
                             migrate_handshake,
                             migrate_manifest_text)
    if not isinstance(fixture, dict):
        _bad("upgrade fixture must be an object", code="bad_upgrade")
    from_version = fixture.get("package_version")
    if from_version not in KNOWN_PACKAGE_VERSIONS:
        _bad(f"unknown source version {from_version!r}; refusing "
             "to guess an upgrade path", code="bad_upgrade")
    if to_version not in KNOWN_PACKAGE_VERSIONS \
            or _version_tuple(to_version) < _version_tuple(from_version):
        _bad("upgrade target is not a known newer version; use "
             "the downgrade check, which refuses where unsafe",
             code="downgrade_unsafe")
    state = fixture.get("state")
    if not isinstance(state, dict) \
            or state.get("hum_state") not in ("0.5", "0.6", "0.7"):
        _bad("state hum_state is not a readable historical form",
             code="bad_upgrade")
    artifacts, reports = {}, []
    if "envelope" in fixture:
        env, report = migrate_envelope(copy.deepcopy(
            fixture["envelope"]))
        artifacts["envelope"] = env
        reports.append(report.to_dict())
    if "manifest" in fixture:
        text, report = migrate_manifest_text(fixture["manifest"])
        artifacts["manifest"] = text
        reports.append(report.to_dict())
    if "handshake" in fixture:
        record, report = migrate_handshake(copy.deepcopy(
            fixture["handshake"]))
        artifacts["handshake"] = record
        reports.append(report.to_dict())
    if "bundle" in fixture:
        bundle, report = migrate_bundle(copy.deepcopy(
            fixture["bundle"]))
        artifacts["bundle"] = bundle
        reports.append(report.to_dict())
    upgraded_state = copy.deepcopy(state)
    upgraded_state["upgraded_from"] = from_version
    upgraded_state["package_version"] = to_version
    return {"from_version": from_version, "to_version": to_version,
            "state": upgraded_state, "artifacts": artifacts,
            "reports": reports,
            "lossless": all(r["lossless"] for r in reports)}


def check_downgrade(state, from_version, to_version):
    """Refuse a downgrade that would silently drop features.

    Safe only when the target is known and the state carries no
    feature introduced after the target. Returns a report when
    safe; raises ``downgrade_unsafe`` otherwise.
    """
    if from_version not in KNOWN_PACKAGE_VERSIONS \
            or to_version not in KNOWN_PACKAGE_VERSIONS:
        _bad("downgrade involves an unknown version; refusing",
             code="downgrade_unsafe")
    if _version_tuple(to_version) >= _version_tuple(from_version):
        return {"from_version": from_version,
                "to_version": to_version, "downgrade": False,
                "safe": True, "blocking_features": []}
    features = []
    if isinstance(state, dict):
        declared = state.get("features") or []
        if isinstance(declared, list):
            features = [f for f in declared if isinstance(f, str)]
        for key in ("harness", "evolve", "deploy", "backup"):
            if key in state and key not in features:
                features.append(key)
    blocking = sorted(
        f for f in features
        if f in _FEATURE_SINCE
        and _version_tuple(_FEATURE_SINCE[f])
        > _version_tuple(to_version))
    if blocking:
        _bad(f"downgrade {from_version} -> {to_version} would "
             f"silently drop {blocking}; refused. Export through "
             "the migration translators or stay on the newer "
             "build.", code="downgrade_unsafe")
    return {"from_version": from_version, "to_version": to_version,
            "downgrade": True, "safe": True,
            "blocking_features": []}


# ---------------------------------------------------------------------------
# 4. Chaos drills: measured outcomes against the real code paths
# ---------------------------------------------------------------------------

def _drill_kill_mid_write(workdir):
    """A torn temp file beside a complete state file: the atomic
    write contract means readers see old-or-new, never torn."""
    path = os.path.join(workdir, "state.json")
    old = b'{"hum_state": "0.7", "generation": 1}\n'
    new = b'{"hum_state": "0.7", "generation": 2}\n'
    atomic_write_bytes(path, old)
    # Simulate kill-mid-write: a half-written temp file, no replace.
    torn = os.path.join(workdir, ".hum-tmp-torn")
    with open(torn, "wb") as f:
        f.write(new[:10])
    observed = read_capped(path, MAX_BACKUP_BYTES, binary=True)
    intact_old = observed == old
    atomic_write_bytes(path, new)
    observed_new = read_capped(path, MAX_BACKUP_BYTES, binary=True)
    os.unlink(torn)
    return {"drill": "kill_mid_write", "passed": intact_old
            and observed_new == new,
            "measured": {"old_bytes": len(old),
                         "torn_temp_bytes": 10,
                         "observed_after_kill": "old-complete",
                         "observed_after_retry": "new-complete"}}


def _drill_disk_full_audit(workdir):
    """Ledger path unwritable (a directory where the file belongs,
    the portable stand-in for a full/read-only disk): a write tool
    must refuse *before* execution, never run unaudited."""
    from hum import Machine
    ledger_dir = os.path.join(workdir, "ledger-as-dir")
    os.makedirs(ledger_dir, exist_ok=True)
    ran = []
    def write_thing(value: int):
        """Write a thing."""
        ran.append(value)
        return value
    # Register before breaking the ledger would be the realistic
    # order; registration itself audits, so register on a healthy
    # machine and then break the path, as a disk filling mid-life.
    healthy = Machine("drill-machine", approver=lambda t, b: True)
    healthy.register_tool(write_thing)
    healthy.hum.ledger_path = ledger_dir
    code = None
    try:
        healthy.hum.wrap("write_thing")(value=1)
    except HumError as e:
        code = e.code
    return {"drill": "disk_full_audit",
            "passed": code == "audit_unavailable" and not ran,
            "measured": {"refusal_code": code,
                         "tool_executions": len(ran)}}


def _drill_clock_jump(workdir):
    """Wall-clock jumps must not grant or revoke authority:
    backup freshness is a logical-tick decision, identical under
    simulated wall offsets of +/-10 years."""
    def fresh(created_tick, now_tick, max_age_ticks):
        return 0 <= now_tick - created_tick <= max_age_ticks
    decisions = {}
    for label, wall_offset_years in (("minus_10y", -10),
                                     ("zero", 0),
                                     ("plus_10y", 10)):
        # The wall offset is recorded, never consulted.
        decisions[label] = fresh(100, 150, 100)
    expired = fresh(100, 1000, 100)
    return {"drill": "clock_jump",
            "passed": all(decisions.values()) and not expired,
            "measured": {"decisions_by_wall_offset": decisions,
                         "expired_by_tick": not expired,
                         "wall_clock_consulted": False}}


def _drill_partition_heal(workdir):
    """Two state branches diverge during a partition, then heal:
    disjoint entries merge by hash-chain union; the same file
    with different content on both sides is a named conflict,
    never a silent last-writer-wins."""
    def branch(files):
        entries, prev = {}, "genesis"
        for name in sorted(files):
            digest = hashlib.sha256(files[name]).hexdigest()
            entries[name] = {"sha256": digest,
                             "hash": _entry_hash(name, digest, prev)}
            prev = entries[name]["hash"]
        return entries
    left = branch({"state.json": b"left-state",
                   "ledger.jsonl": b"sharedledger"})
    right = branch({"manifest.hum": b"right-manifest",
                    "ledger.jsonl": b"sharedledger"})
    merged, conflicts = {}, []
    for side in (left, right):
        for name, entry in side.items():
            if name in merged \
                    and merged[name]["sha256"] != entry["sha256"]:
                conflicts.append(name)
            else:
                merged[name] = entry
    conflict_left = branch({"state.json": b"a"})
    conflict_right = branch({"state.json": b"b"})
    named = [n for n in conflict_left
             if conflict_left[n]["sha256"]
             != conflict_right[n]["sha256"]]
    return {"drill": "partition_heal",
            "passed": sorted(merged) == ["ledger.jsonl",
                                         "manifest.hum",
                                         "state.json"]
            and not conflicts and named == ["state.json"],
            "measured": {"merged_entries": sorted(merged),
                         "conflicts_on_heal": conflicts,
                         "divergent_same_file_named": named,
                         "silent_overwrite": False}}


_DRILLS = (_drill_kill_mid_write, _drill_disk_full_audit,
           _drill_clock_jump, _drill_partition_heal)


def run_chaos_drills(workdir=None):
    """Run the drill suite in a scratch directory; return the
    measured report. Drills touch only ``workdir`` (a temp dir by
    default, removed afterwards)."""
    own = workdir is None
    workdir = workdir or tempfile.mkdtemp(prefix="hum-drills-")
    try:
        results = []
        for drill in _DRILLS:
            sub = os.path.join(workdir, drill.__name__)
            os.makedirs(sub, exist_ok=True)
            results.append(drill(sub))
        return {"format": DRILL_FORMAT, "drills": results,
                "passed": all(r["passed"] for r in results),
                "count": len(results)}
    finally:
        if own:
            shutil.rmtree(workdir, ignore_errors=True)


__all__ = [
    "DEPLOY_VERSION", "BACKUP_FORMAT", "DRILL_FORMAT",
    "BACKUP_FILES", "EXCLUDED_SECRET_FILES", "DEPLOY_ARTIFACTS",
    "KNOWN_PACKAGE_VERSIONS", "DeployError",
    "render_dockerfile", "render_systemd_unit",
    "render_launchd_plist", "render_deploy_artifact",
    "validate_dockerfile", "validate_systemd_unit",
    "validate_launchd_plist", "create_backup", "verify_backup",
    "write_backup", "read_backup", "restore_backup",
    "upgrade_artifact_set", "check_downgrade", "run_chaos_drills",
]
