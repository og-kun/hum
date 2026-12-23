"""Reproducible release builds, release manifest, and signing (v1.9).

Standard library only. This tool prepares release artifacts locally;
it never publishes, uploads, or touches the network. Publishing is
the owner's decision (see docs/RELEASING.md).

Reproducibility contract
------------------------
Building the same tree twice with the same pinned
``SOURCE_DATE_EPOCH`` and the same Python/setuptools/wheel versions
produces byte-identical sdist and wheel files. The proof is executed
by ``test_hum_v19_release.py`` and by ``tools/preflight.py --full``.

Why a normalization step exists: setuptools (verified with 68.1.2)
already clamps wheel zip timestamps to SOURCE_DATE_EPOCH, so wheels
come out byte-identical, but its sdist embeds build-time mtimes in
tar members and in the gzip header. Rather than pretend otherwise,
this tool rewrites both containers deterministically after the
backend runs (the same approach as strip-nondeterminism):

- sdist: members sorted by name; mtime clamped to the epoch;
  uid/gid 0; uname/gname empty; modes normalized (dirs 0755, files
  0644, or 0755 if any execute bit was set); gzip header mtime
  clamped, no embedded filename, fixed compression level.
- wheel: entry order and contents preserved exactly (so RECORD
  hashes stay valid); zip timestamps clamped to the epoch;
  external attributes normalized the same way; fixed compression.

File *contents* are never altered by normalization. If a future
setuptools makes raw sdists reproducible, normalization becomes a
no-op-equivalent rewrite and the hashes stay stable for the same
epoch/toolchain; the release manifest records the toolchain
versions the hashes were produced with, because reproducibility is
scoped to them (a different setuptools may emit different metadata).

Signing
-------
The release manifest (artifact names/hashes/sizes, SBOM hash,
package + spec version, test/conformance counts, epoch, toolchain)
is signed with the existing identity machinery
(``hum_identity.MachineIdentity``: Ed25519 via the OpenSSL CLI when
available, HMAC fallback). No cryptography is implemented here.
A real release key lives outside the tree; this tool refuses an
identity directory inside the tree, fail-closed. ``--sign-dry-run``
generates a throwaway identity in memory, signs, verifies, and
discards it -- it proves the procedure, it does not authenticate a
release. Private key material is never written into the tree.

Usage:
    python3 tools/build_release.py build --outdir dist-release
    python3 tools/build_release.py build --outdir dist-release \
        --sbom sbom.spdx.json --sign-dry-run \
        --tests 600 --conformance 173
    python3 tools/build_release.py verify \
        dist-release/release-manifest.json
"""
from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

# Pinned default epoch: 2026-01-01T00:00:00Z. A release may pin a
# different epoch, but it must be recorded in the release manifest;
# changing the epoch changes artifact hashes (container timestamps).
DEFAULT_SOURCE_DATE_EPOCH = 1767225600
MANIFEST_FORMAT = "hum-release-manifest/1"
SIGNING_DOMAIN = b"hum-release-manifest-v1\0"

_TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _TREE not in sys.path:
    sys.path.insert(0, _TREE)

_IGNORE_NAMES = {"__pycache__", "dist", "dist-release", "build",
                 "site", ".git", "target",  # cargo output (sdk/wasm)
                 ".hg", ".svn"}
# ".v11-test-*" in-tree test-scratch dirs (compiled test
# binaries from test_hum_v11_binaries.py) are likewise never
# staged into a release build; see make_sbom.is_test_scratch_dir.


class ReleaseError(Exception):
    """Structured, fail-closed release-tooling error."""

    code = "release_error"

    def __init__(self, message="", code=None):
        super().__init__(message)
        if code:
            self.code = code


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def read_project_metadata(tree: str) -> dict:
    """Name/version/license/deps from pyproject.toml, stdlib only.

    Uses tomllib where available (3.11+); falls back to a narrow
    regex read of the fields this tool needs so it also runs on
    3.9/3.10. Fails closed if a required field is absent.
    """
    path = os.path.join(tree, "pyproject.toml")
    with open(path, "rb") as f:
        raw = f.read()
    try:
        import tomllib
        data = tomllib.loads(raw.decode("utf-8"))
        proj = data["project"]
        lic = proj.get("license")
        if isinstance(lic, dict):
            lic = lic.get("text") or lic.get("file")
        return {
            "name": proj["name"],
            "version": proj["version"],
            "license": lic,
            "requires_python": proj.get("requires-python"),
            "dependencies": list(proj.get("dependencies", [])),
            "optional_dependencies": {
                k: list(v) for k, v in
                proj.get("optional-dependencies", {}).items()},
            "build_requires": list(
                data.get("build-system", {}).get("requires", [])),
            "authors": [a.get("name") for a in proj.get("authors", [])],
            "description": proj.get("description"),
            "homepage": proj.get("urls", {}).get("Homepage"),
            "repository": proj.get("urls", {}).get("Repository"),
        }
    except ModuleNotFoundError:
        pass
    text = raw.decode("utf-8")

    def grab(pattern, required=True):
        m = re.search(pattern, text, re.M)
        if not m and required:
            raise ReleaseError(
                f"pyproject.toml: cannot read {pattern!r}",
                code="bad_metadata")
        return m.group(1) if m else None

    def grab_list(pattern, haystack=None):
        # re.M is load-bearing: without it '^' anchors only at
        # offset 0, so on Python 3.9/3.10 (no tomllib) every
        # list field silently parsed as empty -- build/dev
        # dependencies vanished from the SBOM regenerated there,
        # while 3.11+ (tomllib) kept them. Both paths must yield
        # identical metadata; test_hum_v19_release pins that by
        # simulating a tomllib-less interpreter.
        m = re.search(pattern,
                      text if haystack is None else haystack,
                      re.M | re.S)
        if not m:
            return []
        return re.findall(r'"([^"]+)"', m.group(1))

    lic = (grab(r'^license\s*=\s*\{\s*text\s*=\s*"([^"]+)"',
                required=False)
           or grab(r'^license\s*=\s*"([^"]+)"', required=False))
    # Optional dependencies: parse the section generically (any
    # extra names, as tomllib would), not a hardcoded dev/docs
    # list that would diverge when an extra is added.
    optional = {}
    section = re.search(
        r'^\[project\.optional-dependencies\]\s*$(.*?)(?=^\[|\Z)',
        text, re.M | re.S)
    if section:
        for extra in re.findall(r'^([A-Za-z0-9_.-]+)\s*=\s*\[',
                                section.group(1), re.M):
            vals = grab_list(
                rf'^{re.escape(extra)}\s*=\s*\[([^\]]*)\]',
                haystack=section.group(1))
            if vals:
                optional[extra] = vals
    return {
        "name": grab(r'^name\s*=\s*"([^"]+)"'),
        "version": grab(r'^version\s*=\s*"([^"]+)"'),
        "license": lic,
        "requires_python": grab(
            r'^requires-python\s*=\s*"([^"]+)"', required=False),
        "dependencies": grab_list(r'^dependencies\s*=\s*\[([^\]]*)\]'),
        "optional_dependencies": optional,
        "build_requires": grab_list(r'^requires\s*=\s*\[([^\]]*)\]'),
        "authors": re.findall(r'authors\s*=\s*\[\{\s*name\s*=\s*'
                              r'"([^"]+)"', text),
        "description": grab(r'^description\s*=\s*"([^"]+)"',
                            required=False),
        "homepage": grab(r'^Homepage\s*=\s*"([^"]+)"', required=False),
        "repository": grab(r'^Repository\s*=\s*"([^"]+)"',
                           required=False),
    }


def normalized_dist_name(name: str) -> str:
    """PEP 503/625 normalized distribution name.

    Setuptools >= 77 (PEP 625) emits sdist filenames and sdist
    root directories with runs of ``-_.`` collapsed to ``_``
    (``og_hum-2.1.0.tar.gz``); older setuptools kept the raw
    project name (``og-hum-2.1.0.tar.gz``). Wheel names were
    always normalized this way. Deriving expected artifact names
    through this function -- and canonicalizing whatever the
    backend emitted to it -- keeps release artifact names stable
    across setuptools versions instead of depending on which one
    happened to run.
    """
    return re.sub(r"[-_.]+", "_", name).lower()


def expected_artifact_names(name: str, version: str) -> dict:
    """Canonical {kind: filename} for a release build."""
    norm = normalized_dist_name(name)
    return {
        "sdist": f"{norm}-{version}.tar.gz",
        "wheel": f"{norm}-{version}-py3-none-any.whl",
    }


def build_tooling_available() -> dict:
    """Report (never install) the offline build tooling present."""
    info = {"python": platform.python_version()}
    for mod in ("setuptools", "wheel", "build"):
        try:
            m = __import__(mod)
            info[mod] = getattr(m, "__version__", "present")
        except ImportError:
            info[mod] = None
    return info


def _stage_tree(tree: str, stage: str) -> None:
    def ignore(_dir, names):
        out = []
        for n in names:
            if (n in _IGNORE_NAMES or n.startswith(".v11-test-")
                    or n.endswith(".egg-info")
                    or n.endswith(".pyc") or n.endswith(".tgz")
                    or n.endswith(".whl")):
                out.append(n)
        return out
    shutil.copytree(tree, stage, ignore=ignore, symlinks=True)


def normalize_sdist(path: str, epoch: int,
                    canonical_root: str = None) -> None:
    """Rewrite a .tar.gz sdist deterministically, in place.

    If ``canonical_root`` is given, the single top-level directory
    is renamed to it: setuptools >= 77 roots the sdist at the
    PEP 625 normalized name (``og_hum-2.1.0/``) while older
    setuptools used the raw name (``og-hum-2.1.0/``), and the
    release tree should not depend on which one ran. Only the
    root component is renamed; member contents are untouched.
    """
    with tarfile.open(path, "r:gz") as tf:
        members = []
        for m in tf.getmembers():
            data = tf.extractfile(m).read() if m.isfile() else None
            if canonical_root:
                head, sep, rest = m.name.partition("/")
                if head != canonical_root:
                    m.name = canonical_root + sep + rest
                if m.issym() or m.islnk():
                    lhead, lsep, lrest = m.linkname.partition("/")
                    if lhead == head and lsep:
                        m.linkname = canonical_root + lsep + lrest
            members.append((m, data))
    members.sort(key=lambda pair: pair[0].name)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w",
                      format=tarfile.GNU_FORMAT) as tf:
        for m, data in members:
            info = tarfile.TarInfo(m.name)
            info.mtime = epoch
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            if m.isdir():
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.size = 0
                tf.addfile(info)
            elif m.issym() or m.islnk():
                info.type = m.type
                info.linkname = m.linkname
                info.mode = 0o777
                info.size = 0
                tf.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.mode = 0o755 if (m.mode & 0o111) else 0o644
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out,
                       compresslevel=9, mtime=epoch) as gz:
        gz.write(buf.getvalue())
    with open(path, "wb") as f:
        f.write(out.getvalue())


def normalize_wheel(path: str, epoch: int) -> None:
    """Rewrite a wheel zip deterministically, in place.

    Entry order and contents are preserved exactly; only container
    metadata (timestamps, external attributes, compression) is
    normalized, so RECORD content hashes remain valid.
    """
    dt = datetime.datetime.fromtimestamp(
        epoch, tz=datetime.timezone.utc).replace(tzinfo=None)
    date_time = (max(dt.year, 1980), dt.month, dt.day,
                 dt.hour, dt.minute, dt.second)
    with zipfile.ZipFile(path, "r") as zf:
        entries = [(info, zf.read(info.filename))
                   for info in zf.infolist()]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=9) as zf:
        for info, data in entries:
            new = zipfile.ZipInfo(info.filename, date_time=date_time)
            new.create_system = 3
            is_dir = info.filename.endswith("/")
            mode = 0o755 if (is_dir or (info.external_attr >> 16)
                             & 0o111) else 0o644
            new.external_attr = mode << 16
            if is_dir:
                new.external_attr |= 0x10
            new.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(new, data)
    with open(path, "wb") as f:
        f.write(buf.getvalue())


def build_artifacts(tree: str, outdir: str,
                    epoch: int = DEFAULT_SOURCE_DATE_EPOCH) -> list:
    """Build sdist + wheel from a clean staging copy, normalize,
    and return [{name, kind, sha256, size}] sorted by name.

    The source tree is never written to: staging, backend temp
    state, and intermediate build/egg-info all live in a temp dir
    that is removed afterwards. No network: the backend runs with
    --no-isolation semantics (direct PEP 517 hook call), so nothing
    is downloaded; if setuptools/wheel are absent this fails closed
    with a clear error instead of fetching them.
    """
    tree = os.path.abspath(tree)
    outdir = os.path.abspath(outdir)
    tooling = build_tooling_available()
    if not tooling["setuptools"] or not tooling["wheel"]:
        raise ReleaseError(
            "setuptools and wheel must already be installed to build "
            f"offline (found: {tooling}); refusing to download",
            code="build_tooling_unavailable")
    os.makedirs(outdir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hum-release-") as td:
        stage = os.path.join(td, "src")
        _stage_tree(tree, stage)
        raw_out = os.path.join(td, "out")
        os.makedirs(raw_out)
        env = dict(os.environ)
        env.update({
            "SOURCE_DATE_EPOCH": str(epoch),
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TZ": "UTC",
            "LC_ALL": "C",
        })
        # Each hook runs in its own subprocess with intermediate
        # state cleaned between: running sdist then wheel in one
        # process makes setuptools 68 drop the wheel in a stray
        # stage/sdist/ directory instead of the output dir.
        names = []
        for hook_name, suffix in (("build_sdist", ".tar.gz"),
                                  ("build_wheel", ".whl")):
            hook = (
                "import setuptools.build_meta as b, sys;"
                f"print(b.{hook_name}(sys.argv[1]))")
            proc = subprocess.run(
                [sys.executable, "-c", hook, raw_out],
                cwd=stage, env=env, capture_output=True, text=True,
                timeout=600)
            if proc.returncode != 0:
                raise ReleaseError(
                    f"build backend {hook_name} failed:\n"
                    + (proc.stdout + proc.stderr)[-4000:],
                    code="build_failed")
            found = [ln.strip() for ln in proc.stdout.splitlines()
                     if ln.strip().endswith(suffix)
                     and "/" not in ln.strip()]
            if len(found) != 1 or not os.path.isfile(
                    os.path.join(raw_out, found[0])):
                raise ReleaseError(
                    f"expected one {suffix} artifact from "
                    f"{hook_name}, got {found!r}",
                    code="build_failed")
            names.append(found[0])
            for intermediate in ("build", "sdist", "dist"):
                shutil.rmtree(os.path.join(stage, intermediate),
                              ignore_errors=True)
            for entry in os.listdir(stage):
                if entry.endswith(".egg-info"):
                    shutil.rmtree(os.path.join(stage, entry),
                                  ignore_errors=True)
        # Canonicalize artifact names to the PEP 625 normalized
        # form regardless of backend vintage: setuptools >= 77
        # already emits og_hum-2.1.0.tar.gz, older setuptools
        # emits og-hum-2.1.0.tar.gz. Fail closed if the backend
        # produced a name that is neither form for this project.
        meta = read_project_metadata(tree)
        canonical = expected_artifact_names(meta["name"],
                                            meta["version"])
        raw_forms = {
            "sdist": {canonical["sdist"],
                      f"{meta['name']}-{meta['version']}.tar.gz"},
            "wheel": {canonical["wheel"]},
        }
        artifacts = []
        for raw_name in sorted(names):
            kind = ("sdist" if raw_name.endswith(".tar.gz")
                    else "wheel")
            if raw_name not in raw_forms[kind]:
                raise ReleaseError(
                    f"unexpected {kind} artifact name "
                    f"{raw_name!r}; expected one of "
                    f"{sorted(raw_forms[kind])}",
                    code="build_failed")
            name = canonical[kind]
            src = os.path.join(raw_out, raw_name)
            if kind == "sdist":
                root = (f"{normalized_dist_name(meta['name'])}"
                        f"-{meta['version']}")
                normalize_sdist(src, epoch, canonical_root=root)
            else:
                normalize_wheel(src, epoch)
            dest = os.path.join(outdir, name)
            shutil.copyfile(src, dest)
            artifacts.append({
                "name": name,
                "kind": kind,
                "sha256": sha256_file(dest),
                "size": os.path.getsize(dest),
            })
    return artifacts


def make_release_manifest(tree: str, artifacts: list,
                          epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
                          sbom_path: str = None,
                          test_count: int = None,
                          conformance_count: int = None) -> dict:
    """The release-manifest document (unsigned form)."""
    meta = read_project_metadata(tree)
    spec_version = None
    hum_py = os.path.join(tree, "hum.py")
    with open(hum_py, encoding="utf-8") as f:
        m = re.search(r'^SPEC_VERSION\s*=\s*"([^"]+)"', f.read(), re.M)
        if m:
            spec_version = m.group(1)
    manifest = {
        "format": MANIFEST_FORMAT,
        "package": meta["name"],
        "version": meta["version"],
        "spec_version": spec_version,
        "license": meta["license"],
        "source_date_epoch": epoch,
        "artifacts": sorted(artifacts, key=lambda a: a["name"]),
        "sbom": None,
        "tests": ({"count": test_count, "result": "pass"}
                  if test_count is not None else None),
        "conformance": ({"count": conformance_count,
                         "result": "pass"}
                        if conformance_count is not None else None),
        "toolchain": build_tooling_available(),
        "runtime_dependencies": meta["dependencies"],
    }
    if sbom_path is not None:
        manifest["sbom"] = {
            "name": os.path.basename(sbom_path),
            "sha256": sha256_file(sbom_path),
            "size": os.path.getsize(sbom_path),
        }
    return manifest


def sign_manifest(manifest: dict, identity) -> dict:
    """Sign a release manifest with a MachineIdentity.

    The signature covers a domain prefix plus the canonical JSON of
    the manifest, so it cannot be transplanted onto another document
    type. Returns {manifest, signature:{...public record...}}.
    """
    payload = SIGNING_DOMAIN + canonical_json(manifest)
    record = identity.public_record()
    return {
        "manifest": manifest,
        "signature": {
            "algorithm": record["backend"],
            "name": record["name"],
            "fingerprint": record["fingerprint"],
            "public_key": record["public_key"],
            "signature": identity.sign(payload),
        },
    }


def verify_signed_manifest(signed) -> bool:
    """Verify a signed release manifest. Fail-closed: any malformed
    shape, unknown format, or signature mismatch returns False."""
    try:
        if not isinstance(signed, dict):
            return False
        manifest = signed["manifest"]
        sig = signed["signature"]
        if manifest.get("format") != MANIFEST_FORMAT:
            return False
        from hum_identity import MachineIdentity
        record = {
            "name": sig["name"],
            "backend": sig["algorithm"],
            "fingerprint": sig["fingerprint"],
            "public_key": sig.get("public_key"),
        }
        payload = SIGNING_DOMAIN + canonical_json(manifest)
        return MachineIdentity.verify(
            record, payload, sig["signature"])
    except Exception:
        return False


def load_release_identity(tree: str, identity_dir: str):
    """Load the owner's release identity from outside the tree.

    Refuses (fail-closed) a directory inside the tree: private key
    material must never live in, or be committed from, the repo.
    """
    tree_abs = os.path.realpath(tree)
    dir_abs = os.path.realpath(identity_dir)
    if dir_abs == tree_abs or dir_abs.startswith(tree_abs + os.sep):
        raise ReleaseError(
            "release identity directory must be outside the tree; "
            "private keys are never stored in the repository",
            code="identity_inside_tree")
    from hum_identity import MachineIdentity
    return MachineIdentity.load(dir_abs)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Build reproducible .hum release artifacts "
                    "locally. Never publishes.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="build sdist + wheel")
    p_build.add_argument("--tree", default=_TREE)
    p_build.add_argument("--outdir", required=True)
    p_build.add_argument("--epoch", type=int,
                         default=int(os.environ.get(
                             "SOURCE_DATE_EPOCH",
                             DEFAULT_SOURCE_DATE_EPOCH)))
    p_build.add_argument("--sbom", default=None,
                         help="path to SBOM file to inventory")
    p_build.add_argument("--tests", type=int, default=None)
    p_build.add_argument("--conformance", type=int, default=None)
    p_build.add_argument("--sign-dry-run", action="store_true",
                         help="sign with a throwaway identity, "
                              "verify, discard the key")
    p_build.add_argument("--identity-dir", default=None,
                         help="owner identity dir OUTSIDE the tree")

    p_verify = sub.add_parser(
        "verify", help="verify a signed release manifest")
    p_verify.add_argument("manifest")

    args = parser.parse_args(argv)
    if args.command == "verify":
        with open(args.manifest, encoding="utf-8") as f:
            signed = json.load(f)
        ok = verify_signed_manifest(signed)
        print("signature: " + ("VALID" if ok else "INVALID"))
        return 0 if ok else 1

    artifacts = build_artifacts(args.tree, args.outdir, args.epoch)
    for a in artifacts:
        print(f"{a['sha256']}  {a['name']}  ({a['size']} bytes)")
    manifest = make_release_manifest(
        args.tree, artifacts, epoch=args.epoch, sbom_path=args.sbom,
        test_count=args.tests, conformance_count=args.conformance)
    manifest_path = os.path.join(args.outdir, "release-manifest.json")
    if args.sign_dry_run and args.identity_dir:
        raise ReleaseError(
            "--sign-dry-run and --identity-dir are mutually exclusive",
            code="bad_args")
    if args.sign_dry_run:
        from hum_identity import MachineIdentity
        identity = MachineIdentity.generate("og-hum-release-dry-run")
        signed = sign_manifest(manifest, identity)
        if not verify_signed_manifest(signed):
            raise ReleaseError("dry-run signature did not verify",
                               code="signing_failed")
        signed["dry_run"] = True
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(signed, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"dry-run signature VALID "
              f"(backend={identity.backend}, "
              f"fingerprint={identity.fingerprint}); "
              "throwaway key discarded, nothing published")
    elif args.identity_dir:
        identity = load_release_identity(args.tree, args.identity_dir)
        signed = sign_manifest(manifest, identity)
        if not verify_signed_manifest(signed):
            raise ReleaseError("signature did not verify",
                               code="signing_failed")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(signed, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"signed release manifest: {manifest_path} "
              f"(fingerprint={identity.fingerprint})")
    else:
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump({"manifest": manifest}, f, indent=2,
                      sort_keys=True)
            f.write("\n")
        print(f"unsigned release manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
