"""Generate the .hum software bill of materials (v1.9).

Format choice: SPDX 2.3 JSON. Justification: the inventory that
matters here is file-level (every shipped/source file with hashes,
so drift is detectable), and SPDX models files, packages, and
typed relationships (build/dev dependency-of) in one document that
standard tooling reads. CycloneDX would also work; SPDX was picked
for its file-checksum model and because the license expression
(MIT) is native SPDX. One format, generated deterministically,
beats two formats drifting apart.

The SBOM is generated from actual project metadata
(pyproject.toml, sdk/go/go.mod, the CI TypeScript pin) and the
actual tree (SHA-256 + SHA-1 per file). Runtime dependencies are
none -- stated explicitly in the main package comment and by the
absence of runtime dependency relationships; build/dev/toolchain
components are listed as what they are, not dressed up as runtime
deps. Generation is deterministic: same tree + same epoch =>
byte-identical SBOM (the SBOM file itself is excluded from its own
inventory, since a file cannot contain its own hash; the release
manifest records the SBOM hash instead).

Standard library only. No network. The checked-in SBOM is
``sbom.spdx.json`` at the tree root; regenerate it whenever the
tree changes (``tools/preflight.py`` fails on drift):

    python3 tools/make_sbom.py            # writes sbom.spdx.json
    python3 tools/make_sbom.py --check    # drift check, no write
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sys

_TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_TREE, "tools"))
sys.path.insert(0, _TREE)

from build_release import (  # noqa: E402
    DEFAULT_SOURCE_DATE_EPOCH, ReleaseError, read_project_metadata)

SBOM_FILENAME = "sbom.spdx.json"
_EXCLUDE_DIRS = {"__pycache__", "dist", "dist-release", "build",
                 "site", ".git",
                 ".hg", ".svn"}
# Binary/archive artifacts that happen to sit in the tree are not
# part of the release inventory; the release manifest inventories
# the built artifacts themselves.
_EXCLUDE_SUFFIXES = (".pyc", ".tgz", ".whl")


def inventory_files(tree: str, sbom_name: str = SBOM_FILENAME):
    """Sorted relative paths of inventoried regular files.

    Symlinks are not inventoried (docs/ holds symlinks to root
    files for the MkDocs site; the real files are inventoried at
    their real paths). Caches, build output, and the SBOM itself
    are excluded.
    """
    tree = os.path.abspath(tree)
    out = []
    for root, dirs, files in os.walk(tree):
        dirs[:] = sorted(
            d for d in dirs
            if d not in _EXCLUDE_DIRS
            and not d.endswith(".egg-info")
            and not os.path.islink(os.path.join(root, d)))
        for name in sorted(files):
            path = os.path.join(root, name)
            rel = os.path.relpath(path, tree).replace(os.sep, "/")
            if rel == sbom_name:
                continue
            if name.endswith(_EXCLUDE_SUFFIXES):
                continue
            if rel.startswith("docs/DRAFT-"):
                # Held drafts are not part of the release inventory.
                continue
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            out.append(rel)
    return sorted(out)


def _hashes(path: str):
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha256.update(chunk)
            sha1.update(chunk)
    return sha256.hexdigest(), sha1.hexdigest()


def _component(spdx_id, name, version=None, comment=None,
               license_declared="NOASSERTION"):
    pkg = {
        "SPDXID": spdx_id,
        "name": name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": license_declared,
        "copyrightText": "NOASSERTION",
    }
    if version:
        pkg["versionInfo"] = version
    if comment:
        pkg["comment"] = comment
    return pkg


def _split_requirement(req: str):
    """'setuptools>=77' -> ('setuptools', '>=77'); 'build' -> ('build', None)."""
    m = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", req.strip())
    if not m:
        raise ReleaseError(f"unparsable requirement {req!r}",
                           code="bad_metadata")
    return m.group(1), (m.group(2).strip() or None)


def build_sbom(tree: str,
               epoch: int = DEFAULT_SOURCE_DATE_EPOCH) -> dict:
    tree = os.path.abspath(tree)
    meta = read_project_metadata(tree)
    created = datetime.datetime.fromtimestamp(
        epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    main_id = "SPDXRef-Package-og-hum"
    packages = [{
        "SPDXID": main_id,
        "name": meta["name"],
        "versionInfo": meta["version"],
        "supplier": ("Person: " + meta["authors"][0]
                     if meta["authors"] else "NOASSERTION"),
        "downloadLocation": meta["repository"] or "NOASSERTION",
        "homepage": meta["homepage"],
        "filesAnalyzed": True,
        "licenseConcluded": meta["license"],
        "licenseDeclared": meta["license"],
        "copyrightText": (
            "Copyright (c) 2026 " + meta["authors"][0]
            if meta["authors"] else "NOASSERTION"),
        "description": meta["description"],
        "comment": (
            "Runtime dependencies: NONE. The core is Python "
            "standard-library only (pyproject dependencies = []); "
            "there are deliberately no runtime dependency "
            "relationships in this document. Build, dev, and "
            "SDK/toolchain components below are not runtime "
            "dependencies. The SBOM file itself is excluded from "
            "the file inventory (a file cannot contain its own "
            "hash); the release manifest records its hash."),
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator":
                f"pkg:pypi/{meta['name']}@{meta['version']}",
        }],
    }]
    relationships = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": main_id,
    }]

    def add_component(spdx_id, name, version, comment, rel_type):
        packages.append(_component(spdx_id, name, version, comment))
        relationships.append({
            "spdxElementId": spdx_id,
            "relationshipType": rel_type,
            "relatedSpdxElement": main_id,
        })

    # Build dependencies, as declared.
    for req in meta["build_requires"]:
        name, spec = _split_requirement(req)
        add_component(
            f"SPDXRef-Package-build-{name}", name, spec,
            "Build dependency as declared in pyproject "
            "[build-system] requires. Not a runtime dependency.",
            "BUILD_DEPENDENCY_OF")
    # Dev/docs optional dependencies, as declared.
    seen_dev = set()
    for extra, reqs in sorted(
            meta["optional_dependencies"].items()):
        for req in reqs:
            name, spec = _split_requirement(req)
            if name in seen_dev:
                continue
            seen_dev.add(name)
            add_component(
                f"SPDXRef-Package-dev-{name}", name, spec,
                f"Optional '{extra}' dependency as declared in "
                "pyproject [project.optional-dependencies]. "
                "Not a runtime dependency.",
                "DEV_DEPENDENCY_OF")
    # Runtime dependencies: none today; if pyproject ever declares
    # any, they appear here as real dependency relationships and
    # the main-package comment must be revisited (preflight pins
    # the empty list).
    for req in meta["dependencies"]:
        name, spec = _split_requirement(req)
        add_component(
            f"SPDXRef-Package-runtime-{name}", name, spec,
            "Runtime dependency as declared in pyproject.",
            "DEPENDENCY_OF")
    # SDK / toolchain components (optional, per-language).
    add_component(
        "SPDXRef-Package-python", "Python", meta["requires_python"],
        "Runtime interpreter requirement (requires-python). The "
        "core uses only the standard library.",
        "RUNTIME_DEPENDENCY_OF")
    go_version = None
    go_mod = os.path.join(tree, "sdk", "go", "go.mod")
    if os.path.isfile(go_mod):
        with open(go_mod, encoding="utf-8") as f:
            m = re.search(r"^go\s+(\S+)", f.read(), re.M)
            if m:
                go_version = ">=" + m.group(1)
    add_component(
        "SPDXRef-Package-go", "Go", go_version,
        "Optional SDK/toolchain component: sdk/go reference "
        "implementation and compiled clients; also the optional "
        "post-quantum backend helper. Not a Python runtime "
        "dependency.",
        "DEV_DEPENDENCY_OF")
    add_component(
        "SPDXRef-Package-rust", "Rust", None,
        "Optional SDK/toolchain component: sdk/rust reference "
        "implementation and compiled clients. No version is "
        "declared in the tree (stable toolchain in CI), so none "
        "is asserted here. Not a Python runtime dependency.",
        "DEV_DEPENDENCY_OF")
    ts_version = None
    ci = os.path.join(tree, ".github", "workflows", "ci.yml")
    if os.path.isfile(ci):
        with open(ci, encoding="utf-8") as f:
            m = re.search(r"typescript@(\d+)", f.read())
            if m:
                ts_version = m.group(1) + ".x (CI pin)"
    add_component(
        "SPDXRef-Package-typescript", "TypeScript", ts_version,
        "Optional SDK/toolchain component: sdk/typescript "
        "reference implementation, type-checked with tsc --strict "
        "in CI. Not a Python runtime dependency.",
        "DEV_DEPENDENCY_OF")
    add_component(
        "SPDXRef-Package-openssl", "OpenSSL", None,
        "Optional system component: Ed25519/X25519 identity and "
        "sealing run through the OpenSSL CLI when available "
        "(>=1.1.1 for Ed25519); HMAC fallback otherwise. Detected "
        "at runtime, never bundled.",
        "RUNTIME_DEPENDENCY_OF")

    files = []
    for i, rel in enumerate(inventory_files(tree), start=1):
        sha256, sha1 = _hashes(os.path.join(tree, rel))
        file_id = f"SPDXRef-File-{i}"
        files.append({
            "SPDXID": file_id,
            "fileName": "./" + rel,
            "checksums": [
                {"algorithm": "SHA256", "checksumValue": sha256},
                {"algorithm": "SHA1", "checksumValue": sha1},
            ],
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        })
        relationships.append({
            "spdxElementId": main_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": file_id,
        })

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{meta['name']}-{meta['version']}",
        "documentNamespace": (
            "https://oginterwebs.com/sbom/"
            f"{meta['name']}-{meta['version']}"),
        "creationInfo": {
            "created": created,
            "creators": ["Tool: hum-make-sbom-2.1.0"],
            "comment": (
                "Created timestamp is pinned to SOURCE_DATE_EPOCH "
                f"({epoch}) for reproducibility, not wall-clock "
                "generation time."),
        },
        "packages": packages,
        "files": files,
        "relationships": relationships,
    }


def render_sbom(sbom: dict) -> bytes:
    return (json.dumps(sbom, indent=2, sort_keys=True,
                       ensure_ascii=False) + "\n").encode()


def check_sbom(tree: str, sbom: dict):
    """Drift check: return a list of problems (empty == in sync).

    Verifies every listed file exists with the recorded SHA-256,
    and that the listed set equals the current inventory set.
    """
    problems = []
    listed = {}
    for entry in sbom.get("files", []):
        name = entry.get("fileName", "")
        rel = name[2:] if name.startswith("./") else name
        checks = {c.get("algorithm"): c.get("checksumValue")
                  for c in entry.get("checksums", [])}
        listed[rel] = checks.get("SHA256")
    current = set(inventory_files(tree))
    for rel in sorted(set(listed) - current):
        problems.append(f"listed but not in tree inventory: {rel}")
    for rel in sorted(current - set(listed)):
        problems.append(f"in tree but not listed in SBOM: {rel}")
    for rel in sorted(set(listed) & current):
        actual, _ = _hashes(os.path.join(tree, rel))
        if listed[rel] != actual:
            problems.append(f"hash drift: {rel}")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or check the SPDX SBOM. No network.")
    parser.add_argument("--tree", default=_TREE)
    parser.add_argument("--out", default=None,
                        help="output path (default: "
                             "<tree>/sbom.spdx.json)")
    parser.add_argument("--epoch", type=int,
                        default=int(os.environ.get(
                            "SOURCE_DATE_EPOCH",
                            DEFAULT_SOURCE_DATE_EPOCH)))
    parser.add_argument("--check", action="store_true",
                        help="drift-check the checked-in SBOM; "
                             "write nothing")
    args = parser.parse_args(argv)
    out = args.out or os.path.join(args.tree, SBOM_FILENAME)
    if args.check:
        with open(out, encoding="utf-8") as f:
            sbom = json.load(f)
        problems = check_sbom(args.tree, sbom)
        # Byte-level determinism: regenerating must reproduce the
        # checked-in file exactly.
        regenerated = render_sbom(build_sbom(args.tree, args.epoch))
        with open(out, "rb") as f:
            if f.read() != regenerated:
                problems.append(
                    "checked-in SBOM differs from regeneration")
        if problems:
            for p in problems:
                print(f"SBOM drift: {p}")
            return 1
        print(f"SBOM in sync: {len(sbom['files'])} files, "
              f"{len(sbom['packages'])} packages")
        return 0
    data = render_sbom(build_sbom(args.tree, args.epoch))
    with open(out, "wb") as f:
        f.write(data)
    sbom = json.loads(data)
    print(f"wrote {out}: {len(sbom['files'])} files, "
          f"{len(sbom['packages'])} packages, {len(data)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
