"""Release preflight: automatable pre-publish checks (v1.9).

Workspace-only, no network, writes nothing except temp build
output under --full (removed afterwards). Each check reports
pass/fail with a one-line detail; exit code is 0 only if every
check passes. This script prepares a release; it never publishes.
The human checklist it automates lives in docs/RELEASING.md and
ends, as it must: publish only on Zach's word.

Usage:
    python3 tools/preflight.py           # fast checks
    python3 tools/preflight.py --full    # + reproducible-build
                                         #   proof + signing dry-run
    python3 tools/preflight.py --json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

_TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_TREE, "tools"))
sys.path.insert(0, _TREE)

import build_release  # noqa: E402
import make_sbom  # noqa: E402

# Forbidden-in-artifacts strings, assembled so this scanner does
# not itself trip the scan.
_FORBIDDEN = [
    "BEGIN " + "PRIVATE KEY",
    "BEGIN RSA " + "PRIVATE KEY",
    "BEGIN EC " + "PRIVATE KEY",
    "BEGIN OPENSSH " + "PRIVATE KEY",
    "/" + "home" + "/",
    "Signal " + "Sentinel",
]
# Word-boundary match so ordinary words (e.g. "surviving") do not
# trip the scan.
_FORBIDDEN_WORD_RE = re.compile(r"\b" + "Viv" + r"i\b")
_DRIVE_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\\\")
_TEXT_SUFFIXES = (".py", ".md", ".toml", ".yml", ".yaml", ".json",
                  ".txt", ".in", ".hum", ".ts", ".go", ".rs",
                  ".gbnf", ".mod", ".h", ".hpp",
                  ".php", ".html", ".rb", ".sol", ".move",
                  ".vy", ".cairo", "")


def _read(tree, rel):
    with open(os.path.join(tree, rel), encoding="utf-8",
              errors="replace") as f:
        return f.read()


def check_version_consistency(tree):
    meta = build_release.read_project_metadata(tree)
    version = meta["version"]
    problems = []
    if f'__version__ = "{version}"' not in _read(tree, "hum.py"):
        problems.append("hum.py __version__ mismatch")
    if f'HUM_VERSION = "{version}"' not in _read(
            tree, "hum_rosetta.py"):
        problems.append("hum_rosetta HUM_VERSION mismatch")
    major_minor = ".".join(version.split(".")[:2])
    if f"currently {major_minor}.x" not in _read(tree, "SECURITY.md"):
        problems.append("SECURITY.md supported-version mismatch")
    if f"## [{version}]" not in _read(tree, "CHANGELOG.md"):
        problems.append("CHANGELOG.md has no section for version")
    return (not problems,
            f"version {version} consistent" if not problems
            else "; ".join(problems))


def check_runtime_deps_none(tree):
    meta = build_release.read_project_metadata(tree)
    if meta["dependencies"]:
        return False, (f"runtime dependencies declared: "
                       f"{meta['dependencies']} -- SBOM comment and "
                       "docs must be revisited")
    return True, "runtime dependencies: none (stdlib-only core)"


def check_sbom(tree):
    path = os.path.join(tree, make_sbom.SBOM_FILENAME)
    if not os.path.isfile(path):
        return False, "sbom.spdx.json missing"
    with open(path, encoding="utf-8") as f:
        sbom = json.load(f)
    problems = make_sbom.check_sbom(tree, sbom)
    regenerated = make_sbom.render_sbom(make_sbom.build_sbom(tree))
    with open(path, "rb") as f:
        if f.read() != regenerated:
            problems.append("regeneration differs (stale SBOM)")
    if problems:
        return False, "; ".join(problems[:5])
    return True, (f"SBOM in sync: {len(sbom['files'])} files, "
                  f"{len(sbom['packages'])} packages")


def check_clean_tree(tree):
    hits = []
    for rel in make_sbom.inventory_files(tree):
        if not rel.endswith(_TEXT_SUFFIXES):
            continue
        text = _read(tree, rel)
        for needle in _FORBIDDEN:
            if needle in text:
                hits.append(f"{rel}: contains forbidden string")
        if _FORBIDDEN_WORD_RE.search(text):
            hits.append(f"{rel}: contains forbidden name")
        if _DRIVE_RE.search(text):
            hits.append(f"{rel}: contains drive-letter path")
    if hits:
        return False, "; ".join(hits[:5])
    return True, ("no private keys, personal paths, or forbidden "
                  "names in inventoried files")


def check_manifest_includes(tree):
    manifest = _read(tree, "MANIFEST.in")
    needed = ["sbom.spdx.json", "tools", "benchmarks"]
    missing = [n for n in needed if n not in manifest]
    if missing:
        return False, f"MANIFEST.in missing: {missing}"
    return True, "MANIFEST.in carries SBOM, tools, benchmarks"


def check_benchmark_baselines(tree):
    path = os.path.join(tree, "benchmarks", "baselines.json")
    if not os.path.isfile(path):
        return False, "benchmarks/baselines.json missing"
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    meta = build_release.read_project_metadata(tree)
    if doc.get("hum_version") != meta["version"]:
        return False, ("baselines recorded for hum "
                       f"{doc.get('hum_version')}, tree is "
                       f"{meta['version']} -- re-record")
    if not doc.get("metrics") or not doc.get("recorded"):
        return False, "baselines missing metrics/recorded context"
    return True, (f"baselines recorded {doc['recorded']['date']} "
                  f"({len(doc['metrics'])} metrics)")


def check_releasing_doc(tree):
    text = _read(tree, os.path.join("docs", "RELEASING.md"))
    if "publish only on Zach's word" not in text:
        return False, "RELEASING.md missing the publish gate line"
    return True, "RELEASING.md checklist ends at the publish gate"


def check_conformance(tree):
    proc = subprocess.run(
        [sys.executable, "-m", "hum", "conformance", "--json"],
        cwd=tree, capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        return False, "conformance command failed"
    report = json.loads(proc.stdout)
    ok = report["failed"] == 0 and report["passed"] == report["total"]
    return ok, (f"conformance {report['passed']}/"
                f"{report['total']}")


def check_build_tooling(tree):
    info = build_release.build_tooling_available()
    if not info["setuptools"] or not info["wheel"]:
        return False, f"offline build tooling absent: {info}"
    return True, (f"python {info['python']}, setuptools "
                  f"{info['setuptools']}, wheel {info['wheel']}, "
                  f"build {info['build']}")


def check_reproducible_build(tree):
    """--full only: build twice, compare hashes, signing dry-run."""
    with tempfile.TemporaryDirectory(prefix="hum-preflight-") as td:
        runs = []
        for i in (1, 2):
            out = os.path.join(td, f"out{i}")
            runs.append(build_release.build_artifacts(tree, out))
        first = {a["name"]: a["sha256"] for a in runs[0]}
        second = {a["name"]: a["sha256"] for a in runs[1]}
        if first != second:
            return False, f"build hashes differ: {first} vs {second}"
        sbom = os.path.join(tree, make_sbom.SBOM_FILENAME)
        manifest = build_release.make_release_manifest(
            tree, runs[0],
            sbom_path=sbom if os.path.isfile(sbom) else None)
        from hum_identity import MachineIdentity
        identity = MachineIdentity.generate("og-hum-preflight-dry-run")
        signed = build_release.sign_manifest(manifest, identity)
        if not build_release.verify_signed_manifest(signed):
            return False, "signing dry-run did not verify"
        tampered = json.loads(json.dumps(signed))
        tampered["manifest"]["artifacts"][0]["sha256"] = "0" * 64
        if build_release.verify_signed_manifest(tampered):
            return False, "tampered manifest verified (must fail)"
        detail = "; ".join(
            f"{name} sha256={h[:16]}..."
            for name, h in sorted(first.items()))
        return True, (f"byte-identical rebuilds ({detail}); "
                      f"signing dry-run verified "
                      f"({identity.backend}), tamper rejected")


FAST_CHECKS = [
    ("version consistency", check_version_consistency),
    ("runtime dependencies", check_runtime_deps_none),
    ("SBOM drift", check_sbom),
    ("clean tree audit", check_clean_tree),
    ("MANIFEST.in includes", check_manifest_includes),
    ("benchmark baselines", check_benchmark_baselines),
    ("releasing doc gate", check_releasing_doc),
    ("build tooling (offline)", check_build_tooling),
    ("conformance", check_conformance),
]


def run_preflight(tree: str, full: bool = False) -> list:
    checks = list(FAST_CHECKS)
    if full:
        checks.append(("reproducible build + signing dry-run",
                       check_reproducible_build))
    results = []
    for name, fn in checks:
        try:
            ok, detail = fn(tree)
        except Exception as e:  # fail closed, report, continue
            ok, detail = False, f"{type(e).__name__}: {e}"
        results.append({"check": name, "pass": bool(ok),
                        "detail": detail})
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Release preflight. Workspace-only, no "
                    "network, never publishes.")
    parser.add_argument("--tree", default=_TREE)
    parser.add_argument("--full", action="store_true",
                        help="also prove reproducible builds and "
                             "the signing dry-run")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    results = run_preflight(args.tree, full=args.full)
    all_pass = all(r["pass"] for r in results)
    if args.json:
        print(json.dumps({"pass": all_pass, "checks": results},
                         indent=2, sort_keys=True))
    else:
        for r in results:
            mark = "PASS" if r["pass"] else "FAIL"
            print(f"[{mark}] {r['check']}: {r['detail']}")
        print("preflight: " + ("ALL PASS" if all_pass
                               else "FAILURES PRESENT")
              + " -- publish only on Zach's word.")
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
