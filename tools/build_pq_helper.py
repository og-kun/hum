"""Build the ML-KEM/ML-DSA PQ helper reproducibly (v2.3).

The helper is a tiny Go program (source embedded in
hum_algorithms.py) speaking JSON on stdin/stdout; it is the
ML-KEM/ML-DSA backend for deployments that ship a prebuilt
binary instead of a Go toolchain. No binary is vendored in the
repository: this tool builds one locally and writes a manifest
beside it (helper sha256 + size, Go version, helper source
sha256, build flags/env) so a shipped helper can be verified
against the source it claims to come from.

    python3 tools/build_pq_helper.py --out ./hum-pq-helper
    python3 tools/build_pq_helper.py --verify ./hum-pq-helper \
        --manifest ./hum-pq-helper.manifest.json

Then point discovery at it, or place it beside hum_algorithms.py:

    HUM_PQ_HELPER=./hum-pq-helper python3 -c \
        'import hum_algorithms; print(hum_algorithms.pq_status())'

Discovery capability-verifies every candidate with a self-test
before use regardless of the manifest; the manifest is the
supply-chain record, the self-test is the runtime gate. This
tool never downloads anything (GOPROXY=off, GOTOOLCHAIN=local)
and never publishes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

_TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _TREE)

import hum_algorithms as alg  # noqa: E402


def _write_manifest(manifest, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")


def verify(binary, manifest_path):
    """Return a list of problems (empty == helper matches its
    manifest and this tree's helper source)."""
    problems = []
    try:
        with open(manifest_path, encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError) as exc:
        return [f"manifest unreadable: {exc}"]
    if manifest.get("format") != "hum-pq-helper-manifest/1":
        problems.append("manifest format is not "
                        "hum-pq-helper-manifest/1")
    try:
        with open(binary, "rb") as f:
            data = f.read()
    except OSError as exc:
        return problems + [f"helper unreadable: {exc}"]
    if hashlib.sha256(data).hexdigest() != \
            manifest.get("helper_sha256"):
        problems.append("helper sha256 does not match manifest")
    if len(data) != manifest.get("helper_size"):
        problems.append("helper size does not match manifest")
    if manifest.get("helper_source_sha256") != \
            alg.pq_helper_source_sha256():
        problems.append("helper was built from different helper "
                        "source than this tree embeds")
    if manifest.get("build_flags") != \
            list(alg.PQ_HELPER_BUILD_FLAGS):
        problems.append("build flags differ from the reproducible "
                        "set")
    if manifest.get("build_env") != alg.PQ_HELPER_BUILD_ENV:
        problems.append("build env differs from the reproducible "
                        "set")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or verify the PQ helper. Local only; "
                    "never downloads, never publishes.")
    parser.add_argument("--out", default=None,
                        help="helper binary path to build "
                             "(default: ./hum-pq-helper)")
    parser.add_argument("--manifest", default=None,
                        help="manifest path (default: "
                             "<helper>.manifest.json)")
    parser.add_argument("--verify", default=None,
                        metavar="HELPER",
                        help="verify HELPER against its manifest "
                             "instead of building")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing --out file")
    args = parser.parse_args(argv)

    if args.verify:
        manifest_path = args.manifest or args.verify + \
            ".manifest.json"
        problems = verify(args.verify, manifest_path)
        if problems:
            for problem in problems:
                print(f"FAIL: {problem}")
            return 1
        print(f"helper verified against {manifest_path} "
              f"(source sha256 "
              f"{alg.pq_helper_source_sha256()[:16]}...)")
        return 0

    out = args.out or os.path.join(os.getcwd(), alg.PQ_HELPER_NAME)
    if os.path.exists(out) and not args.force:
        print(f"refusing to overwrite {out} (pass --force)",
              file=sys.stderr)
        return 2
    try:
        manifest = alg.build_pq_helper(out)
    except alg.AlgorithmError as exc:
        print(f"build failed ({exc.code}): {exc}", file=sys.stderr)
        return 1
    manifest_path = args.manifest or out + ".manifest.json"
    _write_manifest(manifest, manifest_path)
    print(f"built {out} ({manifest['helper_size']} bytes, "
          f"sha256 {manifest['helper_sha256'][:16]}..., "
          f"{manifest['go_version']})")
    print(f"manifest: {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
