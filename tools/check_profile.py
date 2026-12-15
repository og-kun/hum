"""Run only the hum-core minimal-profile conformance subset (v2.0).

The subset is selected by ``conformance/profile-core.json`` -- an
additive manifest listing vector names (``section/id``, or
``section/index`` for sections whose vectors carry no id) from
``conformance/vectors.json``.  The vectors file itself is unchanged,
so full conformance and the core subset can never disagree about
what a vector expects: both run through ``hum_conformance``.

Fail-closed: a profile manifest that names a vector which does not
exist, names one twice, or is malformed fails the check instead of
silently shrinking the subset.

Usage:
    python3 tools/check_profile.py           # PASS/FAIL per vector
    python3 tools/check_profile.py --json
    python3 tools/check_profile.py --profile PATH --vectors PATH

Exit code is 0 only if every selected vector ran and passed.  A
second implementation proves hum-core conformance by running the
same selected vectors against its own validators (PROFILE-CORE.md);
this script proves the reference implementation passes its own
profile and that the manifest is well-formed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

_TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _TREE)

import hum_conformance  # noqa: E402

DEFAULT_PROFILE_PATH = os.path.join(
    _TREE, "conformance", "profile-core.json")


def load_profile(path=None):
    """Load and validate the profile manifest; returns its dict.
    Raises ValueError on any malformation (fail closed)."""
    profile_path = path if path is not None else DEFAULT_PROFILE_PATH
    if os.path.getsize(profile_path) > 1024 * 1024:
        raise ValueError("profile manifest exceeds size bound")
    with open(profile_path, encoding="utf-8") as f:
        doc = json.load(f)
    if not isinstance(doc, dict):
        raise ValueError("profile manifest must be a JSON object")
    if doc.get("hum_profile") != "hum-core/1":
        raise ValueError("profile manifest hum_profile must be "
                         "'hum-core/1'")
    vectors = doc.get("vectors")
    if not isinstance(vectors, list) or not vectors:
        raise ValueError("profile manifest vectors must be a "
                         "non-empty list")
    if len(vectors) > 100_000:
        raise ValueError("profile manifest exceeds count bound")
    for name in vectors:
        if not isinstance(name, str) or "/" not in name \
                or len(name) > 256:
            raise ValueError(f"bad vector name in profile: {name!r}")
    if len(set(vectors)) != len(vectors):
        raise ValueError("profile manifest names a vector twice")
    return doc


def run_profile(profile_path=None, vectors_path=None):
    """Run the selected subset; returns a report dict with
    ``profile``, ``total``, ``passed``, ``failed``, ``results``
    (selected vectors only), and ``missing`` (selected names with
    no matching vector -- a failure, never a silent shrink)."""
    profile = load_profile(profile_path)
    selected = profile["vectors"]
    report = hum_conformance.run_conformance(vectors_path)
    by_name = {r["name"]: r for r in report["results"]}
    results = []
    missing = []
    for name in selected:
        result = by_name.get(name)
        if result is None:
            missing.append(name)
            results.append({"name": name, "ok": False,
                            "detail": "named in profile manifest but "
                                      "no such conformance vector"})
        else:
            results.append(result)
    passed = sum(1 for r in results if r["ok"])
    return {"profile": profile["hum_profile"],
            "spec_version": profile.get("spec_version"),
            "total": len(results), "passed": passed,
            "failed": len(results) - passed,
            "missing": missing, "results": results}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the hum-core profile conformance subset.")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON only")
    parser.add_argument("--profile", metavar="PATH", default=None,
                        help="profile manifest (default: shipped "
                             "conformance/profile-core.json)")
    parser.add_argument("--vectors", metavar="PATH", default=None,
                        help="vectors file (default: shipped "
                             "conformance/vectors.json)")
    args = parser.parse_args(argv)
    try:
        report = run_profile(args.profile, args.vectors)
    except (OSError, ValueError) as exc:
        if args.json:
            print(json.dumps({"profile": "hum-core/1", "total": 0,
                              "passed": 0, "failed": 1,
                              "missing": [],
                              "results": [{"name": "load",
                                           "ok": False,
                                           "detail": str(exc)}]}))
        else:
            print(f"FAIL load: {exc}")
        return 1
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for result in report["results"]:
            mark = "PASS" if result["ok"] else "FAIL"
            print(f"{mark} {result['name']}: {result['detail']}")
        print(f"profile {report['profile']}: "
              f"{report['passed']}/{report['total']} passed, "
              f"{report['failed']} failed")
    return 0 if report["total"] > 0 and report["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
