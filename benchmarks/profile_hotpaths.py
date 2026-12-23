"""Hot-path profiler (v2.9): median-of-N ops/s for the paths a
release gate should watch beyond benchmarks/run_all.py.

Methodology (honest limits): same machine, same process, warm-up
call then ``reps`` iterations timed with perf_counter, repeated
``rounds`` times; the reported value is the median round. Timed
numbers are advisory -- shared machines are noisy (expect a few
percent run-to-run); exact metrics (sizes, vectors) live in
run_all.py and must not move. Capability verify uses HMAC
identities (no subprocess); bundle routing is next_forward over a
100-bundle store (selection, not network); audit append is the
in-memory Hum._record ring (no ledger fsync -- disk dominates
that path by design and is not an optimisation target).

Usage:
    python3 benchmarks/profile_hotpaths.py           # summary
    python3 benchmarks/profile_hotpaths.py --json
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import statistics
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_TREE = os.path.dirname(_HERE)
if _TREE not in sys.path:
    sys.path.insert(0, _TREE)

import hum  # noqa: E402
import hum_binary as hb  # noqa: E402
import hum_capability as cap  # noqa: E402
from hum import _canonical, validate_envelope  # noqa: E402
from hum_bundle import BundleStore, make_bundle, validate_bundle  # noqa: E402
from hum_identity import MachineIdentity  # noqa: E402


def _median_ops(fn, reps, rounds=5):
    fn()  # warm
    rates = []
    for _ in range(rounds):
        start = time.perf_counter()
        for _ in range(reps):
            fn()
        rates.append(reps / (time.perf_counter() - start))
    return round(statistics.median(rates), 1)


def measure(rounds=5):
    spec = importlib.util.spec_from_file_location(
        "hum_token_efficiency",
        os.path.join(_HERE, "token_efficiency.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    tools = hum.parse_manifest(mod.MANIFEST)
    manifest_text = hum.render_manifest(tools)
    env = {"hum": "0.2", "from": "machine-a",
           "tool": "fetch_signal",
           "args": {"channel": "ante", "limit": 10},
           "register": ".kun", "base": 9, "identity": 0,
           "ts": 1700000000, "nonce": "bench-1"}
    binary = hb.encode(env)
    bundle = make_bundle(
        "earth", "mars", env,
        created={"node": "earth", "lamport": 1,
                 "vector": {"earth": 1}},
        max_hops=16, max_age=10000, custody=True)
    # Capability chain: root -> child, HMAC identities.
    names = ("root", "alice", "bob", "aud")
    secrets = {n: (n.encode() * 8)[:32] for n in names}
    ids = {n: MachineIdentity.from_secret(n, secrets[n])
           for n in names}
    root = cap.issue(ids["root"], ids["alice"], ids["aud"],
                     ["*"], ["read"], 1000, max_depth=2,
                     caveats=[{"kind": "arg_max", "arg": "limit",
                               "value": 100}])
    child = cap.delegate(root, ids["alice"], ids["bob"],
                         scope=["fetch_signal"],
                         caveats=[{"kind": "arg_max",
                                   "arg": "limit", "value": 50}])
    chain = [root, child]
    # Bundle routing: selection over a populated store.
    store = BundleStore("earth")
    for i in range(100):
        store.put(make_bundle(
            "earth", "mars", dict(env, nonce=f"bench-{i}"),
            created={"node": "earth", "lamport": i + 1,
                     "vector": {"earth": i + 1}},
            max_hops=16, max_age=10000, custody=True))
    # Audit append: in-memory ring only.
    harness = hum.Hum()
    detail = {"args": {"channel": "ante", "limit": 10},
              "seconds": 0.001}
    cases = [
        ("manifest_parse_20_tools", 2000,
         lambda: hum.parse_manifest(manifest_text)),
        ("canonical_json", 20000, lambda: _canonical(env)),
        ("envelope_validate", 20000,
         lambda: validate_envelope(env)),
        ("binary_encode", 10000, lambda: hb.encode(env)),
        ("binary_decode", 10000, lambda: hb.decode(binary)),
        ("bundle_validate", 5000,
         lambda: validate_bundle(bundle)),
        ("bundle_next_forward_100", 5000, store.next_forward),
        ("capability_verify_chain_2", 2000,
         lambda: cap.verify_chain(chain, [ids["root"]],
                                  peer_secrets=secrets)),
        ("audit_record_inmemory", 20000,
         lambda: harness._record("call", "fetch_signal", detail)),
        ("audit_entry_hash", 10000,
         lambda: hum.Hum._entry_hash(
             {"t": 1700000000.0, "kind": "call",
              "name": "fetch_signal", "detail": detail},
             "genesis")),
    ]
    return {name: {"ops_s_median": _median_ops(fn, reps, rounds),
                   "reps_per_round": reps, "rounds": rounds}
            for name, reps, fn in cases}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=".hum hot-path profiler (median ops/s)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args(argv)
    result = {
        "hum_version": hum.__version__,
        "machine": {"system": platform.system(),
                    "release": platform.release(),
                    "machine": platform.machine(),
                    "python": platform.python_version(),
                    "cpu_count": os.cpu_count()},
        "method": ("median of rounds; warm-up call; "
                   "perf_counter; in-process, no network/disk"),
        "metrics": measure(rounds=args.rounds),
    }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f".hum {hum.__version__} hot paths "
              f"({result['machine']['system']} "
              f"{result['machine']['machine']}, Python "
              f"{result['machine']['python']}, median of "
              f"{args.rounds})")
        for name in sorted(result["metrics"]):
            m = result["metrics"][name]
            print(f"  {name}: {m['ops_s_median']:,} ops/s "
                  f"({m['reps_per_round']} reps/round)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
