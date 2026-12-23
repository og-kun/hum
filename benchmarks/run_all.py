"""Consolidated benchmark runner + regression gate (v1.9).

One runner for the headline numbers, emitting machine-readable
JSON, with recorded baselines in ``benchmarks/baselines.json``
(machine + date context included -- numbers without context are
not quotable, per the honest-limits rule). The per-area scripts in
this directory remain the deep dives; this runner consolidates the
metrics a release gate should watch:

- token efficiency (exact counts, re-measured every run),
- hot-path throughput (envelope/bundle validation, canonical
  JSON, manifest parse, algorithm negotiation),
- canonical binary size vs canonical JSON (exact bytes),
- Rosetta archive overhead ratio (exact bytes).

Deliberately excluded from the gate: subprocess-dominated crypto
and post-quantum operations (OpenSSL/Go helper spawn cost swamps
the primitive; see crypto_overhead.py / algorithms_overhead.py).
Gating on process-spawn noise would teach people to ignore the
gate.

Regression gate: advisory by default -- regressions beyond a
metric's tolerance print WARN and exit 0. ``--strict`` exits 1.
Timed metrics carry a wide tolerance (shared machines are noisy);
exact metrics (sizes, token counts, ratios) carry a near-zero
tolerance because they must not move unless the format moved.
The comparison logic is unit-tested on synthetic numbers, never
on wall-clock (test_hum_v19_release.py).

Usage:
    python3 benchmarks/run_all.py              # human summary
    python3 benchmarks/run_all.py --json       # machine-readable
    python3 benchmarks/run_all.py --check      # vs baselines.json
    python3 benchmarks/run_all.py --check --strict
    python3 benchmarks/run_all.py --record     # rewrite baselines
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import os
import platform
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_TREE = os.path.dirname(_HERE)
if _TREE not in sys.path:
    sys.path.insert(0, _TREE)

import hum  # noqa: E402
import hum_algorithms as alg  # noqa: E402
import hum_binary as hb  # noqa: E402
import hum_observability as obs  # noqa: E402
from hum import _canonical, validate_envelope  # noqa: E402
from hum_bundle import make_bundle, validate_bundle  # noqa: E402
from hum_rosetta import create_archive  # noqa: E402

BASELINES_PATH = os.path.join(_HERE, "baselines.json")
BASELINES_FORMAT = "hum-benchmark-baselines/1"

# Tolerance = allowed fractional regression before the gate warns.
TIMED_TOLERANCE = 0.25
EXACT_TOLERANCE = 0.001


def _load_token_manifest() -> str:
    path = os.path.join(_HERE, "token_efficiency.py")
    spec = importlib.util.spec_from_file_location(
        "hum_token_efficiency", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.MANIFEST


def _ops(fn, reps: int) -> float:
    fn()  # warm
    start = time.perf_counter()
    for _ in range(reps):
        fn()
    elapsed = time.perf_counter() - start
    return reps / elapsed if elapsed > 0 else float("inf")


def _metric(value, unit, direction, kind):
    return {
        "value": value,
        "unit": unit,
        "direction": direction,  # "higher" or "lower" is better
        "kind": kind,            # "timed" or "exact"
        "tolerance": (TIMED_TOLERANCE if kind == "timed"
                      else EXACT_TOLERANCE),
    }


def measure(quick: bool = False) -> dict:
    """Measure all gated metrics. Returns {name: metric-dict}."""
    scale = 0.1 if quick else 1.0

    def reps(n):
        return max(50, int(n * scale))

    metrics = {}

    # -- token efficiency (exact, deterministic) --
    tools = hum.parse_manifest(_load_token_manifest())
    report = hum.token_report(tools)
    hum_tokens = report["hum_manifest"]["est_tokens"]
    openai_tokens = report["openai"]["est_tokens"]
    metrics["token_hum_manifest_est_tokens"] = _metric(
        hum_tokens, "est_tokens", "lower", "exact")
    metrics["token_openai_schema_est_tokens"] = _metric(
        openai_tokens, "est_tokens", "lower", "exact")
    metrics["token_hum_vs_openai_ratio"] = _metric(
        round(hum_tokens / openai_tokens, 6), "ratio",
        "lower", "exact")

    # -- hot paths (timed) --
    env = {"hum": "0.2", "from": "machine-a", "tool": "fetch_signal",
           "args": {"channel": "ante", "limit": 10},
           "register": ".kun", "base": 9, "identity": 0,
           "ts": 1700000000, "nonce": "bench-1"}
    bundle = make_bundle(
        "earth", "mars", env,
        created={"node": "earth", "lamport": 1,
                 "vector": {"earth": 1}},
        max_hops=16, max_age=10000, custody=True)
    manifest_text = hum.render_manifest(tools)
    offer_a = alg.local_offer("alice")
    offer_b = alg.local_offer("bob")

    metrics["envelope_validate_ops_s"] = _metric(
        round(_ops(lambda: validate_envelope(env), reps(20000)), 1),
        "ops/s", "higher", "timed")
    metrics["canonical_json_ops_s"] = _metric(
        round(_ops(lambda: _canonical(env), reps(20000)), 1),
        "ops/s", "higher", "timed")
    metrics["bundle_validate_ops_s"] = _metric(
        round(_ops(lambda: validate_bundle(bundle), reps(5000)), 1),
        "ops/s", "higher", "timed")
    metrics["manifest_parse_20_tools_ops_s"] = _metric(
        round(_ops(lambda: hum.parse_manifest(manifest_text),
                   reps(2000)), 1),
        "ops/s", "higher", "timed")
    metrics["algorithm_negotiate_ops_s"] = _metric(
        round(_ops(lambda: alg.negotiate(offer_a, offer_b),
                   reps(2000)), 1),
        "ops/s", "higher", "timed")

    # -- canonical binary vs canonical JSON (exact sizes) --
    json_bytes = _canonical(env)
    binary_bytes = hb.encode(env)
    metrics["envelope_canonical_json_bytes"] = _metric(
        len(json_bytes), "bytes", "lower", "exact")
    metrics["envelope_canonical_binary_bytes"] = _metric(
        len(binary_bytes), "bytes", "lower", "exact")
    metrics["binary_vs_json_size_ratio"] = _metric(
        round(len(binary_bytes) / len(json_bytes), 6), "ratio",
        "lower", "exact")
    metrics["binary_encode_ops_s"] = _metric(
        round(_ops(lambda: hb.encode(env), reps(10000)), 1),
        "ops/s", "higher", "timed")
    metrics["binary_decode_ops_s"] = _metric(
        round(_ops(lambda: hb.decode(binary_bytes), reps(10000)), 1),
        "ops/s", "higher", "timed")

    # -- OTLP exporter mapping (timed, v2.5) --
    audit_entry = {"t": 1700000000.0, "kind": "call",
                   "name": "fetch_signal",
                   "detail": {"args": {"channel": "ante",
                                       "limit": 10},
                              "seconds": 0.001}}
    metrics["otlp_audit_map_ops_s"] = _metric(
        round(_ops(lambda: obs.audit_to_otlp(audit_entry),
                   reps(5000)), 1),
        "ops/s", "higher", "timed")

    # -- Rosetta overhead (exact) --
    payload = bytes((i * 31 + 7) % 256 for i in range(65536))
    archive = create_archive([{"name": "payload.bin",
                               "kind": "data", "data": payload}])
    metrics["rosetta_archive_bytes_64k_payload"] = _metric(
        len(archive), "bytes", "lower", "exact")
    metrics["rosetta_overhead_ratio_64k"] = _metric(
        round(len(archive) / len(payload), 6), "ratio",
        "lower", "exact")
    return metrics


def machine_context() -> dict:
    """Context recorded with baselines. No hostname, no paths."""
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
    }


def make_baselines(metrics: dict) -> dict:
    return {
        "format": BASELINES_FORMAT,
        "hum_version": hum.__version__,
        "spec_version": hum.SPEC_VERSION,
        "recorded": {
            "date": datetime.date.today().isoformat(),
            "machine": machine_context(),
            "note": ("This-machine, this-date measurements. "
                     "Exact metrics must not move without a "
                     "format change; timed metrics are advisory "
                     "with a wide tolerance."),
        },
        "metrics": metrics,
    }


def compare(current: dict, baseline: dict) -> list:
    """Compare current metrics against recorded baselines.

    Pure function on numbers (unit-tested synthetically). Returns
    one row per baseline metric, plus rows for new metrics:
    {name, baseline, current, change_fraction, status} where
    status is ok | regression | improvement | missing | new.
    A regression is a move in the bad direction beyond the
    metric's tolerance.
    """
    rows = []
    base_metrics = baseline.get("metrics", {})
    for name in sorted(base_metrics):
        base = base_metrics[name]
        cur = current.get(name)
        if cur is None:
            rows.append({"name": name, "baseline": base["value"],
                         "current": None, "change_fraction": None,
                         "status": "missing"})
            continue
        b, c = base["value"], cur["value"]
        change = (c - b) / b if b else 0.0
        tol = base.get("tolerance", TIMED_TOLERANCE)
        if base.get("direction") == "higher":
            bad = change < -tol
            good = change > tol
        else:
            bad = change > tol
            good = change < -tol
        status = ("regression" if bad
                  else "improvement" if good else "ok")
        rows.append({"name": name, "baseline": b, "current": c,
                     "change_fraction": round(change, 6),
                     "status": status})
    for name in sorted(set(current) - set(base_metrics)):
        rows.append({"name": name, "baseline": None,
                     "current": current[name]["value"],
                     "change_fraction": None, "status": "new"})
    return rows


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Consolidated .hum benchmarks + regression "
                    "gate (advisory by default).")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--check", action="store_true",
                        help="compare against baselines.json")
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 on regression (default: "
                             "advisory WARN, exit 0)")
    parser.add_argument("--record", action="store_true",
                        help="rewrite baselines.json from this run")
    parser.add_argument("--quick", action="store_true",
                        help="fewer reps (smoke runs)")
    args = parser.parse_args(argv)

    metrics = measure(quick=args.quick)
    if args.record:
        doc = make_baselines(metrics)
        with open(BASELINES_PATH, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"recorded baselines: {BASELINES_PATH} "
              f"({len(metrics)} metrics, hum {hum.__version__}, "
              f"{doc['recorded']['date']})")
        return 0

    rows = None
    if args.check:
        with open(BASELINES_PATH, encoding="utf-8") as f:
            baseline = json.load(f)
        rows = compare(metrics, baseline)

    if args.json:
        out = {"hum_version": hum.__version__,
               "machine": machine_context(),
               "metrics": metrics}
        if rows is not None:
            out["comparison"] = rows
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        print(f".hum {hum.__version__} benchmarks "
              f"({platform.system()} {platform.machine()}, "
              f"Python {platform.python_version()})")
        for name in sorted(metrics):
            m = metrics[name]
            print(f"  {name}: {m['value']:,} {m['unit']} "
                  f"[{m['kind']}]")
        if rows is not None:
            print("regression gate (advisory"
                  + (", strict" if args.strict else "") + "):")
            for row in rows:
                if row["status"] in ("regression", "missing"):
                    print(f"  WARN {row['name']}: {row['status']} "
                          f"(baseline {row['baseline']}, "
                          f"current {row['current']}, "
                          f"change {row['change_fraction']})")
                elif row["status"] == "improvement":
                    print(f"  better {row['name']}: "
                          f"{row['baseline']} -> {row['current']}")
            if not any(r["status"] in ("regression", "missing")
                       for r in rows):
                print("  all metrics within tolerance")
    if rows is not None and args.strict and any(
            r["status"] in ("regression", "missing") for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
