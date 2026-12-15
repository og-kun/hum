"""v1.7 bounds-check overhead on hot paths.

Run from the repo root:  python3 benchmarks/hardening_overhead.py

Before (v1.6.0, measured 2026-12-14, same machine):
  validate_envelope: 329,460 ops/s, 3.0 us/op, 20,000 iters
  validate_bundle:    13,184 ops/s, 75.8 us/op, 5,000 iters
  hum._canonical:     66,954 ops/s, 14.9 us/op, 20,000 iters
After numbers are printed by this script; see
SPEC-v1.7-hardening.md for the recorded comparison.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from hum import _canonical, validate_envelope  # noqa: E402
from hum_bundle import make_bundle, validate_bundle  # noqa: E402

ENV = {"hum": "0.2", "from": "machine-a", "tool": "fetch_signal",
       "args": {"channel": "ante", "limit": 10}, "register": ".kun",
       "base": 9, "identity": 0, "ts": 1700000000, "nonce": "bench-1"}
BUNDLE = make_bundle("earth", "mars", ENV,
                     created={"node": "earth", "lamport": 1,
                              "vector": {"earth": 1}},
                     max_hops=16, max_age=10000, custody=True)


def bench(name, fn, arg, iterations):
    fn(arg)
    start = time.perf_counter()
    for _ in range(iterations):
        fn(arg)
    elapsed = time.perf_counter() - start
    print(f"{name}: {iterations / elapsed:,.0f} ops/s, "
          f"{elapsed / iterations * 1e6:.1f} us/op, "
          f"{iterations} iters")


if __name__ == "__main__":
    bench("validate_envelope", validate_envelope, ENV, 20000)
    bench("validate_bundle", validate_bundle, BUNDLE, 5000)
    bench("_canonical", _canonical, ENV, 20000)
