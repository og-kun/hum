"""Bundle-layer benchmark (v1.2): encode/decode cost and
anti-entropy summary size vs bundle count.

Run: python3 benchmarks/bundle_overhead.py
Numbers are this-machine, this-run measurements — record them with
the date and machine when quoting, per the honest-limits rule.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from hum_bundle import (BundleStore, bundle_size, validate_bundle)  # noqa: E402
from hum import _canonical  # noqa: E402


def bench(label, fn, n):
    start = time.perf_counter()
    for _ in range(n):
        fn()
    elapsed = time.perf_counter() - start
    print(f"{label}: {n} ops in {elapsed:.3f}s "
          f"({n / elapsed:,.0f} ops/s, {elapsed / n * 1e6:.1f} us/op)")
    return elapsed


def main():
    earth = BundleStore("earth")
    payload = {"hum": "0.2", "from": "earth", "tool": "fetch_signal",
               "args": {"channel": "ante", "data": "x" * 512},
               "register": ".kun", "base": 9}
    bundle = earth.create("mars", payload, custody=True)
    wire = _canonical(bundle)
    print(f"bundle canonical size: {len(wire)} bytes "
          f"(payload {bundle['payload_size']} bytes)")

    bench("encode (canonical JSON)", lambda: _canonical(bundle), 20_000)
    bench("decode (json.loads)", lambda: json.loads(wire), 20_000)
    bench("validate (incl. SHA-256 id check)",
          lambda: validate_bundle(bundle), 20_000)

    print("\nanti-entropy summary size vs bundles held:")
    for count in (10, 100, 1000, 10000):
        store = BundleStore("relay", max_bundles=count + 1,
                            max_bytes=10**9)
        src = BundleStore("earth")
        for i in range(count):
            store.put(src.create("mars", {"hum": "0.2",
                                          "from": "earth",
                                          "tool": "t",
                                          "args": {"n": i}}))
        summary = len(_canonical(store.summary()))
        naive = sum(bundle_size(store.get(b))
                    for b in store.bundle_ids())
        print(f"  {count:>6} bundles: summary {summary:>8,} bytes "
              f"({summary / count:.1f}/bundle), "
              f"naive full transfer {naive:>10,} bytes, "
              f"ratio {naive / summary:.1f}x")


if __name__ == "__main__":
    main()
