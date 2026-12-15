"""Canonical binary vs canonical JSON benchmark (v1.6).

Run: python3 benchmarks/binary_overhead.py
Numbers are this-machine, this-run measurements -- record them
with the date and machine when quoting, per the honest-limits
rule.

Method: representative envelope, a bundle wrapping it, and a
bytes-heavy payload (where JSON must base64-inflate and binary
carries raw bytes). Sizes are exact byte counts of the canonical
forms. Throughput is encode/decode of the Python reference
implementations in-process; canonical JSON decode is
``json.loads`` on the canonical bytes (the closest existing
equivalent -- there is no strict canonical-JSON decoder).
"""
import base64
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import hum  # noqa: E402
import hum_binary as hb  # noqa: E402
import hum_bundle  # noqa: E402


def bench(label, fn, reps):
    start = time.perf_counter()
    for _ in range(reps):
        fn()
    elapsed = time.perf_counter() - start
    print(f"  {label}: {reps} ops in {elapsed:.3f}s "
          f"({reps / elapsed:,.0f} ops/s)")


def report(name, value, json_value=None):
    """Sizes + throughput for one value. ``json_value`` is the
    JSON-carriable spelling when the value holds raw bytes."""
    if json_value is None:
        json_value = value
    binary = hb.encode(value)
    canonical_json = hum._canonical(json_value)
    saving = 100.0 * (1 - len(binary) / len(canonical_json))
    print(f"{name}: binary {len(binary)} B, canonical JSON "
          f"{len(canonical_json)} B ({saving:.1f}% smaller)")
    reps = 2000
    bench("binary encode", lambda: hb.encode(value), reps)
    bench("binary decode", lambda: hb.decode(binary), reps)
    bench("canonical JSON encode",
          lambda: hum._canonical(json_value), reps)
    bench("JSON decode (json.loads)",
          lambda: json.loads(canonical_json), reps)


def main():
    envelope = {
        "hum": "0.2", "from": "machine-a", "tool": "fetch_signal",
        "args": {"channel": "ante", "limit": 10,
                 "since": 1765000000, "verbose": True},
        "register": ".kun", "base": 9, "cell": 40,
        "ts": 1765000123, "nonce": "0123456789abcdef",
    }
    report("envelope", envelope)

    bundle = hum_bundle.make_bundle(
        "machine-a", "machine-b", envelope,
        created={"node": "machine-a", "lamport": 42,
                 "vector": {"machine-a": 42, "machine-b": 17}},
        max_hops=8, max_age=100000)
    report("bundle", bundle)

    blob = bytes(range(256)) * 4  # 1 KiB raw bytes
    report("bytes payload (1 KiB blob)",
           {"tool": "store_blob", "args": {"data": blob, "n": 1}},
           json_value={"tool": "store_blob",
                       "args": {"data": base64.b64encode(
                           blob).decode("ascii"), "n": 1}})

    rows = [{"id": i, "name": f"sensor-{i}", "value": i * 3,
             "ok": i % 2 == 0} for i in range(100)]
    report("100-row table", {"rows": rows})


if __name__ == "__main__":
    main()
