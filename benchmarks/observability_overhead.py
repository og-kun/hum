"""v2.5 OTLP exporter overhead per envelope/tool call.

Run from the repo root:
    python3 benchmarks/observability_overhead.py

Measures, on this machine: a tool call with no exporter (the
before baseline), the same call with a bounded-queue file
exporter attached (offer only; flush is operator-paced and not
on the tool path), the audit->OTLP mapping alone, and a queue-full
offer (the drop path).  Exporter offers never block tool
execution; this script prices that guarantee.
"""
import os
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import hum  # noqa: E402
import hum_observability as obs  # noqa: E402

ENTRY = {"t": 1700000000.0, "kind": "call", "name": "fetch_signal",
         "detail": {"args": {"channel": "ante", "limit": 10},
                    "seconds": 0.001}}


def bench(name, fn, iterations=3000, rounds=5):
    fn()
    samples = []
    for _ in range(rounds):
        start = time.perf_counter()
        for _ in range(iterations):
            fn()
        samples.append((time.perf_counter() - start)
                       / iterations * 1e6)
    median = statistics.median(samples)
    print(f"{name}: {1e6 / median:,.0f} ops/s, {median:.2f} us/op "
          f"(median of {rounds} x {iterations})")
    return median


if __name__ == "__main__":
    plain = hum.Hum()
    plain_wrapped = plain.register(lambda a: a + 1)
    before = bench("tool_call_no_exporter",
                   lambda: plain_wrapped(a=1))
    with tempfile.TemporaryDirectory() as tmp:
        exporter = obs.OtlpFileExporter(
            os.path.join(tmp, "otlp.jsonl"), max_queue=100000)
        wired = hum.Hum(observability_exporter=exporter)
        wired_wrapped = wired.register(lambda a: a + 1)
        after = bench("tool_call_with_exporter_offer",
                      lambda: wired_wrapped(a=1))
        print(f"exporter overhead per tool call: "
              f"{after - before:+.2f} us/op "
              f"({before:.2f} -> {after:.2f} us/op)")
        bench("audit_to_otlp_map", lambda: obs.audit_to_otlp(ENTRY),
              iterations=5000)
        bench("offer_audit_queued",
              lambda: exporter.offer_audit(ENTRY), iterations=5000)
        full = obs.OtlpFileExporter(
            os.path.join(tmp, "full.jsonl"), max_queue=1)
        full.offer_audit(ENTRY)
        bench("offer_audit_queue_full_drop",
              lambda: full.offer_audit(ENTRY), iterations=5000)
        print(f"queue-full health: {full.health()}")
