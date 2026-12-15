"""Rosetta archive benchmark (v1.3): create/verify throughput and
overhead ratio (archive bytes / payload bytes) by payload size.

Run: python3 benchmarks/rosetta_overhead.py
Numbers are this-machine, this-run measurements -- record them with
the date and machine when quoting, per the honest-limits rule. The
fixed cost is the primer (two encodings) + spec + examples +
mirrored critical sections + parity; it amortises as payload grows.
No compression is used, deliberately (see SPEC-v1.3-rosetta.md).
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

from hum_rosetta import create_archive, read_archive  # noqa: E402


def bench(label, fn, n):
    start = time.perf_counter()
    for _ in range(n):
        fn()
    elapsed = time.perf_counter() - start
    print(f"  {label}: {n} ops in {elapsed:.3f}s "
          f"({n / elapsed:,.0f} ops/s)")
    return elapsed


def main():
    for size in (0, 1024, 65536, 1048576):
        payload = bytes((i * 31 + 7) % 256 for i in range(size))
        entries = [{"name": "payload.bin", "kind": "data",
                    "data": payload}]
        archive = create_archive(entries)
        ratio = len(archive) / size if size else float("inf")
        print(f"payload {size:>9,} bytes: archive {len(archive):>9,} "
              f"bytes, overhead ratio "
              f"{ratio:.2f}x" if size else
              f"payload {size:>9,} bytes: archive {len(archive):>9,} "
              f"bytes (fixed cost, no payload)")
        reps = 200 if size <= 65536 else 20
        bench("create", lambda: create_archive(entries), reps)
        bench("verify/read", lambda: read_archive(archive), reps)


if __name__ == "__main__":
    main()
