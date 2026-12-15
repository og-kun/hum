"""Algorithm negotiation + PQ backend benchmark (v1.5).

Run: python3 benchmarks/algorithms_overhead.py
Numbers are this-machine, this-run measurements -- record them with
the date and machine when quoting, per the honest-limits rule.

Method: negotiation is pure in-process validation + selection over
pre-built offers. PQ operations go through the compiled Go helper
subprocess per operation (the same shape as the OpenSSL CLI path),
so their numbers include process spawn + JSON + base64; the raw
primitive cost inside Go is far lower. That distinction is the
honest headline: PQ is available and correct here, and its current
cost is dominated by the subprocess boundary, not the math.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import hum_algorithms as alg  # noqa: E402


def bench(label, fn, reps):
    start = time.perf_counter()
    for _ in range(reps):
        fn()
    elapsed = time.perf_counter() - start
    print(f"  {label}: {reps} ops in {elapsed:.3f}s "
          f"({reps / elapsed:,.0f} ops/s, "
          f"{elapsed / reps * 1000:.3f} ms/op)")


def main():
    classical_a = alg.make_offer(
        "alice", {"signature": ["ed25519"], "kem": ["x25519"]})
    classical_b = alg.make_offer(
        "bob", {"signature": ["ed25519"], "kem": ["x25519"]})
    full_a = alg.local_offer("alice")
    full_b = alg.local_offer("bob")
    print("negotiation (in-process):")
    bench("classical offers, default policy",
          lambda: alg.negotiate(classical_a, classical_b), 2000)
    bench("full local offers, default policy",
          lambda: alg.negotiate(full_a, full_b), 2000)
    bench("validate full offer",
          lambda: alg.validate_offer(full_a), 2000)
    bench("hybrid combiner (HKDF)",
          lambda: alg.combine_hybrid_secrets(
              "x25519+ml-kem-768", bytes(range(1, 33)),
              bytes(range(101, 133)), transcript_hash="ab" * 32),
          2000)

    status = alg.pq_status()
    print(f"PQ backend: available={status['available']} "
          f"({status['detail']})")
    if not status["available"]:
        print("  PQ timings skipped: no backend on this machine.")
        return
    print("PQ operations (Go helper subprocess per op):")
    seed, ek = alg.mlkem_keygen("ml-kem-768")
    _, ct = alg.mlkem_encapsulate("ml-kem-768", ek)
    bench("ml-kem-768 keygen",
          lambda: alg.mlkem_keygen("ml-kem-768"), 50)
    bench("ml-kem-768 encapsulate",
          lambda: alg.mlkem_encapsulate("ml-kem-768", ek), 50)
    bench("ml-kem-768 decapsulate",
          lambda: alg.mlkem_decapsulate("ml-kem-768", seed, ct), 50)
    seed1024, ek1024 = alg.mlkem_keygen("ml-kem-1024")
    _, ct1024 = alg.mlkem_encapsulate("ml-kem-1024", ek1024)
    bench("ml-kem-1024 encapsulate",
          lambda: alg.mlkem_encapsulate("ml-kem-1024", ek1024), 50)
    bench("ml-kem-1024 decapsulate",
          lambda: alg.mlkem_decapsulate("ml-kem-1024", seed1024,
                                        ct1024), 50)
    mldsa_seed, mldsa_pk = alg.mldsa_keygen()
    sig = alg.mldsa_sign(mldsa_seed, b"benchmark message")
    bench("ml-dsa-65 keygen", lambda: alg.mldsa_keygen(), 50)
    bench("ml-dsa-65 sign",
          lambda: alg.mldsa_sign(mldsa_seed, b"benchmark message"),
          50)
    bench("ml-dsa-65 verify",
          lambda: alg.mldsa_verify(mldsa_pk, b"benchmark message",
                                   sig), 50)


if __name__ == "__main__":
    main()
