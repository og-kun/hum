"""Measure identity/E2E crypto overhead (openssl subprocess path).

    python3 benchmarks/crypto_overhead.py

Reports median ms per operation. Sign/verify use the per-process
key-file cache; seal uses the ephemeral keypair pool (warmed first,
as in a long-lived machine). Cold first-call numbers are printed
separately so the pool/cache effect is honest.
"""
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from hum_crypto import EncryptionKeypair, open_payload, seal_payload
from hum_identity import MachineIdentity


def bench(name, fn, n=30):
    times = []
    for _ in range(n):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) * 1000)
    print(f"{name:28s} median {statistics.median(times):7.2f} ms"
          f"  min {min(times):7.2f} ms  (n={n})")
    return statistics.median(times)


def main():
    ident = MachineIdentity.generate("bench")
    dest = EncryptionKeypair.generate("bench-dest")
    data = b"x" * 256
    payload = json.dumps({"args": {"text": "x" * 256}}).encode()

    start = time.perf_counter()
    sig = ident.sign(data)
    print(f"cold sign (first call)       "
          f"{(time.perf_counter() - start) * 1000:7.2f} ms")
    sealed = seal_payload(dest.public_record(), payload, aad=b"aad")
    time.sleep(0.5)  # let the ephemeral pool refill

    bench("sign (Ed25519/openssl)",
          lambda: ident.sign(data))
    bench("verify (Ed25519/openssl)",
          lambda: MachineIdentity.verify(
              ident.public_record(), data, sig))
    bench("seal (X25519+AES-CTR+EtM)",
          lambda: seal_payload(dest.public_record(), payload,
                               aad=b"aad"))
    bench("open (X25519+AES-CTR+EtM)",
          lambda: open_payload(dest, sealed, aad=b"aad"))
    print("\nEach operation is 1-2 openssl subprocesses; a native "
          "crypto\nlibrary would be ~100x faster. Pooling/caching "
          "removes keygen\nand temp-file setup from the critical "
          "path, not the subprocess itself.")


if __name__ == "__main__":
    main()
