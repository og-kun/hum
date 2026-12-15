"""Canonical binary envelope demo (v1.6).

Run: python3 examples/binary_envelope.py

One envelope, two canonical forms: canonical JSON (existing
signatures/ids, unchanged) and canonical binary (compact, exact
floats/big ints/raw bytes, byte-identical in Python, Go,
TypeScript, and Rust). Signatures over the two forms live in
disjoint domains and cannot be transplanted.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import hum  # noqa: E402
import hum_binary as hb  # noqa: E402

SECRET = b"demo-only-secret"


def main():
    envelope = {
        "hum": "0.2", "from": "machine-a", "tool": "fetch_signal",
        "args": {"channel": "ante", "limit": 10},
        "register": ".kun", "base": 9, "cell": 40,
        "ts": 1765000123, "nonce": "0123456789abcdef",
    }
    canonical_json = hum._canonical(envelope)
    binary = hb.envelope_to_binary(envelope)
    framed = hb.envelope_to_binary(envelope, framed=True)
    print(f"canonical JSON: {len(canonical_json)} bytes")
    print(f"canonical binary: {len(binary)} bytes "
          f"({binary.hex()})")
    print(f"framed for a constrained link: {len(framed)} bytes")
    assert hb.binary_to_envelope(framed, framed=True) == envelope

    json_signed = hum.sign_envelope(envelope, SECRET)
    binary_signed = hb.sign_envelope_binary(envelope, SECRET)
    print("JSON sig verifies:", hum.verify_envelope(json_signed,
                                                    SECRET))
    print("binary sig_bin verifies:",
          hb.verify_envelope_binary(binary_signed, SECRET))
    crossed = dict(envelope, sig_bin=json_signed["sig"])
    print("JSON sig transplanted into sig_bin verifies:",
          hb.verify_envelope_binary(crossed, SECRET),
          "(domain separation: must be False)")

    # Values JSON cannot spell exactly ride losslessly.
    value = {"reading": 0.1, "counter": 2 ** 100,
             "blob": b"\x00\x01\x02"}
    back = hb.decode(hb.encode(value))
    assert back == value
    print("float/big-int/bytes round-trip:", back)


if __name__ == "__main__":
    main()
