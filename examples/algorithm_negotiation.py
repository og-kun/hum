"""Algorithm negotiation + hybrid PQ demo (v1.5).

Run: python3 examples/algorithm_negotiation.py

Two machines exchange offers, negotiate under a PQ policy floor,
confirm the transcript with their identities, and -- when a PQ
backend is present -- run a hybrid X25519+ML-KEM-768 exchange.
A stripped-offer downgrade attempt is shown being refused.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import hum_algorithms as alg
from hum_identity import MachineIdentity


def main():
    alice_id = MachineIdentity.generate("alice")
    bob_id = MachineIdentity.generate("bob")
    print("PQ backend:", alg.pq_status())

    alice_offer = alg.local_offer("alice")
    bob_offer = alg.local_offer("bob")
    policy = alg.PQ_POLICY if alg.pq_available() \
        else alg.DEFAULT_POLICY
    result = alg.negotiate(alice_offer, bob_offer, policy)
    print("negotiated:", result.selected)
    confirmation = alg.make_confirmation(result, bob_id)
    alg.verify_confirmation(confirmation, expected=result,
                            peer_record=bob_id.public_record())
    print("transcript confirmed:", result.transcript_hash[:16], "...")

    # A relay strips the hybrid options from Alice's offer; Bob
    # negotiates classical in good faith, but his transcript no
    # longer matches Alice's, and she refuses by name.
    stripped = copy.deepcopy(alice_offer)
    stripped["algorithms"] = {
        purpose: [i for i in ids
                      if not alg.REGISTRY[i].pq]
        for purpose, ids in stripped["algorithms"].items()}
    bob_view = alg.negotiate(stripped, bob_offer)
    try:
        alg.verify_confirmation(
            alg.make_confirmation(bob_view, bob_id),
            expected=result, peer_record=bob_id.public_record())
        print("ERROR: downgrade was not detected")
    except alg.AlgorithmError as exc:
        print("downgrade refused:", exc.code)

    if alg.pq_available():
        seed, ek = alg.mlkem_keygen("ml-kem-768")
        pq_secret, ct = alg.mlkem_encapsulate("ml-kem-768", ek)
        assert alg.mlkem_decapsulate("ml-kem-768", seed, ct) \
            == pq_secret
        print("ML-KEM-768 round trip ok "
              f"(ek {len(ek)} B, ct {len(ct)} B)")


if __name__ == "__main__":
    main()
