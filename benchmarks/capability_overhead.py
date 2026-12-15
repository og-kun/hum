"""Capability verify+authorize benchmark (v1.4): throughput vs
delegation chain length (1, 3, 5 tokens), for both identity
backends.

Run: python3 benchmarks/capability_overhead.py
Numbers are this-machine, this-run measurements -- record them with
the date and machine when quoting, per the honest-limits rule.

Method: one chain per length is built once; each iteration runs a
full policy decision (structure, linkage, every signature, root
trust, attenuation, revocation shape, audience/expiry/scope/caveats,
proof of possession) with consume=False, so the measurement is
verification cost, not tracker growth. Proof signing is done once,
outside the loop -- it is the holder's cost, not the decision
point's. HMAC verification is in-process; Ed25519 verification goes
through the OpenSSL CLI per signature (hum_identity's documented
path), so its per-hop cost is dominated by subprocess spawns.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import hum_capability as cap  # noqa: E402
from hum_identity import MachineIdentity, ed25519_available  # noqa: E402


def build_chain(identities, audience):
    root = cap.issue(
        identities[0], identities[1], audience,
        scope=["sensors.*"], effects=["read"], expires_logical=1000,
        max_depth=8, max_uses=10 ** 9,
        caveats=[{"kind": "arg_max", "arg": "limit", "value": 10}])
    chain = [root]
    for i in range(1, len(identities) - 1):
        chain.append(cap.delegate(chain[-1], identities[i],
                                  identities[i + 1]))
    return chain


def bench(label, pdp, chain, request, reps):
    start = time.perf_counter()
    for _ in range(reps):
        decision = pdp.authorize(chain, request, 50, consume=False)
        assert decision.allow, decision
    elapsed = time.perf_counter() - start
    print(f"  {label}: {reps} decisions in {elapsed:.3f}s "
          f"({reps / elapsed:,.0f} ops/s, "
          f"{elapsed / reps * 1000:.3f} ms/decision)")
    return elapsed


def run_backend(name, make_identity, peer_secrets, reps):
    print(f"{name}:")
    audience = make_identity("aud")
    for length in (1, 3, 5):
        identities = [make_identity(f"m{i}")
                      for i in range(length + 1)]
        chain = build_chain(identities, audience)
        leaf_subject = identities[-1]
        request = {"tool": "sensors.temperature", "effect": "read",
                   "register": ".kun", "args": {"limit": 3},
                   "audience": {"name": audience.name,
                                "fingerprint": audience.fingerprint},
                   "presenter": {
                       "name": leaf_subject.name,
                       "fingerprint": leaf_subject.fingerprint}}
        request["proof"] = cap.make_proof(leaf_subject, chain,
                                          request, 50)
        pdp = cap.PolicyDecisionPoint([identities[0]],
                                      peer_secrets=peer_secrets)
        bench(f"chain of {length} token(s)", pdp, chain, request,
              reps)


def main():
    secrets = {}
    def hmac_identity(name):
        secret = (name.encode() * 8)[:32].ljust(32, b".")
        secrets[name] = secret
        return MachineIdentity.from_secret(name, secret)
    run_backend("HMAC backend (pairwise secrets)", hmac_identity,
                secrets, reps=2000)
    if ed25519_available():
        run_backend(
            "Ed25519 backend (OpenSSL CLI per signature)",
            lambda name: MachineIdentity.generate(
                name, "ed25519-openssl"),
            None, reps=50)
    else:
        print("Ed25519 backend: openssl Ed25519 unavailable, skipped")


if __name__ == "__main__":
    main()
