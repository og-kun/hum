"""Capability flow: authority that only ever narrows (v1.4).

Run from the repository root:  python3 examples/capability_flow.py

The story, in order:
  1. A root issuer grants alice a read capability for sensors.* on
     one named audience machine, expiring at logical tick 100, with
     a limit argument capped at 10 and two delegations allowed.
  2. Alice delegates a narrower slice to bob: one tool, limit <= 5,
     earlier expiry. Trying to delegate wider is refused outright.
  3. Bob's call runs through the harness gate (capability first,
     owner approval still required for writes -- a capability never
     replaces it). Replay of the same proof is denied.
  4. A write capability still cannot write without the approver.

Identities here are HMAC with example secrets so the file runs
anywhere; production machines use Ed25519 identities where OpenSSL
provides them (see docs/SECURITY-IDENTITY.md). Logical ticks are
supplied by the owner -- capability expiry never reads wall time.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import hum_capability as cap
from hum import ApprovalRequired, CapabilityDenied, Hum
from hum_identity import MachineIdentity

SECRETS = {name: (f"example-{name}-secret".encode() * 2)[:32]
           for name in ("root", "alice", "bob", "aud")}


def ident(name):
    return MachineIdentity.from_secret(name, SECRETS[name])


def main():
    root, alice, bob, aud = (ident(n) for n in
                             ("root", "alice", "bob", "aud"))
    pdp = cap.PolicyDecisionPoint([root], peer_secrets=SECRETS)

    token = cap.issue(
        root, alice, aud, scope=["sensors.*"], effects=["read"],
        expires_logical=100, max_depth=2, max_uses=10,
        caveats=[{"kind": "arg_max", "arg": "limit", "value": 10}])
    print("root issued: sensors.* read, limit<=10, until tick 100")

    child = cap.delegate(
        token, alice, bob, scope=["sensors.temperature"],
        expires_logical=80,
        caveats=[{"kind": "arg_max", "arg": "limit", "value": 5}])
    print("alice delegated to bob: sensors.temperature, limit<=5, "
          "until tick 80")

    try:
        cap.delegate(token, alice, bob, scope=["admin.*"])
    except cap.CapabilityError as e:
        print(f"widening delegation refused: {e.code}")

    harness = Hum(capability_gate=pdp.gate(
        [token, child], aud, subject_identity=bob, logical_now=50))

    def read_temperature(limit: int = 1):
        """Read the temperature sensor."""
        return {"celsius": 21.5, "limit": limit}

    # Tool name must match the capability scope exactly.
    read_temperature.__name__ = "sensors.temperature"
    harness.register(read_temperature)
    print("bob calls within capability:",
          harness.call("sensors.temperature", {"limit": 3}))
    try:
        harness.call("sensors.temperature", {"limit": 9})
    except CapabilityDenied as e:
        print(f"bob exceeds caveat, denied before tool ran: {e.code}")

    # A capability for a write is not owner approval.
    write_token = cap.issue(
        root, alice, aud, scope=["send_relay"], effects=["write"],
        registers=[".san"], expires_logical=100)
    writer = Hum(capability_gate=pdp.gate(
        [write_token], aud, subject_identity=alice, logical_now=50))

    def send_relay(message: str):
        """Send a relay message."""
        return {"sent": message}

    writer.register(send_relay)
    try:
        writer.call("send_relay", {"message": "hello"})
    except ApprovalRequired:
        print("write capability without owner approver: "
              "approval_required (capability never overrides it)")


if __name__ == "__main__":
    main()
