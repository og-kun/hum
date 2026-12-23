"""Tests for attenuable capability tokens + policy decision point
(v1.4, hum_capability.py) and the additive Hum capability gate.

Positive paths first, then the negative battery: widening in every
dimension (at delegation time and forged past it), forged signatures
and parent hashes, chain reordering/truncation, expiry/exhaustion/
revocation, audience confusion, replay, unknown caveats, malformed
fuzz inputs (never crash, always deny), depth exhaustion, and
argument-constraint bypass attempts (bool vs int, NaN/inf, Unicode
scope lookalikes). Deterministic: HMAC identities from fixed test
secrets, logical ticks only, no network, no wall clock decisions.
"""
import asyncio
import copy
import math
import random
import unittest

import hum
import hum_capability as cap
from hum import ApprovalRequired, CapabilityDenied, Hum
from hum_capability import CapabilityError
from hum_identity import (MachineIdentity, TrustRegistry,
                          ed25519_available, make_revocation)

SECRETS = {name: (name.encode() * 8)[:32] for name in
           ("root", "alice", "bob", "carol", "aud", "mallory")}


def ident(name):
    return MachineIdentity.from_secret(name, SECRETS[name])


class CapabilityBase(unittest.TestCase):
    def setUp(self):
        self.root, self.alice, self.bob, self.carol = (
            ident("root"), ident("alice"), ident("bob"), ident("carol"))
        self.aud, self.mallory = ident("aud"), ident("mallory")
        self.pdp = cap.PolicyDecisionPoint(
            [self.root], peer_secrets=dict(SECRETS))

    def root_token(self, **over):
        kw = dict(scope=["sensors.*", "fetch_signal"],
                  effects=["read"], expires_logical=100,
                  max_depth=3, max_uses=10,
                  caveats=[{"kind": "arg_max", "arg": "limit",
                            "value": 10}])
        kw.update(over)
        return cap.issue(self.root, self.alice, self.aud, **kw)

    def request(self, chain, subject, now=50, **over):
        req = {"tool": "sensors.temperature", "effect": "read",
               "register": ".kun", "args": {"limit": 3},
               "audience": {"name": "aud",
                            "fingerprint": self.aud.fingerprint},
               "presenter": {"name": subject.name,
                             "fingerprint": subject.fingerprint}}
        req.update(over)
        if "proof" not in over:
            req["proof"] = cap.make_proof(subject, chain, req, now)
        return req

    def allow(self, chain, subject, now=50, pdp=None, **over):
        decision = (pdp or self.pdp).authorize(
            chain, self.request(chain, subject, now, **over), now)
        self.assertTrue(decision.allow, decision)
        self.assertEqual(decision.code, "allowed")
        return decision

    def deny(self, chain, subject, code, now=50, pdp=None, **over):
        decision = (pdp or self.pdp).authorize(
            chain, self.request(chain, subject, now, **over), now)
        self.assertFalse(decision.allow, decision)
        self.assertEqual(decision.code, code, decision)
        return decision


class TestPositivePaths(CapabilityBase):
    def test_root_issue_and_authorize_allow_with_audit(self):
        token = self.root_token()
        decision = self.allow([token], self.alice)
        audit = decision.audit
        self.assertEqual(audit["kind"], "capability_decision")
        self.assertEqual(audit["name"], "sensors.temperature")
        detail = audit["detail"]
        self.assertEqual(detail["decision"], "allow")
        self.assertEqual(detail["leaf_token_id"], token["token_id"])
        self.assertEqual(detail["chain_token_ids"], [token["token_id"]])
        self.assertEqual(detail["logical_now"], 50)
        self.assertTrue(detail["consumed"])
        self.assertNotIn("args", detail)   # hash only, never raw args
        self.assertEqual(len(detail["request_hash"]), 64)

    def test_multi_hop_attenuation(self):
        root = self.root_token()
        child = cap.delegate(
            root, self.alice, self.bob, scope=["sensors.temperature"],
            expires_logical=80, max_uses=4,
            caveats=[{"kind": "arg_max", "arg": "limit", "value": 5}])
        grandchild = cap.delegate(child, self.bob, self.carol,
                                  expires_logical=60, max_uses=2)
        self.assertEqual(
            cap._singleton(grandchild, "max_depth"), 1)
        self.allow([root, child, grandchild], self.carol)
        # Parent budget was spent by the grandchild's use too.
        self.assertEqual(self.pdp.tracker.uses(root["token_id"]), 1)
        self.assertEqual(self.pdp.tracker.uses(child["token_id"]), 1)

    def test_expiry_boundary_is_inclusive_deadline(self):
        token = self.root_token()
        self.allow([token], self.alice, now=100)
        self.deny([token], self.alice, "expired", now=101)

    def test_not_before_window(self):
        token = self.root_token(not_before_logical=40)
        self.deny([token], self.alice, "not_yet_valid", now=39)
        self.allow([token], self.alice, now=40)

    def test_wall_hint_is_never_authoritative(self):
        # A wall hint far in the past does not expire a token whose
        # logical deadline has not passed, and vice versa.
        token = self.root_token(wall_hint=1)
        self.allow([token], self.alice, now=50)
        token2 = self.root_token(wall_hint=9999999999)
        self.deny([token2], self.alice, "expired", now=101)

    def test_scope_pattern_semantics(self):
        self.assertTrue(cap.scope_matches("*", "anything.deep"))
        self.assertTrue(cap.scope_matches("sensors.*",
                                          "sensors.temperature"))
        self.assertTrue(cap.scope_matches("sensors.*",
                                          "sensors.a.b"))
        self.assertFalse(cap.scope_matches("sensors.*", "sensors"))
        self.assertFalse(cap.scope_matches("sensors.*", "sensorsx.y"))
        self.assertFalse(cap.scope_matches("fetch_*", "fetch_signal"))
        self.assertTrue(cap.pattern_covers("sensors.*",
                                           "sensors.temp.*"))
        self.assertFalse(cap.pattern_covers("sensors.temp.*",
                                            "sensors.*"))
        self.assertTrue(cap.pattern_covers("*", "sensors.*"))
        self.assertFalse(cap.pattern_covers("sensors.*", "*"))

    def test_request_hash_caveat_binds_exact_request(self):
        probe = {"tool": "fetch_signal", "effect": "read",
                 "register": ".kun", "args": {"limit": 1},
                 "audience": {"name": "aud",
                              "fingerprint": self.aud.fingerprint}}
        token = self.root_token(
            caveats=[{"kind": "arg_max", "arg": "limit", "value": 10},
                     {"kind": "request_hash",
                      "value": cap.request_hash(probe)}])
        self.allow([token], self.alice, tool="fetch_signal",
                   args={"limit": 1})
        self.deny([token], self.alice, "caveat_violation",
                  tool="fetch_signal", args={"limit": 2})

    def test_arg_caveat_vocabulary(self):
        token = cap.issue(
            self.root, self.alice, self.aud, scope=["relay"],
            effects=["write"], registers=[".san"],
            expires_logical=100,
            caveats=[
                {"kind": "arg_prefix", "arg": "to", "value": "ops/"},
                {"kind": "arg_enum", "arg": "mode",
                 "value": ["fast", "slow"]},
                {"kind": "arg_max_len", "arg": "message", "value": 5},
                {"kind": "arg_min", "arg": "count", "value": 2},
            ])
        ok = dict(tool="relay", effect="write", register=".san",
                  args={"to": "ops/team", "mode": "fast",
                        "message": "hello", "count": 2})
        self.allow([token], self.alice, **ok)
        for bad_args in (
                {"to": "opsx/team", "mode": "fast",
                 "message": "hi", "count": 2},
                {"to": "ops/team", "mode": "medium",
                 "message": "hi", "count": 2},
                {"to": "ops/team", "mode": "fast",
                 "message": "hello!", "count": 2},
                {"to": "ops/team", "mode": "fast",
                 "message": "hi", "count": 1},
                {"mode": "fast", "message": "hi", "count": 2}):
            self.deny([token], self.alice, "caveat_violation",
                      **{**ok, "args": bad_args})

    def test_dry_run_consumes_nothing(self):
        token = self.root_token(max_uses=1)
        req = self.request([token], self.alice)
        dry = self.pdp.authorize([token], req, 50, consume=False)
        self.assertTrue(dry.allow)
        self.assertFalse(dry.consumed)
        real = self.pdp.authorize([token], req, 50)
        self.assertTrue(real.allow)
        again = self.pdp.authorize(
            [token], self.request([token], self.alice), 50)
        self.assertEqual(again.code, "uses_exhausted")

    def test_tracker_persistence_round_trip(self):
        token = self.root_token(max_uses=1)
        self.allow([token], self.alice)
        restored = cap.UseTracker.from_dict(
            self.pdp.tracker.to_dict())
        pdp2 = cap.PolicyDecisionPoint(
            [self.root], peer_secrets=dict(SECRETS), tracker=restored)
        self.deny([token], self.alice, "uses_exhausted", pdp=pdp2)

    @unittest.skipUnless(ed25519_available(), "openssl Ed25519 absent")
    def test_ed25519_chain_verifies_without_peer_secrets(self):
        root = MachineIdentity.generate("eroot", "ed25519-openssl")
        alice = MachineIdentity.generate("ealice", "ed25519-openssl")
        bob = MachineIdentity.generate("ebob", "ed25519-openssl")
        token = cap.issue(root, alice, self.aud,
                          scope=["fetch_signal"], effects=["read"],
                          expires_logical=100, max_depth=1)
        child = cap.delegate(token, alice, bob)
        pdp = cap.PolicyDecisionPoint([root])   # no secrets at all
        req = {"tool": "fetch_signal", "effect": "read",
               "register": ".kun", "args": {},
               "audience": {"name": "aud",
                            "fingerprint": self.aud.fingerprint},
               "presenter": {"name": "ebob",
                             "fingerprint": bob.fingerprint}}
        req["proof"] = cap.make_proof(bob, [token, child], req, 50)
        self.assertTrue(pdp.authorize([token, child], req, 50).allow)


class TestWideningRefusedAtDelegation(CapabilityBase):
    def assert_widening(self, code, **delegate_kw):
        root = self.root_token()
        with self.assertRaises(CapabilityError) as ctx:
            cap.delegate(root, self.alice, self.bob, **delegate_kw)
        self.assertEqual(ctx.exception.code, code)

    def test_widen_scope(self):
        self.assert_widening("widening_scope", scope=["admin.*"])
        self.assert_widening("widening_scope", scope=["*"])
        self.assert_widening("widening_scope",
                             scope=["sensors.*", "other_tool"])

    def test_widen_effect_and_register(self):
        self.assert_widening("widening_effect",
                             effects=["read", "write"])
        root = self.root_token(registers=[".kun"])
        with self.assertRaises(CapabilityError) as ctx:
            cap.delegate(root, self.alice, self.bob,
                         registers=[".kun", ".san"])
        self.assertEqual(ctx.exception.code, "widening_register")

    def test_widen_expiry_not_before_depth_uses(self):
        self.assert_widening("widening_expiry", expires_logical=101)
        root = self.root_token(not_before_logical=40)
        with self.assertRaises(CapabilityError) as ctx:
            cap.delegate(root, self.alice, self.bob,
                         not_before_logical=39)
        self.assertEqual(ctx.exception.code, "widening_not_before")
        self.assert_widening("widening_depth", max_depth=3)
        self.assert_widening("widening_uses", max_uses=11)

    def test_drop_or_loosen_arg_caveat(self):
        self.assert_widening("widening_caveat", caveats=[])
        self.assert_widening(
            "widening_caveat",
            caveats=[{"kind": "arg_max", "arg": "limit",
                      "value": 11}])
        # Cross-kind substitution does not count as retaining it.
        self.assert_widening(
            "widening_caveat",
            caveats=[{"kind": "arg_enum", "arg": "limit",
                      "value": [1, 2, 3]}])

    def test_drop_request_hash_caveat(self):
        root = self.root_token(caveats=[
            {"kind": "arg_max", "arg": "limit", "value": 10},
            {"kind": "request_hash", "value": "0" * 64}])
        with self.assertRaises(CapabilityError) as ctx:
            cap.delegate(root, self.alice, self.bob, caveats=[
                {"kind": "arg_max", "arg": "limit", "value": 5}])
        self.assertEqual(ctx.exception.code, "widening_caveat")

    def test_depth_exhaustion(self):
        token = self.root_token(max_depth=0)
        with self.assertRaises(CapabilityError) as ctx:
            cap.delegate(token, self.alice, self.bob)
        self.assertEqual(ctx.exception.code, "depth_exhausted")

    def test_only_subject_may_delegate(self):
        root = self.root_token()
        with self.assertRaises(CapabilityError) as ctx:
            cap.delegate(root, self.mallory, self.bob)
        self.assertEqual(ctx.exception.code, "subject_mismatch")

    def test_audience_cannot_be_retargeted_by_api(self):
        # delegate() has no audience parameter at all; the child
        # inherits the parent audience by construction.
        root = self.root_token()
        child = cap.delegate(root, self.alice, self.bob)
        self.assertEqual(child["audience"], root["audience"])


class TestForgedChainsDenied(CapabilityBase):
    """A rogue delegator signs widened children with their real key,
    bypassing delegate(); verification must still catch every
    dimension. Built by minting directly with cap._mint."""

    def rogue_child(self, root, **over):
        kw = dict(scope=root["scope"], effects=root["effects"],
                  registers=root["registers"],
                  caveats=copy.deepcopy(root["caveats"]))
        kw.update(over)
        caveats = kw.pop("caveats")
        # Step depth down unless the forgery is about depth itself.
        if not over.get("_keep_depth"):
            caveats = [c for c in caveats
                       if c["kind"] != "max_depth"] + [
                {"kind": "max_depth",
                 "value": cap._singleton(root, "max_depth") - 1}]
        return cap._mint(
            self.alice, self.bob, over.pop("audience", self.aud),
            kw["scope"], kw["effects"], kw["registers"],
            cap._normalise_caveats(caveats),
            {"token_id": root["token_id"],
             "hash": cap.token_hash(root)}, None, None)

    def test_forged_widening_each_dimension(self):
        root = self.root_token()
        cases = [
            ("widening_scope", dict(scope=["admin.*"])),
            ("widening_effect", dict(effects=["read", "write"])),
            ("audience_changed",
             dict(audience={"name": "mallory",
                            "fingerprint": self.mallory.fingerprint})),
        ]
        for code, over in cases:
            child = self.rogue_child(root, **over)
            self.deny([root, child], self.bob, code)
        # Caveat-dimension forgeries.
        def with_caveat(kind, value):
            caveats = [c for c in copy.deepcopy(root["caveats"])
                       if c["kind"] != kind]
            if value is not None:
                caveats.append({"kind": kind, "value": value})
            return caveats
        for code, caveats in [
                ("widening_expiry", with_caveat("expires_logical", 101)),
                ("widening_uses", with_caveat("max_uses", 11)),
                ("widening_uses", with_caveat("max_uses", None)),
                ("widening_caveat", [c for c in
                                     copy.deepcopy(root["caveats"])
                                     if c["kind"] != "arg_max"])]:
            child = self.rogue_child(root, caveats=caveats)
            self.deny([root, child], self.bob, code)
        child = self.rogue_child(root, _keep_depth=True)
        self.deny([root, child], self.bob, "widening_depth")

    def test_forged_signature(self):
        token = self.root_token()
        tampered = copy.deepcopy(token)
        tampered["wall_hint"] = 12345     # narrowing-neutral edit
        self.deny([tampered], self.alice, "bad_signature")
        tampered2 = copy.deepcopy(token)
        tampered2["sig"] = "0" * 64
        self.deny([tampered2], self.alice, "bad_signature")

    def test_forged_parent_hash_and_reordering_and_truncation(self):
        root = self.root_token()
        child = cap.delegate(root, self.alice, self.bob)
        grandchild = cap.delegate(child, self.bob, self.carol)
        forged = copy.deepcopy(child)
        forged["parent"] = {"token_id": root["token_id"],
                            "hash": "0" * 64}
        # Re-sign so only the linkage is wrong.
        forged["sig"] = self.alice.sign(cap._signing_payload(forged))
        self.deny([root, forged], self.bob, "broken_chain")
        self.deny([child, root], self.alice, "broken_chain")
        self.deny([root, grandchild], self.carol, "broken_chain")
        self.deny([grandchild], self.carol, "broken_chain")
        self.deny([root, child, child], self.bob, "duplicate_token")
        self.deny([], self.alice, "malformed_chain", proof=None)

    def test_untrusted_root_and_wrong_root_name(self):
        mallory_token = cap.issue(
            self.mallory, self.alice, self.aud, scope=["sensors.*"],
            effects=["read"], expires_logical=100)
        self.deny([mallory_token], self.alice, "untrusted_root")
        pdp = cap.PolicyDecisionPoint(
            [{"name": "not-root",
              "fingerprint": self.root.fingerprint}],
            peer_secrets=dict(SECRETS))
        self.deny([self.root_token()], self.alice, "untrusted_root",
                  pdp=pdp)
        pdp_none = cap.PolicyDecisionPoint(
            [], peer_secrets=dict(SECRETS))
        self.deny([self.root_token()], self.alice, "untrusted_root",
                  pdp=pdp_none)

    def test_hmac_without_peer_secret_denies_not_pretends(self):
        pdp = cap.PolicyDecisionPoint([self.root])   # no secrets
        self.deny([self.root_token()], self.alice, "bad_signature",
                  pdp=pdp)


class TestAuthorizeDenials(CapabilityBase):
    def test_audience_confusion(self):
        token = self.root_token()
        self.deny([token], self.alice, "audience_mismatch",
                  audience={"name": "aud",
                            "fingerprint": self.mallory.fingerprint})
        self.deny([token], self.alice, "audience_mismatch",
                  audience={"name": "other",
                            "fingerprint": self.aud.fingerprint})

    def test_scope_effect_register_denied(self):
        token = self.root_token(registers=[".kun"])
        self.deny([token], self.alice, "scope_denied",
                  tool="admin.delete")
        self.deny([token], self.alice, "effect_denied",
                  effect="write")
        self.deny([token], self.alice, "register_denied",
                  register=".san")

    def test_presenter_and_proof(self):
        token = self.root_token()
        req = self.request([token], self.alice)
        req["presenter"] = {"name": "mallory",
                            "fingerprint": self.mallory.fingerprint}
        decision = self.pdp.authorize([token], req, 50)
        self.assertEqual(decision.code, "subject_mismatch")
        req2 = self.request([token], self.alice, proof=None)
        self.assertEqual(
            self.pdp.authorize([token], req2, 50).code,
            "proof_required")
        # Proof signed by the wrong key (stolen token, no subject key).
        req3 = self.request([token], self.alice)
        req3["proof"] = {"nonce": "n" * 32,
                         "signature": self.mallory.sign(b"whatever")}
        self.assertEqual(
            self.pdp.authorize([token], req3, 50).code,
            "proof_invalid")
        # Proof for one request cannot be re-targeted to another.
        req4 = self.request([token], self.alice)
        req4["args"] = {"limit": 9}
        self.assertEqual(
            self.pdp.authorize([token], req4, 50).code,
            "proof_invalid")

    def test_replay_of_proof_nonce(self):
        token = self.root_token()
        req = self.request([token], self.alice)
        self.assertTrue(self.pdp.authorize([token], req, 50).allow)
        self.assertEqual(
            self.pdp.authorize([token], req, 50).code,
            "replay_detected")

    def test_uses_exhausted_and_parent_budget_bounds_children(self):
        root = self.root_token(max_uses=2)
        child_a = cap.delegate(root, self.alice, self.bob,
                               max_uses=2)
        child_b = cap.delegate(root, self.alice, self.carol,
                               max_uses=2)
        self.allow([root, child_a], self.bob)
        self.allow([root, child_b], self.carol)
        # Each child still has budget; the parent's total is spent.
        self.deny([root, child_a], self.bob, "uses_exhausted")

    def test_revoked_token_and_identity(self):
        token = self.root_token()
        revocations = cap.CapabilityRevocations()
        revocations.revoke_token_id(token["token_id"])
        pdp = cap.PolicyDecisionPoint(
            [self.root], peer_secrets=dict(SECRETS),
            revocations=revocations)
        self.deny([token], self.alice, "revoked", pdp=pdp)

        token2 = self.root_token()
        revocations2 = cap.CapabilityRevocations()
        record = cap.make_token_revocation(self.root,
                                           token2["token_id"],
                                           "compromised")
        self.assertTrue(revocations2.add_signed(
            record, peer_secrets=dict(SECRETS)))
        pdp2 = cap.PolicyDecisionPoint(
            [self.root], peer_secrets=dict(SECRETS),
            revocations=revocations2)
        self.deny([token2], self.alice, "revoked", pdp=pdp2)

        # A bystander's signed revocation has no effect.
        token3 = self.root_token()
        revocations3 = cap.CapabilityRevocations()
        self.assertTrue(revocations3.add_signed(
            cap.make_token_revocation(self.mallory,
                                      token3["token_id"]),
            peer_secrets=dict(SECRETS)))
        pdp3 = cap.PolicyDecisionPoint(
            [self.root], peer_secrets=dict(SECRETS),
            revocations=revocations3)
        self.allow([token3], self.alice, pdp=pdp3)

        # Existing identity revocation records compose.
        registry = TrustRegistry(peer_secrets=dict(SECRETS))
        registry.pin(self.alice.public_record())
        self.assertTrue(registry.add_revocation(
            make_revocation(self.alice, "lost")))
        pdp4 = cap.PolicyDecisionPoint(
            [self.root], peer_secrets=dict(SECRETS),
            trust_registry=registry)
        self.deny([self.root_token()], self.alice,
                  "identity_revoked", pdp=pdp4)

    def test_tracker_required_and_full(self):
        token = self.root_token()
        req = self.request([token], self.alice)
        decision = cap.authorize([token], req, {
            "logical_now": 50, "trusted_roots": [self.root],
            "peer_secrets": dict(SECRETS)})
        self.assertEqual(decision.code, "tracker_required")
        pdp = cap.PolicyDecisionPoint(
            [self.root], peer_secrets=dict(SECRETS),
            tracker=cap.UseTracker(max_entries=2))
        self.allow([token], self.alice, pdp=pdp)
        self.deny([token], self.alice, "tracker_full", pdp=pdp)

    def test_missing_logical_clock_denies(self):
        token = self.root_token()
        req = self.request([token], self.alice)
        for context in ({}, {"logical_now": "50"},
                        {"logical_now": True},
                        {"logical_now": 50.0}):
            context.update(trusted_roots=[self.root],
                           peer_secrets=dict(SECRETS),
                           tracker=cap.UseTracker())
            decision = cap.authorize([token], req, context)
            self.assertEqual(decision.code, "missing_logical_clock")

    def test_unknown_caveat_and_version_and_fields(self):
        token = self.root_token()
        for mutate, code in [
                (lambda t: t["caveats"].append(
                    {"kind": "teleport", "value": 1}),
                 "unknown_caveat"),
                (lambda t: t.update(hum_capability="2"),
                 "bad_token_version"),
                (lambda t: t.update(extra_field=1),
                 "malformed_token"),
                (lambda t: t.pop("scope"), "malformed_token")]:
            forged = copy.deepcopy(token)
            mutate(forged)
            forged["sig"] = self.root.sign(
                cap._signing_payload(forged))
            req = self.request([token], self.alice)
            decision = self.pdp.authorize([forged], req, 50)
            self.assertFalse(decision.allow)
            self.assertEqual(decision.code, code, decision)


class TestTypeConfusionAndUnicode(CapabilityBase):
    def test_bool_is_not_a_number(self):
        token = self.root_token()
        self.deny([token], self.alice, "caveat_violation",
                  args={"limit": True})
        enum_token = cap.issue(
            self.root, self.alice, self.aud, scope=["fetch_signal"],
            effects=["read"], expires_logical=100,
            caveats=[{"kind": "arg_enum", "arg": "limit",
                      "value": [1]}])
        self.deny([enum_token], self.alice, "caveat_violation",
                  tool="fetch_signal", args={"limit": True})
        self.deny([enum_token], self.alice, "caveat_violation",
                  tool="fetch_signal", args={"limit": "1"})
        self.allow([enum_token], self.alice, tool="fetch_signal",
                   args={"limit": 1.0})   # JSON numbers compare by value

    def test_nan_and_inf_args_deny(self):
        token = self.root_token()
        for value in (math.nan, math.inf, -math.inf):
            req = self.request([token], self.alice, proof=None)
            req["args"] = {"limit": value}
            decision = self.pdp.authorize([token], req, 50)
            self.assertFalse(decision.allow)
            self.assertEqual(decision.code, "bad_request")

    def test_nan_caveat_value_is_malformed(self):
        with self.assertRaises(CapabilityError):
            self.root_token(caveats=[
                {"kind": "arg_max", "arg": "limit",
                 "value": math.nan}])

    def test_unicode_scope_lookalikes_never_match(self):
        token = self.root_token()
        for tool in ("sensors．temperature",      # fullwidth dot
                     "sensors.temperaturе",       # Cyrillic e
                     "sensors.temperature​",  # zero-width space
                     "SENSORS.temperature",
                     "sensors..temperature",
                     "sensors.temperature "):
            req = self.request([token], self.alice, proof=None)
            req["tool"] = tool
            decision = self.pdp.authorize([token], req, 50)
            self.assertFalse(decision.allow, tool)
        with self.assertRaises(CapabilityError):
            cap.issue(self.root, self.alice, self.aud,
                      scope=["sensors．*"], effects=["read"],
                      expires_logical=100)

    def test_prefix_caveat_is_codepoint_exact(self):
        token = cap.issue(
            self.root, self.alice, self.aud, scope=["relay"],
            effects=["read"], expires_logical=100,
            caveats=[{"kind": "arg_prefix", "arg": "to",
                      "value": "café/"}])   # e + combining acute
        self.allow([token], self.alice, tool="relay",
                   args={"to": "café/team"})
        self.deny([token], self.alice, "caveat_violation",
                  tool="relay", args={"to": "café/team"})


class TestMalformedFuzz(CapabilityBase):
    def test_garbage_inputs_always_deny_never_crash(self):
        token = self.root_token()
        req = self.request([token], self.alice)
        garbage_chains = [None, 42, "token", {}, [None], [42],
                          ["x"], [[]], [{}], [[token]],
                          [token] * 30]
        for chain in garbage_chains:
            decision = self.pdp.authorize(chain, req, 50)
            self.assertFalse(decision.allow, chain)
        garbage_requests = [None, 42, "req", [], {},
                            {"tool": 1}, {"tool": "x" * 5000},
                            {"tool": "fetch_signal",
                             "effect": "read", "register": ".kun",
                             "args": {"a": {"b": {"c": [1] * 5000}}},
                             "audience": None}]
        for request in garbage_requests:
            decision = self.pdp.authorize([token], request, 50)
            self.assertFalse(decision.allow, request)
        # Non-object args never silently become empty args, and
        # oversized args deny before caveat comparison.
        for bad_args in ([], None, 0, "x",
                         {"limit": 1, "blob": "y" * 70_000}):
            req = self.request([token], self.alice, proof=None)
            req["args"] = bad_args
            decision = self.pdp.authorize([token], req, 50)
            self.assertFalse(decision.allow, type(bad_args))
            self.assertEqual(decision.code, "bad_request")

    def test_seeded_mutations_always_deny(self):
        token = self.root_token()
        req = self.request([token], self.alice)
        rng = random.Random(1400)
        mutations = 0
        for _ in range(300):
            forged = copy.deepcopy(token)
            field_name = rng.choice(list(forged))
            action = rng.choice(["delete", "null", "number",
                                 "string", "list", "bool"])
            if action == "delete":
                forged.pop(field_name, None)
            elif action == "null":
                forged[field_name] = None
            elif action == "number":
                forged[field_name] = rng.randint(-10, 10 ** 6)
            elif action == "string":
                forged[field_name] = rng.choice(
                    ["", "x", "*", "read", "0" * 64])
            elif action == "list":
                forged[field_name] = [rng.choice([1, "x", None])]
            else:
                forged[field_name] = rng.choice([True, False])
            if forged == token:
                continue
            mutations += 1
            decision = self.pdp.authorize([forged], req, 50)
            self.assertFalse(
                decision.allow,
                f"mutation {field_name}={action} allowed")
        self.assertGreater(mutations, 250)

    def test_deeply_nested_args_deny_without_recursion_crash(self):
        token = self.root_token()
        args, cursor = {}, None
        cursor = args
        for _ in range(500):
            cursor["limit"] = {}
            cursor = cursor["limit"]
        req = self.request([token], self.alice, proof=None)
        req["args"] = args
        decision = self.pdp.authorize([token], req, 50)
        self.assertFalse(decision.allow)


class TestHumGateIntegration(CapabilityBase):
    def make_hum(self, gate, approver=None):
        harness = Hum(approver=approver, capability_gate=gate)
        calls = []

        def fetch_signal(limit: int = 1):
            """Fetch a signal."""
            calls.append(("fetch", limit))
            return {"limit": limit}

        def send_relay(message: str):
            """Send a relay."""
            calls.append(("send", message))
            return {"sent": message}

        harness.register(fetch_signal)
        harness.register(send_relay)
        return harness, calls

    def gate_for(self, token, subject):
        return self.pdp.gate([token], self.aud,
                             subject_identity=subject,
                             logical_now=50)

    def test_gate_allows_read_and_records_audit(self):
        token = cap.issue(self.root, self.alice, self.aud,
                          scope=["fetch_signal"], effects=["read"],
                          registers=[".kun"], expires_logical=100)
        harness, calls = self.make_hum(self.gate_for(token,
                                                     self.alice))
        self.assertEqual(harness.call("fetch_signal", {"limit": 2}),
                         {"limit": 2})
        self.assertEqual(calls, [("fetch", 2)])
        kinds = [e["kind"] for e in harness.history]
        self.assertIn("capability_decision", kinds)

    def test_gate_denies_before_tool_runs(self):
        token = cap.issue(self.root, self.alice, self.aud,
                          scope=["other_tool"], effects=["read"],
                          expires_logical=100)
        harness, calls = self.make_hum(self.gate_for(token,
                                                     self.alice))
        with self.assertRaises(CapabilityDenied) as ctx:
            harness.call("fetch_signal", {"limit": 2})
        self.assertEqual(ctx.exception.code, "scope_denied")
        self.assertEqual(calls, [])
        self.assertEqual(harness.metrics()["capability_denied"], 1)

    def test_capability_never_overrides_owner_approval(self):
        token = cap.issue(self.root, self.alice, self.aud,
                          scope=["send_relay"], effects=["write"],
                          registers=[".san"], expires_logical=100,
                          max_uses=1)
        # Capability allows, no approver: write still refused.
        harness, calls = self.make_hum(self.gate_for(token,
                                                     self.alice))
        with self.assertRaises(ApprovalRequired):
            harness.call("send_relay", {"message": "hi"})
        self.assertEqual(calls, [])
        # The denied-by-owner call spent the single use (documented
        # fail-closed ordering), so even with approval it now denies.
        harness2, calls2 = self.make_hum(
            self.gate_for(token, self.alice),
            approver=lambda tool, args: True)
        with self.assertRaises(CapabilityDenied) as ctx:
            harness2.call("send_relay", {"message": "hi"})
        self.assertEqual(ctx.exception.code, "uses_exhausted")
        self.assertEqual(calls2, [])

    def test_both_gates_allow_write_runs(self):
        token = cap.issue(self.root, self.alice, self.aud,
                          scope=["send_relay"], effects=["write"],
                          registers=[".san"], expires_logical=100)
        harness, calls = self.make_hum(
            self.gate_for(token, self.alice),
            approver=lambda tool, args: True)
        self.assertEqual(
            harness.call("send_relay", {"message": "hi"}),
            {"sent": "hi"})
        self.assertEqual(calls, [("send", "hi")])

    def test_no_gate_preserves_existing_behaviour(self):
        harness, calls = self.make_hum(None)
        self.assertEqual(harness.call("fetch_signal", {"limit": 1}),
                         {"limit": 1})
        with self.assertRaises(ApprovalRequired):
            harness.call("send_relay", {"message": "hi"})

    def test_raising_gate_fails_closed(self):
        def broken_gate(tool, bound):
            raise RuntimeError("boom")
        harness, calls = self.make_hum(broken_gate)
        with self.assertRaises(CapabilityDenied) as ctx:
            harness.call("fetch_signal", {"limit": 1})
        self.assertEqual(ctx.exception.code, "capability_gate_error")
        self.assertEqual(calls, [])

    def test_gate_on_async_and_stream_paths(self):
        token = cap.issue(self.root, self.alice, self.aud,
                          scope=["fetch_signal", "watch_signal"],
                          effects=["read", "channel"],
                          expires_logical=100)
        harness = Hum(capability_gate=self.gate_for(token,
                                                    self.alice))

        async def fetch_signal(limit: int = 1):
            """Fetch a signal."""
            return {"limit": limit}

        async def watch_signal(limit: int = 1):
            """Watch a signal."""
            yield {"limit": limit}

        harness.register(fetch_signal)
        harness.register_channel(watch_signal)
        result = asyncio.run(harness.acall("fetch_signal",
                                           {"limit": 3}))
        self.assertEqual(result, {"limit": 3})

        async def collect():
            return [item async for item in
                    harness.astream("watch_signal", {"limit": 1})]
        self.assertEqual(asyncio.run(collect()), [{"limit": 1}])

        denied = Hum(capability_gate=self.pdp.gate(
            [cap.issue(self.root, self.alice, self.aud,
                       scope=["nope"], effects=["read", "channel"],
                       expires_logical=100)],
            self.aud, subject_identity=self.alice, logical_now=50))
        denied.register(fetch_signal)
        denied.register_channel(watch_signal)
        with self.assertRaises(CapabilityDenied):
            asyncio.run(denied.acall("fetch_signal", {"limit": 1}))

        async def collect_denied():
            return [item async for item in
                    denied.astream("watch_signal", {"limit": 1})]
        with self.assertRaises(CapabilityDenied):
            asyncio.run(collect_denied())


class TestMirrorAndVersion(unittest.TestCase):
    def test_vocabulary_mirrors_hum(self):
        self.assertEqual(cap.REGISTERS, hum.REGISTERS)
        self.assertEqual(set(cap.EFFECTS),
                         {"read", "write", "channel"})

    def test_version(self):
        self.assertEqual(hum.__version__, "3.7.0")


if __name__ == "__main__":
    unittest.main()
