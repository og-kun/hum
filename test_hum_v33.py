"""v3.3.0 recursive self-improvement tests.

The harness improving the harness inside the spine:
proposal/probe/approve/apply/rollback over manifest, policy,
prompt, and tool-registration components as data; sandbox probing
against a scored suite before approval is requested; atomic apply
with hash-chained history; byte-identical rollback; tamper
detection; capability-attenuated proposers with budget/expiry via
hum_harness delegation; self-description generated from the
registries and drift-tested; self-handshake enumeration.
Spec: SPEC-v3.3-evolve.md, guide: docs/EVOLVE.md.
"""
import copy
import glob
import json
import os
import unittest

import hum
import hum_capability
import hum_errors
import hum_evolve
import hum_rosetta
import hum_schema
from hum import Hum, Machine
from hum_evolve import (
    Evolver, EvolveError, hash_value, install_evolve_tools,
    make_probe_suite, score_components, self_description,
    self_handshake, self_manifest, state_bytes, validate_history,
    validate_proposal, verify_proposal_signature,
    verify_self_description)
from hum_harness import Harness, HarnessError
from hum_identity import MachineIdentity

ROOT = os.path.dirname(os.path.abspath(__file__))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def ident(name):
    return MachineIdentity.from_secret(
        name, ("secret-for-" + name).encode() * 4)


SECRETS = {n: ("secret-for-" + n).encode() * 4 for n in
           ("owner", "audience-machine", "proposer-a",
            "proposer-b", "agent-a")}

INITIAL = {
    "main-manifest": {
        "kind": "manifest",
        "content": ".kun fetch_signal(channel: string) -> array "
                   "{ fetch signal }\n"},
    "policy": {"kind": "policy",
               "content": '{"max_retries": 2, "approval": true}'},
    "prompt": {"kind": "prompt", "content": "be careful"},
}


class EvolveCase(unittest.TestCase):
    def setUp(self):
        self.owner = ident("owner")
        self.audience = ident("audience-machine")
        self.proposer = ident("proposer-a")
        self.approvals = []
        self.allow = True

        def approver(action, detail):
            self.approvals.append((action, detail))
            return self.allow

        self.approver = approver
        self.evolver = Evolver(
            copy.deepcopy(INITIAL), approver=approver,
            peer_secrets=SECRETS)

    def token(self, subject=None, **kw):
        args = dict(scope=["evolve.propose"], effects=["write"],
                    registers=[".san"], expires_logical=100,
                    max_depth=2, max_uses=20)
        args.update(kw)
        return hum_capability.issue(
            self.owner, subject or self.proposer, self.audience,
            **args)

    def propose_prompt(self, content="be careful and cite sources",
                       **kw):
        args = dict(component="prompt", kind="prompt",
                    content=content, expires_logical=50, budget=6,
                    capability_chain=[self.token()],
                    created_logical=1, rationale="improve prompt")
        args.update(kw)
        return self.evolver.propose(self.proposer, **args)

    def cite_suite(self, **kw):
        return make_probe_suite("quality", [
            {"name": "cites", "kind": "contains",
             "component": "prompt", "weight": 2,
             "needle": "cite sources"},
            {"name": "careful", "kind": "contains",
             "component": "prompt", "weight": 1,
             "needle": "careful"},
            {"name": "tool", "kind": "manifest_tool",
             "component": "main-manifest", "weight": 1,
             "tool": "fetch_signal", "register": ".kun",
             "effect": "read"},
        ], **kw)

    def cycle_prompt(self, content="be careful and cite sources",
                     tick=2):
        proposal = self.propose_prompt(content)
        report = self.evolver.probe(
            proposal["proposal_id"], self.cite_suite(), tick)
        self.assertTrue(report["passed"], report)
        return self.evolver.apply(
            proposal["proposal_id"], report["probe_hash"], tick + 1)


class TestImprovementCycle(EvolveCase):
    def test_happy_path_all_component_kinds(self):
        # Prompt.
        record = self.cycle_prompt()
        self.assertEqual(record["version"], 1)
        self.assertEqual(
            self.evolver.component("prompt")["content"],
            "be careful and cite sources")
        # Manifest: add a write tool on .san.
        manifest = (INITIAL["main-manifest"]["content"]
                    + ".san send_relay(signal: string) -> object "
                      "{ send relay }\n")
        proposal = self.evolver.propose(
            self.proposer, component="main-manifest",
            kind="manifest", content=manifest, expires_logical=50,
            budget=4, capability_chain=[self.token()],
            created_logical=5)
        suite = make_probe_suite("manifest", [
            {"name": "relay", "kind": "manifest_tool",
             "component": "main-manifest", "weight": 1,
             "tool": "send_relay", "register": ".san",
             "effect": "write"}])
        report = self.evolver.probe(
            proposal["proposal_id"], suite, 6)
        self.assertTrue(report["passed"])
        self.assertEqual(report["baseline_score_milli"], 0)
        self.evolver.apply(proposal["proposal_id"],
                           report["probe_hash"], 7)
        # Policy as data.
        proposal = self.evolver.propose(
            self.proposer, component="policy", kind="policy",
            content='{"max_retries": 3, "approval": true}',
            expires_logical=50, budget=4,
            capability_chain=[self.token()], created_logical=8)
        suite = make_probe_suite("policy", [
            {"name": "retries", "kind": "json_equals",
             "component": "policy", "weight": 1,
             "path": ["max_retries"], "value": 3}])
        report = self.evolver.probe(
            proposal["proposal_id"], suite, 9)
        self.assertTrue(report["passed"])
        self.evolver.apply(proposal["proposal_id"],
                           report["probe_hash"], 10)
        # Tool registration as data (new component).
        registration = json.dumps({
            "tool": "send_relay", "register": ".san",
            "effect": "write",
            "params": [{"name": "signal", "type": "string",
                        "required": True}],
            "returns": "object", "doc": "send relay"})
        proposal = self.evolver.propose(
            self.proposer, component="relay-registration",
            kind="tool_registration", content=registration,
            expires_logical=50, budget=4,
            capability_chain=[self.token()], created_logical=11)
        suite = make_probe_suite("registration", [
            {"name": "exists", "kind": "exists",
             "component": "relay-registration", "weight": 1},
            {"name": "tool", "kind": "json_equals",
             "component": "relay-registration", "weight": 1,
             "path": ["tool"], "value": "send_relay"}])
        report = self.evolver.probe(
            proposal["proposal_id"], suite, 12)
        self.assertTrue(report["passed"])
        self.evolver.apply(proposal["proposal_id"],
                           report["probe_hash"], 13)
        self.assertEqual(self.evolver.version, 4)
        self.assertTrue(self.evolver.verify_history())
        kinds = [e["kind"] for e in self.evolver.audit_log]
        for kind in ("proposal_admitted", "proposal_probed",
                     "approval_granted", "proposal_applied"):
            self.assertIn(kind, kinds)
        # Approval details carry probe evidence, never raw content.
        apply_detail = [d for a, d in self.approvals
                        if a == "evolve.apply"][0]
        self.assertEqual(apply_detail["register"], ".san")
        self.assertEqual(apply_detail["candidate_score_milli"],
                         1000)
        self.assertNotIn("be careful and cite sources",
                         json.dumps(apply_detail))

    def test_probe_is_sandboxed(self):
        before = self.evolver.current_state_bytes()
        proposal = self.propose_prompt()
        report = self.evolver.probe(
            proposal["proposal_id"], self.cite_suite(), 2)
        self.assertTrue(report["passed"])
        self.assertEqual(report["baseline_score_milli"], 500)
        self.assertEqual(report["candidate_score_milli"], 1000)
        # Live state untouched by propose and probe.
        self.assertEqual(self.evolver.current_state_bytes(), before)
        self.assertEqual(self.evolver.version, 0)
        self.assertEqual(
            self.evolver.component("prompt")["content"],
            "be careful")

    def test_probe_failure_rejection(self):
        before = self.evolver.current_state_bytes()
        proposal = self.propose_prompt("be reckless")
        report = self.evolver.probe(
            proposal["proposal_id"], self.cite_suite(), 2)
        self.assertFalse(report["passed"])
        self.assertEqual(
            self.evolver.proposal_status(
                proposal["proposal_id"])["status"], "probed_fail")
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.apply(proposal["proposal_id"],
                               report["probe_hash"], 3)
        self.assertEqual(ctx.exception.code, "probe_failed")
        # Rejected before approval was requested; state untouched.
        self.assertEqual(self.approvals, [])
        self.assertEqual(self.evolver.current_state_bytes(), before)
        self.assertEqual(self.evolver.version, 0)
        self.assertEqual(len(self.evolver.history()), 1)

    def test_apply_without_stored_probe_refused(self):
        proposal = self.propose_prompt()
        for probe_hash in (None, "0" * 64, "fabricated"):
            with self.assertRaises(EvolveError) as ctx:
                self.evolver.apply(proposal["proposal_id"],
                                   probe_hash, 2)
            self.assertEqual(ctx.exception.code, "probe_required")
        self.assertEqual(self.approvals, [])
        self.assertEqual(self.evolver.version, 0)

    def test_approval_refusal_leaves_state_untouched(self):
        proposal = self.propose_prompt()
        report = self.evolver.probe(
            proposal["proposal_id"], self.cite_suite(), 2)
        before = self.evolver.current_state_bytes()
        self.allow = False
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.apply(proposal["proposal_id"],
                               report["probe_hash"], 3)
        self.assertEqual(ctx.exception.code, "approval_required")
        self.assertEqual(self.evolver.current_state_bytes(), before)
        self.assertEqual(self.evolver.version, 0)
        self.assertEqual(len(self.evolver.history()), 1)
        self.assertEqual(
            self.evolver.proposal_status(
                proposal["proposal_id"])["status"], "probed_pass")
        # The owner may reconsider; nothing was consumed or lost.
        self.allow = True
        self.evolver.apply(proposal["proposal_id"],
                           report["probe_hash"], 4)
        self.assertEqual(self.evolver.version, 1)

    def test_no_approver_and_raising_approver_fail_closed(self):
        for approver, code in ((None, "approval_required"),
                               (lambda a, d: 1 / 0,
                                "approval_error")):
            evolver = Evolver(copy.deepcopy(INITIAL),
                              approver=approver,
                              peer_secrets=SECRETS)
            proposal = evolver.propose(
                self.proposer, component="prompt", kind="prompt",
                content="be careful and cite sources",
                expires_logical=50, budget=4,
                capability_chain=[self.token()], created_logical=1)
            report = evolver.probe(proposal["proposal_id"],
                                   self.cite_suite(), 2)
            with self.assertRaises(EvolveError) as ctx:
                evolver.apply(proposal["proposal_id"],
                              report["probe_hash"], 3)
            self.assertEqual(ctx.exception.code, code)
            self.assertEqual(evolver.version, 0)
            with self.assertRaises(EvolveError) as ctx:
                evolver.rollback(0, 3)
            self.assertIn(ctx.exception.code,
                          ("approval_required", "approval_error",
                           "evolve_error"))

    def test_rollback_byte_identical_any_prior(self):
        genesis_bytes = self.evolver.current_state_bytes()
        self.cycle_prompt()
        v1_bytes = self.evolver.current_state_bytes()
        self.cycle_prompt("be careful and cite sources twice",
                          tick=10)
        self.assertEqual(self.evolver.version, 2)
        record = self.evolver.rollback(1, 20)
        self.assertEqual(record["version"], 3)
        self.assertEqual(self.evolver.current_state_bytes(),
                         v1_bytes)
        self.assertEqual(
            record["state_hash"],
            self.evolver.history()[1]["state_hash"])
        self.evolver.rollback(0, 21)
        self.assertEqual(self.evolver.current_state_bytes(),
                         genesis_bytes)
        self.assertEqual(
            self.evolver.component("prompt")["content"],
            "be careful")
        # History grew, never truncated; rollback can roll forward
        # again by targeting the later version.
        self.assertEqual(len(self.evolver.history()), 5)
        self.evolver.rollback(2, 22)
        self.assertEqual(
            self.evolver.component("prompt")["content"],
            "be careful and cite sources twice")
        self.assertTrue(self.evolver.verify_history())

    def test_rollback_refusals(self):
        self.cycle_prompt()
        before = self.evolver.current_state_bytes()
        self.allow = False
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.rollback(0, 5)
        self.assertEqual(ctx.exception.code, "approval_required")
        self.assertEqual(self.evolver.current_state_bytes(), before)
        self.allow = True
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.rollback(99, 5)
        self.assertEqual(ctx.exception.code, "unknown_version")
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.rollback(self.evolver.version, 5)
        self.assertEqual(ctx.exception.code, "evolve_error")
        self.assertEqual(self.evolver.current_state_bytes(), before)

    def test_tampered_history_detected(self):
        self.cycle_prompt()
        history = self.evolver.history()
        self.assertTrue(validate_history(history))
        for mutate in (
                lambda h: h[1]["components"]["prompt"].update(
                    content="tampered"),
                lambda h: h[1].update(state_hash="0" * 64),
                lambda h: h[1].update(prev_hash="0" * 64),
                lambda h: h[1].update(hash="0" * 64),
                lambda h: h[1].update(version=7),
                lambda h: h[1].update(surprise=True)):
            tampered = copy.deepcopy(history)
            mutate(tampered)
            with self.assertRaises(EvolveError) as ctx:
                validate_history(tampered)
            self.assertEqual(ctx.exception.code,
                             "history_tampered")
            with self.assertRaises(EvolveError) as ctx:
                Evolver(approver=self.approver,
                        peer_secrets=SECRETS, history=tampered)
            self.assertEqual(ctx.exception.code,
                             "history_tampered")
        # Reloading the honest history works and continues.
        reloaded = Evolver(approver=self.approver,
                           peer_secrets=SECRETS, history=history)
        self.assertEqual(reloaded.version, 1)
        self.assertEqual(reloaded.current_state_bytes(),
                         self.evolver.current_state_bytes())
        # In-memory tampering refuses before any further write.
        self.evolver._history[1]["components"]["prompt"][
            "content"] = "tampered"
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.rollback(0, 9)
        self.assertEqual(ctx.exception.code, "history_tampered")

    def test_stale_expired_and_budget(self):
        first = self.propose_prompt()
        second = self.propose_prompt(
            "be careful and cite sources always")
        report = self.evolver.probe(first["proposal_id"],
                                    self.cite_suite(), 2)
        self.evolver.apply(first["proposal_id"],
                           report["probe_hash"], 3)
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.probe(second["proposal_id"],
                               self.cite_suite(), 4)
        self.assertEqual(ctx.exception.code, "proposal_stale")
        # Expiry.
        expiring = self.evolver.propose(
            self.proposer, component="prompt", kind="prompt",
            content="be careful and cite sources now",
            expires_logical=10, budget=4,
            capability_chain=[self.token()], created_logical=5)
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.probe(expiring["proposal_id"],
                               self.cite_suite(), 11)
        self.assertEqual(ctx.exception.code, "proposal_expired")
        # Budget: probe + probe exhausts a budget of 2.
        tight = self.evolver.propose(
            self.proposer, component="prompt", kind="prompt",
            content="be careful and cite sources now",
            expires_logical=50, budget=2,
            capability_chain=[self.token()], created_logical=5)
        report = self.evolver.probe(tight["proposal_id"],
                                    self.cite_suite(), 6)
        self.evolver.probe(tight["proposal_id"],
                           self.cite_suite(), 7)
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.apply(tight["proposal_id"],
                               report["probe_hash"], 8)
        self.assertEqual(ctx.exception.code, "budget_exhausted")

    def test_delete_and_new_component(self):
        proposal = self.evolver.propose(
            self.proposer, component="policy", kind="policy",
            operation="delete", expires_logical=50, budget=4,
            capability_chain=[self.token()], created_logical=1)
        suite = make_probe_suite("delete", [
            {"name": "gone", "kind": "absent",
             "component": "policy", "weight": 1}])
        report = self.evolver.probe(proposal["proposal_id"],
                                    suite, 2)
        self.assertTrue(report["passed"])
        self.evolver.apply(proposal["proposal_id"],
                           report["probe_hash"], 3)
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.component("policy")
        self.assertEqual(ctx.exception.code, "unknown_component")
        self.evolver.rollback(0, 4)
        self.assertIn("policy", self.evolver.components())


class TestProposerAttenuation(EvolveCase):
    def test_scope_effect_register_denied(self):
        for kw, code in (
                (dict(scope=["fetch_signal"]), "scope_denied"),
                (dict(effects=["read"]), "effect_denied"),
                (dict(registers=[".kun"]), "register_denied")):
            with self.assertRaises(EvolveError) as ctx:
                self.propose_prompt(capability_chain=[self.token(**kw)])
            self.assertEqual(ctx.exception.code, code)
        self.assertEqual(self.evolver.version, 0)

    def test_leaf_subject_and_budget_coverage(self):
        other = ident("proposer-b")
        with self.assertRaises(EvolveError) as ctx:
            self.propose_prompt(
                capability_chain=[self.token(subject=other)])
        self.assertEqual(ctx.exception.code, "bad_proposal")
        with self.assertRaises(EvolveError) as ctx:
            self.propose_prompt(
                budget=6,
                capability_chain=[self.token(max_uses=3)])
        self.assertEqual(ctx.exception.code, "budget_exhausted")
        with self.assertRaises(EvolveError) as ctx:
            self.propose_prompt(
                expires_logical=50,
                capability_chain=[self.token(expires_logical=40)])
        self.assertEqual(ctx.exception.code, "bad_proposal")

    def test_proposer_cannot_widen_own_capability(self):
        # Delegation mint refuses widening outright.
        parent = self.token()
        other = ident("proposer-b")
        with self.assertRaises(
                hum_capability.CapabilityError) as ctx:
            hum_capability.delegate(
                parent, self.proposer, other, scope=["*"],
                peer_secrets=SECRETS)
        self.assertEqual(ctx.exception.code, "widening_scope")
        with self.assertRaises(
                hum_capability.CapabilityError) as ctx:
            hum_capability.delegate(
                parent, self.proposer, other,
                scope=["evolve.apply"], peer_secrets=SECRETS)
        self.assertEqual(ctx.exception.code, "widening_scope")
        # A hand-widened chain link is re-verified at admission.
        child = hum_capability.delegate(
            parent, self.proposer, other,
            scope=["evolve.propose"], effects=["write"],
            registers=[".san"], expires_logical=90, max_uses=10,
            peer_secrets=SECRETS)
        widened = copy.deepcopy(child)
        widened["scope"] = ["*"]
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.propose(
                other, component="prompt", kind="prompt",
                content="be careful and cite sources",
                expires_logical=50, budget=4,
                capability_chain=[parent, widened],
                created_logical=1)
        self.assertEqual(ctx.exception.code, "widening_scope")
        self.assertEqual(self.evolver.version, 0)

    def test_reserved_surface_and_inert_policy(self):
        # Cannot re-declare evolve.apply as an unapproved read.
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.propose(
                self.proposer, component="main-manifest",
                kind="manifest",
                content=".kun evolve.apply(proposal_id: string) "
                        "-> object { read surface }\n",
                expires_logical=50, budget=4,
                capability_chain=[self.token()], created_logical=1)
        self.assertEqual(ctx.exception.code, "bad_component")
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.propose(
                self.proposer, component="relay-registration",
                kind="tool_registration",
                content=json.dumps({
                    "tool": "send_relay", "register": ".kun",
                    "effect": "write", "params": [],
                    "returns": "object", "doc": "send relay"}),
                expires_logical=50, budget=4,
                capability_chain=[self.token()], created_logical=1)
        self.assertEqual(ctx.exception.code, "bad_component")
        # A policy saying approval is off is inert data: applying
        # it changes bytes, and the next apply still needs the
        # owner approver.
        proposal = self.evolver.propose(
            self.proposer, component="policy", kind="policy",
            content='{"approval": false, "bypass": true}',
            expires_logical=50, budget=4,
            capability_chain=[self.token()], created_logical=1)
        suite = make_probe_suite("policy", [
            {"name": "stored", "kind": "json_equals",
             "component": "policy", "weight": 1,
             "path": ["approval"], "value": False}])
        report = self.evolver.probe(proposal["proposal_id"],
                                    suite, 2)
        self.evolver.apply(proposal["proposal_id"],
                           report["probe_hash"], 3)
        self.allow = False
        proposal = self.propose_prompt()
        report = self.evolver.probe(proposal["proposal_id"],
                                    self.cite_suite(), 5)
        with self.assertRaises(EvolveError) as ctx:
            self.evolver.apply(proposal["proposal_id"],
                               report["probe_hash"], 6)
        self.assertEqual(ctx.exception.code, "approval_required")

    def _harness_setup(self):
        harness = Harness(approver=lambda a, d: True,
                          peer_secrets=SECRETS, node="node-a")
        agent_a = ident("agent-a")
        harness.register_agent(agent_a, tools=["evolve.propose"],
                               roles=["delegator"])
        harness.register_agent(self.proposer,
                               tools=["evolve.propose"],
                               roles=["proposer"])
        root_token = hum_capability.issue(
            self.owner, agent_a, self.audience,
            scope=["evolve.propose"], effects=["write"],
            registers=[".san"], expires_logical=100,
            max_depth=2, max_uses=10)
        root = harness.create_task(
            title="improve", tool="evolve.propose",
            assignee="agent-a", budget=10, expires_logical=100,
            capability_chain=[root_token])
        evolver = Evolver(copy.deepcopy(INITIAL),
                          approver=self.approver, harness=harness,
                          peer_secrets=SECRETS)
        return harness, root, evolver

    def test_harness_delegation_budget_expiry_attenuation(self):
        harness, root, evolver = self._harness_setup()
        proposal = evolver.propose(
            self.proposer, component="prompt", kind="prompt",
            content="be careful and cite sources",
            expires_logical=50, budget=4,
            parent_task_id=root["task_id"],
            delegator_name="agent-a", created_logical=1)
        # Budget deducted from the parent, never created.
        self.assertEqual(
            harness.graph.remaining_budget(root["task_id"]), 6)
        self.assertIsNotNone(proposal["task_id"])
        chain = proposal["capability_chain"]
        self.assertEqual(len(chain), 2)
        self.assertEqual(chain[1]["subject"]["name"],
                         "proposer-a")
        self.assertEqual(chain[1]["scope"], ["evolve.propose"])
        report = evolver.probe(proposal["proposal_id"],
                               self.cite_suite(), 2)
        evolver.apply(proposal["proposal_id"],
                      report["probe_hash"], 3)
        self.assertEqual(evolver.version, 1)

    def test_harness_delegation_refusals_spend_nothing(self):
        harness, root, evolver = self._harness_setup()
        # Budget beyond the parent's remaining budget.
        with self.assertRaises(HarnessError) as ctx:
            evolver.propose(
                self.proposer, component="prompt", kind="prompt",
                content="be careful and cite sources",
                expires_logical=50, budget=11,
                parent_task_id=root["task_id"],
                delegator_name="agent-a", created_logical=1)
        self.assertEqual(ctx.exception.code, "budget_exhausted")
        # Expiry beyond the parent task.
        with self.assertRaises(HarnessError) as ctx:
            evolver.propose(
                self.proposer, component="prompt", kind="prompt",
                content="be careful and cite sources",
                expires_logical=101, budget=4,
                parent_task_id=root["task_id"],
                delegator_name="agent-a", created_logical=1)
        self.assertEqual(ctx.exception.code, "bad_delegation")
        # Malformed data refused before delegation spends budget.
        with self.assertRaises(EvolveError) as ctx:
            evolver.propose(
                self.proposer, component="prompt", kind="prompt",
                content="be careful",  # no-op
                expires_logical=50, budget=4,
                parent_task_id=root["task_id"],
                delegator_name="agent-a", created_logical=1)
        self.assertEqual(ctx.exception.code, "bad_proposal")
        self.assertEqual(
            harness.graph.remaining_budget(root["task_id"]), 10)
        self.assertEqual(evolver.version, 0)


class TestComponentsAndProposals(EvolveCase):
    def test_invalid_components_refused(self):
        cases = [
            ("main-manifest", "manifest", "not a manifest line"),
            ("policy", "policy", "not json"),
            ("policy", "policy", "[1, 2]"),
            ("prompt", "unknown-kind", "text"),
            ("relay-registration", "tool_registration",
             '{"tool": "x"}'),
        ]
        for component, kind, content in cases:
            with self.assertRaises(EvolveError) as ctx:
                self.evolver.propose(
                    self.proposer, component=component, kind=kind,
                    content=content, expires_logical=50, budget=4,
                    capability_chain=[self.token()],
                    created_logical=1)
            self.assertEqual(ctx.exception.code, "bad_component",
                             (component, kind))
        # Kind cannot change; no-op refused.
        with self.assertRaises(EvolveError):
            self.evolver.propose(
                self.proposer, component="prompt", kind="policy",
                content="{}", expires_logical=50, budget=4,
                capability_chain=[self.token()], created_logical=1)
        with self.assertRaises(EvolveError) as ctx:
            self.propose_prompt("be careful")
        self.assertEqual(ctx.exception.code, "bad_proposal")

    def test_import_signed_proposal_and_tamper_refused(self):
        proposal = self.propose_prompt()
        self.assertTrue(verify_proposal_signature(
            proposal, peer_secrets=SECRETS))
        other = Evolver(copy.deepcopy(INITIAL),
                        approver=self.approver,
                        peer_secrets=SECRETS)
        self.assertEqual(other.import_proposal(proposal),
                         proposal)
        # Idempotent re-import; conflicting id refused.
        self.assertEqual(other.import_proposal(proposal),
                         proposal)
        conflict = copy.deepcopy(proposal)
        conflict["rationale"] = "different"
        with self.assertRaises(EvolveError):
            other.import_proposal(conflict)
        tampered = copy.deepcopy(proposal)
        tampered["content"] = "be careful and cite everything"
        tampered["content_hash"] = hum_evolve.content_hash(
            tampered["content"])
        fresh = Evolver(copy.deepcopy(INITIAL),
                        approver=self.approver,
                        peer_secrets=SECRETS)
        with self.assertRaises(EvolveError) as ctx:
            fresh.import_proposal(tampered)
        self.assertEqual(ctx.exception.code, "bad_proposal")
        # Unknown fields are must-reject.
        with self.assertRaises(EvolveError):
            validate_proposal(dict(proposal, surprise=True))

    def test_probe_suite_scoring_kinds(self):
        suite = make_probe_suite("kinds", [
            {"name": "eq", "kind": "equals", "component": "prompt",
             "weight": 1, "value": "be careful"},
            {"name": "nc", "kind": "not_contains",
             "component": "prompt", "weight": 1,
             "needle": "reckless"},
            {"name": "json", "kind": "json_equals",
             "component": "policy", "weight": 2,
             "path": ["max_retries"], "value": 2},
            {"name": "absent", "kind": "absent",
             "component": "nope", "weight": 1},
        ], threshold_milli=1000)
        scored = score_components(INITIAL, suite)
        self.assertEqual(scored["score_milli"], 1000)
        with self.assertRaises(EvolveError) as ctx:
            make_probe_suite("bad", [
                {"name": "x", "kind": "execute",
                 "component": "prompt", "weight": 1}])
        self.assertEqual(ctx.exception.code, "bad_probe")
        # min_gain: equal score is not an improvement.
        proposal = self.propose_prompt(
            "be careful and cite sources")
        report = self.evolver.probe(
            proposal["proposal_id"],
            self.cite_suite(threshold_milli=500,
                            min_gain_milli=600), 2)
        self.assertFalse(report["passed"])


class TestSelfDescription(EvolveCase):
    def test_generated_from_registries(self):
        description = self_description()
        self.assertEqual(description["version"], hum.__version__)
        self.assertEqual(description["spec_version"], "3.0")
        self.assertEqual(description["registers"],
                         [".san", ".kun", ".chan", ".hum"])
        self.assertEqual(description["effects"],
                         ["read", "write", "channel"])
        modules = sorted(
            os.path.basename(p)[:-3]
            for p in glob.glob(os.path.join(ROOT, "hum*.py")))
        self.assertEqual(sorted(description["modules"]), modules)
        self.assertEqual(description["error_codes"],
                         list(hum_errors.ERROR_CODES))
        self.assertEqual(description["schemas"],
                         sorted(hum_schema.build_schemas()))
        self.assertEqual(
            description["capabilities"]["machine"],
            Machine("probe").capabilities)
        self.assertEqual(
            description["capabilities"]["protocol_versions"],
            {k: list(v) for k, v in hum.PROTOCOL_VERSIONS.items()})
        self.assertFalse(
            description["spine"]["approval_bypassed_by_evolution"])
        # Manifest round-trips with identical semantics.
        parsed = hum.parse_manifest(description["manifest"])
        self.assertEqual(
            [hum.tool_semantics(t) for t in parsed],
            [{k: v for k, v in entry.items()
              if k != "callable_via"}
             for entry in description["tools"]])
        self.assertEqual(description["manifest"],
                         self_manifest())
        by_name = {t["name"]: t for t in description["tools"]}
        self.assertEqual(by_name["evolve.apply"]["register"],
                         ".san")
        self.assertEqual(by_name["evolve.apply"]["effect"],
                         "write")
        self.assertEqual(by_name["evolve.propose"]["callable_via"],
                         "api")
        self.assertTrue(verify_self_description(description))

    def test_drift_detected(self):
        description = self_description()
        drifted = copy.deepcopy(description)
        drifted["modules"] = drifted["modules"][:-1]
        body = {k: v for k, v in drifted.items()
                if k != "description_hash"}
        drifted["description_hash"] = hash_value(body)
        with self.assertRaises(EvolveError) as ctx:
            verify_self_description(drifted)
        self.assertEqual(ctx.exception.code,
                         "self_description_drift")
        self.assertIn("modules", str(ctx.exception))
        broken = copy.deepcopy(description)
        broken["description_hash"] = "0" * 64
        with self.assertRaises(EvolveError) as ctx:
            verify_self_description(broken)
        self.assertEqual(ctx.exception.code,
                         "bad_self_description")

    def test_self_handshake_enumerates_surface(self):
        machine = Machine("selfy",
                          approver=lambda tool, args: True)
        bare = self_handshake(machine, evolver=self.evolver)
        self.assertTrue(bare["compatible"])
        self.assertEqual(bare["evolve_tools_installed"], [])
        self.assertEqual(len(bare["evolve_tools_described"]), 7)
        installed = install_evolve_tools(machine, self.evolver)
        self.assertEqual(len(installed), 6)
        handshake = self_handshake(machine, evolver=self.evolver)
        self.assertTrue(handshake["compatible"])
        self.assertEqual(
            sorted(handshake["evolve_tools_installed"]),
            sorted(installed))
        self.assertEqual(
            sorted(handshake["negotiation"]["shared_tools"]),
            sorted(installed))
        self.assertEqual(handshake["registers"],
                         [".san", ".kun", ".chan", ".hum"])
        # Installed read tools run through the spine.
        described = machine.hum.call("evolve.describe", {})
        self.assertEqual(described["name"], "hum")
        history = machine.hum.call("evolve.history", {})
        self.assertEqual(history["current_version"], 0)

    def test_installed_write_tools_double_gated(self):
        proposal = self.propose_prompt()
        report = self.evolver.probe(proposal["proposal_id"],
                                    self.cite_suite(), 2)
        # No approver on the Hum harness: .san call refused.
        bare = Hum()
        install_evolve_tools(bare, self.evolver)
        with self.assertRaises(hum.HumError):
            bare.call("evolve.apply", {
                "proposal_id": proposal["proposal_id"],
                "probe_hash": report["probe_hash"],
                "logical_now": 3})
        self.assertEqual(self.evolver.version, 0)
        # Hum approver grants, evolver approver refuses: refused.
        gated = Hum(approver=lambda tool, args: True)
        install_evolve_tools(gated, self.evolver)
        self.allow = False
        with self.assertRaises(EvolveError) as ctx:
            gated.call("evolve.apply", {
                "proposal_id": proposal["proposal_id"],
                "probe_hash": report["probe_hash"],
                "logical_now": 3})
        self.assertEqual(ctx.exception.code, "approval_required")
        self.assertEqual(self.evolver.version, 0)
        # Both grant: applied through the spine.
        self.allow = True
        record = gated.call("evolve.apply", {
            "proposal_id": proposal["proposal_id"],
            "probe_hash": report["probe_hash"], "logical_now": 4})
        self.assertEqual(record["version"], 1)


class TestSchemasAndRegistry(EvolveCase):
    def test_evolve_schemas_accept_records(self):
        proposal = self.propose_prompt()
        report = self.evolver.probe(proposal["proposal_id"],
                                    self.cite_suite(), 2)
        record = self.evolver.apply(proposal["proposal_id"],
                                    report["probe_hash"], 3)
        schemas = hum_schema.build_schemas()
        for filename, value in (
                ("evolve-proposal.schema.json", proposal),
                ("evolve-probe.schema.json", report),
                ("evolve-version.schema.json", record),
                ("evolve-self-description.schema.json",
                 self_description())):
            self.assertIn(filename, schemas)
            self.assertEqual(
                hum_schema.validate(value, schemas[filename]), [],
                filename)
            on_disk = json.loads(_read(
                os.path.join("schema", filename)))
            self.assertEqual(on_disk, schemas[filename])
        bad = dict(proposal, surprise=True)
        self.assertTrue(hum_schema.validate(
            bad, schemas["evolve-proposal.schema.json"]))
        with self.assertRaises(EvolveError):
            validate_proposal(bad)

    def test_new_error_codes_registered(self):
        for code in ("bad_component", "bad_probe", "bad_proposal",
                     "bad_self_description", "duplicate_proposal",
                     "evolve_error", "history_tampered",
                     "probe_failed", "probe_required",
                     "proposal_expired", "proposal_stale",
                     "self_description_drift", "unknown_component",
                     "unknown_proposal", "unknown_version"):
            self.assertTrue(hum_errors.is_registered(code), code)
            self.assertEqual(
                hum_errors.describe(code)["layer"], "evolve")
        self.assertEqual(len(hum_errors.ERROR_CODES), 343)
        self.assertTrue(hum_errors.is_retryable("probe_required"))


class TestReleaseV33(unittest.TestCase):
    def test_version_everywhere(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertIn('version = "3.7.0"', _read("pyproject.toml"))
        self.assertIn('"hum_evolve"', _read("pyproject.toml"))
        self.assertIn("## [3.3.0]", _read("CHANGELOG.md"))
        self.assertIn("currently 3.7.x", _read("SECURITY.md"))
        baselines = json.loads(_read(
            os.path.join("benchmarks", "baselines.json")))
        self.assertEqual(baselines["hum_version"], "3.7.0")

    def test_spec_and_guide_present_and_linked(self):
        for rel in ("SPEC-v3.3-evolve.md",
                    os.path.join("docs", "EVOLVE.md"),
                    "CHECKLIST-AUDIT-v3.3.md"):
            self.assertTrue(os.path.isfile(
                os.path.join(ROOT, rel)), rel)
        spec = _read("SPEC-v3.3-evolve.md")
        for needle in ("probe", "rollback", "hash-chained",
                       "self-description",
                       "never bypassed by evolution",
                       "proposals are data, never code"):
            self.assertIn(needle, spec.lower(), needle)
        readme = _read("README.md")
        self.assertIn("SPEC-v3.3-evolve.md", readme)
        self.assertIn("`hum_evolve.py`", readme)
        self.assertIn("SPEC-v3.3-evolve.md", _read("mkdocs.yml"))
        self.assertIn("EVOLVE.md", _read("mkdocs.yml"))
        self.assertIn("SPEC-v3.3-evolve.md",
                      _read(os.path.join("docs", "index.md")))
        self.assertIn("RECURSIVE SELF-IMPROVEMENT",
                      hum_rosetta.SPEC_TEXT)


if __name__ == "__main__":
    unittest.main()
