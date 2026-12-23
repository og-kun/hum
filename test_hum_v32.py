"""v3.2.0 rogue-agent harness orchestration tests.

Agent registry (identity-bound), task delegation with capability
attenuation, deterministic task graph with failure propagation,
signed result attestation, decaying stigmergy signal board with
DTN-bundle partition merge, and m-of-n quorum voting with
equivocation detection -- all through the spine (owner approval
for writes, fail-closed, audited, defensive only).
Spec: SPEC-v3.2-harness.md, guide: docs/HARNESS.md.
"""
import copy
import json
import os
import unittest

import hum
import hum_capability
import hum_errors
import hum_harness
import hum_rosetta
import hum_schema
from hum import Hum
from hum_harness import (
    AgentRegistry, Harness, HarnessError, Quorum, SignalBoard,
    TaskGraph, effective_strength, make_agent_record, make_result,
    make_signal, make_task, make_vote, validate_result,
    validate_signal, validate_task, validate_vote, verify_result,
    verify_signal, verify_task_signature, verify_vote)
from hum_identity import MachineIdentity

ROOT = os.path.dirname(os.path.abspath(__file__))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def ident(name):
    return MachineIdentity.from_secret(
        name, ("secret-for-" + name).encode() * 4)


def approve_all(action, detail):
    return True


class HarnessCase(unittest.TestCase):
    def setUp(self):
        self.owner = ident("owner")
        self.audience = ident("audience-machine")
        self.agents = {n: ident(n) for n in
                       ("agent-a", "agent-b", "agent-c", "agent-d")}
        self.secrets = {n: ("secret-for-" + n).encode() * 4
                        for n in list(self.agents)
                        + ["owner", "audience-machine"]}
        self.harness = Harness(approver=approve_all,
                               peer_secrets=self.secrets,
                               node="node-a")
        for name, identity in self.agents.items():
            self.harness.register_agent(
                identity, tools=["fetch_signal", "send_relay"],
                roles=["worker"])

    def root_task(self, budget=10, expires=100, **kw):
        token = hum_capability.issue(
            self.owner, self.agents["agent-a"], self.audience,
            scope=["fetch_signal", "send_relay"],
            effects=["read", "write"], expires_logical=expires,
            max_depth=3, max_uses=budget)
        return self.harness.create_task(
            title="root", tool="fetch_signal", assignee="agent-a",
            budget=budget, expires_logical=expires,
            capability_chain=[token], **kw)


class TestAgentRegistry(HarnessCase):
    def test_register_identity_bound_and_idempotent(self):
        record = self.harness.registry.get("agent-a")
        self.assertEqual(record["identity"]["fingerprint"],
                         self.agents["agent-a"].fingerprint)
        self.assertEqual(record["tools"],
                         ["fetch_signal", "send_relay"])
        again = self.harness.registry.register_agent(
            self.agents["agent-a"],
            tools=["fetch_signal", "send_relay"], roles=["worker"])
        self.assertEqual(again, record)
        self.assertEqual(len(self.harness.registry), 4)

    def test_different_identity_same_name_refused(self):
        impostor = MachineIdentity.from_secret(
            "agent-a", b"a-different-secret-value-123456")
        with self.assertRaises(HarnessError) as ctx:
            self.harness.registry.register_agent(impostor)
        self.assertEqual(ctx.exception.code,
                         "agent_identity_mismatch")

    def test_no_approver_no_write(self):
        registry = AgentRegistry(peer_secrets=self.secrets)
        with self.assertRaises(HarnessError) as ctx:
            registry.register_agent(self.agents["agent-a"])
        self.assertEqual(ctx.exception.code, "approval_required")
        self.assertEqual(len(registry), 0)
        # Reads still work and unknown agents refuse precisely.
        with self.assertRaises(HarnessError) as ctx:
            registry.get("agent-a")
        self.assertEqual(ctx.exception.code, "unknown_agent")

    def test_refusing_and_raising_approvers_fail_closed(self):
        for approver, code in (
                (lambda a, d: False, "approval_required"),
                (lambda a, d: 1 / 0, "approval_error")):
            registry = AgentRegistry(approver=approver)
            with self.assertRaises(HarnessError) as ctx:
                registry.register_agent(self.agents["agent-a"])
            self.assertEqual(ctx.exception.code, code)
            self.assertEqual(len(registry), 0)

    def test_import_signed_record_and_tamper_refused(self):
        record = make_agent_record(ident("agent-z"),
                                   tools=["fetch_signal"])
        secrets = dict(self.secrets)
        secrets["agent-z"] = b"secret-for-agent-z" * 4
        registry = AgentRegistry(approver=approve_all,
                                 peer_secrets=secrets)
        self.assertEqual(registry.import_agent(record)["name"],
                         "agent-z")
        tampered = copy.deepcopy(record)
        tampered["tools"] = ["send_relay"]
        registry2 = AgentRegistry(approver=approve_all,
                                  peer_secrets=secrets)
        with self.assertRaises(HarnessError) as ctx:
            registry2.import_agent(tampered)
        self.assertEqual(ctx.exception.code,
                         "agent_identity_mismatch")

    def test_revoke_blocks_delegation_target(self):
        self.harness.registry.revoke_agent("agent-d")
        with self.assertRaises(HarnessError) as ctx:
            self.harness.registry.require_active("agent-d")
        self.assertEqual(ctx.exception.code, "unknown_agent")
        with self.assertRaises(HarnessError):
            self.harness.create_task(
                title="x", tool="fetch_signal", assignee="agent-d",
                budget=1, expires_logical=10)


class TestDelegationAttenuation(HarnessCase):
    def test_multi_agent_chain_narrows_every_dimension(self):
        root = self.root_task()
        child = self.harness.delegate_task(
            root["task_id"], "agent-a", assignee="agent-b",
            title="child", tool="fetch_signal", budget=6,
            expires_logical=60, scope=["fetch_signal"],
            effects=["read"], registers=[".kun"])
        grandchild = self.harness.delegate_task(
            child["task_id"], "agent-b", assignee="agent-c",
            title="grandchild", tool="fetch_signal", budget=2,
            expires_logical=30)
        chain = grandchild["capability_chain"]
        self.assertEqual(len(chain), 3)
        self.assertEqual([t["subject"]["name"] for t in chain],
                         ["agent-a", "agent-b", "agent-c"])
        self.assertEqual(chain[1]["scope"], ["fetch_signal"])
        self.assertEqual(chain[1]["effects"], ["read"])
        self.assertEqual(chain[2]["parent"]["token_id"],
                         chain[1]["token_id"])
        # Budgets deducted from parents, never created.
        self.assertEqual(
            self.harness.graph.remaining_budget(root["task_id"]), 4)
        self.assertEqual(
            self.harness.graph.remaining_budget(child["task_id"]), 4)
        # Delegation is signed by the delegator.
        self.assertTrue(verify_task_signature(
            child, peer_secrets=self.secrets))
        self.assertTrue(verify_task_signature(
            grandchild, peer_secrets=self.secrets))
        # The whole chain verifies against the trusted root.
        report = hum_capability.verify_chain(
            chain, [self.owner], peer_secrets=self.secrets)
        self.assertTrue(report)

    def test_widening_scope_and_effect_refused(self):
        root = self.root_task()
        child = self.harness.delegate_task(
            root["task_id"], "agent-a", assignee="agent-b",
            title="child", tool="fetch_signal", budget=5,
            expires_logical=60, scope=["fetch_signal"],
            effects=["read"])
        with self.assertRaises(HarnessError) as ctx:
            self.harness.delegate_task(
                child["task_id"], "agent-b", assignee="agent-c",
                title="widen", tool="send_relay", budget=1,
                expires_logical=30, scope=["send_relay"],
                effects=["write"], register=".san")
        self.assertIn(ctx.exception.code,
                      ("widening_scope", "widening_effect"))
        # Failed delegation spent no budget and added no task.
        self.assertEqual(
            self.harness.graph.remaining_budget(child["task_id"]), 5)
        self.assertEqual(len(self.harness.graph), 2)

    def test_budget_and_expiry_widening_refused(self):
        root = self.root_task(budget=4)
        with self.assertRaises(HarnessError) as ctx:
            self.harness.delegate_task(
                root["task_id"], "agent-a", assignee="agent-b",
                title="too-big", tool="fetch_signal", budget=5,
                expires_logical=50)
        self.assertEqual(ctx.exception.code, "budget_exhausted")
        with self.assertRaises(HarnessError) as ctx:
            self.harness.delegate_task(
                root["task_id"], "agent-a", assignee="agent-b",
                title="too-long", tool="fetch_signal", budget=1,
                expires_logical=101)
        self.assertEqual(ctx.exception.code, "bad_delegation")

    def test_only_assignee_delegates_and_chain_required(self):
        root = self.root_task()
        with self.assertRaises(HarnessError) as ctx:
            self.harness.delegate_task(
                root["task_id"], "agent-b", assignee="agent-c",
                title="not-yours", tool="fetch_signal", budget=1,
                expires_logical=50)
        self.assertEqual(ctx.exception.code, "bad_delegation")
        bare = self.harness.create_task(
            title="bare", tool="fetch_signal", assignee="agent-a",
            budget=3, expires_logical=50)
        with self.assertRaises(HarnessError) as ctx:
            self.harness.delegate_task(
                bare["task_id"], "agent-a", assignee="agent-b",
                title="no-chain", tool="fetch_signal", budget=1,
                expires_logical=40)
        self.assertEqual(ctx.exception.code, "bad_delegation")

    def test_task_outliving_token_refused_at_creation(self):
        token = hum_capability.issue(
            self.owner, self.agents["agent-a"], self.audience,
            scope=["fetch_signal"], effects=["read"],
            expires_logical=10, max_depth=1, max_uses=2)
        with self.assertRaises(HarnessError) as ctx:
            make_task(title="x", tool="fetch_signal",
                      assignee="agent-a", budget=1,
                      expires_logical=11, capability_chain=[token])
        self.assertEqual(ctx.exception.code, "bad_delegation")
        with self.assertRaises(HarnessError):
            make_task(title="x", tool="fetch_signal",
                      assignee="agent-a", budget=3,
                      expires_logical=10, capability_chain=[token])


class TestTaskGraph(HarnessCase):
    def _task(self, title, deps=(), **kw):
        kw.setdefault("budget", 5)
        kw.setdefault("expires_logical", 100)
        return self.harness.create_task(
            title=title, tool="fetch_signal", assignee="agent-a",
            dependencies=list(deps), **kw)

    def test_deterministic_schedule(self):
        a = self._task("a")
        b = self._task("b", deps=[a["task_id"]])
        c = self._task("c", deps=[a["task_id"]])
        d = self._task("d", deps=[b["task_id"], c["task_id"]])
        order = self.harness.graph.schedule()
        self.assertEqual(order[0], a["task_id"])
        self.assertEqual(order[-1], d["task_id"])
        self.assertEqual(order, self.harness.graph.schedule())
        self.assertEqual(
            order[1:3], sorted([b["task_id"], c["task_id"]]))

    def test_cycle_refused_at_admission(self):
        # Forward reference, then closing the loop refuses.
        ghost_id = "a" * 32
        first = self._task("first", deps=[ghost_id])
        with self.assertRaises(HarnessError) as ctx:
            self.harness.create_task(
                title="second", tool="fetch_signal",
                assignee="agent-a", budget=1, expires_logical=10,
                dependencies=[first["task_id"]], task_id=ghost_id)
        self.assertEqual(ctx.exception.code, "task_cycle")
        self.assertEqual(len(self.harness.graph), 1)
        with self.assertRaises(HarnessError) as ctx:
            self.harness.graph.schedule()
        self.assertEqual(ctx.exception.code, "unknown_task")

    def test_failure_propagation_independent_tasks_run(self):
        a = self._task("a")
        b = self._task("b", deps=[a["task_id"]])
        c = self._task("c", deps=[b["task_id"]])
        independent = self._task("independent")
        ran = []

        def executor(task):
            ran.append(task["title"])
            if task["title"] == "a":
                raise RuntimeError("boom")
            return {"title": task["title"]}

        results = self.harness.execute(executor, logical_now=10)
        self.assertEqual(results[a["task_id"]]["status"], "failed")
        self.assertEqual(results[b["task_id"]]["error"]["code"],
                         "task_dependency_failed")
        self.assertEqual(results[c["task_id"]]["error"]["code"],
                         "task_dependency_failed")
        self.assertEqual(
            results[independent["task_id"]]["status"], "completed")
        self.assertEqual(sorted(ran), ["a", "independent"])
        self.assertEqual(
            self.harness.graph.get(b["task_id"])["status"],
            "blocked")
        # Completed result is attested and verifies.
        self.assertTrue(self.harness.verify_result(
            results[independent["task_id"]],
            expected_task=independent))

    def test_budget_exhaustion_refuses_before_execution(self):
        task = self._task("expensive", budget=2, cost=3)
        ran = []
        results = self.harness.execute(
            lambda t: ran.append(t) or {}, logical_now=1)
        self.assertEqual(ran, [])
        self.assertEqual(results[task["task_id"]]["error"]["code"],
                         "budget_exhausted")

    def test_expiry_refuses_before_execution(self):
        task = self._task("late", expires_logical=5)
        results = self.harness.execute(lambda t: {}, logical_now=6)
        self.assertEqual(results[task["task_id"]]["error"]["code"],
                         "task_expired")

    def test_write_task_needs_harness_approval(self):
        approvals = []

        def approver(action, detail):
            approvals.append(action)
            return action != "harness.execute_write_task"

        harness = Harness(approver=approver,
                          peer_secrets=self.secrets)
        harness.register_agent(self.agents["agent-a"],
                               tools=["send_relay"])
        task = harness.create_task(
            title="write", tool="send_relay", assignee="agent-a",
            budget=2, expires_logical=10, effect="write",
            register=".san")
        ran = []
        results = harness.execute(
            lambda t: ran.append(t) or {}, logical_now=1)
        self.assertEqual(ran, [])
        self.assertEqual(results[task["task_id"]]["error"]["code"],
                         "approval_required")

    def test_write_on_kun_register_refused(self):
        with self.assertRaises(HarnessError) as ctx:
            make_task(title="x", tool="send_relay",
                      assignee="agent-a", budget=1,
                      expires_logical=10, effect="write",
                      register=".kun")
        self.assertEqual(ctx.exception.code, "bad_task")

    def test_e2e_through_real_hum_spine(self):
        sent = []

        def fetch_signal(channel: str, limit: int = 3):
            """Fetch recent signal."""
            return [channel] * limit

        def send_relay(to: str, message: str):
            """Send a relay."""
            sent.append((to, message))
            return {"relayed_to": to}

        machine = Hum(approver=lambda tool, args: True)
        machine.register(fetch_signal)
        machine.register(send_relay)
        read = self.harness.create_task(
            title="read", tool="fetch_signal", assignee="agent-a",
            budget=2, expires_logical=50,
            args={"channel": "ante", "limit": 2})
        write = self.harness.create_task(
            title="write", tool="send_relay", assignee="agent-b",
            budget=2, expires_logical=50, effect="write",
            register=".san", dependencies=[read["task_id"]],
            args={"to": "agent-c", "message": "signal"})
        results = self.harness.execute(
            lambda task: machine.call(task["tool"], task["args"]),
            logical_now=10)
        self.assertEqual(results[read["task_id"]]["output"],
                         ["ante", "ante"])
        self.assertEqual(results[write["task_id"]]["status"],
                         "completed")
        self.assertEqual(sent, [("agent-c", "signal")])
        for task in (read, write):
            self.assertTrue(self.harness.verify_result(
                results[task["task_id"]], expected_task=task))
        # The underlying harness audited both calls.
        kinds = [e["kind"] for e in machine.history]
        self.assertIn("call", kinds)


class TestResultAttestation(HarnessCase):
    def test_signed_result_verifies_tamper_refused(self):
        task = self.root_task()
        result = make_result(self.agents["agent-a"], task,
                             "completed", output={"n": 1},
                             logical_tick=7)
        self.assertTrue(verify_result(
            result, registry=self.harness.registry,
            peer_secrets=self.secrets, expected_task=task))
        tampered = copy.deepcopy(result)
        tampered["output"] = {"n": 2}
        tampered["output_hash"] = hum_harness.hash_value({"n": 2})
        with self.assertRaises(HarnessError) as ctx:
            verify_result(tampered,
                          registry=self.harness.registry,
                          peer_secrets=self.secrets)
        self.assertEqual(ctx.exception.code,
                         "result_attestation_invalid")

    def test_unsigned_and_wrong_signer_refused(self):
        task = self.root_task()
        with self.assertRaises(HarnessError) as ctx:
            make_result(self.agents["agent-b"], task, "completed",
                        output=1, logical_tick=1)
        self.assertEqual(ctx.exception.code,
                         "agent_identity_mismatch")
        results = self.harness.graph.execute(
            lambda t: 1, logical_now=1)  # no signer_for: unsigned
        unsigned = results[task["task_id"]]
        self.assertIsNone(unsigned["sig"])
        with self.assertRaises(HarnessError) as ctx:
            verify_result(unsigned, peer_secrets=self.secrets)
        self.assertEqual(ctx.exception.code,
                         "result_attestation_invalid")

    def test_failed_result_shape(self):
        task = self.root_task()
        result = make_result(
            self.agents["agent-a"], task, "failed",
            error={"error": "nope", "code": "tool_error"},
            logical_tick=3)
        validate_result(result)
        self.assertIsNone(result["output"])
        with self.assertRaises(HarnessError):
            make_result(self.agents["agent-a"], task, "failed",
                        logical_tick=3)


class TestSignalBoard(HarnessCase):
    def test_decay_is_logical_and_deterministic(self):
        signal = self.harness.post_signal(
            "agent-a", "ante/trail", "food", 1000, 10, 100,
            decay_per_tick_milli=100, payload={"where": "ridge"})
        self.assertEqual(effective_strength(signal, 9), 0)
        self.assertEqual(effective_strength(signal, 10), 1000)
        self.assertEqual(effective_strength(signal, 15), 500)
        self.assertEqual(effective_strength(signal, 20), 0)
        self.assertEqual(effective_strength(signal, 101), 0)
        snapshot = self.harness.board.snapshot(15)
        self.assertEqual(len(snapshot), 1)
        self.assertEqual(snapshot[0]["effective_strength_milli"],
                         500)
        self.assertEqual(self.harness.board.snapshot(25), [])
        self.assertTrue(verify_signal(
            signal, peer_secrets=self.secrets))

    def test_partition_merge_via_dtn_bundles(self):
        other = Harness(approver=approve_all,
                        peer_secrets=self.secrets, node="node-b")
        for name, identity in self.agents.items():
            other.register_agent(
                identity, tools=["fetch_signal", "send_relay"],
                roles=["worker"])
        self.harness.post_signal(
            "agent-a", "ante/trail", "food", 900, 10, 100,
            decay_per_tick_milli=10)
        other.post_signal(
            "agent-b", "ante/trail", "danger", 700, 12, 100,
            decay_per_tick_milli=10)
        other.post_signal(
            "agent-c", "ante/water", "water", 500, 12, 100)
        # Partition heals by bundle exchange both ways.
        bundle_b = other.board.export_bundle("node-a", 20)
        bundle_a = self.harness.board.export_bundle("node-b", 20)
        report = self.harness.board.import_bundle(bundle_b)
        self.assertEqual(report["added"], 2)
        report = other.board.import_bundle(bundle_a)
        self.assertEqual(report["added"], 1)
        # Converged: identical snapshots, deterministic order.
        snap_a = self.harness.board.snapshot(20)
        snap_b = other.board.snapshot(20)
        self.assertEqual(
            [(s["signal_id"], s["effective_strength_milli"])
             for s in snap_a],
            [(s["signal_id"], s["effective_strength_milli"])
             for s in snap_b])
        self.assertEqual(len(snap_a), 3)
        # Re-merge is idempotent.
        report = self.harness.board.import_bundle(bundle_b)
        self.assertEqual(report["added"], 0)
        self.assertEqual(report["duplicates"], 2)

    def test_tampered_signal_refuses_whole_merge(self):
        good = make_signal(self.agents["agent-a"], "ante/trail",
                           "food", 100, 1, 50)
        bad = make_signal(self.agents["agent-b"], "ante/trail",
                          "danger", 100, 1, 50)
        bad["strength_milli"] = 999
        bad["signal_id"] = hum_harness.hash_value(
            {k: v for k, v in bad.items() if k != "signal_id"})
        board = SignalBoard(approver=approve_all,
                            peer_secrets=self.secrets)
        with self.assertRaises(HarnessError) as ctx:
            board.merge([good, bad])
        self.assertEqual(ctx.exception.code, "bad_signal")
        self.assertEqual(len(board), 0)  # no partial merge

    def test_merge_commutative(self):
        signals = [
            make_signal(self.agents[n], "ante/trail", "food",
                        100 + i, 1, 50)
            for i, n in enumerate(
                ("agent-a", "agent-b", "agent-c"))]
        boards = []
        for batch in (signals, list(reversed(signals))):
            board = SignalBoard(approver=approve_all,
                                peer_secrets=self.secrets)
            board.merge(batch)
            boards.append(board)
        self.assertEqual(boards[0].export(), boards[1].export())

    def test_post_requires_approval(self):
        board = SignalBoard(peer_secrets=self.secrets)
        with self.assertRaises(HarnessError) as ctx:
            board.post(self.agents["agent-a"], "ante/trail",
                       "food", 100, 1, 50)
        self.assertEqual(ctx.exception.code, "approval_required")
        self.assertEqual(len(board), 0)


class TestQuorum(HarnessCase):
    def _quorum(self, threshold=2, **kw):
        return self.harness.open_quorum(
            "proposal-1", ["agent-a", "agent-b", "agent-c"],
            threshold, **kw)

    def test_m_of_n_decision(self):
        quorum = self._quorum(threshold=2)
        self.assertEqual(
            quorum.cast(self.agents["agent-a"], "go", 1)["status"],
            "counted")
        tally = quorum.tally()
        self.assertFalse(tally["quorum_reached"])
        with self.assertRaises(HarnessError) as ctx:
            quorum.require_decision()
        self.assertEqual(ctx.exception.code, "quorum_not_reached")
        quorum.cast(self.agents["agent-b"], "go", 2)
        quorum.cast(self.agents["agent-c"], "hold", 3)
        tally = quorum.tally()
        self.assertEqual(tally["counts"], {"go": 2, "hold": 1})
        self.assertEqual(quorum.require_decision(), "go")

    def test_equivocation_detected_and_excluded(self):
        quorum = self._quorum(threshold=2)
        quorum.cast(self.agents["agent-a"], "go", 1)
        report = quorum.cast(self.agents["agent-a"], "hold", 2)
        self.assertEqual(report["status"], "equivocation")
        self.assertEqual(report["code"], "equivocation_detected")
        quorum.cast(self.agents["agent-b"], "go", 3)
        quorum.cast(self.agents["agent-c"], "go", 4)
        tally = quorum.tally()
        self.assertEqual(tally["equivocating_voters"], ["agent-a"])
        self.assertEqual(tally["counts"], {"go": 2})
        self.assertEqual(quorum.require_decision(), "go")
        evidence = quorum.equivocations()
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]["choices"], ["go", "hold"])
        self.assertEqual(len(evidence[0]["evidence"]), 2)
        for vote in evidence[0]["evidence"]:
            self.assertTrue(verify_vote(
                vote, peer_secrets=self.secrets))
        kinds = [e["kind"] for e in self.harness.audit_log]
        self.assertIn("equivocation_detected", kinds)

    def test_duplicate_ineligible_and_deadline(self):
        quorum = self._quorum(threshold=2, deadline_logical=10)
        quorum.cast(self.agents["agent-a"], "go", 1)
        with self.assertRaises(HarnessError) as ctx:
            quorum.cast(self.agents["agent-a"], "go", 2)
        self.assertEqual(ctx.exception.code, "duplicate_vote")
        with self.assertRaises(HarnessError) as ctx:
            quorum.cast(self.agents["agent-d"], "go", 2)
        self.assertEqual(ctx.exception.code, "bad_vote")
        with self.assertRaises(HarnessError) as ctx:
            quorum.cast(self.agents["agent-b"], "go", 11)
        self.assertEqual(ctx.exception.code, "bad_vote")

    def test_imported_vote_verified(self):
        quorum = self._quorum(threshold=1)
        vote = make_vote(self.agents["agent-b"], "proposal-1",
                         "go", 5)
        validate_vote(vote)
        self.assertEqual(quorum.import_vote(vote)["status"],
                         "counted")
        forged = make_vote(self.agents["agent-c"], "proposal-1",
                           "hold", 5)
        forged["choice"] = "go"
        with self.assertRaises(HarnessError) as ctx:
            quorum.import_vote(forged)
        self.assertEqual(ctx.exception.code, "bad_vote")

    def test_bad_quorum_definitions(self):
        for voters, threshold in (([], 1), (["agent-a"], 2),
                                  (["agent-a", "agent-a"], 1)):
            with self.assertRaises(HarnessError) as ctx:
                Quorum("p", voters, threshold,
                       approver=approve_all)
            self.assertEqual(ctx.exception.code, "bad_quorum")


class TestSchemasAndRegistry(HarnessCase):
    def test_harness_schemas_accept_records(self):
        task = self.root_task()
        result = make_result(self.agents["agent-a"], task,
                             "completed", output={"n": 1},
                             logical_tick=1)
        signal = make_signal(self.agents["agent-a"], "ante/trail",
                             "food", 100, 1, 50)
        vote = make_vote(self.agents["agent-a"], "p", "go", 1)
        agent = self.harness.registry.get("agent-a")
        schemas = hum_schema.build_schemas()
        for filename, record in (
                ("harness-agent.schema.json", agent),
                ("harness-task.schema.json", task),
                ("harness-result.schema.json", result),
                ("harness-signal.schema.json", signal),
                ("harness-vote.schema.json", vote)):
            self.assertIn(filename, schemas)
            errors = hum_schema.validate(record,
                                         schemas[filename])
            self.assertEqual(errors, [], filename)
            on_disk = json.loads(_read(
                os.path.join("schema", filename)))
            self.assertEqual(on_disk, schemas[filename])
        # Unknown fields are must-reject in schema and validator.
        bad = dict(task, surprise=True)
        self.assertTrue(hum_schema.validate(
            bad, schemas["harness-task.schema.json"]))
        with self.assertRaises(HarnessError):
            validate_task(bad)
        with self.assertRaises(HarnessError):
            validate_signal(dict(signal, surprise=1))

    def test_new_error_codes_registered(self):
        for code in ("agent_identity_mismatch", "bad_agent",
                     "bad_delegation", "bad_quorum", "bad_result",
                     "bad_signal", "bad_task", "bad_vote",
                     "budget_exhausted", "duplicate_agent",
                     "duplicate_task", "duplicate_vote",
                     "equivocation_detected", "harness_error",
                     "quorum_not_reached",
                     "result_attestation_invalid", "task_cycle",
                     "task_dependency_failed", "task_expired",
                     "unknown_agent", "unknown_task"):
            self.assertTrue(hum_errors.is_registered(code), code)
            self.assertEqual(
                hum_errors.describe(code)["layer"], "harness")
        self.assertEqual(len(hum_errors.ERROR_CODES), 343)


class TestReleaseV32(unittest.TestCase):
    def test_version_everywhere(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertIn('version = "3.7.0"', _read("pyproject.toml"))
        self.assertIn('"hum_harness"', _read("pyproject.toml"))
        self.assertIn("## [3.2.0]", _read("CHANGELOG.md"))
        self.assertIn("currently 3.7.x", _read("SECURITY.md"))
        baselines = json.loads(_read(
            os.path.join("benchmarks", "baselines.json")))
        self.assertEqual(baselines["hum_version"], "3.7.0")

    def test_spec_and_guide_present_and_linked(self):
        for rel in ("SPEC-v3.2-harness.md",
                    os.path.join("docs", "HARNESS.md"),
                    "CHECKLIST-AUDIT-v3.2.md"):
            self.assertTrue(os.path.isfile(
                os.path.join(ROOT, rel)), rel)
        spec = _read("SPEC-v3.2-harness.md")
        for needle in ("equivocation", "attenuat", "stigmergy",
                       "quorum", "no autonomous external action"):
            self.assertIn(needle, spec.lower(), needle)
        readme = _read("README.md")
        self.assertIn("SPEC-v3.2-harness.md", readme)
        self.assertIn("`hum_harness.py`", readme)
        self.assertIn("SPEC-v3.2-harness.md", _read("mkdocs.yml"))
        self.assertIn("HARNESS.md", _read("mkdocs.yml"))


if __name__ == "__main__":
    unittest.main()
