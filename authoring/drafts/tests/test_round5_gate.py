# Round-5 adversarial audit tests: Python gate area only.
# Slow-check expiry, policy mutation, unknown-field downgrade, audit
# forgery/truncation, malformed-input crashes, translation equality
# and Solidity emission bounds, lock robustness, durable rate
# counters, authenticated transport binding.
# (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
import copy
import pathlib
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
import humc
import policy_translation as PT
from hum_error_registry import MonotonicClock
from hum_toctou import Audit, DurableRateCounter, LockManager, TwoPhaseGate, LocalAssertedTransport
_LegacyGate = TwoPhaseGate
def TwoPhaseGate(check, *a, **kw):
    kw.setdefault('transport_verify', LocalAssertedTransport())
    kw.setdefault('allow_asserted_state_version', True)
    kw.setdefault('rate_state', humc.RateCounter())
    return _LegacyGate(check, *a, **kw)

SRC = """
agent test base logos
owner alice
owner approval exact-args single-use
.chan log_skip(reason: string) -> object { stream } [effect channel]
.kun get_x(v: integer = 1) -> number { read }
.san move_value(amount: integer) -> boolean { move } [guard amount<=state.quota]
"""


def doc():
    return humc.compile_source(SRC)


def gate(check=lambda t, a, s: None, clock=None, policy=None, **kw):
    return TwoPhaseGate(check, clock=clock or MonotonicClock(),
                        policy=doc() if policy is None else policy, **kw)


class SlowCheckExpiry(unittest.TestCase):
    def test_slow_commit_check_cannot_outlive_token(self):
        clock, calls = MonotonicClock(), [0]
        def slow(t, a, s):
            calls[0] += 1
            if calls[0] > 1:
                clock.advance(10 ** 6)
            return None
        g = gate(check=slow, clock=clock, ttl_ns=1000,
                 max_snapshot_age_ns=10 ** 12)
        tok, code = g.prepare("move_value", {"amount": 1},
                              {"quota": 9}, approver="alice", state_version=1)
        self.assertEqual(code, "ok")
        ran = []
        ok, code = g.commit(tok, "move_value", {"amount": 1},
                            {"quota": 9}, lambda: ran.append(1), state_version=1)
        self.assertEqual((ok, code), (False, "approval_expired"))
        self.assertEqual(ran, [])

    def test_slow_prepare_check_mints_live_token(self):
        # Deadline runs from mint, not from prepare entry: a slow
        # guard check must not consume the grant for a dead token.
        clock, calls = MonotonicClock(), [0]
        def slow(t, a, s):
            calls[0] += 1
            if calls[0] == 1:
                clock.advance(10 ** 6)
            return None
        g = gate(check=slow, clock=clock, ttl_ns=1000,
                 max_snapshot_age_ns=10 ** 12)
        tok, code = g.prepare("move_value", {"amount": 1},
                              {"quota": 9}, approver="alice", state_version=1)
        self.assertEqual(code, "ok")
        self.assertEqual(g.commit(tok, "move_value", {"amount": 1},
                                  {"quota": 9}, lambda: "ran", state_version=1),
                         (True, "ran"))


class PolicyMutation(unittest.TestCase):
    def test_gate_policy_mutation_cannot_downgrade(self):
        g = gate()
        try:
            g.policy["move_value"]["effect"] = "read"
            g.policy["move_value"]["approval"] = None
        except Exception:
            pass  # frozen surface is also acceptable
        self.assertEqual(g.prepare("move_value", {"amount": 1},
                                   {"quota": 9}, state_version=1)[1],
                         "approval_required")

    def test_source_doc_nested_mutation_cannot_downgrade(self):
        d = doc()
        g = gate(policy=d)
        d["policy"]["move_value"]["approval"] = None
        d["tools"][2]["effect"] = "read"
        self.assertEqual(g.prepare("move_value", {"amount": 1},
                                   {"quota": 9}, state_version=1)[1],
                         "approval_required")
        tok, code = g.prepare("move_value", {"amount": 1},
                              {"quota": 9}, approver="alice", state_version=1)
        self.assertEqual(code, "ok")

    def test_check_cannot_mutate_approved_args(self):
        args, calls = {"amount": 1}, [0]
        def mut(t, a, s):
            calls[0] += 1
            if calls[0] > 1:
                a["amount"] = 999
            return None
        g = gate(check=mut)
        tok, _ = g.prepare("move_value", args, {"quota": 9},
                           approver="alice", state_version=1)
        ok, result = g.commit(tok, "move_value", args, {"quota": 9},
                              lambda: args["amount"], state_version=1)
        self.assertEqual((ok, result), (True, 1))
        self.assertEqual(args, {"amount": 1})


class StrictPolicyShape(unittest.TestCase):
    def test_unknown_bare_field_refused(self):
        with self.assertRaises(ValueError):
            TwoPhaseGate(lambda t, a, s: None,
                         policy={"x": {"effect": "read",
                                       "approvall": "each-time"}})

    def test_conflicting_entry_register_effect_refused(self):
        d = doc()
        d["policy"]["get_x"]["register"] = ".san"
        d["policy"]["get_x"]["effect"] = "write"
        with self.assertRaises(ValueError):
            gate(policy=d)

    def test_unknown_doc_fields_and_version_refused(self):
        for mutate in (
                lambda d: d.update(surprise=True),
                lambda d: d.update(hum="9.9"),
                lambda d: d.update(default_approval="bogus"),
                lambda d: d["tools"][1].update(surprise=True),
                lambda d: d["tools"][1].pop("register"),
                lambda d: d["policy"]["get_x"].update(guards="nope")):
            d = doc()
            mutate(d)
            with self.assertRaises(ValueError):
                gate(policy=d)

    def test_owner_override_conflict_refused(self):
        with self.assertRaises(ValueError):
            gate(owner="mallory")

    def test_authority_owner_mismatch_refused(self):
        with self.assertRaises(ValueError):
            gate(authority=humc.OwnerAuthority("mallory"))


class AuditIntegrity(unittest.TestCase):
    def test_truncation_and_forgery_detected(self):
        a = Audit()
        a.record("prepare", "t", "ok", "a" * 64)
        a.record("commit", "t", "ok", "a" * 64)
        exported, head, n = a.export()
        self.assertTrue(a.verify())
        self.assertTrue(a.verify(exported, expected_head=head,
                                 expected_len=n))
        # Truncated export fails against the anchored head/length.
        self.assertFalse(a.verify(exported[:1], expected_head=head,
                                  expected_len=n))
        # Rewriting history (even with a self-consistent unkeyed
        # hash chain) fails: entries are HMAC-bound.
        forged = copy.deepcopy(exported)
        forged[0]["code"] = "guard_failed"
        self.assertFalse(a.verify(forged, expected_head=head,
                                  expected_len=n))
        # Mutating the exported copy cannot touch the live log.
        exported.pop()
        self.assertTrue(a.verify())
        self.assertEqual(len(a.entries), 2)

    def test_malformed_entries_verify_false_not_crash(self):
        a = Audit()
        a.record("prepare", "t", "ok", "a" * 64)
        for bad in ([None], ["x"], [{"seq": True}], "nope", 42):
            self.assertFalse(a.verify(bad))

    def test_surrogate_tool_structured_refusal(self):
        g = gate()
        self.assertEqual(g.prepare("bad\ud800", {}, {})[1],
                         "unknown_tool")
        self.assertTrue(g.audit.verify())


class MalformedInputs(unittest.TestCase):
    def test_huge_int_structured_refusal(self):
        g = gate()
        self.assertEqual(g.prepare("get_x", {"v": 10 ** 5000}, {})[1],
                         "bad_args")
        with self.assertRaises(PT.Refuse):
            PT.policy_hash({"x": 10 ** 5000})

    def test_shared_dag_budget(self):
        x = [1]
        for _ in range(30):
            x = [x, x]
        g = gate()
        self.assertEqual(g.prepare("get_x", {"v": x}, {})[1],
                         "bad_args")
        with self.assertRaises(PT.Refuse):
            PT.policy_hash({"x": x})

    def test_state_nonfinite_key_and_deep_state(self):
        g = gate()
        self.assertEqual(
            g.prepare("get_x", {"v": 1}, {float("nan"): 1})[1],
            "non_finite")
        deep, cur = {}, None
        cur = deep
        for _ in range(5000):
            cur["x"] = {}
            cur = cur["x"]
        # Deep state must not crash the gate (iterative scan);
        # ok or a structured refusal are both acceptable.
        self.assertIn(g.prepare("get_x", {"v": 1}, deep)[1],
                      ("ok", "non_finite", "bad_args", "bad_policy",
                       "execution_failed"))
        self.assertTrue(g.audit.verify())

    def test_check_returning_ok_is_bad_policy(self):
        g = gate(check=lambda t, a, s: "ok")
        self.assertEqual(g.prepare("get_x", {"v": 1}, {}),
                         (None, "bad_policy"))

    def test_prepare_spent_snapshot_commit_needs_fresh_version(self):
        # Preparing against a spent snapshot is legitimate (commit
        # may use a fresher version); committing against the spent
        # version itself refuses stale and does not consume.
        d, auth = doc(), humc.OwnerAuthority("alice")
        g = gate(policy=d, authority=auth)
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        tok, _ = g.prepare("move_value", {"amount": 1}, {"quota": 9},
                           approval=grant, state_version=7)
        self.assertTrue(g.commit(tok, "move_value", {"amount": 1},
                                 {"quota": 9}, lambda: 1,
                                 state_version=7)[0])
        grant2 = auth.issue(d, "move_value", {"amount": 1}, "alice")
        tok2, code = g.prepare("move_value", {"amount": 1},
                               {"quota": 9}, approval=grant2,
                               state_version=7)
        self.assertEqual(code, "ok")
        self.assertEqual(g.commit(tok2, "move_value", {"amount": 1},
                                  {"quota": 9}, lambda: 1,
                                  state_version=7),
                         (False, "stale_snapshot"))
        self.assertEqual(g.commit(tok2, "move_value", {"amount": 1},
                                  {"quota": 9}, lambda: 1,
                                  state_version=8), (True, 1))

class LockRobustness(unittest.TestCase):
    def test_broken_clock_structured_refusal(self):
        class BadClock:
            def now_ns(self):
                return 1.5
        lm = LockManager(clock=BadClock())
        self.assertEqual(lm.open("a"), ("refused", "not_owner"))
        self.assertEqual(lm.heartbeat("a"), "not_owner")

    def test_evil_session_structured_refusal(self):
        class Evil:
            def __hash__(self):
                raise RuntimeError("boom")
        lm = LockManager(clock=MonotonicClock())
        self.assertEqual(lm.open(Evil()), ("refused", "not_owner"))
        self.assertEqual(lm.open("a"), ("owner", "ok"))
        self.assertEqual(lm.kick("a", Evil()), "ok")
        self.assertEqual(lm.close(Evil()), set())


class TranslationStrictness(unittest.TestCase):
    def test_verify_type_lookalike_rejected(self):
        d = doc()
        st = PT.translate(d, "get_x")
        for mutate in (
                lambda s: s.update(agent_base=9.0),
                lambda s: s["params"][0].update(required=0,
                                                has_default=1),
                lambda s: s["params"][0].update(default=True)):
            fake = copy.deepcopy(st)
            mutate(fake)
            self.assertFalse(PT.verify(d, "get_x", fake,
                                       PT.policy_hash(st)))

    def test_agent_false_and_unknown_hum_refused(self):
        for mutate in (lambda d: d.update(agent=False),
                       lambda d: d.update(hum="9.9")):
            d = doc()
            mutate(d)
            with self.assertRaises(PT.Refuse):
                PT.translate(d, "get_x")

    def test_solidity_emission_bounds(self):
        d = doc()
        d["policy"]["move_value"]["caps"] = [
            {"kind": "calls", "max": 20000, "per": "hour"}]
        with self.assertRaises(PT.Refuse):
            PT.translate_solidity(d, "move_value",
                                  state_index={"quota": 0})
        d = doc()
        with self.assertRaises(PT.Refuse):
            PT.translate_solidity(d, "move_value",
                                  state_index={"quota": 300})
        d["policy"]["move_value"]["caps"] = [
            {"kind": "calls", "max": 0, "per": "hour"}]
        with self.assertRaises(PT.Refuse):
            PT.translate_solidity(d, "move_value",
                                  state_index={"quota": 0})

    def test_solidity_default_kinds_and_policy_hash(self):
        src = ("owner alice\nowner approval exact-args single-use\n"
               ".kun get_n(v: number = 1) -> number { read }\n"
               ".kun get_d(v: number = 5) -> number { read }\n"
               ".san move_value(amount: integer) -> boolean "
               "{ move }\n")
        d = humc.compile_source(src)
        # decimal is a translation-level type (compiler emits
        # number/logos); hand-set it as a compiled doc could carry.
        for t in d["tools"]:
            if t["name"] == "get_d":
                t["params"][0]["type"] = "decimal"
        sol_n = PT.translate_solidity(d, "get_n")
        self.assertEqual(sol_n["params"][0]["typeKind"], 8)
        self.assertEqual(sol_n["params"][0]["defaultValue"]["kind"], 8)
        sol_d = PT.translate_solidity(d, "get_d")
        self.assertEqual(sol_d["params"][0]["typeKind"], 7)
        self.assertEqual(sol_d["params"][0]["defaultValue"]["kind"], 7)
        # policyHash is computed, not a zero placeholder, and the
        # translation hash is a 0x bytes32 like every other hash.
        self.assertNotEqual(sol_n["policyHash"], "0x" + "00" * 32)
        self.assertTrue(sol_n["translationHash"].startswith("0x"))
        self.assertEqual(len(sol_n["translationHash"]), 66)
        self.assertEqual(sol_n["header"]["policyHash"],
                         sol_n["policyHash"])


class TransportBinding(unittest.TestCase):
    def test_no_authority_transport_verify_required(self):
        seen = []
        def verify(who, tool, args_hash):
            seen.append((who, tool))
            return who == "alice"
        g = gate(transport_verify=verify)
        self.assertEqual(g.prepare("move_value", {"amount": 1},
                                   {"quota": 9},
                                   approver="alice", state_version=1)[1], "ok")
        self.assertEqual(seen, [("alice", "move_value")])
        g2 = gate(transport_verify=lambda who, t, h: False)
        self.assertEqual(g2.prepare("move_value", {"amount": 1},
                                    {"quota": 9},
                                    approver="alice", state_version=1)[1],
                         "approval_required")

    def test_grant_bearer_bound_to_approver_transport(self):
        d, auth = doc(), humc.OwnerAuthority("alice")
        g = gate(policy=d, authority=auth,
                 transport_verify=lambda who, t, h: who == "alice")
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        # Bearer without the authenticated approver session refuses
        # and does not consume the grant.
        self.assertEqual(g.prepare("move_value", {"amount": 1},
                                   {"quota": 9}, approval=grant, state_version=1)[1],
                         "approval_required")
        tok, code = g.prepare("move_value", {"amount": 1},
                              {"quota": 9}, approval=grant,
                              approver="alice", state_version=1)
        self.assertEqual(code, "ok")
        self.assertTrue(tok)


class DurableRate(unittest.TestCase):
    CAPS = [{"kind": "calls", "max": 2, "per": "hour"}]

    def counter(self, path, wall):
        return DurableRateCounter(path, key=b"k" * 32,
                                  wall_clock=lambda: wall[0])

    def test_persistence_across_restart_and_refund(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(pathlib.Path(td) / "rate.json")
            wall = [1_000_000.0]
            rc = self.counter(path, wall)
            self.assertIsNone(rc.reserve("t", self.CAPS, 0.0))
            self.assertIsNone(rc.reserve("t", self.CAPS, 1.0))
            # New instance (restart) sees the spent slots.
            rc2 = self.counter(path, wall)
            self.assertIsNotNone(rc2.reserve("t", self.CAPS, 0.0))
            self.assertEqual(rc2.count("t", "hour", 0.0), 2)
            # Bare refund after restart (no pending receipt) is
            # refused: it must not resurrect quota.
            rc2.refund("t", 0.0, self.CAPS)
            rc3 = self.counter(path, wall)
            self.assertEqual(rc3.count("t", "hour", 0.0), 2)
            self.assertIsNotNone(rc3.reserve("t", self.CAPS, 0.0))
            # Window expiry by wall clock.
            wall[0] += 3601
            self.assertIsNone(rc3.reserve("t", self.CAPS, 10.0))

    def test_corruption_and_tamper_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "rate.json"
            wall = [1_000_000.0]
            rc = self.counter(str(path), wall)
            self.assertIsNone(rc.reserve("t", self.CAPS, 0.0))
            path.write_text('{"v": 1, "hits": []}')
            with self.assertRaises(ValueError):
                self.counter(str(path), wall)
            # Corruption after construction: reserve refuses.
            rc2_path = str(pathlib.Path(td) / "rate2.json")
            rc2 = self.counter(rc2_path, wall)
            self.assertIsNone(rc2.reserve("t", self.CAPS, 0.0))
            pathlib.Path(rc2_path).write_text("garbage")
            self.assertIsNotNone(rc2.reserve("t", self.CAPS, 1.0))

    def test_wall_rewind_refused(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(pathlib.Path(td) / "rate.json")
            wall = [1_000_000.0]
            rc = self.counter(path, wall)
            self.assertIsNone(rc.reserve("t", self.CAPS, 0.0))
            wall[0] -= 10
            self.assertIsNotNone(rc.reserve("t", self.CAPS, 1.0))
            rc2 = self.counter(path, wall)
            self.assertIsNotNone(rc2.reserve("t", self.CAPS, 0.0))

    def test_concurrent_instances_one_last_slot(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(pathlib.Path(td) / "rate.json")
            wall = [1_000_000.0]
            caps = [{"kind": "calls", "max": 1, "per": "hour"}]
            results, barrier = [], threading.Barrier(8)
            def go():
                rc = self.counter(path, wall)
                barrier.wait()
                results.append(rc.reserve("t", caps, 0.0) is None)
            threads = [threading.Thread(target=go) for _ in range(8)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            self.assertEqual(results.count(True), 1)


if __name__ == "__main__":
    unittest.main()
