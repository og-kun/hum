# Round-4 audit closure tests: authority-only grants, exact-args
# canon, downgrade refusal, reentrancy/exception, duplicate clauses,
# defaults, privilege diff, strict translation, binary/decimal
# bounds, malformed guard/cap, rate clock, lock identity,
# single-use consumption consistency, delegates, CLI strictness.
# (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
import copy
import math
import pathlib
import sys
import threading
import unittest
from fractions import Fraction

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
import hum_binary_reconciled as B
import hum_decimal as D
import humc
import policy_translation as PT
from hum_error_registry import Deadline, MonotonicClock, code_for_id, lookup
from hum_toctou import Audit, LockManager, TwoPhaseGate, LocalAssertedTransport
_LegacyGate = TwoPhaseGate
def TwoPhaseGate(check, *a, **kw):
    kw.setdefault('transport_verify', LocalAssertedTransport())
    kw.setdefault('allow_asserted_state_version', True)
    kw.setdefault('rate_state', humc.RateCounter())
    return _LegacyGate(check, *a, **kw)
def _sim(*a, **kw):
    kw.setdefault('state', {})
    kw.setdefault('state_version', 1)
    return humc.simulate_call(*a, **kw)

SRC = """
agent test base logos
owner alice
owner approval exact-args single-use
.chan log_skip(reason: string) -> object { stream } [effect channel]
.kun get_x(v: logos = 0.1@3) -> number { read } [guard v<0.2@3, cap v<=0.5]
.san move_value(amount: integer) -> boolean | err { move } [guard amount<=state.quota, cap amount<=1000, on_err log_skip]
"""


def doc():
    return humc.compile_source(SRC)


class AuthorityOnlyGrants(unittest.TestCase):
    def test_approver_string_unavailable_with_authority(self):
        d, auth = doc(), humc.OwnerAuthority("alice")
        gate = TwoPhaseGate(lambda t, a, s: None, clock=MonotonicClock(),
                            policy=d, authority=auth)
        # Owner string, boolean, and no approval all refuse: grant only.
        for kw in ({"approver": "alice"}, {"approval": "alice"},
                   {"approval": True}, {}):
            self.assertEqual(
                gate.prepare("move_value", {"amount": 1},
                             {"quota": 9}, **kw, state_version=1)[1],
                "approval_required")
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        tok, code = gate.prepare("move_value", {"amount": 1},
                                 {"quota": 9}, approval=grant,
                                 approver="mallory", state_version=1)
        self.assertEqual(code, "ok")
        self.assertTrue(tok)

    def test_approver_string_only_without_authority(self):
        d = doc()
        gate = TwoPhaseGate(lambda t, a, s: None, clock=MonotonicClock(),
                            policy=d)
        self.assertEqual(gate.prepare("move_value", {"amount": 1},
                                      {"quota": 9},
                                      approver="alice", state_version=1)[1], "ok")
        self.assertEqual(gate.prepare("move_value", {"amount": 1},
                                      {"quota": 9},
                                      approver=True, state_version=1)[1],
                         "approval_required")

    def test_delegate_grant_works(self):
        d = doc()
        auth = humc.OwnerAuthority(
            "alice", verify=lambda who, tool, args: who in
            ("alice", "delegate-bob"))
        grant = auth.issue(d, "move_value", {"amount": 5},
                           "delegate-bob")
        ok, code, _ = _sim(
            d, "move_value", {"amount": 5}, humc.AuditLog(),
            approval=grant, authority=auth, state={"quota": 9})
        self.assertEqual((ok, code), (True, "ok"))
        with self.assertRaises(ValueError):
            auth.issue(d, "move_value", {"amount": 5}, "mallory")

    def test_approval_binding_requires_approval_on_read(self):
        d = doc()
        d["policy"]["get_x"]["approval"] = "each-time"
        auth = humc.OwnerAuthority("alice")
        ok, code, _ = _sim(d, "get_x", {"v": 0},
                                         humc.AuditLog(),
                                         authority=auth)
        self.assertEqual((ok, code), (False, "approval_required"))
        grant = auth.issue(d, "get_x", {"v": 0}, "alice")
        ok, code, _ = _sim(
            d, "get_x", {"v": 0}, humc.AuditLog(), approval=grant,
            authority=auth)
        self.assertEqual((ok, code), (True, "ok"))
        gate = TwoPhaseGate(lambda t, a, s: None,
                            clock=MonotonicClock(), policy=d,
                            authority=auth)
        self.assertEqual(gate.prepare("get_x", {"v": 0}, {})[1],
                         "approval_required")


class ExactArgsCanon(unittest.TestCase):
    def test_type_tagged_hashes_distinct(self):
        h = humc._args_hash
        pairs = [({1: "a"}, {"1": "a"}), ({True: "a"}, {1: "a"}),
                 ({"a": (1, 2)}, {"a": [1, 2]}),
                 ({"a": Fraction(1, 2)},
                  {"a": {"$rational": [1, 2]}}),
                 ({"a": 1}, {"a": 1.0}), ({"a": 1}, {"a": True}),
                 ({"a": -0.0}, {"a": 0.0})]
        for a, b in pairs:
            self.assertNotEqual(h(a), h(b), f"{a!r} vs {b!r}")
        # humc and toctou manifest hashes agree.
        import hum_toctou
        self.assertEqual(humc._manifest_hash(doc()),
                         hum_toctou._hash(doc()))

    def test_circular_set_nonjson_structured_refusal(self):
        d = doc()
        circ = {}
        circ["self"] = circ
        for bad in (circ, {"v": {1, 2}}, {"v": b"bytes"},
                    {"v": object()}):
            ok, code, _ = _sim(
                d, "get_x", bad, humc.AuditLog())
            self.assertEqual((ok, code), (False, "bad_args"))
        gate = TwoPhaseGate(lambda t, a, s: None,
                            clock=MonotonicClock(), policy=d)
        self.assertEqual(gate.prepare("get_x", circ, {})[1],
                         "bad_args")
        self.assertEqual(gate.prepare("get_x", {"v": {1}}, {})[1],
                         "bad_args")
        self.assertEqual(
            gate.prepare("get_x", {"v": float("nan")}, {})[1],
            "non_finite")


class DowngradeRefusal(unittest.TestCase):
    def test_unknown_and_duplicate_effect_tool(self):
        d = doc()
        d["tools"][1]["effect"] = "admin"
        self.assertEqual(_sim(
            d, "get_x", {"v": 0}, humc.AuditLog())[1], "bad_policy")
        d = doc()
        d["tools"].append(dict(d["tools"][1]))  # duplicate get_x
        self.assertEqual(_sim(
            d, "get_x", {"v": 0}, humc.AuditLog())[1], "bad_policy")
        d = doc()
        d["tools"][2]["effect"] = "read"  # .san read: gated, not bad
        self.assertEqual(_sim(
            d, "move_value", {"amount": 1}, humc.AuditLog(),
            state={"quota": 9})[1], "approval_required")
        with self.assertRaises(ValueError):
            TwoPhaseGate(lambda t, a, s: None,
                         policy={"w": {"effect": "bogus",
                                       "approval": "each-time"}})
        with self.assertRaises(ValueError):
            TwoPhaseGate(lambda t, a, s: None,
                         policy={"w": {"register": ".kun",
                                       "effect": "write",
                                       "approval": "each-time"}})


class SameSnapshotReentrancy(unittest.TestCase):
    def gate(self, check=lambda t, a, s: None):
        d = doc()
        return TwoPhaseGate(check, clock=MonotonicClock(), policy=d)

    def test_reentrant_commit_refused_and_version_reserved(self):
        gate = self.gate()
        tok, _ = gate.prepare("move_value", {"amount": 1},
                              {"quota": 9}, approver="alice",
                              state_version=7)
        tok2, _ = gate.prepare("move_value", {"amount": 1},
                               {"quota": 9}, approver="alice",
                               state_version=7)
        inner = []
        def execute():
            inner.append(gate.commit(tok2, "move_value",
                                     {"amount": 1}, {"quota": 9},
                                     lambda: "inner",
                                     state_version=8))
            return "outer"
        ok, result = gate.commit(tok, "move_value", {"amount": 1},
                                 {"quota": 9}, execute,
                                 state_version=7)
        self.assertEqual((ok, result), (True, "outer"))
        self.assertEqual(inner, [(False, "reentrant_commit")])
        # Same snapshot version is now spent for tok2 too.
        self.assertEqual(gate.commit(tok2, "move_value",
                                     {"amount": 1}, {"quota": 9},
                                     lambda: "x", state_version=7),
                         (False, "stale_snapshot"))
        self.assertTrue(gate.audit.verify())

    def test_execute_exception_audits_and_reserves(self):
        gate = self.gate()
        tok, _ = gate.prepare("move_value", {"amount": 1},
                              {"quota": 9}, approver="alice",
                              state_version=3)
        def boom():
            raise RuntimeError("disk on fire")
        self.assertEqual(gate.commit(tok, "move_value",
                                     {"amount": 1}, {"quota": 9},
                                     boom, state_version=3),
                         (False, "execution_failed"))
        self.assertEqual(gate.audit.entries[-1]["code"],
                         "execution_failed")
        # Token spent, version reserved: no same-snapshot retry.
        tok2, _ = gate.prepare("move_value", {"amount": 1},
                               {"quota": 9}, approver="alice",
                               state_version=3)
        self.assertEqual(gate.commit(tok2, "move_value",
                                     {"amount": 1}, {"quota": 9},
                                     lambda: "x", state_version=3)[1],
                         "stale_snapshot")
        self.assertTrue(gate.audit.verify())

    def test_guard_failure_consumes_nothing(self):
        state = {"ok": False}
        gate = self.gate(lambda t, a, s: None if s.get("ok")
                         else "guard_failed")
        d, auth = doc(), humc.OwnerAuthority("alice")
        gate2 = TwoPhaseGate(lambda t, a, s: None if s.get("ok")
                             else "guard_failed",
                             clock=MonotonicClock(), policy=d,
                             authority=auth)
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        # Prepare guard failure: grant not consumed, retry works.
        self.assertEqual(gate2.prepare("move_value", {"amount": 1},
                                       state, approval=grant, state_version=1)[1],
                         "guard_failed")
        state["ok"] = True
        tok, code = gate2.prepare("move_value", {"amount": 1}, state,
                                  approval=grant, state_version=1)
        self.assertEqual(code, "ok")
        # Commit guard failure: token not consumed, retry works.
        state["ok"] = False
        self.assertEqual(gate2.commit(tok, "move_value",
                                      {"amount": 1}, state,
                                      lambda: 1, state_version=1),
                         (False, "guard_failed_commit"))
        state["ok"] = True
        self.assertEqual(gate2.commit(tok, "move_value",
                                      {"amount": 1}, state,
                                      lambda: 1, state_version=1), (True, 1))
        # humc simulate: guard failure does not consume either.
        grant2 = auth.issue(d, "move_value", {"amount": 1}, "alice")
        self.assertEqual(_sim(
            d, "move_value", {"amount": 1}, humc.AuditLog(),
            approval=grant2, authority=auth,
            state={"quota": 0})[1], "guard_failed")
        self.assertEqual(_sim(
            d, "move_value", {"amount": 1}, humc.AuditLog(),
            approval=grant2, authority=auth,
            state={"quota": 9})[1], "ok")


class CompileDuplicatesAndDefaults(unittest.TestCase):
    def test_duplicate_clauses(self):
        for src in (
                "owner a\n.san w(x: integer) { write } "
                "[effect write, effect write, approval each-time]\n",
                "owner a\n.san w(x: integer) { write } "
                "[approval each-time, approval exact-args]\n",
                "owner a\nowner approval each-time\n"
                "owner approval exact-args\n"
                ".san w(x: integer) { write }\n",
                "owner a\nowner b\n.kun get_x() { read }\n"):
            with self.assertRaises(humc.CompileError, msg=src):
                humc.compile_source(src)

    def test_defaults_validated(self):
        for src in (".kun get_x(v: integer = 1.5) { read }\n",
                    ".kun get_x(v: string = null) { read }\n",
                    ".kun get_x(v: boolean = 1) { read }\n",
                    ".kun get_x(v: array = 1) { read }\n"):
            with self.assertRaises(humc.CompileError, msg=src):
                humc.compile_source(src)
        # Hand-built doc: NaN / wrong-typed / over-cap defaults
        # refuse at call time when the arg is omitted.
        d = doc()
        p = d["tools"][1]["params"][0]
        for bad_default in (float("nan"), "text", 100):
            p["default"] = bad_default
            ok, code, _ = _sim(d, "get_x", {},
                                             humc.AuditLog())
            self.assertFalse(ok, bad_default)
            self.assertIn(code, ("bad_args", "cap_exceeded",
                                 "guard_failed"))

    def test_absent_capped_param_fails(self):
        src = (".kun get_x(v: integer, w: integer) { read } "
               "[cap w<=5]\n")
        d = humc.compile_source(src)
        # w required here; make it optional-without-default by hand.
        d["tools"][0]["params"][1]["required"] = False
        ok, code, _ = _sim(d, "get_x", {"v": 1},
                                         humc.AuditLog())
        self.assertEqual((ok, code), (False, "cap_exceeded"))


class PrivilegeDiff(unittest.TestCase):
    def test_owner_type_error_logos_widening(self):
        base = doc()
        cases = []
        d = copy.deepcopy(base); d["owner"] = "mallory"; cases.append(d)
        d = copy.deepcopy(base)
        d["tools"][2]["params"][0]["type"] = "number"; cases.append(d)
        d = copy.deepcopy(base)
        d["tools"][2]["params"][0]["type"] = "any"; cases.append(d)
        d = copy.deepcopy(base)
        d["tools"][2]["params"][0]["required"] = False
        cases.append(d)
        d = copy.deepcopy(base)
        d["policy"]["get_x"]["logos_params"] = []; cases.append(d)
        d = copy.deepcopy(base)
        d["policy"]["move_value"]["errors"]["on_err"] = None
        d["policy"]["get_x"]["errors"] = {"codes": ["x"],
                                          "on_err": None}
        cases.append(d)
        for i, changed in enumerate(cases):
            _, _, esc = humc.diff_manifests(base, changed)
            self.assertTrue(esc, f"case {i} must escalate")
        _, _, esc = humc.diff_manifests(base, copy.deepcopy(base))
        self.assertFalse(esc)
        # Declared codes -> any-error is widening.
        old2 = copy.deepcopy(base)
        old2["policy"]["move_value"]["errors"]["codes"] = ["disk"]
        _, _, esc = humc.diff_manifests(old2, base)
        self.assertTrue(esc)


class AuditLocks(unittest.TestCase):
    def test_concurrent_audit_chain(self):
        for audit, record in (
                (Audit(), lambda a, i: a.record("prepare", "t",
                                                "ok", str(i))),
                (humc.AuditLog(),
                 lambda a, i: a.record("allowed", "t", {"i": i}))):
            threads = [threading.Thread(
                target=lambda i=i: [record(audit, i)
                                    for _ in range(25)])
                for i in range(8)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            self.assertEqual(len(audit.entries), 200)
            self.assertEqual([e["seq"] for e in audit.entries],
                             list(range(200)))
            self.assertTrue(audit.verify())


class PolicyTranslationStrict(unittest.TestCase):
    def test_malformed_docs_refuse(self):
        base = doc()
        mutations = [
            lambda d: d["tools"].append(dict(d["tools"][1])),
            lambda d: d["tools"][1].update(effect="bogus"),
            lambda d: d["tools"][2].update(register=".kun"),
            lambda d: d["policy"].pop("get_x"),
            lambda d: d["policy"].update(extra={}),
            lambda d: d["tools"][1]["params"][0].update(type="bogus"),
            lambda d: d["tools"][1]["params"][0].update(
                required="yes"),
            lambda d: d["policy"]["get_x"]["guards"][0].pop("value"),
            lambda d: d["policy"]["get_x"]["guards"][0].update(
                state="quota"),
            lambda d: d["policy"]["get_x"]["caps"][0].update(
                max="lots"),
            lambda d: d["policy"]["get_x"]["caps"][0].pop("max"),
            lambda d: d["policy"]["move_value"].update(
                errors={"codes": ["Bad Code"], "on_err": None}),
            lambda d: d["policy"]["move_value"]["errors"].update(
                on_err="get_x"),
            lambda d: d.update(owner=123),
            lambda d: d["policy"]["get_x"].update(surprise=True),
        ]
        for i, mutate in enumerate(mutations):
            d = copy.deepcopy(base)
            mutate(d)
            with self.assertRaises(PT.Refuse, msg=f"case {i}"):
                PT.translate(d, "get_x" if i != 12 else "move_value")
        self.assertFalse(PT.verify(base, "get_x", {"x": {1, 2}},
                                   "0" * 64))
        with self.assertRaises(PT.Refuse):
            PT.policy_hash({"x": {1, 2}})
        circ = {}
        circ["self"] = circ
        with self.assertRaises(PT.Refuse):
            PT.policy_hash(circ)


class BinaryAndDecimal(unittest.TestCase):
    def test_version_type_strict(self):
        for bad in (True, 1.0, 2.0, "2", None):
            with self.assertRaises(B.Refuse, msg=repr(bad)):
                B.frame(1, version=bad)
            with self.assertRaises(B.Refuse, msg=repr(bad)):
                B.decode(B.encode(1), version=bad)
            with self.assertRaises(B.Refuse, msg=repr(bad)):
                B.signing_bytes(1, version=bad)

    def test_schema_expect_validation(self):
        bound = B.SchemaBound(b"\x01" * 32, "tool", 1, 5)
        data = B.encode(bound)
        for bad_expect in ((b"\x01" * 31, "tool", 1),
                           ("x" * 32, "tool", 1),
                           (b"\x01" * 32, "tool", True),
                           (b"\x01" * 32, "tool", 1.0),
                           (b"\x01" * 32, 5, 1),
                           (b"\x01" * 32, "tool"),
                           "nope"):
            with self.assertRaises(B.Refuse, msg=repr(bad_expect)):
                B.decode(data, expect_schema=bad_expect)
            self.assertFalse(B.verify_schema_bound(
                bound, *(bad_expect if isinstance(bad_expect, tuple)
                         and len(bad_expect) == 3
                         else (None, None, None))))
        self.assertEqual(
            B.decode(data, expect_schema=(b"\x01" * 32, "tool", 1)),
            bound)
        with self.assertRaises(B.Refuse):
            B.decode(B.encode(1), known_extensions="abc")
        with self.assertRaises(B.Refuse):
            B.unframe(B.frame(1), max_size="big")

    def test_decimal_i128_and_bad_operands(self):
        big = D.parse_literal(str((1 << 127) - 1))
        with self.assertRaises(B.Refuse):
            D.add(big, D.parse_literal("1"))
        with self.assertRaises(B.Refuse):
            D.parse_literal(str(1 << 127))
        with self.assertRaises(B.Refuse):
            D.mul(big, D.parse_literal("2"))
        for bad in (1.5, "1.5", None, float("nan")):
            with self.assertRaises(B.Refuse):
                D.sub(D.parse_literal("1"), bad)
            with self.assertRaises(B.Refuse):
                D.add(bad, D.parse_literal("1"))
        with self.assertRaises(B.Refuse):
            D.assign(D.parse_literal("1"), 2, mode="bogus")
        try:
            D.div(D.parse_literal("1"), D.parse_literal("0"),
                  2, "half_even")
            self.fail("div by zero must refuse")
        except B.Refuse as e:
            self.assertEqual(e.code, "decimal_inexact")


class MalformedGuardCapRateLock(unittest.TestCase):
    def test_malformed_guard_cap_structured(self):
        d = doc()
        d["policy"]["get_x"]["guards"] = [{"param": "v", "op": "<"}]
        ok, code, _ = _sim(d, "get_x", {"v": 0},
                                         humc.AuditLog())
        self.assertEqual((ok, code), (False, "guard_failed"))
        d = doc()
        d["policy"]["get_x"]["caps"] = [{"kind": "allowlist",
                                         "param": "v"}]
        ok, code, _ = _sim(d, "get_x", {"v": 0},
                                         humc.AuditLog())
        self.assertEqual((ok, code), (False, "cap_exceeded"))
        d = doc()
        d["policy"]["get_x"]["guards"] = "nope"
        self.assertEqual(_sim(
            d, "get_x", {"v": 0}, humc.AuditLog())[1], "bad_policy")

    def test_rate_clock_rewind_refused(self):
        rc = humc.RateCounter()
        caps = [{"kind": "calls", "max": 1, "per": "hour"}]
        self.assertIsNone(rc.reserve("t", caps, 100.0))
        # Rewind cannot resurrect the spent slot.
        self.assertIsNotNone(rc.reserve("t", caps, 50.0))
        self.assertIsNotNone(rc.reserve("t", caps, 100.0))
        rc2 = humc.RateCounter()
        self.assertIsNone(rc2.reserve("t", caps, 0.0))
        self.assertIsNotNone(rc2.reserve("t", caps, float("nan")))

    def test_lock_identity_and_expired_close(self):
        clock = MonotonicClock()
        lm = LockManager(clock=clock, ttl_ns=100)
        self.assertEqual(lm.open(1), ("owner", "ok"))
        self.assertEqual(lm.open(True)[0], "subordinate")
        self.assertEqual(lm.open(1.0)[0], "subordinate")
        self.assertEqual(lm.open("1")[0], "subordinate")
        self.assertEqual(lm.heartbeat(True), "not_owner")
        self.assertEqual(lm.heartbeat(1), "ok")
        self.assertEqual(lm.open(None), ("refused", "not_owner"))
        self.assertEqual(lm.open([1]), ("refused", "not_owner"))
        clock.advance(101)
        # Expired owner close cascades nothing; lock already lapsed.
        self.assertEqual(lm.close(1), {1})
        self.assertEqual(lm.open("next"), ("owner", "ok"))
        self.assertEqual(lm.heartbeat(None), "not_owner")
        self.assertEqual(lm.kick(None, "next"), "not_owner")
        self.assertEqual(lm.close(None), set())


class ErrorsAndCli(unittest.TestCase):
    def test_registry_type_strict_and_deadline_latch(self):
        with self.assertRaises(ValueError):
            lookup(["guard_failed"])
        with self.assertRaises(ValueError):
            code_for_id(True)
        with self.assertRaises(ValueError):
            code_for_id(1.0)
        self.assertEqual(lookup("clock_rewind")["code"],
                         "clock_rewind")
        clock = MonotonicClock()
        deadline = Deadline(clock, 10)
        clock.advance(10)
        self.assertTrue(deadline.expired())
        clock._mono = 0  # hostile rewind cannot resurrect
        self.assertTrue(deadline.expired())
        self.assertEqual(deadline.remaining_ns(), 0)

    def test_cli_unknown_flags_and_owner_required(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        tmp = pathlib.Path(__file__).parent / "_round4_cli.hum"
        try:
            tmp.write_text(
                "owner approval exact-args single-use\n"
                ".san write_note(text: string) { write }\n")
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                # No owner in policy: --approve-as cannot self-approve.
                self.assertEqual(humc.main(
                    ["call", str(tmp), "write_note",
                     "--approve-as", "mallory",
                     "--args", '{"text": "x"}']), 1)
                self.assertEqual(humc.main(
                    ["call", str(tmp), "write_note", "--bogus"]), 2)
                self.assertEqual(humc.main(
                    ["compile", str(tmp), "--tools-onlyy"]), 2)
                self.assertEqual(humc.main(["verbs", "extra"]), 2)
                self.assertEqual(humc.main(
                    ["call", str(tmp), "write_note",
                     "--args"]), 2)
                self.assertEqual(humc.main(
                    ["check", str(tmp)]), 2)
        finally:
            tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
