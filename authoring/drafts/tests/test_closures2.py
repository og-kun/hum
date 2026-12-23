# Restored suite (20 tests): prior closures, adapted to round-3
# policy-derived auth (grants, not caller booleans). Count unchanged.
import pathlib, sys, threading, time, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
import humc, hum_binary_reconciled as B, hum_decimal as D
import policy_translation as PT
from hum_error_registry import MonotonicClock, Deadline
from hum_toctou import TwoPhaseGate, LockManager, LocalAssertedTransport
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
agent test base 9
owner alice
owner approval exact-args single-use
.chan log_skip(reason: string) -> object { stream skipped work } [effect channel]
.kun get_note(id: string) -> object | err(not_found|locked) { read } [cap id<=64, on_err log_skip]
.san write_note(title: string, body: string) -> boolean | err { write } [cap body<=65536, cap calls<=2/hour, cap calls<=3/day, on_err log_skip]
.kun pick(mode: string) -> object { pick } [effect read, guard mode!=live]
"""

AUTH = humc.OwnerAuthority("alice")
def grant(doc, tool, args):
    return AUTH.issue(doc, tool, args, "alice")

class ErrorUnion(unittest.TestCase):
    def setUp(self): self.doc = humc.compile_source(SRC)
    def test_declared_undeclared_bare_approval_first(self):
        a = humc.AuditLog()
        self.assertEqual(_sim(self.doc, "get_note",
            {"id": "x"}, a, outcome={"error": "not_found"})[1],
            "err:not_found")
        self.assertEqual(_sim(self.doc, "get_note",
            {"id": "x"}, a, outcome={"error": "bogus"})[1],
            "undeclared_error")
        # approval before error path: unapproved write never reaches err
        self.assertEqual(_sim(self.doc, "write_note",
            {"title": "t", "body": "b"}, a,
            outcome={"error": "disk_full"},
            rate_state=humc.RateCounter(), now=0.0)[1], "approval_required")
        # bare | err accepts any code once approved (rate counter given)
        args = {"title": "t", "body": "b"}
        self.assertEqual(_sim(self.doc, "write_note",
            args, a, approval=grant(self.doc, "write_note", args),
            authority=AUTH, outcome={"error": "disk_full"},
            rate_state=humc.RateCounter(), now=0.0)[1], "err:disk_full")

class RateCaps(unittest.TestCase):
    def setUp(self): self.doc = humc.compile_source(SRC)
    def call(self, rc, now, approved=True):
        args = {"title": "t", "body": "b"}
        return _sim(
            self.doc, "write_note", args, humc.AuditLog(),
            approval=grant(self.doc, "write_note", args) if approved else None,
            authority=AUTH, rate_state=rc, now=now)[1]
    def test_no_counter_fails_closed(self):
        args = {"title": "t", "body": "b"}
        self.assertEqual(_sim(
            self.doc, "write_note", args, humc.AuditLog(),
            approval=grant(self.doc, "write_note", args),
            authority=AUTH)[1], "cap_exceeded")
    def test_exact_boundary_and_window_expiry(self):
        rc = humc.RateCounter()
        self.assertEqual([self.call(rc, 0.0), self.call(rc, 1.0),
                          self.call(rc, 2.0)],
                         ["ok", "ok", "cap_exceeded"])  # 2/hour exact
        self.assertEqual(self.call(rc, 3600.0), "ok")  # t=0 expired
    def test_independent_windows(self):
        rc = humc.RateCounter()
        self.call(rc, 0.0); self.call(rc, 3601.0)
        self.assertEqual(rc.count("write_note", "hour", 3601.0), 1)
        self.assertEqual(rc.count("write_note", "day", 3601.0), 2)
        self.call(rc, 7202.0)
        self.assertEqual(self.call(rc, 10803.0), "cap_exceeded")  # 3/day
    def test_approval_refusal_refunds(self):
        rc = humc.RateCounter()
        self.assertEqual(self.call(rc, 0.0, approved=False),
                         "approval_required")
        self.assertEqual(rc.count("write_note", "hour", 0.0), 0)
    def test_concurrent_last_slot_exact(self):
        rc = humc.RateCounter(); results = []
        def go(): results.append(self.call(rc, 0.0))
        ts = [threading.Thread(target=go) for _ in range(10)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(results.count("ok"), 2)

class GuardCompat(unittest.TestCase):
    def test_neq_incompatible_types_never_passes(self):
        g = {"param": "mode", "op": "!=", "value": 1}
        self.assertFalse(humc._guard_holds(g, {"mode": "live"}))
        g = {"param": "mode", "op": "!=", "value": "live"}
        self.assertTrue(humc._guard_holds(g, {"mode": "draft"}))
        self.assertFalse(humc._guard_holds(g, {"mode": "live"}))
        g = {"param": "n", "op": "!=", "value": True}
        self.assertFalse(humc._guard_holds(g, {"n": 1}))

class MonotonicReal(unittest.TestCase):
    def test_real_clock_advances(self):
        c = MonotonicClock.real(); t0 = c.now_ns()
        time.sleep(0.01)
        self.assertGreater(c.now_ns(), t0)
        d = Deadline(c, 1_000_000)  # 1ms
        time.sleep(0.01); self.assertTrue(d.expired())

class TwoPhase(unittest.TestCase):
    def gate(self, clock=None):
        doc = humc.compile_source(
            "owner owner-1\nowner approval exact-args single-use\n"
            ".san w(a: integer = 0) -> boolean { write } [effect write]\n")
        return TwoPhaseGate(lambda t, a, s: None if s.get("ok", True)
                            else "guard_failed",
                            clock=clock, policy=doc, owner="owner-1")
    def test_prepare_requires_owner_approval(self):
        g = self.gate()
        self.assertEqual(g.prepare("w", {}, {})[1], "approval_required")
        self.assertEqual(g.prepare("w", {}, {}, approver="mallory")[1],
                         "approval_required")
        tok, code = g.prepare("w", {}, {}, approver="owner-1")
        self.assertEqual(code, "ok"); self.assertTrue(tok)
    def test_exact_replay_and_mismatch_consume(self):
        g = self.gate()
        tok, _ = g.prepare("w", {"a": 1}, {}, approver="owner-1")
        self.assertTrue(g.commit(tok, "w", {"a": 1}, {}, lambda: 7)[0])
        self.assertEqual(g.commit(tok, "w", {"a": 1}, {}, lambda: 7),
                         (False, "approval_replayed"))
        tok, _ = g.prepare("w", {"a": 1}, {}, approver="owner-1")
        self.assertEqual(g.commit(tok, "w", {"a": 2}, {}, lambda: 7)[1],
                         "approval_args_mismatch")
        self.assertEqual(g.commit(tok, "w", {"a": 1}, {}, lambda: 7)[1],
                         "approval_replayed")
    def test_atomic_commit_state_callable_and_guard_recheck(self):
        g = self.gate(); state = {"ok": True}
        tok, _ = g.prepare("w", {}, state, approver="owner-1")
        state["ok"] = False  # drift after prepare
        ran = []
        ok, code = g.commit(tok, "w", {}, lambda: state,
                            lambda: ran.append(1))
        self.assertEqual((ok, code), (False, "guard_failed_commit"))
        self.assertEqual(ran, [])
    def test_concurrent_commit_exactly_one(self):
        g = self.gate()
        tok, _ = g.prepare("w", {}, {}, approver="owner-1")
        results = []
        def go(): results.append(g.commit(tok, "w", {}, {}, lambda: 1)[0])
        ts = [threading.Thread(target=go) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(results.count(True), 1)

class DecimalExact(unittest.TestCase):
    def test_div_half_even_true_tie_vs_beyond(self):
        # 1/8=0.125 exact tie at scale2 -> 0.12; 0.1251-ish not tie
        self.assertEqual(D.div(D.parse_literal("1"), D.parse_literal("8"),
                               2, "half_even"), B.Decimal(12, 2))
        self.assertEqual(D.div(D.parse_literal("1251"),
                               D.parse_literal("10000"), 2, "half_even"),
                         B.Decimal(13, 2))
        self.assertEqual(D.div(D.parse_literal("-1"), D.parse_literal("8"),
                               2, "floor"), B.Decimal(-13, 2))
    def test_normalize_negative_scale(self):
        self.assertEqual(D.normalize(B.Decimal(100, -1)), B.Decimal(1, -3))
        self.assertEqual(D.parse_literal("1000"), B.Decimal(1, -3))
        self.assertEqual(D.mul(D.parse_literal("1.5"),
                               D.parse_literal("2")), B.Decimal(3, 0))

class BinaryReconciled(unittest.TestCase):
    def test_v1_golden_bytes(self):
        self.assertEqual(B.encode([1, "a", None]).hex(),
                         "0703030205016100")
        self.assertEqual(B.encode({"b": 1, "a": [True, None]}).hex(),
                         "080201610702020001620302")
        self.assertEqual(B.encode(1.0)[:1], b"\x04")
        self.assertNotEqual(B.encode(1.0), B.encode(1))
    def test_v2_tags_refused_in_v1_recursively(self):
        v = {"x": [B.Decimal(15, 1)]}
        with self.assertRaises(B.Refuse):
            B.decode_v1(B.encode(v))
        with self.assertRaises(B.Refuse):
            B.frame(v, version=1)
        self.assertEqual(B.decode(B.encode(v)), v)
    def test_size_depth_trailing_float(self):
        with self.assertRaises(B.Refuse): B.decode(b"\x05\x05ab")
        with self.assertRaises(B.Refuse): B.decode(B.encode(1) + b"\x00")
        with self.assertRaises(B.Refuse): B.encode(float("nan"))
        deep = cur = []
        for _ in range(70):
            nxt = []; cur.append(nxt); cur = nxt
        with self.assertRaises(B.Refuse): B.encode(deep)
        with self.assertRaises(B.Refuse):
            B.decode(B.encode("hello"), max_size=3)
    def test_frame_versions_and_replay_identity(self):
        for v in [None, True, -5, 1.5, "é", b"\x00\xff", [1, [2]],
                  {"a": B.ErrorValue("not_found", None)},
                  B.Extension(9, False, b"xy")]:
            ver, out = B.unframe(B.frame(v))
            self.assertEqual((ver, out), (2, v))
            self.assertEqual(B.encode(out), B.encode(v))  # exact replay
        with self.assertRaises(B.Refuse):
            B.decode(B.encode(B.Extension(9, True, b"x")))

class PolicyTranslation(unittest.TestCase):
    def test_verify_and_tamper_detection(self):
        doc = humc.compile_source(SRC)
        st = PT.translate(doc, "write_note"); h = PT.policy_hash(st)
        self.assertTrue(PT.verify(doc, "write_note", st, h))
        weak = PT.translate(doc, "write_note")
        weak["caps"] = [c for c in weak["caps"] if c["kind"] != "calls"]
        self.assertFalse(PT.verify(doc, "write_note", weak,
                                   PT.policy_hash(weak)))
        self.assertFalse(PT.verify(doc, "write_note", st, "0" * 64))
    def test_unknown_cap_refused(self):
        doc = humc.compile_source(SRC)
        doc["policy"]["write_note"]["caps"].append({"kind": "mystery"})
        with self.assertRaises(PT.Refuse):
            PT.translate(doc, "write_note")

if __name__ == "__main__":
    unittest.main()
