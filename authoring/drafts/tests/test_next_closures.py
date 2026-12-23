# Restored suite (16 tests): next closures, adapted to the reconciled
# binary/frame (one frame format, one signing domain). Count unchanged.
import pathlib, sys, threading, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
from hum_binary_reconciled import Decimal, Extension, encode, Refuse
from hum_decimal import parse_literal, assign, add, mul, div
from hum_error_registry import REGISTRY, lookup, code_for_id, MonotonicClock, Deadline
from hum_frame import frame, unframe, FrameRefuse, MAGIC, signing_bytes
import humc
from hum_toctou import TwoPhaseGate, LockManager, LocalAssertedTransport
_LegacyGate = TwoPhaseGate
def TwoPhaseGate(check, *a, **kw):
    kw.setdefault('transport_verify', LocalAssertedTransport())
    kw.setdefault('allow_asserted_state_version', True)
    kw.setdefault('rate_state', humc.RateCounter())
    return _LegacyGate(check, *a, **kw)
import run_vectors

class Frame(unittest.TestCase):
    def test_roundtrip_v2(self):
        v, f, val = unframe(frame({"a": Decimal(15, 1)}))
        self.assertEqual((v, val), (2, {"a": Decimal(15, 1)}))
    def test_v1_bare_compat(self):
        self.assertEqual(unframe(encode("hi"))[:1], (1,))
        self.assertEqual(unframe(frame("hi", version=1)), (1, 0, "hi"))
    def test_v2_tag_in_v1_refused(self):
        with self.assertRaises(FrameRefuse) as e: unframe(encode(Decimal(1, 0)))
        self.assertEqual(e.exception.code, "schema_mismatch")
        with self.assertRaises(FrameRefuse): frame(Decimal(1, 0), version=1)
    def test_truncated_trailing_oversize_version_flags(self):
        good = frame("hello")
        for bad, code in [(good[:-1], "frame_truncated"), (good + b"x", "non_canonical")]:
            with self.assertRaises(FrameRefuse) as e: unframe(bad)
            self.assertEqual(e.exception.code, code)
        with self.assertRaises(FrameRefuse) as e: unframe(frame("x" * 100), max_payload=10)
        self.assertEqual(e.exception.code, "frame_oversize")
        with self.assertRaises(FrameRefuse): unframe(MAGIC + b"\x09\x00\x00")
        with self.assertRaises(FrameRefuse): frame("x", flags=0x02)
        with self.assertRaises(FrameRefuse): unframe(MAGIC + b"\x02\x02\x00")
    def test_unknown_critical_extension(self):
        with self.assertRaises(FrameRefuse) as e: unframe(frame(Extension(99, True, b"x")))
        self.assertEqual(e.exception.code, "unknown_critical_extension")
        self.assertEqual(unframe(frame(Extension(99, False, b"x")))[2].payload, b"x")
    def test_signing_domain(self):
        # One domain, version inside the signed bytes (supersedes the
        # old hum-frame-v2 domain; non-canonical bytes cannot sign).
        self.assertTrue(signing_bytes(frame("x")).startswith(
            b".hum/binary-canonical/v2\x00HUMB\x02"))
        with self.assertRaises(FrameRefuse): signing_bytes(b"x")

class DecimalRule(unittest.TestCase):
    def test_exact_bare(self): self.assertEqual(parse_literal("1.005"), Decimal(1005, 3))
    def test_no_implicit_rounding(self):
        with self.assertRaises(Refuse): parse_literal("1.005d2")
        with self.assertRaises(Refuse): assign(Decimal(1005, 3), 2)
        with self.assertRaises(Refuse): parse_literal(1.005)
    def test_explicit_modes(self):
        self.assertEqual(parse_literal("1.005d2:half_even"), Decimal(1, 0))
        self.assertEqual(parse_literal("1.015d2:half_even"), Decimal(102, 2))
        self.assertEqual(parse_literal("1.005d2:half_up"), Decimal(101, 2))
        self.assertEqual(parse_literal("-1.001d2:floor"), Decimal(-101, 2))
        self.assertEqual(parse_literal("1.009d2:down"), Decimal(1, 0))
    def test_arith(self):
        self.assertEqual(add(Decimal(15, 1), Decimal(225, 2)), Decimal(375, 2))
        self.assertEqual(mul(Decimal(15, 1), Decimal(2, 0)), Decimal(3, 0))
        self.assertEqual(div(Decimal(1, 0), Decimal(3, 0), 2, "half_even"), Decimal(33, 2))
        with self.assertRaises(Refuse): div(Decimal(1, 0), Decimal(0, 0), 2, "half_even")

class ErrorsMonotonic(unittest.TestCase):
    def test_registry_unique_stable(self):
        ids = [v[0] for v in REGISTRY.values()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(code_for_id(lookup("guard_failed_commit")["id"]), "guard_failed_commit")
        with self.assertRaises(ValueError): lookup("made_up_code")
    def test_wall_jump_no_effect(self):
        c = MonotonicClock(); d = Deadline(c, 1000); c.wall_jump(10**12)
        self.assertFalse(d.expired()); c.advance(1000); self.assertTrue(d.expired())

class Toctou(unittest.TestCase):
    def test_vectors(self): self.assertEqual(run_vectors.main(), 0)
    def test_audit_chain(self):
        gate = TwoPhaseGate(lambda t, a, s: None, clock=MonotonicClock(),
                            policy={"x": {"effect": "read",
                                          "approval": None}})
        tok, _ = gate.prepare("x", {"a": 1}, {})
        gate.commit(tok, "x", {"a": 1}, {}, lambda: 1)
        self.assertTrue(gate.audit.verify()); self.assertEqual(len(gate.audit.entries), 2)
    def test_concurrent_single_commit(self):
        gate = TwoPhaseGate(lambda t, a, s: None, clock=MonotonicClock(),
                            policy={"x": {"effect": "read",
                                          "approval": None}})
        tok, _ = gate.prepare("x", {"a": 1}, {})
        results, barrier = [], threading.Barrier(8)
        def go():
            barrier.wait()
            results.append(gate.commit(tok, "x", {"a": 1}, {}, lambda: "ran")[0])
        ts = [threading.Thread(target=go) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(results.count(True), 1)
    def test_concurrent_lock_one_owner(self):
        lm, owners, barrier = LockManager(clock=MonotonicClock()), [], threading.Barrier(8)
        def go(i):
            barrier.wait(); owners.append(lm.open(f"s{i}")[0])
        ts = [threading.Thread(target=go, args=(i,)) for i in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(owners.count("owner"), 1)

if __name__ == "__main__": unittest.main()
