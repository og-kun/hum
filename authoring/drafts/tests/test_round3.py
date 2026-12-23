# Round-3 closure tests: auth from policy, stale snapshot/expiry,
# complete defaults, NaN, exact Logos, binary bounds/signing/schema.
# (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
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
import hum_frame as F
import humc
import policy_translation as PT
from hum_error_registry import Deadline, MonotonicClock
from hum_toctou import LockManager, TwoPhaseGate, LocalAssertedTransport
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


class AuthFromPolicy(unittest.TestCase):
    def test_caller_boolean_and_forgery_refused(self):
        d, auth = doc(), humc.OwnerAuthority("alice")
        args = {"amount": 10}
        for bad in (True, "yes", {"approved": True}):
            ok, code, _ = _sim(
                d, "move_value", args, humc.AuditLog(), approval=bad,
                authority=auth, state={"quota": 100})
            self.assertEqual((ok, code), (False, "approval_required"))
        grant = auth.issue(d, "move_value", args, "alice")
        grant.args_hash = "0" * 64  # tamper after minting
        ok, code, _ = _sim(
            d, "move_value", args, humc.AuditLog(), approval=grant,
            authority=auth, state={"quota": 100})
        self.assertEqual(code, "approval_required")

    def test_grant_bound_to_args_mode_manifest_and_expiry(self):
        d = doc()
        now = [0]
        auth = humc.OwnerAuthority("alice", ttl_ns=1000,
                                   clock_ns=lambda: now[0])
        grant = auth.issue(d, "move_value", {"amount": 10}, "alice")
        # different args
        self.assertEqual(_sim(
            d, "move_value", {"amount": 11}, humc.AuditLog(),
            approval=grant, authority=auth,
            state={"quota": 100})[1], "approval_required")
        # manifest changed under the grant (cap weakened)
        d2 = doc()
        d2["policy"]["move_value"]["caps"][0]["max"] = 9999
        self.assertEqual(_sim(
            d2, "move_value", {"amount": 10}, humc.AuditLog(),
            approval=grant, authority=auth,
            state={"quota": 100})[1], "approval_required")
        # monotonic expiry
        now[0] = 1000
        self.assertEqual(_sim(
            d, "move_value", {"amount": 10}, humc.AuditLog(),
            approval=grant, authority=auth,
            state={"quota": 100})[1], "approval_required")
        # wrong approver cannot mint
        with self.assertRaises(ValueError):
            auth.issue(d, "move_value", {"amount": 10}, "mallory")

    def test_prepare_effect_cannot_be_downgraded(self):
        d, auth = doc(), humc.OwnerAuthority("alice")
        gate = TwoPhaseGate(lambda t, a, s: None, clock=MonotonicClock(),
                            policy=d, authority=auth)
        # No effect= parameter exists; write without grant refuses.
        self.assertEqual(gate.prepare("move_value", {"amount": 1},
                                      {"quota": 9}, state_version=1)[1],
                         "approval_required")
        with self.assertRaises(TypeError):
            gate.prepare("move_value", {"amount": 1}, {"quota": 9},
                         effect="read")
        # Unknown tool / foreign manifest refuse.
        self.assertEqual(gate.prepare("nope", {}, {})[1], "unknown_tool")
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        self.assertEqual(gate.prepare(
            "move_value", {"amount": 1}, {"quota": 9}, approval=grant,
            manifest_hash="f" * 64, state_version=1)[1], "approval_args_mismatch")

    def test_write_without_policy_binding_fails_closed(self):
        d = doc()
        d["policy"]["move_value"]["approval"] = None
        auth = humc.OwnerAuthority("alice")
        self.assertEqual(_sim(
            d, "move_value", {"amount": 1}, humc.AuditLog(),
            authority=auth, state={"quota": 9})[1], "approval_required")


class StaleSnapshotExpiry(unittest.TestCase):
    def gate(self, clock, ttl=1000):
        d = doc()
        auth = humc.OwnerAuthority("alice")
        check = lambda t, a, s: (None if a["amount"] <= s.get("quota", -1)
                                 else "guard_failed")
        return d, auth, TwoPhaseGate(check, clock=clock, policy=d,
                                     authority=auth, ttl_ns=ttl)

    def test_two_ops_same_snapshot_second_is_stale(self):
        clock = MonotonicClock()
        d, auth, gate = self.gate(clock)
        state = {"quota": 100}
        ran = []
        toks = []
        for _ in range(2):
            grant = auth.issue(d, "move_value", {"amount": 60}, "alice")
            tok, code = gate.prepare("move_value", {"amount": 60}, state,
                                     approval=grant, state_version=7,
                                     state_observed_ns=0)
            self.assertEqual(code, "ok")
            toks.append(tok)
        def execute():
            state["quota"] -= 60
            ran.append(1)
            return "done"
        ok, _ = gate.commit(toks[0], "move_value", {"amount": 60},
                            lambda: dict(state), execute, state_version=7)
        self.assertTrue(ok)
        # Second op against the same (now stale) snapshot version:
        ok, code = gate.commit(toks[1], "move_value", {"amount": 60},
                               lambda: dict(state), execute,
                               state_version=7)
        self.assertEqual((ok, code), (False, "stale_snapshot"))
        self.assertEqual(state["quota"], 40)  # never negative
        self.assertEqual(len(ran), 1)

    def test_expiry_during_state_refresh_refuses(self):
        clock = MonotonicClock()
        d, auth, gate = self.gate(clock, ttl=100)
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        tok, _ = gate.prepare("move_value", {"amount": 1},
                              {"quota": 9}, approval=grant, state_version=1)
        def slow_state():
            clock.advance(101)  # token expires during refresh
            return {"quota": 9}
        ran = []
        ok, code = gate.commit(tok, "move_value", {"amount": 1},
                               slow_state, lambda: ran.append(1), state_version=1)
        self.assertEqual((ok, code), (False, "approval_expired"))
        self.assertEqual(ran, [])

    def test_stale_prepare_and_version_regression(self):
        clock = MonotonicClock(start_ns=10_000)
        d, auth, gate = self.gate(clock, ttl=1000)
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        self.assertEqual(gate.prepare(
            "move_value", {"amount": 1}, {"quota": 9}, approval=grant,
            state_version=5, state_observed_ns=0)[1], "stale_snapshot")
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        tok, code = gate.prepare("move_value", {"amount": 1},
                                 {"quota": 9}, approval=grant,
                                 state_version=5,
                                 state_observed_ns=10_000)
        self.assertEqual(code, "ok")
        ok, code = gate.commit(tok, "move_value", {"amount": 1},
                               {"quota": 9}, lambda: 1, state_version=4)
        self.assertEqual((ok, code), (False, "stale_snapshot"))

    def test_expired_owner_cannot_heartbeat_or_kick(self):
        clock = MonotonicClock()
        lm = LockManager(clock=clock, ttl_ns=100)
        self.assertEqual(lm.open("a"), ("owner", "ok"))
        lm.open("b")
        clock.advance(101)
        self.assertEqual(lm.heartbeat("a"), "not_owner")
        self.assertEqual(lm.kick("a", "b"), "not_owner")
        self.assertEqual(lm.open("b")[0], "owner")

    def test_monotonic_never_rewinds(self):
        clock = MonotonicClock()
        with self.assertRaises(ValueError):
            clock.advance(-1)
        with self.assertRaises(ValueError):
            Deadline(clock, float("nan"))


class PolicyDefaultsComplete(unittest.TestCase):
    def test_every_field_present_and_default_in_hash(self):
        d = doc()
        st = PT.translate(d, "get_x")
        self.assertEqual(st["params"][0]["has_default"], True)
        self.assertEqual(st["params"][0]["default"],
                         {"$rational": [1, 3]})
        self.assertEqual(st["returns"], "number")
        self.assertIn("numerical_semantics", st)
        self.assertEqual(st["errors"],
                         {"declared": False, "codes": [], "on_err": None})
        for g in st["guards"]:
            self.assertEqual(set(g), {"param", "source", "op", "value",
                                      "state", "other_param", "values"})
        for c in st["caps"]:
            self.assertEqual(set(c), {"kind", "param", "max", "per",
                                      "values"})
        # Default 1 -> 100 must change the translation hash.
        src2 = SRC.replace("v: logos = 0.1@3", "v: logos = 100")
        st2 = PT.translate(humc.compile_source(src2), "get_x")
        self.assertNotEqual(PT.policy_hash(st), PT.policy_hash(st2))
        self.assertFalse(PT.verify(d, "get_x", st2, PT.policy_hash(st2)))

    def test_solidity_translation_complete(self):
        d = doc()
        sol = PT.translate_solidity(d, "move_value",
                                    state_index={"quota": 0})
        self.assertEqual(sol["approvalMode"], 3)
        self.assertEqual(sol["effect"], 1)
        self.assertTrue(sol["translationHash"])
        for p in sol["params"]:
            self.assertEqual(set(p["defaultValue"]),
                             {"kind", "num", "boolean", "hash", "length",
                              "scale", "den"})
        self.assertEqual(PT.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7"
                         "bfad8045d85a470")
        with self.assertRaises(PT.Refuse):
            PT.translate_solidity(d, "move_value")  # state index required

    def test_float_policy_literal_refused(self):
        d = doc()
        d["policy"]["get_x"]["caps"][0]["max"] = float("nan")
        with self.assertRaises(PT.Refuse):
            PT.translate(d, "get_x")


class NaNRefused(unittest.TestCase):
    def test_state_nan_satisfies_no_guard(self):
        d = doc()
        auth = humc.OwnerAuthority("alice")
        args = {"amount": 10}
        grant = auth.issue(d, "move_value", args, "alice")
        self.assertEqual(_sim(
            d, "move_value", args, humc.AuditLog(), approval=grant,
            authority=auth, state={"quota": float("nan")})[1],
            "guard_failed")
        # numeric != with NaN state: neither == nor != holds
        g = {"param": "x", "op": "!=", "state": "quota"}
        self.assertFalse(humc._guard_holds(
            g, {"x": 1}, {"quota": float("nan")}))
        g2 = {"param": "quota", "source": "state", "op": "!=",
              "value": 1}
        self.assertFalse(humc._guard_holds(
            g2, {}, {"quota": float("inf")}))

    def test_nan_args_caps_decimal_binary(self):
        d = doc()
        self.assertEqual(_sim(
            d, "get_x", {"v": float("nan")}, humc.AuditLog())[1],
            "bad_args")
        d2 = doc()
        d2["policy"]["get_x"]["caps"][0]["max"] = float("nan")
        self.assertEqual(_sim(
            d2, "get_x", {"v": 0}, humc.AuditLog())[1], "cap_exceeded")
        with self.assertRaises(B.Refuse):
            D.parse_literal(float("nan"))
        with self.assertRaises(B.Refuse):
            D.add(B.Decimal(1, 0), B.Decimal(float("inf"), 0))
        with self.assertRaises(B.Refuse):
            B.encode(float("nan"))
        with self.assertRaises(B.Refuse):
            B.decode(b"\x04" + bytes.fromhex("7ff8000000000000"))


class ExactLogos(unittest.TestCase):
    def test_shadow_is_exact_rational(self):
        self.assertEqual(humc.parse_shadow("0.1@3", 0), Fraction(1, 3))
        self.assertEqual(humc.parse_shadow("0.2@3", 0), Fraction(2, 3))
        self.assertEqual(humc.parse_shadow("1.1@2", 0), Fraction(3, 2))
        self.assertEqual(humc.parse_shadow("1.005", 0), Fraction(201, 200))
        self.assertNotIsInstance(humc.parse_shadow("0.1@3", 0), float)

    def test_guard_boundary_exact(self):
        d = doc()
        # 1/3 < 2/3 passes; exactly 2/3 fails the strict guard.
        self.assertEqual(_sim(
            d, "get_x", {"v": {"base": 3, "digits": "0.1"}},
            humc.AuditLog())[1], "ok")
        self.assertEqual(_sim(
            d, "get_x", {"v": {"$rational": [2, 3]}},
            humc.AuditLog())[1], "guard_failed")
        # Float logos input refused; default fills exact 1/3.
        self.assertEqual(_sim(
            d, "get_x", {"v": 0.25}, humc.AuditLog())[1], "bad_args")
        self.assertEqual(_sim(
            d, "get_x", {}, humc.AuditLog())[1], "ok")


class BinaryBoundsSigningSchema(unittest.TestCase):
    def test_symmetric_bounds(self):
        for bad in (B.Decimal(1 << 127, 0), B.Duration(1 << 127),
                    B.Time(1 << 127, 0), B.Extension(1 << 64, False, b"x"),
                    B.SchemaBound(b"h" * 32, "t", 0, None),
                    B.Decimal(True, 0), -0.0):
            with self.assertRaises(B.Refuse, msg=repr(bad)):
                B.encode(bad)
        # Everything encodable decodes (symmetry), incl. i128 edges.
        for v in (B.Decimal((1 << 127) - 1, 0), B.Duration(-(1 << 127)),
                  (1 << 127) - 1, -(1 << 127)):
            self.assertEqual(B.decode(B.encode(v)), v)
        with self.assertRaises(B.Refuse):
            B.decode(b"\x03" + b"\xff" * 25)  # overlong varint

    def test_signing_domain_and_version(self):
        self.assertTrue(B.signing_bytes(1).startswith(
            b".hum/binary-canonical/v2\x00HUMB\x02"))
        self.assertTrue(B.signing_bytes(1, version=1).startswith(
            b".hum/binary-canonical/v1\x00HUMB\x01"))
        with self.assertRaises(B.Refuse):
            B.signing_bytes(B.Decimal(1, 0), version=1)
        with self.assertRaises(B.Refuse):
            B.signing_bytes(1, version=3)
        self.assertNotEqual(B.hash_value(1, version=1),
                            B.hash_value(1, version=2))

    def test_schema_binding_required(self):
        sb = B.SchemaBound(B.manifest_hash(b"m"), "move_value", 1,
                           {"amount": 1})
        data = B.encode(sb)
        with self.assertRaises(B.Refuse):
            B.decode(data)  # unknown manifest
        with self.assertRaises(B.Refuse):
            B.decode(data, expect_schema=(
                B.manifest_hash(b"other"), "move_value", 1))
        self.assertEqual(B.decode(data, expect_schema=(
            B.manifest_hash(b"m"), "move_value", 1)), sb)
        nested = B.encode({"x": [sb]})
        with self.assertRaises(B.Refuse):
            B.decode(nested)
        self.assertEqual(B.decode(nested, known_schemas=[(
            B.manifest_hash(b"m"), "move_value", 1)]), {"x": [sb]})
        ver, val = B.unframe(B.frame(sb), expect_schema=(
            B.manifest_hash(b"m"), "move_value", 1))
        self.assertEqual((ver, val), (2, sb))

    def test_frame_one_format(self):
        self.assertEqual(F.unframe(F.frame("hi")), (2, 0, "hi"))
        with self.assertRaises(F.FrameRefuse):
            F.frame("hi", flags=1)
        with self.assertRaises(F.FrameRefuse):
            F.signing_bytes(b"not a frame")


if __name__ == "__main__":
    unittest.main()
