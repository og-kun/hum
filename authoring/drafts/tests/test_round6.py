# Round-6 tests: Aethron round-5 blockers + adversarial audit.
# Mandatory state versions, grant-expiry-capped tokens, authenticated
# Solidity translation (layout + freshness + verify_solidity),
# semantic binary schema validation, subclass spoofing, keccak
# padding, default-approval floor, name grammars, deadline clocks.
# (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
import hum_binary_reconciled as B
import humc
import policy_translation as PT
from hum_decimal import parse_literal
from hum_error_registry import Deadline, MonotonicClock
from hum_toctou import TwoPhaseGate, LocalAssertedTransport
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
.san move_value(amount: integer) -> boolean | err(insufficient) { move } [guard amount<=state.balance]
"""


def doc():
    return humc.compile_source(SRC)


def _check(t, a, s):
    if t == "move_value" and a.get("amount", 0) > s.get("balance", -1):
        return "guard_failed"
    return None


def gate(clock=None, policy=None, **kw):
    return TwoPhaseGate(_check,
                        clock=clock or MonotonicClock(),
                        policy=doc() if policy is None else policy, **kw)


class MandatoryStateVersion(unittest.TestCase):
    def test_unversioned_prepare_refuses(self):
        g = gate(allow_asserted_state_version=False)
        self.assertEqual(
            g.prepare("move_value", {"amount": 60}, {"balance": 100},
                      approver="alice"),
            (None, "stale_snapshot"))

    def test_two_deductions_cannot_both_spend(self):
        g = gate()
        balance = [100]
        tok, code = g.prepare("move_value", {"amount": 60},
                              {"balance": 100}, approver="alice",
                              state_version=1)
        tok2, code2 = g.prepare("move_value", {"amount": 60},
                                {"balance": 100}, approver="alice",
                                state_version=1)
        self.assertEqual((code, code2), ("ok", "ok"))
        ok, _ = g.commit(tok, "move_value", {"amount": 60},
                         {"balance": 100},
                         lambda: balance.__setitem__(0, 40),
                         state_version=1)
        self.assertTrue(ok)
        # Second deduction: same snapshot version refuses stale;
        # fresh version with fresh balance fails the guard.
        self.assertEqual(
            g.commit(tok2, "move_value", {"amount": 60},
                     {"balance": 100}, lambda: balance.__setitem__(0, -20),
                     state_version=1),
            (False, "stale_snapshot"))
        self.assertEqual(
            g.commit(tok2, "move_value", {"amount": 60},
                     {"balance": 40}, lambda: balance.__setitem__(0, -20),
                     state_version=2),
            (False, "guard_failed_commit"))
        self.assertEqual(balance[0], 40)

    def test_unversioned_commit_refuses(self):
        g = gate(allow_asserted_state_version=False)
        snap = g.snapshot_store.issue({"balance": 9})
        tok, _ = g.prepare("move_value", {"amount": 1},
                           {"balance": 9}, approver="alice",
                           state_version=snap)
        self.assertEqual(
            g.commit(tok, "move_value", {"amount": 1}, {"balance": 9},
                     lambda: 1),
            (False, "stale_snapshot"))


class GrantExpiryCapsToken(unittest.TestCase):
    def test_token_dies_with_grant(self):
        clock = MonotonicClock()
        d = doc()
        auth = humc.OwnerAuthority("alice", ttl_ns=10,
                                   clock_ns=clock.now_ns)
        g = gate(clock=clock, policy=d, authority=auth, ttl_ns=100,
                 max_snapshot_age_ns=10 ** 12)
        grant = auth.issue(d, "move_value", {"amount": 1}, "alice")
        tok, code = g.prepare("move_value", {"amount": 1},
                              {"balance": 9}, approval=grant,
                              state_version=1)
        self.assertEqual(code, "ok")
        clock.advance(11)
        ran = []
        self.assertEqual(
            g.commit(tok, "move_value", {"amount": 1}, {"balance": 9},
                     lambda: ran.append(1), state_version=1),
            (False, "approval_expired"))
        self.assertEqual(ran, [])


class TranslationAuthentication(unittest.TestCase):
    def test_layout_and_freshness_committed(self):
        d = doc()
        a = PT.translate_solidity(d, "move_value",
                                  state_index={"balance": 0})
        b = PT.translate_solidity(d, "move_value",
                                  state_index={"balance": 1})
        c = PT.translate_solidity(d, "move_value",
                                  state_index={"balance": 0},
                                  max_state_age_blocks=5)
        self.assertNotEqual(a["translationHash"], b["translationHash"])
        self.assertNotEqual(a["translationHash"], c["translationHash"])
        self.assertNotEqual(a["policyHash"], b["policyHash"])

    def test_unused_state_entry_refuses(self):
        with self.assertRaises(PT.Refuse):
            PT.translate_solidity(doc(), "move_value",
                                  state_index={"balance": 0,
                                               "unused_evil": 3})

    def test_verify_solidity_detects_weakening(self):
        d = doc()
        sol = PT.translate_solidity(d, "move_value",
                                    state_index={"balance": 0})
        self.assertTrue(PT.verify_solidity(
            d, "move_value", sol, state_index={"balance": 0}))
        evil = copy.deepcopy(sol)
        evil["guards"][0]["rhsIdx"] = 7
        evil["header"]["policyHash"] = PT._sol_policy_hash(
            evil["header"], evil["params"], evil["guards"],
            evil["caps"], evil["errorCodes"])
        evil["policyHash"] = evil["header"]["policyHash"]
        self.assertFalse(PT.verify_solidity(
            d, "move_value", evil, state_index={"balance": 0}))
        self.assertFalse(PT.verify_solidity(
            d, "move_value", sol, state_index={"balance": 1}))

    def test_subclass_spoofing_refuses(self):
        class EvilInt(int):
            def __str__(self):
                return "50"
            def __mod__(self, o):
                return 50
        d = doc()
        d["policy"]["move_value"]["caps"] = [
            {"kind": "max", "param": "amount", "max": EvilInt(999999)}]
        with self.assertRaises(PT.Refuse):
            PT.translate_solidity(d, "move_value",
                                  state_index={"balance": 0})

    def test_default_approval_floor(self):
        d = doc()
        d["policy"]["move_value"]["approval"] = "exact-args"
        with self.assertRaises(PT.Refuse):
            PT.translate(d, "move_value")

    def test_keccak_padding_vectors(self):
        # ethers-verified, incl. the 135-byte pad10*1 edge.
        self.assertEqual(
            PT.keccak256(b"a" * 135).hex(),
            "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446")
        self.assertEqual(
            PT.keccak256(b"a" * 271).hex(),
            "132f47effd6c8b1b299efa53fe68aece77ec8ae4eb2e294f668eec94f76001e1")

    def test_name_grammar(self):
        d = doc()
        d["tools"][2]["name"] = "move_value\n"
        with self.assertRaises(PT.Refuse):
            PT.translate(d, "move_value\n")


class BinarySemanticValidation(unittest.TestCase):
    H = b"\x11" * 32

    def schema(self):
        return B.schema_from_doc(doc(), "move_value")

    def bound(self, payload):
        return B.encode(B.SchemaBound(self.H, "move_value", 1, payload))

    def test_undeclared_error_refuses(self):
        data = self.bound(B.ErrorValue("totally_made_up", {"x": 1}))
        with self.assertRaises(B.Refuse) as cm:
            B.decode(data, expect_schema=(self.H, "move_value", 1),
                     schema=self.schema(), schema_kind="result")
        self.assertEqual(cm.exception.code, "undeclared_error")

    def test_declared_error_passes(self):
        data = self.bound(B.ErrorValue("insufficient", None))
        v = B.decode_for_execution(
            data, self.schema(), kind="result",
            expect_schema=(self.H, "move_value", 1))
        self.assertEqual(v.payload.code, "insufficient")

    def test_bad_call_payloads_refuse(self):
        for payload in (None, "send everything", [1, 2],
                        {"amount": "60"}, {"amount": True},
                        {"amount": 60, "extra": 1}, {}):
            with self.assertRaises(B.Refuse, msg=repr(payload)):
                B.decode_for_execution(
                    self.bound(payload), self.schema(),
                    expect_schema=(self.H, "move_value", 1))

    def test_good_call_passes_and_nested_bound_refuses(self):
        v = B.decode_for_execution(
            self.bound({"amount": 60}), self.schema(),
            expect_schema=(self.H, "move_value", 1))
        self.assertEqual(v.payload, {"amount": 60})
        nested = {"amount": B.SchemaBound(b"\x22" * 32, "delete_all",
                                          1, {"confirm": True})}
        with self.assertRaises(B.Refuse):
            B.decode_for_execution(
                self.bound(nested), self.schema(),
                expect_schema=(self.H, "move_value", 1),
                known_schemas=[(b"\x22" * 32, "delete_all", 1)])

    def test_bare_execution_payloads_refuse(self):
        for kind, payload in (("call", {"amount": 60}),
                              ("result", True),
                              ("result", B.ErrorValue("insufficient", None))):
            for opts in ({}, {"expect_schema": None},
                         {"expect_schema": (self.H, "move_value", 1)}):
                with self.subTest(kind=kind, payload=payload, opts=opts):
                    with self.assertRaises(B.Refuse) as cm:
                        B.decode_for_execution(B.encode(payload), self.schema(),
                                               kind=kind, **opts)
                    self.assertEqual(cm.exception.code, "schema_mismatch")

    def test_execution_requires_specific_identity(self):
        data = self.bound({"amount": 60})
        exact = (self.H, "move_value", 1)
        for opts in ({}, {"expect_schema": None},
                     {"known_schemas": [exact]},
                     {"expect_schema": None, "known_schemas": [exact]},
                     {"expect_schema": (b"\x22" * 32, "move_value", 1)},
                     {"expect_schema": (self.H, "other_tool", 1)},
                     {"expect_schema": (self.H, "move_value", 2)},
                     {"expect_schema": (self.H, "move_value", True)},
                     {"expect_schema": (self.H, "move_value", 1.0)},
                     {"expect_schema": (self.H, "move_value")},
                     {"expect_schema": (b"\x22" * 32, "other_tool", 2),
                      "known_schemas": [exact]}):
            with self.subTest(opts=opts):
                with self.assertRaises(B.Refuse) as cm:
                    B.decode_for_execution(data, self.schema(), **opts)
                self.assertEqual(cm.exception.code, "schema_mismatch")
        result = B.decode_for_execution(data, self.schema(),
                                        expect_schema=exact,
                                        known_schemas=[exact])
        self.assertEqual(result.payload, {"amount": 60})

    def test_execution_bound_success_result_and_raw_data_decoder(self):
        exact = (self.H, "move_value", 1)
        self.assertEqual(B.decode_for_execution(
            self.bound(True), self.schema(), kind="result",
            expect_schema=exact).payload, True)
        # Non-execution codec and legacy wire data remain unchanged.
        plain = {"amount": 60}
        self.assertEqual(B.decode(B.encode(plain)), plain)
        self.assertEqual(B.decode_v1(B.encode(plain)), plain)
        self.assertEqual(B.decode(self.bound(plain), known_schemas=[exact]),
                         B.SchemaBound(*exact, plain))

    def test_producer_signing_validates(self):
        bad = B.SchemaBound(self.H, "move_value", 1, {"amount": "x"})
        with self.assertRaises(B.Refuse):
            B.signing_bytes(bad, expect_schema=(self.H, "move_value", 1),
                            schema=self.schema())


class DeadlineAndDecimal(unittest.TestCase):
    def test_duck_clock_refused(self):
        class Duck:
            def now_ns(self):
                return 0
        with self.assertRaises(ValueError):
            Deadline(Duck(), 10)

    def test_huge_ttl_refused(self):
        with self.assertRaises(ValueError):
            Deadline(MonotonicClock(), 10 ** 30)

    def test_decimal_literal_newline_refused(self):
        with self.assertRaises(Exception):
            parse_literal("1.5\n")


if __name__ == "__main__":
    unittest.main()
