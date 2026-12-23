"""Tests for humc, the .hum authoring compiler prototype.

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from humc import (AuditLog, CompileError, canonical_tools_json,
                  compile_source, diff_manifests, simulate_call)

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def load(name):
    return compile_source(open(os.path.join(EX, name)).read())


class CompileTests(unittest.TestCase):
    def test_readonly_example(self):
        doc = load("readonly.hum")
        self.assertEqual(doc["agent"], {"name": "field-notes", "base": 9})
        self.assertEqual([t["effect"] for t in doc["tools"]],
                         ["read", "read", "read", "channel"])
        self.assertEqual(doc["policy"]["list_notes"]["caps"],
                         [{"kind": "max", "param": "limit", "max": 100}])

    def test_one_write_example(self):
        doc = load("one-write.hum")
        w = doc["tools"][-1]
        self.assertEqual((w["register"], w["effect"]), (".san", "write"))
        self.assertEqual(w["layers"],
                         ["audit", "approval", "least_privilege"])
        self.assertEqual(doc["policy"]["write_note"]["approval"],
                         "exact-args single-use")

    def test_canonical_projection_shape(self):
        doc = load("newsletter-v2.hum")
        proj = json.loads(canonical_tools_json(doc))
        self.assertEqual(list(proj), ["tools"])
        self.assertEqual(
            list(proj["tools"][0]),
            ["name", "language", "register", "effect", "params",
             "returns", "doc", "rhythm", "layers"])

    def test_default_param(self):
        doc = load("readonly.hum")
        p = doc["tools"][0]["params"][0]
        self.assertEqual(p, {"name": "limit", "type": "integer",
                             "required": False, "default": 50})

    def test_base_bounds(self):
        compile_source("agent a base 2\n.kun get_x() { get x }\n")
        compile_source("agent a base 36\n.kun get_x() { get x }\n")
        with self.assertRaises(CompileError):
            compile_source("agent a base 37\n.kun get_x() { get x }\n")
        with self.assertRaises(CompileError):
            compile_source("agent a base 1\n.kun get_x() { get x }\n")

    def test_san_fetch_mismatch_is_error(self):
        # The hazard in today's parser: .san + read verb = read effect,
        # no approval layer. Here it does not compile.
        with self.assertRaises(CompileError) as cm:
            compile_source(".san fetch_thing(url: string) { fetch it }\n")
        self.assertIn("mismatch", str(cm.exception))

    def test_kun_publish_mismatch_is_error(self):
        with self.assertRaises(CompileError):
            compile_source(".kun publish_thing(body: string) "
                           "{ publish it }\n")

    def test_effect_clause_resolves_misleading_verbiage(self):
        doc = compile_source(
            "owner approval exact-args single-use\n"
            ".san relay_message(to: string) { relay a message } "
            "[effect write]\n")
        self.assertEqual(doc["tools"][0]["effect"], "write")

    def test_san_without_approval_binding_is_error(self):
        with self.assertRaises(CompileError) as cm:
            compile_source(".san write_note(body: string) { write }\n")
        self.assertIn("no approval binding", str(cm.exception))

    def test_approval_clause_on_read_is_error(self):
        with self.assertRaises(CompileError):
            compile_source(".kun get_x() { get x } "
                           "[approval exact-args]\n")

    def test_blanket_approval_does_not_exist(self):
        with self.assertRaises(CompileError):
            compile_source(".san write_x() { write } [approval always]\n")

    def test_hum_register_requires_effect(self):
        with self.assertRaises(CompileError):
            compile_source(".hum summarize(text: string) { summarize }\n")
        doc = compile_source(".hum summarize(text: string) "
                             "{ summarize } [effect read]\n")
        self.assertEqual(doc["tools"][0]["effect"], "read")

    def test_cap_unknown_param_is_error(self):
        with self.assertRaises(CompileError):
            compile_source(".kun get_x(id: string) { get x } "
                           "[cap nope<=5]\n")

    def test_unknown_clause_is_error(self):
        with self.assertRaises(CompileError):
            compile_source(".kun get_x() { get x } [sudo]\n")

    def test_duplicate_tool_and_param(self):
        with self.assertRaises(CompileError):
            compile_source(".kun get_x() { get x }\n"
                           ".kun get_x() { get x }\n")
        with self.assertRaises(CompileError):
            compile_source(".kun get_x(a: string, a: string) { get x }\n")

    def test_error_has_line_number(self):
        try:
            compile_source("# comment\n\n.kun get_x() { get x }\n"
                           "nonsense line\n")
            self.fail("expected CompileError")
        except CompileError as e:
            self.assertEqual(e.line_no, 4)

    def test_empty_source_is_error(self):
        with self.assertRaises(CompileError):
            compile_source("# nothing here\n")

    def test_allowlist_and_calls_caps(self):
        doc = compile_source(
            "owner approval each-time\n"
            ".san send_relay(to: string, message: string) { send } "
            "[cap to in ante|ops, cap calls<=5/hour]\n")
        caps = doc["policy"]["send_relay"]["caps"]
        self.assertEqual(caps[0]["values"], ["ante", "ops"])
        self.assertEqual(caps[1], {"kind": "calls", "max": 5,
                                   "per": "hour"})


class DiffTests(unittest.TestCase):
    def test_newsletter_escalation(self):
        summary, details, esc = diff_manifests(load("newsletter-v1.hum"),
                                               load("newsletter-v2.hum"))
        self.assertTrue(esc)
        self.assertIn("+1 write tool", summary)
        self.assertEqual(len(details), 1)
        self.assertIn("publish_newsletter", details[0])

    def test_no_change(self):
        doc = load("readonly.hum")
        summary, details, esc = diff_manifests(doc, doc)
        self.assertEqual(summary, "no privilege change")
        self.assertFalse(esc)

    def test_removal_not_escalation(self):
        summary, _, esc = diff_manifests(load("newsletter-v2.hum"),
                                         load("newsletter-v1.hum"))
        self.assertFalse(esc)
        self.assertIn("-1 tool", summary)


class SimulateTests(unittest.TestCase):
    def setUp(self):
        self.v1 = load("newsletter-v1.hum")
        self.v2 = load("newsletter-v2.hum")
        self.args = {"subject": "Demo", "body": "Hello."}

    def test_unregistered_tool_refused(self):
        ok, code, _ = simulate_call(self.v1, "publish_newsletter",
                                    self.args, False, AuditLog())
        self.assertEqual((ok, code), (False, "unknown_tool"))

    def test_unapproved_write_refused_and_audited(self):
        audit = AuditLog()
        ok, code, _ = simulate_call(self.v2, "publish_newsletter",
                                    self.args, False, audit)
        self.assertEqual((ok, code), (False, "approval_required"))
        entry = audit.entries[-1]
        self.assertEqual(entry["event"], "refused")
        self.assertFalse(entry["detail"]["ran"])
        self.assertNotIn("Hello.", json.dumps(entry))

    def test_approved_write_allowed_in_simulation(self):
        ok, code, _ = simulate_call(self.v2, "publish_newsletter",
                                    self.args, True, AuditLog())
        self.assertEqual((ok, code), (True, "ok"))

    def test_cap_exceeded_refused_before_approval(self):
        ok, code, _ = simulate_call(
            self.v2, "publish_newsletter",
            {"subject": "x" * 121, "body": "b"}, True, AuditLog())
        self.assertEqual((ok, code), (False, "cap_exceeded"))

    def test_missing_arg_refused(self):
        ok, code, _ = simulate_call(self.v2, "publish_newsletter",
                                    {"subject": "s"}, True, AuditLog())
        self.assertEqual((ok, code), (False, "bad_args"))

    def test_audit_chain_links(self):
        audit = AuditLog()
        simulate_call(self.v1, "publish_newsletter", self.args, False,
                      audit)
        simulate_call(self.v2, "publish_newsletter", self.args, False,
                      audit)
        self.assertEqual(audit.entries[1]["prev"],
                         audit.entries[0]["hash"])


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.doc = load("guard.hum")

    def test_guard_compiles_to_policy_and_layer(self):
        self.assertEqual(
            self.doc["policy"]["move_value"]["guards"],
            [{"param": "amount", "op": "<=", "other_param": "balance"},
             {"param": "amount", "op": ">", "value": 0}])
        self.assertIn("guard", self.doc["tools"][1]["layers"])
        # Approval binding still present alongside the guard.
        self.assertEqual(self.doc["policy"]["write_note"]["approval"],
                         "exact-args single-use")

    def test_allowed_when_guard_holds(self):
        ok, code, _ = simulate_call(
            self.doc, "move_value", {"amount": 40, "balance": 100},
            True, AuditLog())
        self.assertEqual((ok, code), (True, "ok"))
        ok, code, _ = simulate_call(
            self.doc, "get_note", {"id": "n1", "unlocked": True},
            False, AuditLog())
        self.assertEqual((ok, code), (True, "ok"))

    def test_refused_and_audited_when_guard_fails(self):
        audit = AuditLog()
        ok, code, _ = simulate_call(
            self.doc, "move_value", {"amount": 140, "balance": 100},
            True, audit)
        self.assertEqual((ok, code), (False, "guard_failed"))
        entry = audit.entries[-1]
        self.assertEqual(entry["event"], "refused")
        self.assertEqual(entry["detail"]["guard"], "amount<=balance")
        self.assertFalse(entry["detail"]["ran"])

    def test_guard_runs_before_approval(self):
        # Unapproved AND guard-failing: guard refusal wins, so the
        # owner is never prompted for a call that cannot run.
        ok, code, _ = simulate_call(
            self.doc, "write_note",
            {"title": "t", "body": "b", "mode": "draft"},
            False, AuditLog())
        self.assertEqual((ok, code), (False, "guard_failed"))

    def test_missing_or_wrong_type_fails_closed(self):
        ok, code, _ = simulate_call(
            self.doc, "get_note", {"id": "n1"}, False, AuditLog())
        self.assertEqual((ok, code), (False, "guard_failed"))
        ok, code, _ = simulate_call(
            self.doc, "move_value", {"amount": "40", "balance": 100},
            True, AuditLog())
        self.assertEqual((ok, code), (False, "guard_failed"))

    def test_guard_cannot_replace_approval(self):
        with self.assertRaises(CompileError) as cm:
            compile_source(
                ".san write_note(body: string, mode: string) "
                "{ write } [guard mode==live]\n")
        self.assertIn("no approval binding", str(cm.exception))

    def test_guard_cannot_escalate_register_or_effect(self):
        for src in (
                ".kun get_x(mode: string) { get x } "
                "[guard approval==always]\n",
                ".kun get_x(mode: string) { get x } "
                "[guard effect==write]\n",
                ".san write_x(mode: string) { write } "
                "[approval each-time, guard owner==yes]\n"):
            with self.assertRaises(CompileError):
                compile_source(src)

    def test_malformed_guard_rejected(self):
        for src in (
                ".kun get_x(a: integer) { get x } [guard nope<=5]\n",
                ".kun get_x(a: integer) { get x } [guard a<=]\n",
                ".kun get_x(a: integer) { get x } [guard check(a)]\n",
                ".kun get_x(a: integer, b: integer) { get x } "
                "[guard a<=5 or b<=5]\n",
                ".kun get_x(a: integer) { get x } [guard]\n"):
            with self.assertRaises(CompileError):
                compile_source(src)

    def test_guard_in_allowlist(self):
        doc = compile_source(
            ".kun get_x(region: string) { get x } "
            "[guard region in home|away]\n")
        ok, _, _ = simulate_call(doc, "get_x", {"region": "home"},
                                 False, AuditLog())
        self.assertTrue(ok)
        ok, code, _ = simulate_call(doc, "get_x", {"region": "far"},
                                    False, AuditLog())
        self.assertEqual((ok, code), (False, "guard_failed"))

    def test_removing_guard_is_escalation_adding_is_not(self):
        guarded = compile_source(
            "owner approval each-time\n"
            ".san write_x(mode: string) { write } [guard mode==live]\n")
        bare = compile_source(
            "owner approval each-time\n"
            ".san write_x(mode: string) { write }\n")
        _, _, esc = diff_manifests(guarded, bare)
        self.assertTrue(esc)
        _, _, esc = diff_manifests(bare, guarded)
        self.assertFalse(esc)


if __name__ == "__main__":
    unittest.main()


class LogosTests(unittest.TestCase):
    def test_base_logos_is_the_whole(self):
        doc = load("logos.hum")
        self.assertEqual(doc["agent"]["base"], "logos")

    def test_logos_param_type_compiles_to_number_with_marker(self):
        doc = load("logos.hum")
        move = doc["tools"][1]
        self.assertEqual(move["params"][1]["type"], "number")
        self.assertEqual(doc["policy"]["move_value"]["logos_params"],
                         ["amount"])
        self.assertEqual(doc["tools"][0]["returns"], "number")

    def test_shadow_literal_is_value_invariant(self):
        # 121@9 = 1*81 + 2*9 + 1 = 100, the same value as plain 100.
        doc = load("logos.hum")
        cap = doc["policy"]["move_value"]["caps"][0]
        self.assertEqual(cap["max"], 100)
        plain = compile_source(
            "owner approval exact-args\n"
            ".san move_value(amount: logos) { move } [cap amount<=100]\n")
        self.assertEqual(plain["policy"]["move_value"]["caps"][0]["max"],
                         cap["max"])

    def test_bad_shadow_is_compile_error(self):
        with self.assertRaises(CompileError):
            compile_source(".kun get_x(limit: integer = 9@9) { get x }\n")
        with self.assertRaises(CompileError):
            compile_source("agent a base 99\n.kun get_x() { get x }\n")
