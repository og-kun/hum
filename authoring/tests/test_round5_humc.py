"""Round-5 adversarial regressions for humc (authoring compiler).

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
"""
import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from humc import (AuditLog, CompileError, OwnerAuthority,
                  canonical_tools_json, compile_source, diff_manifests,
                  main, simulate_call)


class VerbInferenceTests(unittest.TestCase):
    def test_compound_and_doc_write_verbs_do_not_compile_as_read(self):
        for src in (
                ".kun fetch_delete_x() { fetch }\n",
                ".kun get_x() { delete everything }\n",
                ".chan listen_delete() { listen }\n",
                ".kun read_stream() { read }\n"):
            with self.assertRaises(CompileError, msg=src):
                compile_source(src)
        # Explicit on-record effect still resolves misleading verbiage.
        doc = compile_source(
            "owner approval exact-args\n"
            ".san fetch_delete_x() { fetch } [effect read]\n")
        self.assertEqual(doc["tools"][0]["effect"], "read")

    def test_morphological_lead_verbs(self):
        for name in ("publishes_news", "deleting_records", "writes_note",
                     "sent_message", "written_note", "syncing_state",
                     "refreshing_cache"):
            with self.assertRaises(CompileError, msg=name):
                compile_source(f".kun {name}() {{}}\n")

    def test_write_synonym_lead_verbs(self):
        for name in ("erase_records", "transfer_funds", "grant_admin",
                     "edit_record", "upload_file", "approve_payment",
                     "authorize_user", "charge_card", "withdraw_funds",
                     "modify_record", "destroy_data", "reset_password",
                     "disable_guard", "import_data", "rename_file",
                     "cancel_order", "commit_change"):
            with self.assertRaises(CompileError, msg=name):
                compile_source(f".kun {name}() {{}}\n")


    def test_compound_morphological_verbs(self):
        for src in (".kun fetch_deletes_x() { fetch }\n",
                    ".kun fetch_deleting_x() { fetch }\n",
                    ".kun get_publishes() { get }\n"):
            with self.assertRaises(CompileError, msg=src):
                compile_source(src)


class GuardAmbiguityTests(unittest.TestCase):
    def test_reserved_param_names_refused(self):
        for pname in ("true", "false", "null", "state"):
            with self.assertRaises(CompileError, msg=pname):
                compile_source(
                    f".kun get_x({pname}: string) {{ get }}\n")

    def test_guard_rhs_param_literal_ambiguity_refused(self):
        # mode==live: literal "live" or caller-controlled param live?
        # The caller must not be able to satisfy the guard by setting
        # live=mode, and the compiler must not silently pick a reading.
        with self.assertRaises(CompileError):
            compile_source(
                ".kun get_x(mode: string, live: string) { get } "
                "[guard mode==live]\n")
        # Quoted literal is unambiguous and still works.
        doc = compile_source(
            '.kun get_x(mode: string, live: string) { get } '
            '[guard mode=="live"]\n')
        ok, code, _ = simulate_call(
            doc, "get_x", {"mode": "draft", "live": "draft"},
            AuditLog())
        self.assertEqual((ok, code), (False, "guard_failed"))
        # Param reading unambiguous by type still works.
        doc = compile_source(
            ".kun get_x(amount: integer, limit: integer) { get } "
            "[guard amount<=limit]\n")
        self.assertEqual(
            doc["policy"]["get_x"]["guards"][0]["other_param"], "limit")
        # Literal reading unambiguous by type (param type incompatible
        # with the comparison) compiles as the literal.
        doc = compile_source(
            ".kun get_x(mode: string, live: boolean) { get } "
            "[guard mode==live]\n")
        self.assertEqual(
            doc["policy"]["get_x"]["guards"][0]["value"], "live")

    def test_calls_cap_param_ambiguity_refused(self):
        with self.assertRaises(CompileError):
            compile_source(
                "owner approval each-time\n"
                ".san write_x(calls: integer) { write } "
                "[cap calls<=5/hour]\n")
        # The param cap without a period remains available.
        doc = compile_source(
            "owner approval each-time\n"
            ".san write_x(calls: integer) { write } [cap calls<=5]\n")
        self.assertEqual(doc["policy"]["write_x"]["caps"][0]["kind"],
                         "max")

    def test_ordering_guard_on_boolean_refused(self):
        with self.assertRaises(CompileError):
            compile_source(
                ".kun get_x(flag: boolean) { get } [guard flag<true]\n")


class ApprovalAndNameTests(unittest.TestCase):
    def test_explicit_approval_weaker_than_default_refused(self):
        with self.assertRaises(CompileError):
            compile_source(
                "owner approval exact-args single-use\n"
                ".san write_x() { write } [approval exact-args]\n")
        # each-time consumes like single-use: equal rank, allowed.
        compile_source(
            "owner approval exact-args single-use\n"
            ".san write_x() { write } [approval each-time]\n")
        # Stronger than the default is fine.
        doc = compile_source(
            "owner approval each-time\n"
            ".san write_x() { write } "
            "[approval exact-args single-use]\n")
        self.assertEqual(doc["policy"]["write_x"]["approval"],
                         "exact-args single-use")

    def test_normalized_duplicate_tool_names_refused(self):
        for second in ("GET_X", "get-x", "get.x"):
            with self.assertRaises(CompileError, msg=second):
                compile_source(
                    ".kun get_x() { get }\n"
                    f".san {second}() {{ write }} "
                    "[effect write, approval each-time]\n")

    def test_malformed_tool_names_refused(self):
        for name in ("123", "-get_x", ".get_x", "get_x.", "get..x"):
            with self.assertRaises(CompileError, msg=name):
                compile_source(f".kun {name}() {{ get }}\n")

    def test_case_variant_duplicate_params_refused(self):
        with self.assertRaises(CompileError):
            compile_source(
                ".kun get_x(Amount: integer, amount: integer) "
                "{ get }\n")


class MalformedInputTests(unittest.TestCase):
    def test_huge_numeric_literals_are_compile_errors(self):
        huge = "9" * 5000
        for src in (
                f".kun get_x(a: integer = {huge}) {{ get }}\n",
                f"agent a base {huge}\n.kun get_x() {{ get }}\n",
                f".kun get_x(a: integer) {{ get }} [cap a<={huge}]\n",
                f".kun get_x() {{ get }} [cap calls<={huge}/hour]\n",
                ".kun get_x(a: number = 0." + "1" * 5000 + ") { get }\n"):
            with self.assertRaises(CompileError, msg=src[:60]):
                compile_source(src)

    def test_surrogate_source_is_compile_error(self):
        with self.assertRaises(CompileError):
            compile_source(".kun get_x() { get \ud800 }\n")

    def test_bom_source_compiles(self):
        doc = compile_source("\ufeff.kun get_x() { get }\n")
        self.assertEqual(doc["tools"][0]["name"], "get_x")

    def test_empty_segments_refused(self):
        for src in (
                ".kun get_x() { get } []\n",
                ".kun get_x() { get } [cap calls<=1/day,]\n",
                ".kun get_x(,,) { get }\n",
                ".kun get_x(a: string,) { get }\n",
                ".kun get_x(r: string) { get } [guard r in home||away]\n",
                ".kun get_x(r: string) { get } [guard r in home|home]\n"):
            with self.assertRaises(CompileError, msg=src):
                compile_source(src)

    def test_resource_bounds_are_compile_errors(self):
        vals = "|".join(f"v{i}" for i in range(1025))
        with self.assertRaises(CompileError):
            compile_source(
                f".kun get_x(r: string) {{ get }} [guard r in {vals}]\n")
        with self.assertRaises(CompileError):
            compile_source("#" + "x" * 4_000_001 +
                           "\n.kun get_x() { get }\n")

    def test_unknown_return_type_refused(self):
        for ret in ("banana", "..", "string[]"):
            with self.assertRaises(CompileError, msg=ret):
                compile_source(f".kun get_x() -> {ret} {{ get }}\n")


class CanonicalAndAuditTests(unittest.TestCase):
    def setUp(self):
        self.doc = compile_source(
            "owner approval each-time\n"
            ".san write_x() { write } [cap calls<=1/day]\n")

    def test_canonical_refuses_incomplete_policy(self):
        for mutate in (
                lambda d: d["policy"].clear(),
                lambda d: d["policy"].update(evil={}),
                lambda d: d["policy"].__setitem__("write_x", {}),
                lambda d: d["policy"]["write_x"].__setitem__(
                    "approval", None),
                lambda d: d["tools"][0].__setitem__("register", ".kun")):
            doc = copy.deepcopy(self.doc)
            mutate(doc)
            with self.assertRaises(ValueError):
                canonical_tools_json(doc)

    def test_canonical_refuses_key_collision_and_tuple(self):
        doc = copy.deepcopy(self.doc)
        doc["tools"][0]["rhythm"] = {1: "a", "1": "b"}
        with self.assertRaises(ValueError):
            canonical_tools_json(doc)
        doc = copy.deepcopy(self.doc)
        doc["tools"][0]["rhythm"] = {"x": (1, 2)}
        with self.assertRaises(ValueError):
            canonical_tools_json(doc)

    def test_audit_hash_type_confusion_refused(self):
        # Tuple vs list and int-key vs string-key must not hash alike;
        # refusing the non-JSON spelling is the fail-closed form.
        with self.assertRaises(ValueError):
            AuditLog().record("e", "t", {"x": (1, 2)})
        with self.assertRaises(ValueError):
            AuditLog().record("e", "t", {1: "a"})
        with self.assertRaises(ValueError):
            AuditLog().record("e", "t", {"x": {"$non_finite": "nan"}})
        log = AuditLog()
        log.record("e", "t", {"x": [1, 2]})
        self.assertTrue(log.verify())


class DiffAndSimulateTests(unittest.TestCase):
    def test_diff_malformed_policy_does_not_crash(self):
        old = compile_source(
            ".kun get_x() -> object | err(a) { get }\n")
        for mutate in (
                lambda d: d["policy"]["get_x"]["errors"].__setitem__(
                    "codes", [[1]]),
                lambda d: d["policy"]["get_x"].__setitem__(
                    "logos_params", [[1]]),
                lambda d: d["policy"].clear()):
            new = copy.deepcopy(old)
            mutate(new)
            _, _, esc = diff_manifests(old, new)
            self.assertTrue(esc)

    def test_diff_agent_change_and_layer_removal_escalate(self):
        old = compile_source("agent one\n.kun get_x() { get }\n")
        new = compile_source("agent two\n.kun get_x() { get }\n")
        self.assertTrue(diff_manifests(old, new)[2])
        new = copy.deepcopy(old)
        new["tools"][0]["layers"] = []
        self.assertTrue(diff_manifests(old, new)[2])
        new = copy.deepcopy(old)
        new["tools"][0]["params"] = [
            {"name": "x", "type": "any", "required": True},
            {"name": "x", "type": "integer", "required": True}]
        self.assertTrue(diff_manifests(old, new)[2])

    def test_diff_malformed_tool_name_escalates(self):
        old = compile_source(".kun get_x() { get }\n")
        new = copy.deepcopy(old)
        new["tools"].append({
            "name": "evil\n+ .san fake (write)", "register": ".kun",
            "effect": "read", "params": [], "returns": "any",
            "doc": "", "rhythm": {}, "layers": ["audit"]})
        new["policy"]["evil\n+ .san fake (write)"] = {
            "approval": None, "caps": [], "guards": [],
            "logos_params": [], "errors": None}
        _, details, esc = diff_manifests(old, new)
        self.assertTrue(esc)
        self.assertFalse(any("\n" in d for d in details))

    def test_canonical_refuses_bad_header(self):
        doc = compile_source(".kun get_x() { get }\n")
        for mutate in (
                lambda d: d.__setitem__("owner", ["boss"]),
                lambda d: d.__setitem__("default_approval", "always"),
                lambda d: d.__setitem__(
                    "agent", {"name": "a", "base": 99})):
            bad = copy.deepcopy(doc)
            mutate(bad)
            with self.assertRaises(ValueError):
                canonical_tools_json(bad)

    def test_simulate_refuses_incomplete_policy(self):
        doc = compile_source(".kun get_x() { get }\n")
        doc["policy"]["get_x"] = {}
        ok, code, _ = simulate_call(doc, "get_x", {}, AuditLog())
        self.assertEqual((ok, code), (False, "bad_policy"))

    def test_simulate_refuses_bad_logos_and_on_err(self):
        doc = compile_source(
            ".chan log_x(r: string) { stream } [effect channel]\n"
            ".kun get_x() -> object | err(a) { get } [on_err log_x]\n")
        bad = copy.deepcopy(doc)
        bad["policy"]["get_x"]["logos_params"] = ["nope"]
        ok, code, _ = simulate_call(bad, "get_x", {}, AuditLog())
        self.assertEqual((ok, code), (False, "bad_policy"))
        bad = copy.deepcopy(doc)
        bad["policy"]["get_x"]["errors"]["on_err"] = "get_x"
        ok, code, _ = simulate_call(
            bad, "get_x", {}, AuditLog(), outcome={"error": "a"})
        self.assertEqual((ok, code), (False, "bad_policy"))

    def test_issue_refuses_register_effect_downgrade(self):
        doc = compile_source(
            "owner boss\nowner approval each-time\n"
            ".san write_x() { write }\n")
        doc["tools"][0]["register"] = ".kun"
        with self.assertRaises(ValueError):
            OwnerAuthority("boss").issue(doc, "write_x", {}, "boss")


class CliTests(unittest.TestCase):
    def _call(self, args_json, state_json='{"balance": 1000}'):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "x.hum")
            with open(path, "w") as f:
                f.write("owner boss\nowner approval each-time\n"
                        ".san write_x(amount: integer) { write } "
                        "[guard amount<=state.balance]\n")
            return main(["call", path, "write_x",
                         "--approve-as", "boss", "--transport", "local-asserted", "--audit", "ephemeral", "--state-version", "1",
                         "--args", args_json, "--state", state_json])

    def test_cli_duplicate_json_keys_refused(self):
        self.assertNotEqual(
            self._call('{"amount": 1, "amount": 999}'), 0)
        self.assertNotEqual(
            self._call('{"amount": 999}',
                       '{"balance": 0, "balance": 1000}'), 0)

    def test_cli_non_finite_json_refused(self):
        self.assertNotEqual(
            self._call('{"amount": 1}', '{"balance": Infinity}'), 0)
        self.assertNotEqual(self._call('{"amount": NaN}'), 0)


if __name__ == "__main__":
    unittest.main()
