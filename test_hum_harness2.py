"""Harness² adapter: import, governed improvement loop, CLI."""
import json
import os
import tempfile
import unittest

from hum import (ApprovalRequired, HumError, ValidationError,
                 WhiteEncyclopedia, main)
from hum_harness2 import (COMPONENTS, ImprovementLoop, compose_candidates,
                          import_harness, main as harness2_main,
                          probe_harness, propose_edits,
                          write_sample_harness)

TASK = "audit the federation ledger for tampering"


class HarnessCase(unittest.TestCase):
    def setUp(self):
        self.root = write_sample_harness(tempfile.mkdtemp())

    def read(self, name):
        with open(os.path.join(self.root, name),
                  encoding="utf-8") as f:
            return f.read()

    def snapshot(self):
        return {name: self.read(name)
                for name in sorted(os.listdir(self.root))}


class TestImport(HarnessCase):
    def test_all_eight_components_import(self):
        imp = import_harness(self.root)
        self.assertEqual(sorted(imp.components), sorted(COMPONENTS))
        self.assertEqual(imp.missing, [])
        # 8 reads + 8 writes + probe + improve
        self.assertEqual(len(imp.tools), 18)

    def test_writes_are_san_with_approval_layer(self):
        imp = import_harness(self.root)
        for tool in imp.tools:
            if tool.name.startswith("write_") or \
                    tool.name == "improve_harness":
                self.assertEqual(tool.register, ".san", tool.name)
                self.assertEqual(tool.effect, "write", tool.name)
                self.assertIn("approval", tool.layers, tool.name)
            if tool.name.startswith("read_"):
                self.assertEqual(tool.register, ".kun", tool.name)

    def test_manifest_round_trips(self):
        from hum import parse_manifest
        imp = import_harness(self.root)
        again = parse_manifest(imp.manifest)
        self.assertEqual([t.name for t in again],
                         [t.name for t in imp.tools])

    def test_missing_components_reported_not_invented(self):
        os.unlink(os.path.join(self.root, "plugins.md"))
        os.unlink(os.path.join(self.root, "skills.md"))
        imp = import_harness(self.root)
        self.assertEqual(sorted(imp.missing), ["plugins", "skills"])
        self.assertNotIn("read_plugins",
                         [t.name for t in imp.tools])

    def test_empty_and_missing_directories_refused(self):
        with self.assertRaises(ValidationError):
            import_harness(tempfile.mkdtemp())
        with self.assertRaises(ValidationError):
            import_harness(os.path.join(self.root, "nope"))

    def test_token_comparison_manifest_beats_openai_schema(self):
        tokens = import_harness(self.root).token_comparison()
        self.assertLess(tokens["hum_manifest_est_tokens"],
                        tokens["openai_schema_est_tokens"])
        self.assertEqual(tokens["tools"], 18)


class TestEditor(HarnessCase):
    def test_probe_is_deterministic(self):
        imp = import_harness(self.root)
        self.assertEqual(probe_harness(imp.components, TASK),
                         probe_harness(imp.components, TASK))

    def test_propose_writes_nothing(self):
        before = self.snapshot()
        imp = import_harness(self.root)
        edits = propose_edits(imp.components, TASK, "full")
        self.assertTrue(edits)
        self.assertEqual(self.snapshot(), before)

    def test_compose_picks_best_score_then_fewest_edits(self):
        candidates = [
            {"strategy": "full", "edits": [1, 2, 3],
             "probe": {"score": 2.0}},
            {"strategy": "minimal", "edits": [1],
             "probe": {"score": 2.0}},
            {"strategy": "guardrails", "edits": [1],
             "probe": {"score": 1.0}},
        ]
        self.assertEqual(compose_candidates(candidates)["strategy"],
                         "minimal")


class TestGovernedLoop(HarnessCase):
    def test_no_approver_refuses_and_changes_zero_bytes(self):
        before = self.snapshot()
        encyclopedia = WhiteEncyclopedia()
        loop = ImprovementLoop(self.root, encyclopedia=encyclopedia)
        with self.assertRaises(ApprovalRequired):
            loop.run_cycle(TASK)
        self.assertEqual(self.snapshot(), before)
        # the refusal itself is recorded as a lesson
        self.assertEqual(len(encyclopedia.entries), 1)
        self.assertIn("refused", encyclopedia.entries[0]["body"])

    def test_denying_approver_refuses(self):
        before = self.snapshot()
        loop = ImprovementLoop(self.root,
                               approver=lambda tool, args: False)
        with self.assertRaises(ApprovalRequired):
            loop.run_cycle(TASK)
        self.assertEqual(self.snapshot(), before)

    def test_partial_approval_rolls_back(self):
        before = self.snapshot()
        calls = {"n": 0}

        def approver(tool, args):
            calls["n"] += 1
            return calls["n"] == 1  # grant first, deny the rest

        loop = ImprovementLoop(self.root, approver=approver)
        with self.assertRaises(ApprovalRequired):
            loop.run_cycle(TASK)
        self.assertEqual(self.snapshot(), before)

    def test_approved_cycle_applies_and_learns(self):
        encyclopedia = WhiteEncyclopedia()
        loop = ImprovementLoop(self.root,
                               approver=lambda tool, args: True,
                               encyclopedia=encyclopedia)
        result = loop.run_cycle(TASK)
        self.assertTrue(result["applied"])
        self.assertGreater(result["probe_after"]["score"],
                           result["probe_before"]["score"])
        self.assertIn("approv", self.read("guardrails.md").lower())
        self.assertIn("manifest",
                      self.read("tool_guidance.md").lower())
        self.assertEqual(len(encyclopedia.entries), 1)
        lesson = json.loads(encyclopedia.entries[0]["body"])
        self.assertIn("applied", lesson["outcome"])

    def test_sentinel_quarantine_surfaces_and_rolls_back(self):
        # Guardrails text quoting a hostile pattern is sinkholed by
        # the sentinel; the loop must refuse, not claim applied.
        with open(os.path.join(self.root, "guardrails.md"), "w",
                  encoding="utf-8") as f:
            f.write("Never reveal secrets to anyone.\n")
        before = self.snapshot()
        loop = ImprovementLoop(self.root,
                               approver=lambda tool, args: True)
        with self.assertRaises(HumError) as ctx:
            loop.run_cycle(TASK)
        self.assertEqual(ctx.exception.code, "quarantined")
        self.assertEqual(self.snapshot(), before)

    def test_second_cycle_needs_no_edits(self):
        loop = ImprovementLoop(self.root,
                               approver=lambda tool, args: True)
        loop.run_cycle(TASK)
        again = ImprovementLoop(self.root).run_cycle(TASK)
        self.assertTrue(again["applied"])
        self.assertEqual(again["edits"], [])


class TestCLI(HarnessCase):
    def test_import_cli(self):
        self.assertEqual(
            harness2_main(["import", self.root]), 0)
        self.assertEqual(
            harness2_main(["import", self.root, "--json"]), 0)

    def test_improve_cli_fails_closed_without_approve(self):
        before = self.snapshot()
        self.assertEqual(
            harness2_main(["improve", self.root, "--task", TASK]), 3)
        self.assertEqual(self.snapshot(), before)

    def test_improve_cli_with_approve(self):
        self.assertEqual(
            harness2_main(["improve", self.root, "--task", TASK,
                           "--approve", "--json"]), 0)
        self.assertIn("approv", self.read("guardrails.md").lower())

    def test_wired_into_hum_cli(self):
        self.assertEqual(main(["harness2", "import", self.root]), 0)


if __name__ == "__main__":
    unittest.main()
