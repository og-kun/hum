"""Coverage-guided fuzz, corpus minimization, soak (checklist §9).

Guided runs in-suite are the CI short mode size; the long soak is
``python3 -m hum_fuzz --soak --seconds 3600`` (docs/FUZZING.md).
"""
import json
import os
import random
import tempfile
import time
import unittest

import hum_fuzz


class TestGuidedCampaign(unittest.TestCase):
    def test_short_mode_all_surfaces_pool_grows(self):
        for surface in hum_fuzz.SURFACES:
            with self.subTest(surface=surface):
                result = hum_fuzz.run_guided_campaign(
                    surface, seed=1700,
                    iterations=hum_fuzz.SHORT_GUIDED_ITERATIONS)
                self.assertEqual(
                    result["accepted"] + result["refused"],
                    result["executed"])
                self.assertGreater(result["edges"], 0)
                # Coverage guidance retained more than the seeds:
                # mutants discovered new edges and joined the pool.
                self.assertGreater(result["pool"], result["seeds"])
                self.assertEqual(len(result["corpus"]),
                                 result["pool"])

    def test_guided_deterministic(self):
        first = hum_fuzz.run_guided_campaign(
            "binary", seed=42, iterations=150)
        second = hum_fuzz.run_guided_campaign(
            "binary", seed=42, iterations=150)
        self.assertEqual(first, second)

    def test_guided_edges_exceed_seed_only_edges(self):
        seeds_only = hum_fuzz.run_guided_campaign(
            "manifest", seed=1, iterations=0)
        guided = hum_fuzz.run_guided_campaign(
            "manifest", seed=1, iterations=300)
        self.assertGreater(guided["edges"], seeds_only["edges"])

    def test_guided_bounds_refused(self):
        with self.assertRaises(ValueError):
            hum_fuzz.run_guided_campaign(
                "binary", iterations=hum_fuzz.MAX_FUZZ_ITERATIONS + 1)
        with self.assertRaises(ValueError):
            hum_fuzz.run_guided_campaign(
                "binary", iterations=1, time_budget=0)
        with self.assertRaises(ValueError):
            hum_fuzz.run_guided_campaign("nope", iterations=1)
        with self.assertRaises(ValueError):
            hum_fuzz.run_guided_campaign(
                "binary", iterations=1, max_pool=0)

    def test_guided_time_budget_stops(self):
        start = time.monotonic()
        result = hum_fuzz.run_guided_campaign(
            "rosetta", seed=1, iterations=10_000_000,
            time_budget=0.5)
        self.assertLess(time.monotonic() - start, 5.0)
        self.assertLess(result["iterations"], 10_000_000)

    def test_splice_bounded_deterministic(self):
        rng_a, rng_b = random.Random(3), random.Random(3)
        for _ in range(50):
            out_a = hum_fuzz.splice(b"abcdef", b"0123456789", rng_a)
            out_b = hum_fuzz.splice(b"abcdef", b"0123456789", rng_b)
            self.assertEqual(out_a, out_b)
            self.assertLessEqual(len(out_a),
                                 hum_fuzz.MAX_FUZZ_INPUT_BYTES)

    def test_unhandled_exception_is_failure_with_repro(self):
        def boom(data):
            if b"boom" in data:
                raise RuntimeError("kaboom")
            return True
        with self.assertRaises(hum_fuzz.FuzzFailure) as caught:
            hum_fuzz.run_guided_campaign(
                "binary", seed=1, iterations=0, target=boom,
                seeds=[b"boom"])
        self.assertEqual(caught.exception.data, b"boom")


class TestMinimizeCorpus(unittest.TestCase):
    def test_checked_in_corpus_coverage_preserved(self):
        for surface in hum_fuzz.SURFACES:
            with self.subTest(surface=surface):
                result = hum_fuzz.minimize_corpus(surface)
                report = result["report"]
                self.assertGreaterEqual(report["edges_after"],
                                        report["edges_before"])
                self.assertLessEqual(report["inputs_after"],
                                     report["inputs_before"])
                self.assertLessEqual(report["bytes_after"],
                                     report["bytes_before"])
                self.assertEqual(len(result["inputs"]),
                                 report["inputs_after"])

    def test_redundant_inputs_dropped(self):
        seeds = hum_fuzz.seeds_for("manifest")
        bloated = seeds + seeds + [seeds[0]] * 5
        result = hum_fuzz.minimize_corpus("manifest", bloated)
        self.assertLess(result["report"]["inputs_after"],
                        len(bloated))
        self.assertGreaterEqual(result["report"]["edges_after"],
                                result["report"]["edges_before"])

    def test_shrink_reduces_bytes(self):
        result = hum_fuzz.minimize_corpus("session_hello")
        self.assertLess(result["report"]["bytes_after"],
                        result["report"]["bytes_before"])

    def test_minimize_unknown_surface_refused(self):
        with self.assertRaises(ValueError):
            hum_fuzz.minimize_corpus("nope")


class TestSoak(unittest.TestCase):
    def test_soak_short_budget_all_surfaces(self):
        start = time.monotonic()
        result = hum_fuzz.run_soak(seconds=1.0, seed=7,
                                   slice_iterations=50)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 10.0)
        self.assertGreater(result["executed"], 0)
        self.assertEqual(set(result["surfaces"]),
                         set(hum_fuzz.SURFACES))
        for bucket in result["surfaces"].values():
            self.assertGreater(bucket["executed"], 0)
            self.assertGreater(bucket["edges"], 0)

    def test_soak_saves_corpus_and_bounds_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = hum_fuzz.run_soak(
                ["binary"], seconds=0.5, seed=7,
                slice_iterations=50, corpus_out=tmp)
            self.assertGreater(result["corpus_files_saved"], 0)
            saved = os.listdir(os.path.join(tmp, "binary"))
            self.assertTrue(saved)
            for name in saved:
                with open(os.path.join(tmp, "binary", name),
                          "rb") as handle:
                    self.assertLessEqual(
                        len(handle.read()),
                        hum_fuzz.MAX_FUZZ_INPUT_BYTES)
        with self.assertRaises(ValueError):
            hum_fuzz.run_soak(seconds=0)
        with self.assertRaises(ValueError):
            hum_fuzz.run_soak(["nope"], seconds=1)

    def test_soak_floor_every_surface_when_budget_starved(self):
        # Regression: under load the first surface consumed the
        # whole wall-clock budget and later surfaces reported
        # executed=0. Simulate a slow first surface; the floor
        # must still execute every surface, bounded to exactly
        # the remaining floor once the budget is spent.
        floor = 6
        calls = []

        def slow(surface, *, seed, iterations, time_budget,
                 min_iterations):
            calls.append((surface, iterations, time_budget,
                          min_iterations))
            if len(calls) == 1:
                time.sleep(0.2)  # blows the 0.05s budget
            # Deadline stops an in-budget campaign at its floor;
            # a floor-only run (no budget) runs its iterations.
            mutants = iterations if time_budget is None \
                else min_iterations
            return {"executed": mutants + 2, "iterations": mutants,
                    "accepted": mutants + 2, "refused": 0,
                    "edges": 3, "discovered": 0, "corpus": []}

        original = hum_fuzz.run_guided_campaign
        hum_fuzz.run_guided_campaign = slow
        try:
            start = time.monotonic()
            result = hum_fuzz.run_soak(
                seconds=0.05, seed=7, slice_iterations=50,
                min_iterations_per_surface=floor)
            elapsed = time.monotonic() - start
        finally:
            hum_fuzz.run_guided_campaign = original
        self.assertLess(elapsed, 5.0)
        self.assertEqual([c[0] for c in calls],
                         list(hum_fuzz.SURFACES))
        for bucket in result["surfaces"].values():
            self.assertGreaterEqual(bucket["executed"], floor + 2)
            self.assertGreater(bucket["edges"], 0)
        # Every surface after the slow first one ran past the
        # deadline as a bounded floor-only run.
        for _surface, iterations, time_budget, min_it in calls[1:]:
            self.assertIsNone(time_budget)
            self.assertEqual(iterations, floor)
            self.assertEqual(min_it, floor)

    def test_soak_floor_crash_propagates_with_artifact(self):
        # Crash detection is preserved in the floor phase: a
        # failure on a surface reached only after the budget was
        # spent still writes its artifact and propagates.
        calls = []

        def crashy(surface, *, seed, iterations, time_budget,
                   min_iterations):
            calls.append(surface)
            if len(calls) == 1:
                time.sleep(0.2)
                return {"executed": min_iterations + 2,
                        "iterations": min_iterations,
                        "accepted": min_iterations + 2,
                        "refused": 0, "edges": 3,
                        "discovered": 0, "corpus": []}
            raise hum_fuzz.FuzzFailure(
                surface, seed, 3, b"boom", "injected failure")

        original = hum_fuzz.run_guided_campaign
        hum_fuzz.run_guided_campaign = crashy
        try:
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(hum_fuzz.FuzzFailure):
                    hum_fuzz.run_soak(
                        seconds=0.05, seed=7, slice_iterations=50,
                        crash_dir=tmp)
                names = os.listdir(tmp)
                self.assertEqual(len(names), 1)
                self.assertTrue(names[0].startswith(
                    f"crash-{hum_fuzz.SURFACES[1]}-7-3"))
        finally:
            hum_fuzz.run_guided_campaign = original
        self.assertEqual(calls, list(hum_fuzz.SURFACES[:2]))

    def test_soak_floor_bounds_and_guided_floor(self):
        with self.assertRaises(ValueError):
            hum_fuzz.run_soak(
                seconds=1, min_iterations_per_surface=-1)
        with self.assertRaises(ValueError):
            hum_fuzz.run_soak(
                seconds=1,
                min_iterations_per_surface=hum_fuzz
                .MAX_SOAK_MIN_ITERATIONS_PER_SURFACE + 1)
        # The guided campaign itself honours the floor against
        # an already-expired time budget, then stops.
        result = hum_fuzz.run_guided_campaign(
            "binary", seed=1, iterations=10_000,
            time_budget=0.001, min_iterations=25)
        self.assertGreaterEqual(result["iterations"], 25)
        self.assertLess(result["iterations"], 10_000)


class TestCli(unittest.TestCase):
    def test_cli_guided_short_json(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = hum_fuzz.main(
                ["--guided", "--short", "--surface", "binary",
                 "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out.getvalue())
        self.assertIn("binary", report)
        self.assertNotIn("corpus", report["binary"])

    def test_cli_minimize_and_soak_short(self):
        import contextlib
        import io
        for argv in (["--minimize", "--surface", "sealed"],
                     ["--soak", "--short", "--surface", "binary",
                      "--seconds", "0.5"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(hum_fuzz.main(argv), 0)
            self.assertTrue(out.getvalue().strip())


if __name__ == "__main__":
    unittest.main()
