"""v1.7 fuzz campaign: seeded, deterministic, bounded.

Campaign sizes (per surface) are stated here and in
SPEC-v1.7-hardening.md; the longer manual campaign is
``python3 -m hum_fuzz --iterations 50000``.
"""
import os
import unittest

import hum_fuzz

CAMPAIGN_ITERATIONS = 2000  # per surface, 9 surfaces = 18,000 cases


class TestFuzzCampaign(unittest.TestCase):
    def test_seeded_campaign_all_surfaces(self):
        for surface in hum_fuzz.SURFACES:
            with self.subTest(surface=surface):
                result = hum_fuzz.run_campaign(
                    surface, seed=1700,
                    iterations=CAMPAIGN_ITERATIONS)
                self.assertEqual(result["iterations"],
                                 CAMPAIGN_ITERATIONS)
                self.assertEqual(
                    result["accepted"] + result["refused"],
                    CAMPAIGN_ITERATIONS)

    def test_campaign_deterministic(self):
        first = hum_fuzz.run_campaign("envelope", seed=42,
                                      iterations=300)
        second = hum_fuzz.run_campaign("envelope", seed=42,
                                       iterations=300)
        self.assertEqual(first, second)

    def test_checked_in_corpus_present_and_valid(self):
        for surface in hum_fuzz.SURFACES:
            with self.subTest(surface=surface):
                seeds = hum_fuzz.corpus_seeds(surface)
                self.assertTrue(seeds, f"no corpus for {surface}")
                for seed in seeds:
                    # Every checked-in seed must itself parse.
                    hum_fuzz.TARGETS[surface](seed)

    def test_mutator_bounded_and_deterministic(self):
        import random
        rng_a = random.Random(7)
        rng_b = random.Random(7)
        data = b"x" * 5000
        for _ in range(100):
            out_a = hum_fuzz.mutate(data, rng_a)
            out_b = hum_fuzz.mutate(data, rng_b)
            self.assertEqual(out_a, out_b)
            self.assertLessEqual(len(out_a),
                                 hum_fuzz.MAX_FUZZ_INPUT_BYTES)
            data = out_a or b"y"

    def test_campaign_bounds_refused(self):
        with self.assertRaises(ValueError):
            hum_fuzz.run_campaign("envelope",
                                  iterations=hum_fuzz
                                  .MAX_FUZZ_ITERATIONS + 1)
        with self.assertRaises(ValueError):
            hum_fuzz.run_campaign("nope", iterations=1)


if __name__ == "__main__":
    unittest.main()
