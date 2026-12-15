"""v0.8 conformance runner tests: shipped vectors pass, a broken
vector is detected, and the CLI exit codes / --json output behave."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from hum_conformance import main, run_conformance


def write_vectors(data):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    return path


class TestShippedVectors(unittest.TestCase):
    def test_runner_passes_on_shipped_vectors(self):
        report = run_conformance()
        failures = [r for r in report["results"] if not r["ok"]]
        self.assertEqual(failures, [])
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["passed"], report["total"])
        self.assertGreater(report["total"], 0)
        for result in report["results"]:
            self.assertEqual(set(result), {"name", "ok", "detail"})

    def test_new_sections_present(self):
        report = run_conformance()
        sections = {}
        for result in report["results"]:
            section = result["name"].split("/", 1)[0]
            sections[section] = sections.get(section, 0) + 1
        for section in ("manifest", "envelope", "lattice", "validation",
                        "identity", "revocation", "sealed", "session"):
            self.assertGreater(sections.get(section, 0), 0, section)
        # Session section covers both hello and sealed shapes.
        names = [r["name"] for r in report["results"]]
        self.assertTrue(any(n.startswith("session/hello-")
                            for n in names))
        self.assertTrue(any(n.startswith("session/sealed-")
                            for n in names))


class TestBrokenVectors(unittest.TestCase):
    def test_broken_vector_detected_in_temp_file(self):
        path = write_vectors({
            "hum_conformance": "0.8",
            "lattice": [
                {"id": "good", "intent": "read", "substrate": "python",
                 "cell": 0},
                # Deliberately wrong cell: read/python is 0, not 79.
                {"id": "broken", "intent": "read",
                 "substrate": "python", "cell": 79},
            ],
            "session": [
                {"id": "hello-broken", "kind": "hello", "valid": True,
                 "hello": {"type": "hum-session-hello", "v": 1,
                           "session_id": "fake-session-0001",
                           "from": "machine-a",
                           "ephemeral_public_key": "FAKE",
                           "capabilities": "not-a-list"}},
            ],
        })
        try:
            report = run_conformance(path)
        finally:
            os.unlink(path)
        self.assertEqual(report["total"], 3)
        self.assertEqual(report["passed"], 1)
        self.assertEqual(report["failed"], 2)
        by_name = {r["name"]: r for r in report["results"]}
        self.assertTrue(by_name["lattice/good"]["ok"])
        self.assertFalse(by_name["lattice/broken"]["ok"])
        self.assertIn("79", by_name["lattice/broken"]["detail"])
        self.assertFalse(by_name["session/hello-broken"]["ok"])

    def test_unknown_section_fails_instead_of_skipping(self):
        path = write_vectors({"identtiy": []})  # typo'd section name
        try:
            report = run_conformance(path)
        finally:
            os.unlink(path)
        self.assertEqual(report["failed"], 1)
        self.assertFalse(report["results"][0]["ok"])

    def test_unreadable_vectors_raise(self):
        with self.assertRaises(OSError):
            run_conformance("/nonexistent/vectors.json")


class TestCLI(unittest.TestCase):
    def run_cli(self, argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(argv)
        return code, out.getvalue()

    def test_cli_passes_on_shipped_vectors(self):
        code, out = self.run_cli([])
        self.assertEqual(code, 0)
        self.assertIn("PASS envelope/v02-valid", out)
        self.assertIn("PASS session/hello-valid", out)
        self.assertIn("passed, 0 failed", out)

    def test_cli_json(self):
        code, out = self.run_cli(["--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["passed"], report["total"])

    def test_cli_broken_vectors_exit_1_and_json(self):
        path = write_vectors({
            "envelope": [
                {"id": "broken", "valid": True,
                 "envelope": {"hum": "9.9", "from": "a", "tool": "t",
                              "args": {}}},
            ],
        })
        try:
            code, out = self.run_cli(["--vectors", path])
            self.assertEqual(code, 1)
            self.assertIn("FAIL envelope/broken", out)
            self.assertIn("0/1 passed, 1 failed", out)

            code, out = self.run_cli(["--vectors", path, "--json"])
            self.assertEqual(code, 1)
            report = json.loads(out)
            self.assertEqual(report["failed"], 1)
            self.assertFalse(report["results"][0]["ok"])
        finally:
            os.unlink(path)

    def test_cli_missing_vectors_file_exit_1(self):
        code, out = self.run_cli(
            ["--vectors", "/nonexistent/vectors.json"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL load", out)
        code, out = self.run_cli(
            ["--vectors", "/nonexistent/vectors.json", "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["failed"], 1)


if __name__ == "__main__":
    unittest.main()
