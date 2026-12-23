"""v3.1.0 consolidation tests.

SPEC-v3.0.md is the single frozen consolidated spec. These tests
are its freeze mechanism: the error, algorithm, schema, and
grammar registry tables in the spec must equal the code
registries; every SPEC file must be linked from README/mkdocs and
listed in the spec's Appendix B; every public module must be
documented and in the README module index; every example must be
in the examples index; the Rosetta essentials must carry the
v3.0 consolidation and hum-core primer; and v2.x -> v3.0
negotiation must agree spec 1.8 with identical wire versions.
"""
import ast
import glob
import json
import os
import re
import unittest

import hum
import hum_algorithms
import hum_errors
import hum_migrate
import hum_rosetta
import hum_schema

ROOT = os.path.dirname(os.path.abspath(__file__))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def _section(spec, start, end=None):
    part = spec.split(start, 1)[1]
    if end:
        part = part.split(end, 1)[0]
    return part


class TestSpecV30Registries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = _read("SPEC-v3.0.md")

    def test_error_table_equals_registry(self):
        part = _section(self.spec, "## 18. Error-code registry",
                        "## 19.")
        rows = {}
        for match in re.finditer(
                r"^\| `([a-z][a-z0-9_]*)` \| ([^|]+) \| (yes|no) "
                r"\| ([^|]+) \|$", part, re.MULTILINE):
            code, layer, retryable, meaning = match.groups()
            self.assertNotIn(code, rows, code)
            rows[code] = {"layer": layer.strip(),
                          "retryable": retryable == "yes",
                          "meaning": meaning.strip()}
        self.assertEqual(rows, hum_errors.ERROR_REGISTRY)

    def test_algorithm_table_equals_registry(self):
        part = _section(self.spec, "## 19. Algorithm registry",
                        "## 20.")
        rows = {}
        for match in re.finditer(
                r"^\| `([^`]+)` \| ([^|]+) \| ([^|]+) \| (\d+) "
                r"\| (yes|no) \| (yes|no) \|$",
                part, re.MULTILINE):
            alg_id, purpose, status, strength, impl, pq = \
                match.groups()
            self.assertNotIn(alg_id, rows, alg_id)
            rows[alg_id] = (purpose.strip(), status.strip(),
                            int(strength), impl == "yes",
                            pq == "yes")
        expected = {e.id: (e.purpose, e.status, e.strength,
                           e.implemented, e.pq)
                    for e in hum_algorithms.REGISTRY.values()}
        self.assertEqual(rows, expected)

    def test_schema_table_equals_generated(self):
        part = _section(self.spec, "## 20. Schema registry",
                        "## 21.")
        rows = {}
        for match in re.finditer(
                r"^\| `([^`]+\.schema\.json)` \| `([^`]+)` "
                r"\| ([^|]+) \|$", part, re.MULTILINE):
            rows[match.group(1)] = (match.group(2),
                                    match.group(3).strip())
        expected = {name: (s["$id"], s["title"]) for name, s in
                    hum_schema.build_schemas().items()}
        self.assertEqual(rows, expected)
        self.assertEqual(sorted(os.listdir(
            os.path.join(ROOT, "schema"))), sorted(expected))

    def test_grammar_table_equals_gbnf_rules(self):
        part = _section(self.spec, "## 21. Grammar registry",
                        "## 22.")
        listed = re.findall(r"^\| `([a-z][a-z0-9-]*)` \|$",
                            part, re.MULTILINE)
        actual = re.findall(r"^([a-z][a-z0-9-]*) ::=",
                            _read("grammar/hum.gbnf"), re.MULTILINE)
        self.assertEqual(listed, actual)

    def test_all_surfaces_present(self):
        for heading in (
                "## 5. Envelopes",
                "## 8. Sealing and sessions",
                "## 11. Bundles, routing, and custody",
                "## 9. Capability tokens",
                "## 10. Algorithm registry and PQ negotiation",
                "## 6. Canonical encodings",
                "## 12. Sandbox",
                "## 13. Observability",
                "## 15. INFRAS design layer (testnet only)",
                "## 16. Rosetta archive",
                "## 22. Version negotiation and migration",
                "## 23. Conformance, hum-core"):
            self.assertIn(heading, self.spec)
        self.assertIn("no token launch, no\nsale, no mainnet",
                      self.spec)
        self.assertIn("supersedes", self.spec)


class TestDocsCompleteness(unittest.TestCase):
    def test_every_spec_linked_and_listed(self):
        readme = _read("README.md")
        mkdocs = _read("mkdocs.yml")
        docs_index = _read(os.path.join("docs", "index.md"))
        spec = _read("SPEC-v3.0.md")
        appendix = _section(spec, "## Appendix B.")
        for path in sorted(glob.glob(os.path.join(ROOT,
                                                  "SPEC-*.md"))):
            name = os.path.basename(path)
            self.assertIn(name, readme, name)
            self.assertIn(name, mkdocs, name)
            self.assertIn(name, appendix, name)
            self.assertTrue(os.path.islink(
                os.path.join(ROOT, "docs", name)), name)

    def test_every_module_documented_and_indexed(self):
        readme = _read("README.md")
        index = readme.split("## Module index", 1)[1]
        index = index.split("## Roadmap", 1)[0]
        for path in sorted(glob.glob(os.path.join(ROOT,
                                                  "hum*.py"))):
            name = os.path.basename(path)
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            self.assertTrue(ast.get_docstring(tree), name)
            self.assertIn(f"`{name}`", index, name)

    def test_examples_index_complete(self):
        index = _read(os.path.join("examples", "index.md"))
        for path in sorted(glob.glob(os.path.join(
                ROOT, "examples", "*.py"))):
            self.assertIn(os.path.basename(path), index, path)
        for path in sorted(glob.glob(os.path.join(
                ROOT, "examples", "*", "README.md"))):
            lang = os.path.basename(os.path.dirname(path))
            self.assertIn(f"{lang}/", index, path)


class TestRosettaV30(unittest.TestCase):
    def test_essentials_carry_v30_and_core_primer(self):
        text = hum_rosetta.SPEC_TEXT
        text.encode("ascii")  # embedded essentials stay ASCII
        self.assertIn("SPEC-v3.0 CONSOLIDATION", text)
        self.assertIn("HUM-CORE/1 STRANGER PRIMER", text)
        self.assertIn("hum-core/1 (SPEC 3.0), 110/110", text)
        self.assertIn("no token\nlaunch, no sale, no mainnet", text)
        for code in hum_errors.ERROR_CODES:
            self.assertIn(code, text, code)

    def test_stranger_extracts_v30_essentials(self):
        # Stranger path: scan sections by the primer's framing
        # rules only (header regex + length + hash), no decoder
        # import, and read the spec-essentials copy directly.
        import hashlib
        archive = hum_rosetta.create_archive({"a.txt": b"hello"})
        header_re = re.compile(
            rb"@@HUM-ROSETTA-SECTION 1 name=([A-Za-z0-9._:/-]+) "
            rb"copy=([01]) length=(\d+) sha256=([0-9a-f]{64})\n")
        bodies = {}
        for match in header_re.finditer(archive):
            name = match.group(1).decode()
            length = int(match.group(3))
            body = archive[match.end():match.end() + length]
            if hashlib.sha256(body).hexdigest() == \
                    match.group(4).decode():
                bodies.setdefault(name, body)
        essentials = bodies["spec-essentials"].decode("ascii")
        self.assertIn("SPEC-v3.0 CONSOLIDATION", essentials)
        self.assertIn("HUM-CORE/1 STRANGER PRIMER", essentials)
        manifest = json.loads(bodies["manifest"])
        self.assertEqual(manifest["hum_version"], "3.7.0")
        self.assertEqual(manifest["hum_rosetta"], "1")

    def test_archive_size_measured(self):
        payload = bytes((i * 31 + 7) % 256 for i in range(65536))
        archive = hum_rosetta.create_archive(
            [{"name": "payload.bin", "kind": "data",
              "data": payload}])
        spec = _read("SPEC-v3.0.md")
        self.assertIn(f"{len(archive)} bytes", spec)
        with open(os.path.join(ROOT, "benchmarks",
                               "baselines.json")) as f:
            baselines = json.load(f)
        self.assertEqual(
            baselines["metrics"]
            ["rosetta_archive_bytes_64k_payload"]["value"],
            len(archive))


class TestMigrationV30(unittest.TestCase):
    def test_version_everywhere(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        self.assertEqual(hum_migrate.SPEC_VERSION, "3.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertIn('version = "3.7.0"', _read("pyproject.toml"))
        self.assertIn("## [3.2.0]", _read("CHANGELOG.md"))
        self.assertIn("currently 3.7.x", _read("SECURITY.md"))

    def test_v2_peer_negotiates_spec_18_same_wire(self):
        local = hum_migrate.local_versions()
        self.assertEqual(local["spec"], ["1.8", "3.0"])
        peer_2x = {name: list(versions) for name, versions in
                   local.items()}
        peer_2x["spec"] = ["1.8"]
        result = hum_migrate.negotiate_versions(local, peer_2x)
        self.assertTrue(result["compatible"])
        self.assertEqual(result["selected"]["spec"], "1.8")
        for name in ("envelope", "bundle", "capability",
                     "binary", "session", "sealed", "algorithms",
                     "rosetta"):
            self.assertEqual(result["selected"][name],
                             local[name][-1], name)
        both_new = hum_migrate.negotiate_versions(local, local)
        self.assertEqual(both_new["selected"]["spec"], "3.0")

    def test_handshake_advertises_both_specs(self):
        machine = hum.Machine("v30-probe")
        record = machine.handshake_manifest()
        self.assertEqual(record["spec_version"], "3.0")
        self.assertEqual(record["versions"]["spec"],
                         ["1.8", "3.0"])
        self.assertEqual(record["hum"], "0.2")

    def test_minimal_core_measurement_matches_tree(self):
        spec = _read("SPEC-v3.0.md")
        for path in ("hum_binary.py", "sdk/go/humbinary.go",
                     "sdk/typescript/hum-binary.ts",
                     "sdk/rust/hum_binary.rs",
                     "sdk/cpp/hum_binary.hpp",
                     "sdk/c/hum_binary.h"):
            with open(os.path.join(ROOT, path),
                      encoding="utf-8") as f:
                lines = f.read().splitlines()
            row = re.search(
                r"\| `" + re.escape(path) + r"` \| (\d+) \| "
                r"(\d+) \| (\d+) \|", spec)
            self.assertIsNotNone(row, path)
            self.assertEqual(int(row.group(1)), len(lines), path)
            self.assertEqual(
                int(row.group(2)),
                sum(1 for line in lines if line.strip()), path)
            self.assertEqual(
                int(row.group(3)),
                os.path.getsize(os.path.join(ROOT, path)), path)
        with open(os.path.join(ROOT, "conformance",
                               "vectors.json")) as f:
            vectors = json.load(f)
        total = sum(len(v) for v in vectors.values()
                    if isinstance(v, list))
        self.assertEqual(total, 173)
        with open(os.path.join(ROOT, "conformance",
                               "profile-core.json")) as f:
            profile = json.load(f)
        self.assertEqual(len(profile["vectors"]), 110)
        self.assertEqual(profile["spec_version"], "3.0")


if __name__ == "__main__":
    unittest.main()
