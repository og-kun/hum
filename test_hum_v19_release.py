"""v1.9 release engineering tests: reproducible builds, SBOM,
signing dry-run, benchmark regression gate, preflight.

The reproducible-build test really builds sdist+wheel twice into
temp dirs and asserts byte-identical SHA-256 (skips cleanly only
if offline build tooling is genuinely absent; in the release
environment it must run). Benchmark gate logic is tested on
synthetic numbers, never wall-clock. Signing uses a throwaway
identity in a temp dir; no private key material may exist in the
tree.
"""
import hashlib
import importlib.util
import json
import os
import re
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "benchmarks"))

import build_release  # noqa: E402
import hum  # noqa: E402
import make_sbom  # noqa: E402
import preflight  # noqa: E402
from hum_identity import MachineIdentity, ed25519_available  # noqa: E402


def _load_run_all():
    path = os.path.join(ROOT, "benchmarks", "run_all.py")
    spec = importlib.util.spec_from_file_location("hum_run_all", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


run_all = _load_run_all()
TOOLING = build_release.build_tooling_available()
HAVE_BUILD_TOOLING = bool(TOOLING["setuptools"] and TOOLING["wheel"])


class VersionConsistencyTest(unittest.TestCase):
    def test_version_everywhere(self):
        self.assertEqual(hum.__version__, "3.7.0")
        meta = build_release.read_project_metadata(ROOT)
        self.assertEqual(meta["version"], "3.7.0")
        self.assertEqual(meta["name"], "og-hum")
        self.assertEqual(meta["license"], "MIT")
        self.assertEqual(meta["dependencies"], [])
        import hum_rosetta
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        # Spec stays frozen at 1.8; 1.9 is release engineering,
        # not a wire-format change.
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        # Derive the supported release line from pyproject (via
        # meta) so a version bump cannot leave this assert stale.
        major_minor = ".".join(meta["version"].split(".")[:2])
        with open(os.path.join(ROOT, "SECURITY.md")) as f:
            self.assertIn(f"currently {major_minor}.x", f.read())
        with open(os.path.join(ROOT, "CHANGELOG.md")) as f:
            self.assertIn("## [3.2.0]", f.read())


@unittest.skipUnless(HAVE_BUILD_TOOLING,
                     "setuptools/wheel absent offline")
class ReproducibleBuildTest(unittest.TestCase):
    def test_build_twice_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            runs = []
            for i in (1, 2):
                out = os.path.join(td, f"out{i}")
                runs.append(build_release.build_artifacts(ROOT, out))
            first = {a["name"]: a for a in runs[0]}
            second = {a["name"]: a for a in runs[1]}
            self.assertEqual(set(first), set(second))
            # Canonical PEP 625 names, derived -- not hardcoded
            # per setuptools vintage (setuptools >= 77 emits
            # og_hum-2.6.0.tar.gz; older emitted og-hum-...).
            meta = build_release.read_project_metadata(ROOT)
            canonical = build_release.expected_artifact_names(
                meta["name"], meta["version"])
            self.assertEqual(set(first), set(canonical.values()))
            for name in first:
                self.assertEqual(first[name]["sha256"],
                                 second[name]["sha256"], name)
                self.assertEqual(first[name]["size"],
                                 second[name]["size"], name)
                self.assertGreater(first[name]["size"], 10000)

            # Sdist carries the release inventory; no caches, no
            # personal paths in text members.
            sdist = os.path.join(td, "out1", canonical["sdist"])
            with tarfile.open(sdist) as tf:
                names = tf.getnames()
                root = (build_release.normalized_dist_name(
                    meta["name"]) + "-" + meta["version"])
                for expected in (
                        root + "/sbom.spdx.json",
                        root + "/tools/build_release.py",
                        root + "/tools/make_sbom.py",
                        root + "/tools/preflight.py",
                        root + "/benchmarks/baselines.json",
                        root + "/benchmarks/run_all.py",
                        root + "/docs/RELEASING.md",
                        root + "/LICENSE"):
                    self.assertIn(expected, names)
                self.assertFalse(
                    any("__pycache__" in n for n in names))
                for member in tf.getmembers():
                    if member.isfile() and member.name.endswith(
                            (".py", ".md", ".toml", ".json", ".txt")):
                        data = tf.extractfile(member).read()
                        self.assertNotIn(b"/" + b"home" + b"/", data,
                                         member.name)
            # Wheel carries modules + SBOM data file; RECORD intact.
            wheel = os.path.join(
                td, "out1", canonical["wheel"])
            with zipfile.ZipFile(wheel) as zf:
                names = zf.namelist()
                self.assertIn("hum.py", names)
                self.assertTrue(any(
                    n.endswith("share/og-hum/sbom.spdx.json")
                    for n in names), names)
                record = [n for n in names
                          if n.endswith(".dist-info/RECORD")]
                self.assertEqual(len(record), 1)
                self.assertIsNone(zf.testzip())

    def test_epoch_is_recorded_and_matters(self):
        manifest = build_release.make_release_manifest(
            ROOT, [], epoch=build_release.DEFAULT_SOURCE_DATE_EPOCH)
        self.assertEqual(manifest["format"],
                         "hum-release-manifest/1")
        self.assertEqual(manifest["version"], "3.7.0")
        self.assertEqual(manifest["spec_version"], "3.0")
        self.assertEqual(manifest["runtime_dependencies"], [])
        self.assertIn("setuptools", manifest["toolchain"])


class SbomTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "sbom.spdx.json"),
                  encoding="utf-8") as f:
            cls.sbom = json.load(f)

    def test_structure_and_explicit_no_runtime_deps(self):
        sbom = self.sbom
        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
        self.assertEqual(sbom["dataLicense"], "CC0-1.0")
        self.assertEqual(sbom["SPDXID"], "SPDXRef-DOCUMENT")
        packages = {p["name"]: p for p in sbom["packages"]}
        main = packages["og-hum"]
        self.assertEqual(main["versionInfo"], "3.7.0")
        self.assertEqual(main["licenseDeclared"], "MIT")
        self.assertIn("Runtime dependencies: NONE", main["comment"])
        # Declared build/dev components present, honestly typed.
        for name in ("setuptools", "build", "mkdocs"):
            self.assertIn(name, packages)
        # No interpreter/toolchain/installed-package entries: the
        # inventory is repo files + pyproject-declared deps only,
        # so regeneration cannot drift with the environment.
        for name in ("Python", "Go", "Rust", "TypeScript",
                     "OpenSSL"):
            self.assertNotIn(name, packages)
        # cryptography is the declared optional hum-vault extra
        # (pyproject [project.optional-dependencies]), never a
        # runtime dependency.
        self.assertEqual(
            set(packages), {"og-hum", "setuptools", "build",
                            "mkdocs", "cryptography"})
        rels = {(r["spdxElementId"], r["relationshipType"])
                for r in sbom["relationships"]}
        self.assertIn(("SPDXRef-Package-build-setuptools",
                       "BUILD_DEPENDENCY_OF"), rels)
        self.assertIn(("SPDXRef-Package-dev-mkdocs",
                       "DEV_DEPENDENCY_OF"), rels)
        # No runtime DEPENDENCY_OF relationships at all.
        self.assertFalse(any(t == "DEPENDENCY_OF" for _, t in rels))
        self.assertFalse(
            any(t == "RUNTIME_DEPENDENCY_OF" for _, t in rels))

    def test_files_match_tree_and_drift_detected(self):
        self.assertEqual(make_sbom.check_sbom(ROOT, self.sbom), [])
        self.assertGreater(len(self.sbom["files"]), 100)
        listed = {f["fileName"][2:] for f in self.sbom["files"]}
        self.assertIn("hum.py", listed)
        self.assertIn("tools/build_release.py", listed)
        self.assertIn("benchmarks/baselines.json", listed)
        self.assertNotIn("sbom.spdx.json", listed)
        # Spot-check one hash independently.
        entry = next(f for f in self.sbom["files"]
                     if f["fileName"] == "./hum.py")
        recorded = {c["algorithm"]: c["checksumValue"]
                    for c in entry["checksums"]}
        with open(os.path.join(ROOT, "hum.py"), "rb") as f:
            data = f.read()
        self.assertEqual(recorded["SHA256"],
                         hashlib.sha256(data).hexdigest())
        # Tampered SBOM => drift reported, not silently accepted.
        tampered = json.loads(json.dumps(self.sbom))
        tampered["files"][0]["checksums"][0]["checksumValue"] = \
            "0" * 64
        problems = make_sbom.check_sbom(ROOT, tampered)
        self.assertTrue(any("hash drift" in p for p in problems))

    def test_v11_test_scratch_ignored_real_drift_still_caught(self):
        # A killed suite run can leave a .v11-test-* scratch dir
        # (compiled test binaries) in the tree. It is never
        # publishable, so inventory/SBOM/preflight must ignore it
        # -- without weakening drift detection for real files.
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "real.txt"), "w") as f:
                f.write("real\n")
            scratch = os.path.join(td, ".v11-test-deadbeef")
            os.makedirs(os.path.join(scratch, "work-go"))
            with open(os.path.join(scratch, "hum-v11-go"),
                      "wb") as f:
                f.write(b"\x7fELF not publishable")
            with open(os.path.join(scratch, "work-go", "x.txt"),
                      "w") as f:
                f.write("scratch\n")
            # A similarly named real directory is NOT ignored.
            os.makedirs(os.path.join(td, ".v11-real"))
            with open(os.path.join(td, ".v11-real", "kept.txt"),
                      "w") as f:
                f.write("kept\n")
            self.assertEqual(
                make_sbom.inventory_files(td),
                [".v11-real/kept.txt", "real.txt"])
            self.assertTrue(
                make_sbom.is_test_scratch_dir(".v11-test-deadbeef"))
            self.assertFalse(
                make_sbom.is_test_scratch_dir(".v11-real"))
            # SBOM check: scratch absence is not drift, but a
            # wrong hash for a real file still is.
            sbom = {"files": [
                {"fileName": "./real.txt",
                 "checksums": [{"algorithm": "SHA256",
                                "checksumValue": "0" * 64}]},
                {"fileName": "./.v11-real/kept.txt",
                 "checksums": [{"algorithm": "SHA256",
                                "checksumValue": hashlib.sha256(
                                    b"kept\n").hexdigest()}]},
            ]}
            problems = make_sbom.check_sbom(td, sbom)
            self.assertEqual(problems, ["hash drift: real.txt"])

    def test_regeneration_byte_identical(self):
        regenerated = make_sbom.render_sbom(
            make_sbom.build_sbom(ROOT))
        with open(os.path.join(ROOT, "sbom.spdx.json"), "rb") as f:
            self.assertEqual(f.read(), regenerated)

    def test_regeneration_without_tomllib_byte_identical(self):
        # Python 3.9/3.10 have no tomllib; metadata parsing falls
        # back to regex. That fallback once silently dropped the
        # build/dev dependency lists (missing re.M), so the SBOM
        # regenerated on 3.9 differed from the checked-in file.
        # Simulate a tomllib-less interpreter on any version and
        # require byte-identical regeneration.
        import importlib.abc

        class _NoTomllib(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name == "tomllib":
                    raise ModuleNotFoundError(
                        "No module named 'tomllib'")
                return None

        saved = sys.modules.pop("tomllib", None)
        blocker = _NoTomllib()
        sys.meta_path.insert(0, blocker)
        try:
            meta = build_release.read_project_metadata(ROOT)
            regenerated = make_sbom.render_sbom(
                make_sbom.build_sbom(ROOT))
        finally:
            sys.meta_path.remove(blocker)
            if saved is not None:
                sys.modules["tomllib"] = saved
        self.assertEqual(meta["build_requires"],
                         ["setuptools>=77"])
        self.assertEqual(meta["optional_dependencies"],
                         {"dev": ["build", "mkdocs"],
                          "docs": ["mkdocs"]})
        with open(os.path.join(ROOT, "sbom.spdx.json"), "rb") as f:
            self.assertEqual(f.read(), regenerated)


class SigningDryRunTest(unittest.TestCase):
    def _manifest(self):
        return build_release.make_release_manifest(
            ROOT,
            [{"name": "og_hum-2.6.0-py3-none-any.whl",
              "kind": "wheel", "sha256": "a" * 64, "size": 123},
             {"name": "og_hum-2.6.0.tar.gz", "kind": "sdist",
              "sha256": "b" * 64, "size": 456}],
            sbom_path=os.path.join(ROOT, "sbom.spdx.json"),
            test_count=1, conformance_count=173)

    def test_sign_verify_tamper_fails(self):
        with tempfile.TemporaryDirectory() as td:
            identity = MachineIdentity.generate(
                "og-hum-release-test")
            # Throwaway key lives only in the temp dir.
            identity.save(td)
            self.assertTrue(os.path.isfile(
                os.path.join(td, "identity.json")))
            if ed25519_available():
                self.assertEqual(identity.backend,
                                 "ed25519-openssl")
            signed = build_release.sign_manifest(
                self._manifest(), identity)
            self.assertTrue(
                build_release.verify_signed_manifest(signed))
            self.assertEqual(signed["manifest"]["sbom"]["name"],
                             "sbom.spdx.json")
            # Tamper an artifact hash => verification fails.
            tampered = json.loads(json.dumps(signed))
            tampered["manifest"]["artifacts"][0]["sha256"] = "0" * 64
            self.assertFalse(
                build_release.verify_signed_manifest(tampered))
            # Tamper the version => fails.
            tampered = json.loads(json.dumps(signed))
            tampered["manifest"]["version"] = "9.9.9"
            self.assertFalse(
                build_release.verify_signed_manifest(tampered))
            # A different key's signature does not verify as this
            # identity, and malformed input fails closed.
            other = MachineIdentity.generate("og-hum-other-test")
            forged = build_release.sign_manifest(
                self._manifest(), other)
            forged["signature"]["fingerprint"] = \
                signed["signature"]["fingerprint"]
            forged["signature"]["public_key"] = \
                signed["signature"]["public_key"]
            self.assertFalse(
                build_release.verify_signed_manifest(forged))
            self.assertFalse(
                build_release.verify_signed_manifest({}))
            self.assertFalse(
                build_release.verify_signed_manifest(None))

    def test_identity_dir_inside_tree_refused(self):
        with self.assertRaises(build_release.ReleaseError):
            build_release.load_release_identity(
                ROOT, os.path.join(ROOT, "tools"))

    def test_no_private_key_material_in_tree(self):
        markers = ["BEGIN " + "PRIVATE KEY",
                   "BEGIN RSA " + "PRIVATE KEY",
                   "BEGIN EC " + "PRIVATE KEY",
                   "BEGIN OPENSSH " + "PRIVATE KEY"]
        for rel in make_sbom.inventory_files(ROOT):
            if rel.endswith((".bin", ".json")) and \
                    "fuzz_corpus" in rel:
                continue
            path = os.path.join(ROOT, rel)
            with open(path, "rb") as f:
                data = f.read()
            for marker in markers:
                self.assertNotIn(marker.encode(), data, rel)


class BenchmarkGateTest(unittest.TestCase):
    def _metric(self, value, direction="higher", tol=0.25):
        return {"value": value, "unit": "ops/s",
                "direction": direction, "kind": "timed",
                "tolerance": tol}

    def test_compare_synthetic(self):
        baseline = {"metrics": {
            "fast": self._metric(1000.0),
            "size": self._metric(200.0, direction="lower",
                                 tol=0.001),
            "gone": self._metric(10.0),
        }}
        current = {
            "fast": self._metric(900.0),    # -10%: within tol
            "size": self._metric(200.0, direction="lower"),
            "brand_new": self._metric(1.0),
        }
        rows = {r["name"]: r
                for r in run_all.compare(current, baseline)}
        self.assertEqual(rows["fast"]["status"], "ok")
        self.assertEqual(rows["size"]["status"], "ok")
        self.assertEqual(rows["gone"]["status"], "missing")
        self.assertEqual(rows["brand_new"]["status"], "new")

        current["fast"] = self._metric(500.0)   # -50%: regression
        current["size"] = self._metric(220.0, direction="lower")
        rows = {r["name"]: r
                for r in run_all.compare(current, baseline)}
        self.assertEqual(rows["fast"]["status"], "regression")
        self.assertEqual(rows["size"]["status"], "regression")

        current["fast"] = self._metric(2000.0)  # improvement
        current["size"] = self._metric(150.0, direction="lower",
                                       tol=0.001)
        rows = {r["name"]: r
                for r in run_all.compare(current, baseline)}
        self.assertEqual(rows["fast"]["status"], "improvement")
        self.assertEqual(rows["size"]["status"], "improvement")

    def test_baselines_recorded_with_context(self):
        with open(os.path.join(ROOT, "benchmarks",
                               "baselines.json")) as f:
            doc = json.load(f)
        self.assertEqual(doc["format"],
                         "hum-benchmark-baselines/1")
        self.assertEqual(doc["hum_version"], "3.7.0")
        self.assertIn("date", doc["recorded"])
        self.assertIn("machine", doc["recorded"])
        metrics = doc["metrics"]
        # Token efficiency re-measured and recorded; exact values
        # must match a fresh deterministic measurement.
        fresh = run_all.measure(quick=True)
        for name, metric in metrics.items():
            if metric["kind"] == "exact":
                self.assertEqual(fresh[name]["value"],
                                 metric["value"], name)
        self.assertLess(
            metrics["token_hum_vs_openai_ratio"]["value"], 0.5)


class PreflightTest(unittest.TestCase):
    def test_fast_preflight_all_pass(self):
        results = preflight.run_preflight(ROOT, full=False)
        failures = [r for r in results if not r["pass"]]
        self.assertEqual(failures, [],
                         f"preflight failures: {failures}")
        self.assertGreaterEqual(len(results), 8)


if __name__ == "__main__":
    unittest.main()
