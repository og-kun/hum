"""v2.4 tests: sandbox portability (checklist section 10) +
standalone multi-language conformance runner (section 8).

Seatbelt profile generation and Job Object limit construction
are pure and tested here on any host; the darwin/win32
invocation paths are capability-detected and simulated via
monkeypatched platform detection.  Nothing here claims a
macOS/Windows mechanism was exercised on this host.
"""
import ctypes
import importlib.util
import json
import os
import sys
import tempfile
import unittest

import hum
import hum_rosetta
import hum_sandbox
from hum_sandbox import (MECHANISMS, SandboxError, SandboxPolicy,
                         job_object_limits, run_sandboxed,
                         sandbox_capabilities, seatbelt_profile)

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable


def load_runner():
    path = os.path.join(ROOT, "tools", "conformance_runner.py")
    spec = importlib.util.spec_from_file_location(
        "conformance_runner", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CapabilityMatrixTest(unittest.TestCase):
    def test_matrix_shape(self):
        caps = sandbox_capabilities()
        self.assertEqual(set(caps["matrix"]), set(MECHANISMS))
        for mech, row in caps["matrix"].items():
            self.assertEqual(
                set(row), {"linux", "darwin", "win32", "other"},
                mech)
            for family, cell in row.items():
                self.assertIn(cell["available"],
                              (True, False, None), (mech, family))
                self.assertTrue(cell["reason"], (mech, family))
        family = caps["platform_family"]
        for mech in MECHANISMS:
            self.assertEqual(
                caps["matrix"][mech][family]["available"],
                bool(caps[mech]), mech)
            self.assertTrue(caps["reasons"][mech], mech)

    def test_detect_darwin_with_and_without_sandbox_exec(self):
        base = dict(arch="arm64", has_resource=True,
                    landlock_abi=0, seccomp_mode=None,
                    job_object_probe=False)
        caps = hum_sandbox._detect_capabilities(
            "darwin", which=lambda n: "/usr/bin/sandbox-exec",
            **base)
        self.assertTrue(caps["seatbelt"])
        self.assertTrue(caps["rlimits"])
        self.assertFalse(caps["landlock"])
        self.assertFalse(caps["job_object"])
        self.assertIs(
            caps["matrix"]["landlock"]["linux"]["available"],
            None)  # exists there, not probed here
        self.assertFalse(
            caps["matrix"]["seatbelt"]["win32"]["available"])
        caps = hum_sandbox._detect_capabilities(
            "darwin", which=lambda n: None, **base)
        self.assertFalse(caps["seatbelt"])
        self.assertIn("sandbox-exec not found",
                      caps["reasons"]["seatbelt"])

    def test_detect_win32_and_unknown(self):
        base = dict(arch="AMD64", which=lambda n: None,
                    has_resource=False, landlock_abi=0,
                    seccomp_mode=None)
        caps = hum_sandbox._detect_capabilities(
            "win32", job_object_probe=True, **base)
        self.assertTrue(caps["job_object"])
        self.assertFalse(caps["rlimits"])
        self.assertFalse(caps["seatbelt"])
        caps = hum_sandbox._detect_capabilities(
            "win32", job_object_probe=False, **base)
        self.assertFalse(caps["job_object"])
        self.assertIn("entry points missing",
                      caps["reasons"]["job_object"])
        caps = hum_sandbox._detect_capabilities(
            "plan9", job_object_probe=False, **base)
        self.assertEqual(caps["platform_family"], "other")
        self.assertTrue(caps["subprocess"])
        self.assertFalse(caps["landlock"])

    def test_default_required_per_platform(self):
        self.assertEqual(
            hum_sandbox._default_required("linux"),
            ("rlimits", "no_new_privs", "landlock", "seccomp"))
        self.assertEqual(hum_sandbox._default_required("darwin"),
                         ("rlimits", "seatbelt"))
        self.assertEqual(hum_sandbox._default_required("win32"),
                         ("job_object",))
        # Unknown platforms fail closed with the Linux set.
        self.assertEqual(
            hum_sandbox._default_required("other"),
            hum_sandbox._default_required("linux"))
        for platform_name, expected in (
                ("darwin", ("rlimits", "seatbelt")),
                ("win32", ("job_object",))):
            orig = hum_sandbox._PLATFORM_OVERRIDE
            try:
                hum_sandbox._PLATFORM_OVERRIDE = platform_name
                self.assertEqual(
                    SandboxPolicy(mode="required")
                    .required_mechanisms(), expected)
            finally:
                hum_sandbox._PLATFORM_OVERRIDE = orig


class SeatbeltProfileTest(unittest.TestCase):
    def test_golden_profile(self):
        policy = SandboxPolicy(
            mode="required", read_paths=["/srv/in"],
            write_paths=["/srv/work"], workdir="/srv/work")
        self.assertEqual(seatbelt_profile(policy), (
            "(version 1)\n"
            "(deny default)\n"
            "(allow process-exec)\n"
            "(allow process-fork)\n"
            "(allow signal (target self))\n"
            "(allow sysctl-read)\n"
            '(allow file-read* (subpath "/srv/in"))\n'
            '(allow file-read* (subpath "/usr/lib"))\n'
            '(allow file-read* (subpath "/usr/bin"))\n'
            '(allow file-read* (subpath "/usr/share"))\n'
            '(allow file-read* (subpath "/bin"))\n'
            '(allow file-read* (subpath "/sbin"))\n'
            '(allow file-read* (subpath "/System/Library"))\n'
            '(allow file-read* (subpath "/Library/Apple"))\n'
            '(allow file-read* (subpath "/etc/ssl"))\n'
            '(allow file-read* (subpath "/private/etc/ssl"))\n'
            "(allow file-read* file-write* "
            '(subpath "/srv/work"))\n'
            "(allow file-read* file-write* "
            '(literal "/dev/null"))\n'
            "(allow file-read* file-write* "
            '(literal "/dev/zero"))\n'
            "(allow file-read* file-write* "
            '(literal "/dev/urandom"))\n'
            "(allow file-read* file-write* "
            '(literal "/dev/random"))\n'
            "(deny network*)\n"))

    def test_network_fork_and_executable_variants(self):
        policy = SandboxPolicy(mode="auto", deny_network=False,
                               processes=1,
                               include_system_paths=False,
                               read_paths=["/data"])
        profile = seatbelt_profile(policy,
                                   executable="/usr/bin/tool")
        self.assertIn(
            '(allow process-exec (literal "/usr/bin/tool"))',
            profile)
        self.assertIn("(deny process-fork)", profile)
        self.assertIn("(allow network*)", profile)
        self.assertNotIn("/usr/lib", profile)

    def test_write_grant_wins_over_read_and_dedupes(self):
        policy = SandboxPolicy(
            mode="auto", read_paths=["/x", "/x"],
            write_paths=["/x"], include_system_paths=False)
        profile = seatbelt_profile(policy)
        self.assertEqual(profile.count('"/x"'), 1)
        self.assertIn("file-write*", profile)

    def test_hostile_path_cannot_break_out(self):
        hostile = '/tmp/x") (allow default) ("'
        policy = SandboxPolicy(mode="auto", read_paths=[hostile],
                               include_system_paths=False)
        profile = seatbelt_profile(policy)
        # The payload survives only escaped, inside its string
        # literal on the file-read line; no injected rule line.
        self.assertIn(
            '(allow file-read* (subpath '
            '"/tmp/x\\") (allow default) (\\""))', profile)
        for line in profile.splitlines():
            self.assertNotEqual(line.strip(), "(allow default)")
        self.assertEqual(
            [l for l in profile.splitlines()
             if l.startswith("(allow default")], [])

    def test_backslash_and_quote_escaping(self):
        self.assertEqual(hum_sandbox._sbpl_string('/a\\b"c'),
                         '"/a\\\\b\\"c"')

    def test_relative_and_control_paths_refused(self):
        for bad in ("relative/path", "", "/tmp/a\nb",
                    "/tmp/a\x00b", "/tmp/a\x7fb"):
            with self.assertRaises(SandboxError) as cm:
                hum_sandbox._sbpl_string(bad)
            self.assertEqual(cm.exception.code,
                             "bad_sandbox_policy")
        with self.assertRaises(SandboxError):
            SandboxPolicy(read_paths=["/tmp/a\nb"])
        with self.assertRaises(SandboxError):
            seatbelt_profile(SandboxPolicy(
                mode="auto", read_paths=["relative"]))

    def test_seatbelt_wrap_decision(self):
        policy = SandboxPolicy(mode="required",
                               read_paths=["/srv/in"])
        darwin_caps = hum_sandbox._detect_capabilities(
            "darwin", arch="arm64",
            which=lambda n: "/usr/bin/sandbox-exec",
            has_resource=True, landlock_abi=0, seccomp_mode=None,
            job_object_probe=False)
        cmd, applied, reason = hum_sandbox._seatbelt_wrap(
            ["/bin/echo", "hi"], policy, darwin_caps)
        self.assertTrue(applied)
        self.assertEqual(cmd[0], "/usr/bin/sandbox-exec")
        self.assertEqual(cmd[1], "-p")
        self.assertIn("(deny default)", cmd[2])
        self.assertEqual(cmd[3:], ["/bin/echo", "hi"])
        linux_caps = sandbox_capabilities()
        cmd, applied, reason = hum_sandbox._seatbelt_wrap(
            ["/bin/echo"], policy, linux_caps)
        if sys.platform.startswith("linux"):
            self.assertFalse(applied)
            self.assertEqual(cmd, ["/bin/echo"])
            self.assertIn("macOS-only", reason)


class JobObjectTest(unittest.TestCase):
    def test_limit_struct_construction(self):
        policy = SandboxPolicy(processes=4, memory_mb=256,
                               cpu_seconds=5)
        info = job_object_limits(policy)
        basic = info.BasicLimitInformation
        self.assertEqual(basic.ActiveProcessLimit, 4)
        self.assertEqual(basic.PerProcessUserTimeLimit,
                         5 * 10_000_000)
        self.assertEqual(info.ProcessMemoryLimit,
                         256 * 1024 * 1024)
        for flag in (0x00000008, 0x00000002, 0x00000100,
                     0x00002000):
            self.assertTrue(basic.LimitFlags & flag, hex(flag))
        # Layout sanity: fields at increasing offsets, struct
        # large enough to carry the documented members.
        self.assertGreater(ctypes.sizeof(info), 100)
        self.assertLess(
            hum_sandbox._JobExtendedLimitInfo
            .BasicLimitInformation.offset,
            hum_sandbox._JobExtendedLimitInfo
            .ProcessMemoryLimit.offset)

    @unittest.skipIf(sys.platform.startswith("win"),
                     "win32 host: application path is live")
    def test_apply_refuses_off_windows(self):
        with self.assertRaises(SandboxError) as cm:
            hum_sandbox._apply_job_object(
                object(), SandboxPolicy())
        self.assertEqual(cm.exception.code, "sandbox_unavailable")


class FailClosedSimulatedPlatformTest(unittest.TestCase):
    def _run_as(self, platform_name, policy):
        orig = hum_sandbox._PLATFORM_OVERRIDE
        try:
            hum_sandbox._PLATFORM_OVERRIDE = platform_name
            with tempfile.TemporaryDirectory() as d:
                marker = os.path.join(d, "ran")
                with self.assertRaises(SandboxError) as cm:
                    run_sandboxed(
                        [PY, "-c",
                         f"open({marker!r},'w').write('x')"],
                        policy)
                self.assertEqual(cm.exception.code,
                                 "sandbox_unavailable")
                self.assertFalse(os.path.exists(marker))
                return str(cm.exception)
        finally:
            hum_sandbox._PLATFORM_OVERRIDE = orig

    def test_required_on_simulated_darwin_without_seatbelt(self):
        # On this host sandbox-exec is absent, so simulated
        # darwin required mode must refuse before execution.
        if sys.platform == "darwin":
            self.skipTest("real darwin host")
        message = self._run_as(
            "darwin", SandboxPolicy(mode="required"))
        self.assertIn("seatbelt", message)

    def test_required_on_simulated_win32_without_job_object(self):
        if sys.platform.startswith("win"):
            self.skipTest("real win32 host")
        message = self._run_as(
            "win32", SandboxPolicy(mode="required"))
        self.assertIn("job_object", message)

    def test_required_explicit_seatbelt_fails_closed_here(self):
        caps = sandbox_capabilities()
        if caps["seatbelt"]:
            self.skipTest("seatbelt available on this host")
        with self.assertRaises(SandboxError) as cm:
            run_sandboxed([PY, "-c", "print('x')"],
                          SandboxPolicy(mode="required",
                                        require=("seatbelt",)))
        self.assertEqual(cm.exception.code, "sandbox_unavailable")
        self.assertIn("seatbelt", str(cm.exception))

    def test_auto_reports_exact_mechanisms(self):
        r = run_sandboxed([PY, "-c", "print('ok')"],
                          SandboxPolicy(mode="auto"))
        self.assertEqual(r["returncode"], 0)
        caps = sandbox_capabilities()
        reported = set(r["sandbox"]["applied"]) | set(
            r["sandbox"]["skipped"])
        # Every non-subprocess mechanism is accounted for:
        # applied or skipped-with-reason, nothing silent.
        self.assertEqual(reported, set(MECHANISMS[1:]))
        for mech, reason in r["sandbox"]["skipped"].items():
            self.assertTrue(reason, mech)
            self.assertFalse(caps[mech], mech)
        for mech in r["sandbox"]["applied"]:
            self.assertTrue(caps[mech], mech)


class ConformanceRunnerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = load_runner()
        with open(os.path.join(ROOT, "conformance",
                               "vectors.json"),
                  encoding="utf-8") as f:
            cls.doc = json.load(f)
        cls.vectors_path = os.path.join(
            ROOT, "conformance", "vectors.json")

    def test_fake_implementation_accounting(self):
        runner = self.runner

        def fake_run(doc, path, timeout):
            return [{"name": f"binary/{v['id']}", "ok": i != 0,
                     "detail": "fake"}
                    for i, v in enumerate(doc["binary"])]

        fake = runner.CallableImplementation(
            "fake", {"binary": None}, fake_run)
        gone = runner.CallableImplementation(
            "gone", {"binary": None}, fake_run, available=False,
            reason="toolchain missing (fake)")
        report = runner.run_all(self.doc, self.vectors_path,
                                [fake, gone], timeout=10)
        total = sum(len(v) for k, v in self.doc.items()
                    if isinstance(v, list))
        binary = len(self.doc["binary"])
        self.assertEqual(report["implementations"]["fake"]
                         ["passed"], binary - 1)
        self.assertEqual(report["implementations"]["fake"]
                         ["failed"], 1)
        self.assertEqual(report["implementations"]["fake"]
                         ["skipped"], total - binary)
        self.assertEqual(report["implementations"]["gone"]
                         ["skipped"], total)
        self.assertEqual(report["implementations"]["gone"]
                         ["passed"], 0)
        self.assertFalse(report["ok"])  # one fake failure
        # Skips carry reasons and are never counted as pass.
        for impl in report["implementations"].values():
            for section in impl["sections"].values():
                if section["skipped"]:
                    self.assertTrue(section["reason"])

    def test_missing_result_is_failure_not_skip(self):
        runner = self.runner
        fake = runner.CallableImplementation(
            "silent", {"binary": None},
            lambda doc, path, timeout: [])
        report = runner.run_all(self.doc, self.vectors_path,
                                [fake], timeout=10)
        impl = report["implementations"]["silent"]
        self.assertEqual(impl["failed"], len(self.doc["binary"]))
        self.assertEqual(impl["passed"], 0)

    def test_c_implementation_availability(self):
        # v2.8: sdk/c/hum_binary.h exists; the runner executes it
        # when a C compiler is present and skips with the exact
        # reason when none is.
        runner = self.runner
        impl = runner.CImplementation()
        available, reason = impl.availability()
        if available:
            self.assertIn("C compiler at", reason)
        else:
            self.assertIn("no C compiler (gcc/cc/clang)", reason)
        covered = impl.covered_sections(self.doc)
        self.assertIsNone(covered["binary"])
        for section, why in covered.items():
            if section != "binary":
                self.assertIn("does not implement", why)

    def test_binary_sdk_coverage_shape(self):
        runner = self.runner
        for cls in (runner.GoImplementation,
                    runner.TypeScriptImplementation,
                    runner.RustImplementation):
            covered = cls().covered_sections(self.doc)
            self.assertIsNone(covered["binary"], cls)
            for section, reason in covered.items():
                if section != "binary":
                    self.assertIn("does not implement", reason)

    def test_real_run_python_and_typescript_bounded(self):
        runner = self.runner
        impls = [runner.PythonImplementation()]
        ts = runner.TypeScriptImplementation()
        if ts.availability()[0]:
            impls.append(ts)
        report = runner.run_all(self.doc, self.vectors_path,
                                impls, timeout=60)
        py = report["implementations"]["python"]
        self.assertEqual(py["failed"], 0)
        self.assertEqual(py["passed"], 173)
        if len(impls) > 1:
            ts_report = report["implementations"]["typescript"]
            if ts_report["available"]:
                self.assertEqual(ts_report["failed"], 0)
                self.assertEqual(ts_report["passed"],
                                 len(self.doc["binary"]))
        self.assertTrue(report["ok"])


class TestVersion(unittest.TestCase):
    def test_version_2_4_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")


if __name__ == "__main__":
    unittest.main()
