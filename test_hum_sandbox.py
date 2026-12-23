"""OS-level tool sandbox tests (checklist section 10)."""
import os
import sys
import tempfile
import unittest

from hum import Hum, HumError
from hum_sandbox import (SandboxError, SandboxPolicy,
                         run_sandboxed, sandbox_capabilities)

CAPS = sandbox_capabilities()
PY = sys.executable


class PolicyTest(unittest.TestCase):
    def test_bad_policy_refused(self):
        for kw in ({"mode": "yolo"}, {"require": ("magic",)},
                    {"cpu_seconds": 0}, {"memory_mb": 1},
                    {"timeout": -1}, {"read_paths": ["/x"] * 65}):
            with self.assertRaises(SandboxError) as cm:
                SandboxPolicy(**kw)
            self.assertEqual(cm.exception.code,
                             "bad_sandbox_policy")

    def test_round_trip(self):
        p = SandboxPolicy(mode="required", read_paths=["/tmp"],
                          env={"A": "b"})
        q = SandboxPolicy.from_dict(p.to_dict())
        self.assertEqual(q.to_dict(), p.to_dict())

    def test_capabilities_shape(self):
        for mech in ("subprocess", "rlimits", "no_new_privs",
                     "landlock", "seccomp"):
            self.assertIn(mech, CAPS)


class RunTest(unittest.TestCase):
    def test_off_mode_plain_subprocess(self):
        r = run_sandboxed([PY, "-c", "print('ok')"],
                          SandboxPolicy(mode="off"))
        self.assertEqual(r["stdout"].strip(), "ok")
        self.assertEqual(r["sandbox"]["applied"], [])

    def test_auto_applies_and_reports(self):
        r = run_sandboxed([PY, "-c", "print('ok')"],
                          SandboxPolicy(mode="auto"))
        self.assertEqual(r["returncode"], 0)
        if CAPS["rlimits"]:
            self.assertIn("rlimits", r["sandbox"]["applied"])

    def test_required_unavailable_fails_closed(self):
        # Simulate a host without landlock: required must refuse
        # before execution, never downgrade.
        import hum_sandbox
        orig = hum_sandbox._CAPS
        try:
            hum_sandbox._CAPS = {**CAPS, "landlock": False}
            with tempfile.TemporaryDirectory() as d:
                marker = os.path.join(d, "ran")
                with self.assertRaises(SandboxError) as cm:
                    run_sandboxed(
                        [PY, "-c",
                         f"open({marker!r},'w').write('x')"],
                        SandboxPolicy(mode="required"))
                self.assertEqual(cm.exception.code,
                                 "sandbox_unavailable")
                self.assertFalse(os.path.exists(marker))
        finally:
            hum_sandbox._CAPS = orig

    def test_env_scrubbed(self):
        os.environ["HUM_TEST_SECRET"] = "leak"
        try:
            r = run_sandboxed(
                [PY, "-c",
                 "import os;print(os.environ.get("
                 "'HUM_TEST_SECRET'))"],
                SandboxPolicy(mode="auto"))
            self.assertEqual(r["stdout"].strip(), "None")
        finally:
            del os.environ["HUM_TEST_SECRET"]

    def test_timeout_kills(self):
        with self.assertRaises(SandboxError) as cm:
            run_sandboxed([PY, "-c", "import time;time.sleep(30)"],
                          SandboxPolicy(mode="auto", timeout=1))
        self.assertEqual(cm.exception.code, "sandbox_timeout")

    def test_output_cap_kills(self):
        with self.assertRaises(SandboxError) as cm:
            run_sandboxed(
                [PY, "-c", "print('x' * 100000)"],
                SandboxPolicy(mode="auto", max_output_bytes=4096))
        self.assertEqual(cm.exception.code,
                         "sandbox_output_too_large")

    @unittest.skipUnless(CAPS["landlock"], "no Landlock")
    def test_landlock_write_confinement(self):
        with tempfile.TemporaryDirectory() as d:
            p = SandboxPolicy(mode="required", write_paths=[d],
                              workdir=d)
            ok = run_sandboxed(
                [PY, "-c",
                 f"open({os.path.join(d, 'ok')!r},'w').write('x')"
                 ";print('wrote')"], p)
            self.assertEqual(ok["returncode"], 0, ok["stderr"])
            escape = os.path.join(tempfile.gettempdir(),
                                  "hum-sandbox-escape-test")
            if os.path.exists(escape):
                os.unlink(escape)
            bad = run_sandboxed(
                [PY, "-c", f"open({escape!r},'w').write('x')"], p)
            self.assertNotEqual(bad["returncode"], 0)
            self.assertFalse(os.path.exists(escape))

    @unittest.skipUnless(CAPS["landlock_network"],
                         "no Landlock network rules")
    def test_network_denied(self):
        r = run_sandboxed(
            [PY, "-c",
             "import socket;"
             "socket.create_connection(('127.0.0.1', 9), 2)"],
            SandboxPolicy(mode="required"))
        self.assertNotEqual(r["returncode"], 0)
        self.assertIn("Permission", r["stderr"])

    @unittest.skipUnless(CAPS["seccomp"], "no seccomp")
    def test_seccomp_denies_ptrace(self):
        r = run_sandboxed(
            [PY, "-c",
             "import ctypes;c=ctypes.CDLL(None,use_errno=True);"
             "print(c.ptrace(0,0,0,0), ctypes.get_errno())"],
            SandboxPolicy(mode="required"))
        self.assertEqual(r["stdout"].strip(), "-1 1")  # EPERM

    @unittest.skipUnless(CAPS["rlimits"], "no rlimits")
    def test_memory_rlimit(self):
        r = run_sandboxed(
            [PY, "-c", "x=bytearray(2*1024*1024*1024);print(len(x))"],
            SandboxPolicy(mode="auto", memory_mb=256))
        self.assertNotEqual(r["returncode"], 0)


class HumIntegrationTest(unittest.TestCase):
    def test_shell_tool_sandboxed(self):
        h = Hum(sandbox="auto")
        h.register_shell("get_echo", "echo hello-{who}")
        self.assertEqual(h.call("get_echo", {"who": "world"}),
                         "hello-world")

    def test_sandboxed_python_tool(self):
        h = Hum()
        h.register_sandboxed_python(
            "get_sum",
            "def get_sum(a, b=1):\n    return a + b\n",
            sandbox="auto")
        self.assertEqual(h.call("get_sum", {"a": 2, "b": 3}), 5)

    def test_sandboxed_command_tool(self):
        h = Hum()
        h.register_sandboxed_command(
            "get_echo_cmd", ["echo", "hi-{who}"], sandbox="auto")
        self.assertEqual(h.call("get_echo_cmd", {"who": "there"}),
                         "hi-there")

    def test_default_unsandboxed_unchanged(self):
        h = Hum()
        self.assertEqual(h.sandbox.mode, "off")
        h.register_shell("get_echo", "echo plain-{who}")
        self.assertEqual(h.call("get_echo", {"who": "x"}),
                         "plain-x")


if __name__ == "__main__":
    unittest.main()
