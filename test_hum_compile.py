"""hum_compile tests: real transport E2E + cross-compilation.

Compiles the sample manifest and a small E2E manifest once per
language in setUpClass (sharing one workdir per language so the Go
build cache / Cargo target dir are reused), serves a real Python
Machine via serve_machine, and drives the compiled binaries through
--list / --handshake / --call / --stream against it.
"""
import json
import os
import socket
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from hum import HumError, Machine, serve_machine
from hum_compile import (_find, _remove_tree,
                         compile_manifest,
                         go_toolchain_supports_pq)

MANIFEST = (Path(__file__).parent / "examples" / "typescript"
            / "sample.hum").read_text(encoding="utf-8")

E2E_MANIFEST = """\
.kun echo_text(text: string) -> string { echo text back }
.chan count_feed(topic: string) -> object { count feed items }
"""


def _closed_port_url():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}"


class TestCompile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Build under the workspace, not /tmp: Go cross-compile
        # caches + a Cargo target dir overflow small tmpfs mounts.
        # Removed again in tearDownClass.
        tmp = tempfile.mkdtemp(prefix=".compile-test-",
                               dir=Path(__file__).parent)
        cls._tmp_name = tmp

        machine = Machine("e2e-server")

        def echo_text(text: str) -> str:
            return f"echo:{text}"

        def count_feed(topic: str):
            yield {"topic": topic, "n": 1}
            yield {"topic": topic, "n": 2}

        machine.register_tool(echo_text)
        machine.register_tool(count_feed)  # generator -> .chan
        cls.server, port = serve_machine(machine)
        cls.url = f"http://127.0.0.1:{port}"

        # Compile once per language; sample + E2E share a workdir so
        # caches (Go build cache, Cargo target/) carry over.
        cls.bins = {}
        for lang, compiler in (("go", "go"), ("rust", "cargo")):
            if not _find(compiler):
                continue
            if lang == "go" and not go_toolchain_supports_pq():
                continue  # old Go: no crypto/mlkem+mldsa stdlib
            workdir = os.path.join(tmp, f"work-{lang}")
            os.makedirs(workdir, exist_ok=True)
            cls.bins[(lang, "sample")] = compile_manifest(
                MANIFEST, lang,
                os.path.join(tmp, f"hum-sample-{lang}"),
                workdir=workdir)
            cls.bins[(lang, "e2e")] = compile_manifest(
                E2E_MANIFEST, lang,
                os.path.join(tmp, f"hum-e2e-{lang}"),
                workdir=workdir)
            cls.bins[(lang, "workdir")] = workdir

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        _remove_tree(cls._tmp_name)

    def _bin(self, lang, kind="e2e"):
        path = self.bins.get((lang, kind))
        if not path:
            self.skipTest(f"{lang} compiler not available")
        return path

    def _run(self, lang, *argv, kind="e2e"):
        return subprocess.run([self._bin(lang, kind), *argv],
                              capture_output=True, text=True,
                              timeout=60)

    # -- existing behaviour: list compiled-in tools -------------------

    def _check_list(self, lang):
        for argv in ([], ["--list"]):
            proc = self._run(lang, *argv, kind="sample")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("fetch_url", proc.stdout)
            self.assertIn("subscribe_feed", proc.stdout)

    def test_compile_go(self):
        self._check_list("go")

    def test_compile_rust(self):
        self._check_list("rust")

    # -- E2E against a real serve_machine peer ------------------------

    def _check_e2e(self, lang):
        # Handshake: real GET /hum/handshake, JSON on stdout.
        proc = self._run(lang, "--url", self.url, "--handshake")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        hs = json.loads(proc.stdout)
        self.assertEqual(hs["machine"], "e2e-server")
        self.assertIn("echo_text", hs["tools"])
        self.assertIn("count_feed", hs["tools"])

        # Call: real envelope POST /hum, full reply JSON printed.
        proc = self._run(lang, "--url", self.url, "--call",
                         "echo_text", "--args",
                         '{"text": "hello-hum"}',
                         "--register", ".kun", "--name", "e2e-client")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        reply = json.loads(proc.stdout)
        self.assertEqual(reply["result"], "echo:hello-hum")
        self.assertEqual(reply["from"], "e2e-server")
        self.assertNotIn("error", reply)

        # Call with manifest-default register (no --register flag).
        proc = self._run(lang, "--url", self.url, "--call",
                         "echo_text", "--args", '{"text": "again"}')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["result"],
                         "echo:again")

        # Error reply: printed, nonzero exit.
        proc = self._run(lang, "--url", self.url, "--call",
                         "no_such_tool", "--args", "{}")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error", json.loads(proc.stdout))

        # Stream: NDJSON lines as received, item/item/end events.
        proc = self._run(lang, "--url", self.url, "--stream",
                         "count_feed", "--args",
                         '{"topic": "signals"}')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        events = [json.loads(line)
                  for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual([e["event"] for e in events],
                         ["item", "item", "end"])
        self.assertEqual(events[0]["result"],
                         {"topic": "signals", "n": 1})
        self.assertEqual(events[1]["result"],
                         {"topic": "signals", "n": 2})

        # Stream error event: printed, nonzero exit.
        proc = self._run(lang, "--url", self.url, "--stream",
                         "no_such_tool", "--args", "{}")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error", proc.stdout)

        # Transport failure: nonzero exit, nothing fake on stdout.
        proc = self._run(lang, "--url", _closed_port_url(),
                         "--call", "echo_text", "--args",
                         '{"text": "x"}')
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("echo:x", proc.stdout)

    def test_e2e_go(self):
        self._check_e2e("go")

    def test_e2e_rust(self):
        self._check_e2e("rust")

    def test_rust_https_dead_port_fails_clearly(self):
        # Rust speaks https via rustls (v1.1); a dead port must fail
        # loudly with the scheme named, never silently fall back.
        proc = self._run("rust", "--url", "https://127.0.0.1:9",
                         "--handshake")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("https", proc.stderr)

    # -- cross-compilation ---------------------------------------------

    def test_cross_compile_go_matrix(self):
        if not go_toolchain_supports_pq():
            self.skipTest("go compiler not available")
        workdir = self.bins[("go", "workdir")]
        # target -> (magic prefix, extra arch check)
        cases = {
            "linux/amd64": b"\x7fELF",
            "linux/arm64": b"\x7fELF",
            "darwin/arm64": b"\xcf\xfa\xed\xfe",  # Mach-O 64 LE
            "windows/amd64": b"MZ",               # PE/COFF
        }
        for target, magic in cases.items():
            with self.subTest(target=target):
                out = os.path.join(
                    self._tmp_name,
                    "hum-cross-" + target.replace("/", "-"))
                compile_manifest(E2E_MANIFEST, "go", out,
                                 workdir=workdir, target=target)
                data = Path(out).read_bytes()
                self.assertTrue(data.startswith(magic),
                                f"{target}: bad magic {data[:4]!r}")
                if target == "linux/amd64":
                    # ELF e_machine: EM_X86_64 = 0x3E (little endian)
                    self.assertEqual(
                        struct.unpack_from("<H", data, 18)[0], 0x3E)
                elif target == "linux/arm64":
                    # ELF e_machine: EM_AARCH64 = 0xB7
                    self.assertEqual(
                        struct.unpack_from("<H", data, 18)[0], 0xB7)
                elif target == "darwin/arm64":
                    # Mach-O cputype: CPU_TYPE_ARM64 = 0x0100000C
                    self.assertEqual(
                        struct.unpack_from("<I", data, 4)[0],
                        0x0100000C)
                elif target == "windows/amd64":
                    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
                    self.assertEqual(data[pe_off:pe_off + 4],
                                     b"PE\x00\x00")

    def test_bad_target(self):
        for lang, target in (("go", "linux"),
                             ("go", "plan9/amd64"),
                             ("go", "x86_64-unknown-linux-gnu"),
                             ("rust", "linux/amd64"),
                             ("rust", "not a triple")):
            with self.subTest(lang=lang, target=target):
                with self.assertRaises(HumError) as ctx:
                    compile_manifest(E2E_MANIFEST, lang, "/tmp/x",
                                     target=target)
                self.assertEqual(ctx.exception.code, "bad_target")

    def test_rust_target_unavailable(self):
        if not _find("cargo"):
            self.skipTest("rust compiler not available")
        # A well-formed triple that is (almost certainly) not
        # installed; if it is, this environment can build it and
        # there is nothing to assert here.
        from hum_compile import _base_env, _rust_installed_targets
        installed = _rust_installed_targets(_base_env()) or set()
        target = "aarch64-unknown-linux-gnu"
        if target in installed:
            self.skipTest(f"{target} is installed")
        with self.assertRaises(HumError) as ctx:
            compile_manifest(E2E_MANIFEST, "rust", "/tmp/x",
                             target=target)
        self.assertEqual(ctx.exception.code, "target_unavailable")
        self.assertIn("rustup target add", ctx.exception.hint)

    def test_bad_language(self):
        with self.assertRaises(HumError):
            compile_manifest(MANIFEST, "cobol", "/tmp/x")


if __name__ == "__main__":
    unittest.main()
