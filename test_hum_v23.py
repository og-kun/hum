"""v2.3 tests: PQ backend discovery chain, session-hello
algorithm negotiation in compiled Go/Rust binaries, and the
text-encoded fuzz corpus.

Fake helpers here are clearly fake test material: the canned
helper returns fixed-size byte strings so discovery/self-test
wiring can be proven without a Go toolchain; it implements no
cryptography and protects nothing.
"""
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

import hum  # noqa: E402
import hum_algorithms as alg  # noqa: E402
import hum_fuzz  # noqa: E402
from hum import Machine, negotiate_algorithms_remote, serve_machine  # noqa: E402
from hum_compile import (_find, _remove_tree,
                         compile_manifest,
                         go_toolchain_supports_pq)  # noqa: E402
from hum_identity import MachineIdentity  # noqa: E402

FAKE_HELPER = """#!/usr/bin/env python3
# Clearly fake PQ helper for discovery tests: canned bytes of the
# registry sizes, no cryptography.
import base64, json, sys
req = json.load(sys.stdin)
op = req.get("op")
def enc(n, fill=1):
    return base64.b64encode(bytes([fill]) * n).decode()
out = {"ok": True}
if op == "probe":
    out.update(mlkem768=True, mlkem1024=True, mldsa65=True)
elif op in ("mlkem768-keygen", "mlkem1024-keygen"):
    out.update(seed=enc(64), encapsulation_key=enc(1184))
elif op in ("mlkem768-encaps", "mlkem1024-encaps"):
    out.update(shared_secret=enc(32, 7), ciphertext=enc(1088))
elif op in ("mlkem768-decaps", "mlkem1024-decaps"):
    out.update(shared_secret=enc(32, 7))
elif op == "mldsa65-keygen":
    out.update(seed=enc(32), public_key=enc(1952))
elif op == "mldsa65-sign":
    out.update(signature=enc(3309))
elif op == "mldsa65-verify":
    out.update(valid=True)
else:
    out = {"ok": False, "error": "unknown op"}
json.dump(out, sys.stdout)
"""

# A liar: probe claims everything, real operations fail. The
# self-test must reject it.
LYING_HELPER = """#!/usr/bin/env python3
import json, sys
req = json.load(sys.stdin)
if req.get("op") == "probe":
    json.dump({"ok": True, "mlkem768": True, "mlkem1024": True,
               "mldsa65": True}, sys.stdout)
else:
    json.dump({"ok": False, "error": "cannot actually do that"},
              sys.stdout)
"""


def _write_helper(directory, name, source):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(source)
    os.chmod(path, 0o755)
    return path


class PQDiscoveryTest(unittest.TestCase):
    def setUp(self):
        self._env = dict(os.environ)
        alg._reset_pq_state()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)
        alg._reset_pq_state()

    def test_candidates_ordered_env_first_build_last(self):
        os.environ[alg.PQ_HELPER_ENV] = "/nonexistent/helper"
        candidates = alg.pq_helper_candidates()
        self.assertEqual(candidates[0]["source"],
                         "env:" + alg.PQ_HELPER_ENV)
        self.assertEqual(candidates[-1]["source"],
                         "build-on-demand")
        self.assertTrue(all(c["source"] == "adjacent"
                            for c in candidates[1:-1]))

    def test_env_override_fake_helper_self_tested_and_active(self):
        with tempfile.TemporaryDirectory() as td:
            helper = _write_helper(td, "fake-helper", FAKE_HELPER)
            os.environ[alg.PQ_HELPER_ENV] = helper
            status = alg.pq_status()
            self.assertTrue(status["available"])
            self.assertEqual(status["active"],
                             "env:" + alg.PQ_HELPER_ENV)
            self.assertEqual(status["backends"][0]["path"], helper)
            self.assertTrue(status["backends"][0]["ok"])
            # The canned backend actually serves operations.
            seed, ek = alg.mlkem_keygen("ml-kem-768")
            self.assertEqual((len(seed), len(ek)), (64, 1184))

    def test_broken_helper_rejected_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            liar = _write_helper(td, "lying-helper", LYING_HELPER)
            garbage = _write_helper(td, "garbage-helper",
                                    "#!/bin/sh\necho not-json\n")
            for helper in (liar, garbage, "/nonexistent/helper"):
                os.environ[alg.PQ_HELPER_ENV] = helper
                os.environ["HUM_GO"] = "/nonexistent/go"
                alg._reset_pq_state()
                # Isolate from any adjacent helper a developer
                # may have placed beside the module.
                candidates = [
                    {"source": "env:" + alg.PQ_HELPER_ENV,
                     "path": helper},
                    {"source": "build-on-demand", "path": None}]
                with mock.patch.object(
                        alg, "pq_helper_candidates",
                        return_value=candidates):
                    status = alg.pq_status()
                self.assertFalse(status["available"], helper)
                self.assertIsNone(status["active"])
                self.assertEqual(len(status["backends"]), 2)
                self.assertFalse(status["backends"][0]["ok"])
                with self.assertRaises(alg.AlgorithmError) as ctx:
                    alg.mlkem_keygen("ml-kem-768")
                self.assertEqual(ctx.exception.code,
                                 "pq_unavailable")

    def test_status_reports_every_backend_tried(self):
        os.environ.pop(alg.PQ_HELPER_ENV, None)
        status = alg.pq_status()
        sources = [b["source"] for b in status["backends"]]
        self.assertEqual(sources[-1], "build-on-demand")
        self.assertIn("adjacent", sources)
        for backend in status["backends"]:
            self.assertIn("detail", backend)
            self.assertIn("ok", backend)
        if status["available"]:
            self.assertEqual(
                [b for b in status["backends"] if b["ok"]][-1]
                ["source"], status["active"])

    @unittest.skipUnless(go_toolchain_supports_pq(),
                         "Go 1.27+ PQ stdlib not available")
    def test_reproducible_build_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            manifests = []
            for name in ("helper-a", "helper-b"):
                out = os.path.join(td, name)
                manifests.append(alg.build_pq_helper(out))
            self.assertEqual(manifests[0]["helper_sha256"],
                             manifests[1]["helper_sha256"])
            manifest = manifests[0]
            self.assertEqual(manifest["format"],
                             "hum-pq-helper-manifest/1")
            self.assertEqual(manifest["build_flags"],
                             ["-trimpath", "-buildvcs=false"])
            self.assertEqual(manifest["build_env"]["CGO_ENABLED"],
                             "0")
            self.assertEqual(manifest["helper_source_sha256"],
                             alg.pq_helper_source_sha256())
            self.assertIn("go version", manifest["go_version"])
            # The tool verifies it, and rejects a tampered copy.
            spec = importlib.util.spec_from_file_location(
                "build_pq_helper",
                os.path.join(ROOT, "tools", "build_pq_helper.py"))
            tool = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(tool)
            manifest_path = os.path.join(td, "helper.manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(manifest, f)
            helper = os.path.join(td, "helper-a")
            self.assertEqual(tool.verify(helper, manifest_path), [])
            with open(helper, "ab") as f:
                f.write(b"x")
            self.assertTrue(tool.verify(helper, manifest_path))


class FuzzCorpusTextTest(unittest.TestCase):
    # Hash-pinned to the v2.2.0 binary seeds plus the v2.9.0
    # soak-retained seeds: text encoding must not change a
    # single corpus byte.
    PINNED = {
        "binary": [
            "32fc1717d20310b442aa714d69af39fbfd36af04d6893fc43429"
            "bfbbe8bae124",
            "d955465e2450ee4727abd236f1150c5c736de9faecda6108d678"
            "cfb5029c40d7",
            "36c202997171923789b2d8b3c5edc6764a34fbb89b67468defefe"
            "484f1072438",
            "41c918bf63e59457bf3308ab7d9890e682b53c949494f53da5682"
            "79b7abadcbe"],
        "rosetta": [
            "bdb12942e49962751633a42f93444736fec8c7143909fedaee4b"
            "e8752dfd029e"],
    }

    def test_corpus_bytes_hash_pinned_identical(self):
        for surface, hashes in self.PINNED.items():
            seeds = hum_fuzz.corpus_seeds(surface)
            self.assertEqual(
                [hashlib.sha256(s).hexdigest() for s in seeds],
                hashes, surface)

    def test_corpus_is_text_only_no_bin(self):
        corpus = Path(ROOT) / "fuzz_corpus"
        for path in corpus.rglob("*"):
            if path.is_file():
                self.assertNotEqual(path.suffix, ".bin", path)
                path.read_bytes().decode("utf-8")  # must not raise
        self.assertTrue(
            (corpus / "binary" / "seed-0.b64").is_file())
        self.assertTrue(
            (corpus / "binary" / "seed-1.b64").is_file())

    def test_loader_raw_bin_backward_compatible(self):
        with tempfile.TemporaryDirectory() as td:
            surface = Path(td) / "binary"
            surface.mkdir()
            (surface / "seed-0.bin").write_bytes(b"\x00\xffraw")
            (surface / "seed-1.b64").write_bytes(
                base64.encodebytes(b"\x01\x02text"))
            self.assertEqual(
                hum_fuzz.corpus_seeds("binary", corpus_dir=td),
                [b"\x00\xffraw", b"\x01\x02text"])

    def test_loader_malformed_b64_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            surface = Path(td) / "binary"
            surface.mkdir()
            (surface / "seed-0.b64").write_text("not!base64!")
            with self.assertRaises(ValueError):
                hum_fuzz.corpus_seeds("binary", corpus_dir=td)

    def test_save_corpus_round_trips_as_text(self):
        with tempfile.TemporaryDirectory() as td:
            written = hum_fuzz.save_corpus(
                td, "binary", [b"\x00\xff\xfe" * 40])
            self.assertTrue(written[0].endswith(".b64"))
            Path(written[0]).read_bytes().decode("utf-8")
            self.assertEqual(
                hum_fuzz.corpus_seeds("binary", corpus_dir=td),
                [b"\x00\xff\xfe" * 40])


class AlgorithmHelloPythonTest(unittest.TestCase):
    def test_machine_algorithm_hello_and_remote(self):
        machine = Machine("v23-server", identity=True)
        self.assertIn("alg-negotiation-v1", machine.capabilities)
        hello = {"type": "hum-session-hello", "v": 1,
                 "from": "v23-client",
                 "algorithms": alg.make_offer(
                     "v23-client",
                     {"signature": ["ed25519"],
                      "kem": ["x25519"]})}
        reply = machine.algorithm_hello(hello)
        # The offer above is classical-only, so the selection is
        # classical in every environment: negotiation picks the
        # strongest id BOTH offers carry, and a PQ-capable
        # responder must not upgrade past what the initiator
        # offered (v2.8 hybrid selection applies only when the
        # initiator offers the hybrid ids, as the Go binary and
        # the Python remote client below do).
        self.assertEqual(reply["selected"]["signature"],
                         "ed25519")
        self.assertEqual(reply["selected"]["kem"], "x25519")
        self.assertIsNotNone(reply["confirmation"])
        server, port = serve_machine(machine)
        try:
            remote = negotiate_algorithms_remote(
                f"http://127.0.0.1:{port}", "v23-remote")
            # The remote client offers alg.local_offer(): every
            # negotiable id its backends can perform. Both sides
            # run the same local offer here, so the exact
            # selection follows backend availability -- hybrid
            # ML-DSA/ML-KEM-1024 with the Go PQ helper, hybrid
            # SLH-DSA signature (classical kem: SLH-DSA is not a
            # KEM) with only OpenSSL >= 3.5, classical with
            # neither. Never a silent weaker pick.
            if alg.pq_available():
                self.assertEqual(
                    remote["selected"]["signature"],
                    "ed25519+ml-dsa-65")
                self.assertEqual(remote["selected"]["kem"],
                                 "x25519+ml-kem-1024")
            elif alg.slh_available():
                self.assertEqual(
                    remote["selected"]["signature"],
                    "ed25519+slh-dsa-sha2-128s")
                self.assertEqual(remote["selected"]["kem"],
                                 "x25519")
            else:
                self.assertEqual(
                    remote["selected"]["signature"], "ed25519")
                self.assertEqual(remote["selected"]["kem"],
                                 "x25519")
            self.assertIsNotNone(remote["confirmation"])
        finally:
            server.shutdown()
            server.server_close()

    def test_require_pq_refuses_classical_offer(self):
        machine = Machine("v23-pq-server")
        hello = {"type": "hum-session-hello", "v": 1,
                 "from": "v23-client", "require_pq": True,
                 "algorithms": alg.make_offer(
                     "v23-client",
                     {"signature": ["ed25519"],
                      "kem": ["x25519"]})}
        with self.assertRaises(alg.AlgorithmError) as ctx:
            machine.algorithm_hello(hello)
        self.assertIn(ctx.exception.code,
                      ("below_policy_floor", "no_common_algorithm",
                       "pq_unavailable"))

    def test_signed_hello_tamper_refused(self):
        machine = Machine("v23-signed-server",
                          require_identity=True)
        identity = MachineIdentity.generate("v23-client")
        hello = {"type": "hum-session-hello", "v": 1,
                 "from": "v23-client",
                 "algorithms": alg.make_offer(
                     "v23-client",
                     {"signature": ["ed25519"],
                      "kem": ["x25519"]})}
        # Unsigned at a require_identity machine: refused.
        with self.assertRaises(Exception):
            machine.algorithm_hello(hello)
        hello["identity_record"] = identity.public_record()
        hello["identity_sig"] = identity.sign(
            hum._canonical(hello))
        reply = machine.algorithm_hello(hello)
        self.assertEqual(reply["to"], "v23-client")
        # Tamper with the offer after signing: refused.
        hello["algorithms"] = alg.make_offer(
            "v23-client",
            {"signature": ["hmac-sha-256-identity"],
             "kem": ["x25519"]})
        with self.assertRaises(Exception) as ctx:
            machine.algorithm_hello(hello)
        self.assertEqual(getattr(ctx.exception, "code", None),
                         "bad_confirmation_signature")

    def test_compiled_strength_table_matches_registry(self):
        with open(os.path.join(ROOT, "hum_compile.py"),
                  encoding="utf-8") as f:
            source = f.read()
        for entry in alg.REGISTRY.values():
            if entry.status == "current" and entry.implemented:
                # Once in the Go table, once in the Rust table.
                self.assertGreaterEqual(
                    source.count(entry.id), 2, entry.id)


MANIFEST = ".kun echo_text(text: string) -> string { echo text }\n"


class CompiledNegotiationTest(unittest.TestCase):
    """Go + Rust binaries negotiate in-binary against a live
    Python machine; tampered/downgraded selections are refused
    by the binary itself."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp(prefix=".v23-test-",
                               dir=Path(__file__).parent)
        cls._tmp = tmp
        cls._servers = []
        cls.bins = {}
        for lang, compiler in (("go", "go"), ("rust", "cargo")):
            if not _find(compiler):
                continue
            if lang == "go" and not go_toolchain_supports_pq():
                continue  # old Go: no crypto/mlkem+mldsa stdlib
            workdir = os.path.join(tmp, f"work-{lang}")
            os.makedirs(workdir, exist_ok=True)
            cls.bins[lang] = compile_manifest(
                MANIFEST, lang, os.path.join(tmp, f"hum-v23-{lang}"),
                workdir=workdir)
        machine = Machine("v23-live-server", identity=True)

        def echo_text(text: str) -> str:
            return f"echo:{text}"

        machine.register_tool(echo_text)
        cls.machine = machine
        server, port = serve_machine(machine)
        cls._servers.append(server)
        cls.url = f"http://127.0.0.1:{port}"

    @classmethod
    def tearDownClass(cls):
        for server in cls._servers:
            server.shutdown()
            server.server_close()
        _remove_tree(cls._tmp)

    def _bin(self, lang):
        path = self.bins.get(lang)
        if not path:
            self.skipTest(f"{lang} compiler not available")
        return path

    def _run(self, lang, *argv):
        return subprocess.run([self._bin(lang), *argv],
                              capture_output=True, text=True,
                              timeout=60)

    def _check_negotiate(self, lang):
        proc = self._run(lang, "--url", self.url,
                         "--alg-negotiate")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        reply = json.loads(proc.stdout)
        self.assertEqual(reply["type"], "hum-alg-negotiated")
        self.assertEqual(reply["from"], "v23-live-server")
        if lang == "go" and alg.pq_available():
            # v2.8: the Go binary offers and performs the hybrid
            # PQ ids in-binary, and the Python machine offers
            # them too when its PQ backend is available, so the
            # strongest common ids are the hybrids -- selecting
            # classical here would be a silent downgrade.
            self.assertEqual(reply["selected"]["signature"],
                             "ed25519+ml-dsa-65")
            self.assertEqual(reply["selected"]["kem"],
                             "x25519+ml-kem-768")
        else:
            # Rust offers classical ids only (no ML-KEM/ML-DSA
            # backend in its offline crate set), and without a
            # Python PQ backend the machine offers no ML-DSA/
            # ML-KEM ids for the Go binary to select (an
            # SLH-DSA-only machine offers no id the Go binary
            # carries), so the strongest common ids are
            # classical in both cases.
            self.assertEqual(reply["selected"]["signature"],
                             "ed25519")
            self.assertEqual(reply["selected"]["kem"], "x25519")
        self.assertTrue(reply["confirmation_verified"])
        self.assertEqual(len(reply["transcript_hash"]), 64)

    def test_negotiate_go(self):
        self._check_negotiate("go")

    def test_negotiate_rust(self):
        self._check_negotiate("rust")

    def _check_require_pq_refused(self, lang):
        # The Rust compiled client offers no PQ ids (no
        # ML-KEM/ML-DSA backend in its offline crate set), so a
        # PQ floor must refuse in-binary rather than settle for
        # classical.
        proc = self._run(lang, "--url", self.url,
                         "--alg-negotiate", "--alg-require-pq")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("below_policy_floor", proc.stderr)

    def test_require_pq_go(self):
        # v2.8: Go performs ML-KEM-768 + ML-DSA-65 in-binary, so
        # the PQ floor is met against a PQ-capable machine; where
        # the Python PQ backend is unavailable it must refuse.
        if not alg.pq_available():
            self._check_require_pq_refused("go")
            return
        proc = self._run("go", "--url", self.url,
                         "--alg-negotiate", "--alg-require-pq")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        reply = json.loads(proc.stdout)
        self.assertEqual(reply["selected"]["signature"],
                         "ed25519+ml-dsa-65")
        self.assertEqual(reply["selected"]["kem"],
                         "x25519+ml-kem-768")
        self.assertEqual(reply["key_derivation"],
                         "session-v2-transcript-bound")

    def test_require_pq_refused_rust(self):
        self._check_require_pq_refused("rust")

    def _tamper_url(self, mutate):
        upstream = self.url

        class Proxy(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                import urllib.request
                body = self.rfile.read(
                    int(self.headers["Content-Length"]))
                request = urllib.request.Request(
                    upstream + self.path, data=body,
                    headers={"Content-Type": "application/json"},
                    method="POST")
                with urllib.request.urlopen(request) as resp:
                    data = json.loads(resp.read())
                mutate(data)
                out = json.dumps(data).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=server.serve_forever,
                         daemon=True).start()
        self._servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    def _check_tamper_refused(self, lang):
        def weaken(data):
            data["selected"]["signature"] = \
                "hmac-sha-256-identity"

        proc = self._run(lang, "--url",
                         self._tamper_url(weaken),
                         "--alg-negotiate")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("downgrade_stripped", proc.stderr)

        def forge_transcript(data):
            data["transcript_hash"] = "0" * 64

        proc = self._run(lang, "--url",
                         self._tamper_url(forge_transcript),
                         "--alg-negotiate")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("transcript_mismatch", proc.stderr)

    def test_tamper_refused_go(self):
        self._check_tamper_refused("go")

    def test_tamper_refused_rust(self):
        self._check_tamper_refused("rust")

    def test_signed_hello_require_identity_go(self):
        machine = Machine("v23-require-identity", identity=True,
                          require_identity=True)
        server, port = serve_machine(machine)
        self._servers.append(server)
        url = f"http://127.0.0.1:{port}"
        # Unsigned hello refused by the machine.
        proc = self._run("go", "--url", url, "--alg-negotiate")
        self.assertNotEqual(proc.returncode, 0)
        # Identity-signed hello accepted, confirmation verified.
        identity = MachineIdentity.generate("hum-compiled")
        directory = os.path.join(self._tmp, "identity-go")
        identity.save(directory)
        proc = self._run(
            "go", "--url", url, "--alg-negotiate",
            "--identity-key",
            os.path.join(directory, "identity.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(
            json.loads(proc.stdout)["confirmation_verified"])


class VersionTest(unittest.TestCase):
    def test_version_230(self):
        self.assertEqual(hum.__version__, "3.7.0")
        import hum_rosetta
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")


if __name__ == "__main__":
    unittest.main()
