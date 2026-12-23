"""v2.8.0 compiled-binary completeness tests.

Go compiled client PQ operations in-binary (ML-KEM-768 +
ML-DSA-65 via crypto/mlkem + crypto/mldsa), session-v2
transcript-bound derivation in Go + Rust binaries byte-identical
to Python SessionEndpoint, and the header-only C11 canonical
binary codec executing the 61 binary conformance vectors.
"""
import base64
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import hum
import hum_algorithms as alg
import hum_rosetta
from hum import Machine, serve_machine
from hum_compile import (_find, _remove_tree,
                         compile_manifest,
                         go_toolchain_supports_pq)
from hum_crypto import _generate_keypair
from hum_identity import MachineIdentity
from hum_session import SessionEndpoint

ROOT = Path(__file__).parent
MANIFEST = ".kun echo_text(text: string) -> string { echo text }\n"


def _seed_of(private_pem):
    if isinstance(private_pem, bytes):
        private_pem = private_pem.decode()
    der = base64.b64decode("".join(
        line for line in private_pem.splitlines()
        if line and not line.startswith("-----")))
    return der[-32:]


class PythonPQExchangeTest(unittest.TestCase):
    def _negotiated(self):
        if not alg.pq_available():
            self.skipTest("PQ backend unavailable on this host")
        offer = lambda name: alg.make_offer(name, {
            "signature": ["ed25519+ml-dsa-65"],
            "kem": ["x25519+ml-kem-768"]})
        return alg.negotiate(offer("alice"), offer("bob"),
                             alg.PQ_POLICY)

    def test_python_exchange_round_trip(self):
        result = self._negotiated()
        request, state = alg.make_pq_exchange_request(
            "alice", "bob", result.transcript_hash, result.selected)
        self.assertTrue(request["identity_ephemeral"])
        reply = alg.respond_pq_exchange(request, "bob")
        self.assertTrue(reply["identity_ephemeral"])
        out = alg.verify_pq_exchange_reply(reply, state)
        self.assertTrue(out["proof_verified"])
        self.assertEqual(len(out["combined_secret"]), 32)

    def test_python_exchange_identity_bound(self):
        result = self._negotiated()
        alice = MachineIdentity.generate("alice")
        bob = MachineIdentity.generate("bob")
        request, state = alg.make_pq_exchange_request(
            "alice", "bob", result.transcript_hash, result.selected,
            identity=alice)
        self.assertFalse(request["identity_ephemeral"])
        reply = alg.respond_pq_exchange(
            request, "bob", responder_identity=bob)
        self.assertFalse(reply["identity_ephemeral"])
        out = alg.verify_pq_exchange_reply(reply, state)
        self.assertEqual(
            out["responder_identity_record"]["fingerprint"],
            bob.fingerprint)

    def test_python_exchange_negatives(self):
        result = self._negotiated()
        request, state = alg.make_pq_exchange_request(
            "alice", "bob", result.transcript_hash, result.selected)

        def code_of(fn):
            with self.assertRaises(Exception) as cm:
                fn()
            return getattr(cm.exception, "code", None)

        weakened = copy.deepcopy(request)
        weakened["selected"] = dict(weakened["selected"],
                                    kem="x25519")
        self.assertEqual(
            code_of(lambda: alg.respond_pq_exchange(weakened, "bob")),
            "below_policy_floor")

        bad_transcript = copy.deepcopy(request)
        bad_transcript["transcript_hash"] = "zz" * 32
        self.assertEqual(
            code_of(lambda: alg.respond_pq_exchange(
                bad_transcript, "bob")),
            "transcript_mismatch")

        stripped = copy.deepcopy(request)
        stripped["signature"]["components"] = \
            stripped["signature"]["components"][:1]
        self.assertEqual(
            code_of(lambda: alg.respond_pq_exchange(stripped, "bob")),
            "bad_confirmation_signature")

        ciphertext_form = copy.deepcopy(request)
        pq = ciphertext_form["kem_share"]["pq"]
        pq["ciphertext"] = pq.pop("encapsulation_key")
        self.assertEqual(
            code_of(lambda: alg.respond_pq_exchange(
                ciphertext_form, "bob")),
            "malformed_share")

        reply = alg.respond_pq_exchange(request, "bob")
        tampered = copy.deepcopy(reply)
        tampered["proof"] = "0" * 64
        self.assertEqual(
            code_of(lambda: alg.verify_pq_exchange_reply(
                tampered, state)),
            "bad_confirmation_signature")

        wrong_transcript = copy.deepcopy(reply)
        wrong_transcript["transcript_hash"] = "0" * 64
        self.assertEqual(
            code_of(lambda: alg.verify_pq_exchange_reply(
                wrong_transcript, state)),
            "transcript_mismatch")

    def test_machine_capability_and_require_identity(self):
        result = self._negotiated()
        machine = Machine("bob", identity=True,
                          require_identity=True)
        self.assertIn("pq-exchange-v1", machine.capabilities)
        request, _state = alg.make_pq_exchange_request(
            "alice", "bob", result.transcript_hash, result.selected)
        with self.assertRaises(Exception) as cm:
            machine.pq_exchange(request)
        self.assertEqual(cm.exception.code, "bad_session")


class CompiledV28Test(unittest.TestCase):
    """Go + Rust binaries: PQ exchange/selftest/refusal and
    session derivation golden vectors vs Python."""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls._tmp = tempfile.mkdtemp(prefix=".v28-test-", dir=ROOT)
        cls._servers = []
        cls.bins = {}
        for lang, compiler in (("go", "go"), ("rust", "cargo")):
            if not _find(compiler):
                continue
            if lang == "go" and not go_toolchain_supports_pq():
                continue  # old Go: no crypto/mlkem+mldsa stdlib
            workdir = os.path.join(cls._tmp, f"work-{lang}")
            os.makedirs(workdir, exist_ok=True)
            cls.bins[lang] = compile_manifest(
                MANIFEST, lang,
                os.path.join(cls._tmp, f"hum-v28-{lang}"),
                workdir=workdir)
        machine = Machine("v28-live-server", identity=True)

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

    def _run(self, lang, *argv, stdin=None):
        return subprocess.run(
            [self._bin(lang), *argv], input=stdin,
            capture_output=True, text=True, timeout=60)

    # -- Go PQ ---------------------------------------------------

    def test_go_pq_selftest(self):
        proc = self._run("go", "--pq-selftest")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["kem"], "x25519+ml-kem-768")
        self.assertEqual(out["signature"], "ed25519+ml-dsa-65")
        self.assertEqual(
            out["ml_kem_768_encapsulation_key_bytes"], 1184)
        self.assertEqual(out["ml_kem_768_ciphertext_bytes"], 1088)
        self.assertEqual(out["ml_dsa_65_public_key_bytes"], 1952)
        self.assertEqual(out["ml_dsa_65_signature_bytes"], 3309)
        for field in ("combined_secret_agreed", "proof_verified",
                      "tampered_ciphertext_refused",
                      "hybrid_signature_verified",
                      "stripped_component_refused",
                      "downgrade_refused"):
            self.assertTrue(out[field], field)

    def test_go_pq_exchange_e2e(self):
        if not alg.pq_available():
            self.skipTest("PQ backend unavailable on this host")
        proc = self._run("go", "--url", self.url, "--pq-exchange",
                         "--name", "go-client")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["type"], "hum-pq-exchange-verified")
        self.assertEqual(out["selected"]["kem"],
                         "x25519+ml-kem-768")
        self.assertEqual(out["selected"]["signature"],
                         "ed25519+ml-dsa-65")
        self.assertTrue(out["proof_verified"])
        self.assertTrue(out["hybrid_signature_verified"])
        self.assertTrue(out["confirmation_verified"])
        self.assertTrue(out["responder_authenticated"])
        self.assertTrue(out["identity_ephemeral"])
        self.assertFalse(out["responder_identity_ephemeral"])
        self.assertEqual(out["key_derivation"],
                         "session-v2-transcript-bound")

    def test_go_pq_exchange_identity_bound(self):
        if not alg.pq_available():
            self.skipTest("PQ backend unavailable on this host")
        machine = Machine("v28-require-identity", identity=True,
                          require_identity=True)
        server, port = serve_machine(machine)
        self._servers.append(server)
        url = f"http://127.0.0.1:{port}"
        # Ephemeral identity refused at require_identity machine.
        proc = self._run("go", "--url", url, "--pq-exchange",
                         "--name", "go-client")
        self.assertNotEqual(proc.returncode, 0)
        # Long-term Ed25519 identity accepted and pinned.
        identity = MachineIdentity.generate("go-client")
        directory = os.path.join(self._tmp, "identity-go-client")
        identity.save(directory)
        proc = self._run(
            "go", "--url", url, "--pq-exchange",
            "--name", "go-client", "--identity-key",
            os.path.join(directory, "identity.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertFalse(out["identity_ephemeral"])
        self.assertTrue(out["responder_authenticated"])

    def _pq_tamper_url(self, mutate):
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
                if self.path == "/hum/pq-exchange":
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

    def test_go_pq_exchange_tamper_negatives(self):
        if not alg.pq_available():
            self.skipTest("PQ backend unavailable on this host")

        def weaken(data):
            data["selected"]["kem"] = "x25519"

        proc = self._run("go", "--url", self._pq_tamper_url(weaken),
                         "--pq-exchange", "--name", "go-client")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("below_policy_floor", proc.stderr)

        def forge_transcript(data):
            data["transcript_hash"] = "0" * 64

        proc = self._run(
            "go", "--url", self._pq_tamper_url(forge_transcript),
            "--pq-exchange", "--name", "go-client")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("transcript_mismatch", proc.stderr)

        def strip_component(data):
            data["signature"]["components"] = \
                data["signature"]["components"][:1]

        proc = self._run(
            "go", "--url", self._pq_tamper_url(strip_component),
            "--pq-exchange", "--name", "go-client")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("bad_confirmation_signature", proc.stderr)

        def flip_ciphertext(data):
            text = data["kem_share"]["pq"]["ciphertext"]
            data["kem_share"]["pq"]["ciphertext"] = \
                ("A" if text[0] != "A" else "B") + text[1:]

        proc = self._run(
            "go", "--url", self._pq_tamper_url(flip_ciphertext),
            "--pq-exchange", "--name", "go-client")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("bad_confirmation_signature", proc.stderr)

    def test_rust_pq_refusal_precise(self):
        for argv in (["--pq-selftest"],
                     ["--url", self.url, "--pq-exchange"]):
            proc = self._run("rust", *argv)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("pq_unavailable", proc.stderr)
            self.assertIn("no ML-KEM-768/ML-DSA-65 backend",
                          proc.stderr)
            self.assertIn("Go compiled client", proc.stderr)

    # -- session derivation golden vectors -----------------------

    def _session_fixture(self, bound):
        init_priv, init_pub = _generate_keypair()
        resp_priv, resp_pub = _generate_keypair()
        transcript = hashlib.sha256(
            b"v28-golden-transcript").hexdigest()
        negotiation = transcript if bound else None
        alice = SessionEndpoint("alice", peer_name="bob",
                                negotiation=negotiation)
        bob = SessionEndpoint("bob", peer_name="alice",
                              negotiation=negotiation)
        alice.session_id = bob.session_id = "v28-golden-session"
        alice.role = "initiator"
        bob.role = "responder"
        keys_a = alice._derive_keys(
            bytearray(init_priv), init_pub, resp_pub, epoch=1,
            i_am_initiator=True)
        keys_b = bob._derive_keys(
            bytearray(resp_priv), resp_pub, init_pub, epoch=1,
            i_am_initiator=False)
        alice._install_keys(keys_a, 1)
        bob._install_keys(keys_b, 1)
        sealed = bob.seal(b"hello from responder", aad=b"aad-1",
                          padding=True)
        payload = {
            "session_id": "v28-golden-session", "epoch": 1,
            "role": "initiator",
            "private_seed_b64": base64.b64encode(
                _seed_of(init_priv)).decode(),
            "initiator_public_key": init_pub,
            "responder_public_key": resp_pub,
            "transcript_hash": transcript if bound else None,
            "expected_transcript_hash":
                transcript if bound else None,
            "peer_capabilities":
                ["session-v1", "session-v2", "padding"] if bound
                else ["session-v1", "padding"],
            "peer_transcript_hash": transcript if bound else None,
            "aad_b64": base64.b64encode(b"aad-1").decode(),
            "seal_plaintext_b64": base64.b64encode(
                b"hello from initiator").decode(),
            "seal_seq": 7, "padding": 256,
            "open_sealed": sealed,
        }
        return payload, keys_a, bob, transcript

    def _check_session_derive(self, lang, bound):
        payload, keys, bob, _transcript = \
            self._session_fixture(bound)
        proc = self._run(lang, "--session-derive",
                         stdin=json.dumps(payload))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(
            out["key_derivation"],
            "session-v2-transcript-bound" if bound
            else "session-v1-unnegotiated")
        self.assertEqual(out["transcript_bound"], bound)
        for field, key in zip(
                ("send_enc_sha256", "send_mac_sha256",
                 "recv_enc_sha256", "recv_mac_sha256"), keys):
            self.assertEqual(
                out[field],
                hashlib.sha256(bytes(key)).hexdigest(), field)
        self.assertEqual(
            base64.b64decode(out["opened_plaintext_b64"]),
            b"hello from responder")
        self.assertEqual(
            bob.open(out["sealed"], aad=b"aad-1"),
            b"hello from initiator")

    def test_session_derive_go_bound(self):
        self._check_session_derive("go", bound=True)

    def test_session_derive_go_unnegotiated(self):
        self._check_session_derive("go", bound=False)

    def test_session_derive_rust_bound(self):
        self._check_session_derive("rust", bound=True)

    def test_session_derive_rust_unnegotiated(self):
        self._check_session_derive("rust", bound=False)

    def _check_session_refusals(self, lang):
        payload, _keys, _bob, transcript = \
            self._session_fixture(bound=True)

        tampered = dict(payload)
        tampered["transcript_hash"] = hashlib.sha256(
            b"other").hexdigest()
        proc = self._run(lang, "--session-derive",
                         stdin=json.dumps(tampered))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("transcript_mismatch", proc.stderr)

        stripped = dict(payload)
        stripped["transcript_hash"] = None
        proc = self._run(lang, "--session-derive",
                         stdin=json.dumps(stripped))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("downgrade_stripped", proc.stderr)

        peer_weak = dict(payload)
        peer_weak["peer_capabilities"] = ["session-v1", "padding"]
        proc = self._run(lang, "--session-derive",
                         stdin=json.dumps(peer_weak))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("downgrade_stripped", proc.stderr)

        peer_other = dict(payload)
        peer_other["peer_transcript_hash"] = hashlib.sha256(
            b"peer-other").hexdigest()
        proc = self._run(lang, "--session-derive",
                         stdin=json.dumps(peer_other))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("transcript_mismatch", proc.stderr)

    def test_session_refusals_go(self):
        self._check_session_refusals("go")

    def test_session_refusals_rust(self):
        self._check_session_refusals("rust")


class CCodecRunnerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT / "tools" / "conformance_runner.py"
        spec = importlib.util.spec_from_file_location(
            "conformance_runner_v28", path)
        cls.runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.runner)
        with open(ROOT / "conformance" / "vectors.json",
                  encoding="utf-8") as f:
            cls.doc = json.load(f)
        cls.vectors_path = str(ROOT / "conformance" / "vectors.json")

    def test_c_header_exists_and_is_c11(self):
        header = (ROOT / "sdk" / "c" / "hum_binary.h").read_text()
        self.assertIn("hum_binary_encode", header)
        self.assertIn("hum_binary_decode", header)
        self.assertIn("binary_noncanonical", header)

    def test_c_real_run_binary_vectors(self):
        impl = self.runner.CImplementation()
        if not impl.availability()[0]:
            self.skipTest("no C compiler (gcc/cc/clang) on PATH")
        report = self.runner.run_all(
            self.doc, self.vectors_path, [impl], timeout=180)
        c = report["implementations"]["c"]
        self.assertEqual(c["failed"], 0, c["results"])
        self.assertEqual(c["passed"], len(self.doc["binary"]))
        self.assertEqual(c["passed"], 61)
        total = sum(len(v) for v in self.doc.values()
                    if isinstance(v, list))
        self.assertEqual(c["skipped"],
                         total - len(self.doc["binary"]))
        self.assertTrue(report["ok"])


class DocsAndVersionTest(unittest.TestCase):
    def test_version_2_8_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        changelog = (ROOT / "CHANGELOG.md").read_text()
        self.assertIn("## [3.2.0]", changelog)
        self.assertTrue(
            (ROOT / "CHECKLIST-AUDIT-v2.8.md").exists())
        self.assertTrue(
            (ROOT / "SPEC-v2.8-compiled-binary.md").exists())

    def test_spec_states_limits(self):
        spec = (ROOT / "SPEC-v2.8-compiled-binary.md").read_text()
        for token in ("crypto/mlkem", "crypto/mldsa",
                      "pq_unavailable", "session-v1-unnegotiated",
                      "session-v2-transcript-bound",
                      "hum_binary.h", "ephemeral"):
            self.assertIn(token, spec)

    def test_packaging_includes_c_sdk(self):
        manifest = (ROOT / "MANIFEST.in").read_text()
        self.assertIn("SPEC-v2.8-compiled-binary.md", manifest)
        self.assertIn("CHECKLIST-AUDIT-v2.8.md", manifest)
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn("sdk/c/hum_binary.h", pyproject)
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("1.27", ci)
        self.assertIn("cpp,c", ci)


if __name__ == "__main__":
    unittest.main()
