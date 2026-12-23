"""v1.1 compiled-binary tests: signed, identity-signed, sealed,
and TLS envelopes from the Go and Rust binaries, verified E2E
against real Python Machines (require_signature /
require_identity / require_encryption / serve_machine_tls) and
against a capture server whose envelopes are checked independently
with hum.verify_envelope, MachineIdentity.verify, and
hum_crypto.open_payload.

All secrets/keys here are clearly fake test material generated
fresh in setUpClass.
"""
import base64
import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from hum import Machine, serve_machine, serve_machine_tls, verify_envelope
from hum import _origin_payload, _sealed_aad
from hum_compile import (_find, _remove_tree,
                         compile_manifest,
                         go_toolchain_supports_pq)
from hum_crypto import EncryptionKeypair, open_payload
from hum_identity import MachineIdentity, generate_self_signed_cert

MANIFEST = """\
.kun echo_text(text: string) -> string { echo text back }
.kun echo_mixed(text: string, f1: number, f2: number, i1: integer, nested: object) -> object { echo mixed values }
.chan count_feed(topic: string) -> object { count feed items }
"""

FAKE_SECRET = "fake-test-secret-for-v11-binaries"
SECRET_ENV = "HUM_V11_FAKE_SECRET"


def _register(machine):
    def echo_text(text: str) -> str:
        return f"echo:{text}"

    def echo_mixed(text: str, f1: float, f2: float, i1: int,
                   nested: dict) -> dict:
        return {"text": text, "f1": f1, "f2": f2, "i1": i1,
                "nested": nested}

    def count_feed(topic: str):
        yield {"topic": topic, "n": 1}
        yield {"topic": topic, "n": 2}

    machine.register_tool(echo_text)
    machine.register_tool(echo_mixed)
    machine.register_tool(count_feed)
    return machine


class TestV11Binaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Build under the workspace, not /tmp (same reason as
        # test_hum_compile: caches overflow small tmpfs mounts).
        tmp = tempfile.mkdtemp(prefix=".v11-test-",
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
                MANIFEST, lang, os.path.join(tmp, f"hum-v11-{lang}"),
                workdir=workdir)

    @classmethod
    def tearDownClass(cls):
        for server in cls._servers:
            server.shutdown()
            server.server_close()
        _remove_tree(cls._tmp)

    # -- helpers --------------------------------------------------------

    def _bin(self, lang):
        path = self.bins.get(lang)
        if not path:
            self.skipTest(f"{lang} compiler not available")
        return path

    def _run(self, lang, *argv, secret=None):
        env = dict(os.environ)
        env.pop(SECRET_ENV, None)
        if secret is not None:
            env[SECRET_ENV] = secret
        return subprocess.run([self._bin(lang), *argv],
                              capture_output=True, text=True,
                              timeout=60, env=env)

    def _serve(self, machine):
        server, port = serve_machine(machine)
        self._servers.append(server)
        return f"http://127.0.0.1:{port}"

    def _write(self, name, content):
        path = os.path.join(self._tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(path, mode) as f:
            f.write(content)
        return path

    def _identity_file(self, name, backend="auto"):
        ident = MachineIdentity.generate(name, backend=backend)
        directory = os.path.join(self._tmp, f"identity-{name}")
        ident.save(directory)
        return ident, os.path.join(directory, "identity.json")

    def _call_ok(self, lang, url, *extra, secret=None,
                 args='{"text": "hello-hum"}', tool="echo_text"):
        proc = self._run(lang, "--url", url, "--call", tool,
                         "--args", args, *extra, secret=secret)
        self.assertEqual(proc.returncode, 0,
                         f"stdout={proc.stdout} stderr={proc.stderr}")
        return json.loads(proc.stdout)

    # -- HMAC signing vs require_signature ------------------------------

    def _check_hmac(self, lang):
        machine = _register(Machine(
            f"{lang}-hmac-server", secret=FAKE_SECRET,
            require_signature=True))
        url = self._serve(machine)
        # Canonicalization stress: Python float repr edges, exact
        # big-ish int, unicode + HTML-ish chars, nested structure.
        # The server verifies sig over its own re-canonicalization,
        # so success proves byte-identical canonical JSON; the
        # binary likewise verifies the signed reply.
        args = ('{"text": "héllo <&> \\"q\\"", "f1": 1.0, '
                '"f2": 123456789.12345679, "i1": 9007199254740993, '
                '"nested": {"b": [1e16, 1e-5, -0.0, 0.0001, true, '
                'null], "a": {"x": 2.5}}}')
        reply = self._call_ok(
            lang, url, "--secret-env", SECRET_ENV,
            secret=FAKE_SECRET, args=args, tool="echo_mixed")
        result = reply["result"]
        self.assertEqual(result["text"], 'héllo <&> "q"')
        self.assertEqual(result["f1"], 1.0)
        self.assertEqual(result["i1"], 9007199254740993)
        self.assertEqual(result["nested"]["b"][0], 1e16)
        self.assertEqual(result["nested"]["b"][1], 1e-5)
        self.assertIn("sig", reply)

        # Signed stream: each reply line sig-verified by the binary.
        proc = self._run(lang, "--url", url, "--stream", "count_feed",
                         "--args", '{"topic": "signals"}',
                         "--secret-env", SECRET_ENV, secret=FAKE_SECRET)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        events = [json.loads(line)
                  for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual([e["event"] for e in events],
                         ["item", "item", "end"])
        self.assertEqual(events[0]["result"],
                         {"topic": "signals", "n": 1})

        # Unsigned against require_signature: refused.
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error", json.loads(proc.stdout))

        # Wrong secret: refused, nonzero.
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}',
                         "--secret-env", SECRET_ENV,
                         secret="fake-wrong-secret")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error", json.loads(proc.stdout))

        # Secret env var unset: usage failure before any call,
        # naming the variable (never a secret value).
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}',
                         "--secret-env", SECRET_ENV)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(SECRET_ENV, proc.stderr)

        # Downgrade refusal: binary has a secret, server does not
        # sign replies -> binary refuses the unsigned reply.
        plain_url = self._serve(_register(Machine(f"{lang}-plain")))
        proc = self._run(lang, "--url", plain_url, "--call",
                         "echo_text", "--args", '{"text": "x"}',
                         "--secret-env", SECRET_ENV, secret=FAKE_SECRET)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unsigned", proc.stderr)

    def test_hmac_go(self):
        self._check_hmac("go")

    def test_hmac_rust(self):
        self._check_hmac("rust")

    def test_go_big_integer_args_signed(self):
        # Go canonicalizes arbitrary-precision integers exactly.
        machine = _register(Machine(
            "go-bigint-server", secret=FAKE_SECRET,
            require_signature=True))
        url = self._serve(machine)
        big = 123456789012345678901234567890
        args = json.dumps({"text": "big", "f1": 1.5, "f2": 2.5,
                           "i1": big, "nested": {}})
        reply = self._call_ok("go", url, "--secret-env", SECRET_ENV,
                              secret=FAKE_SECRET, args=args,
                              tool="echo_mixed")
        self.assertEqual(reply["result"]["i1"], big)

    def test_rust_big_integer_args_rejected_when_signing(self):
        # Documented Rust limit (serde_json i64/u64/f64): reject up
        # front with a clear error instead of an unverifiable sig.
        machine = _register(Machine(
            "rust-bigint-server", secret=FAKE_SECRET,
            require_signature=True))
        url = self._serve(machine)
        args = ('{"text": "big", "f1": 1.5, "f2": 2.5, '
                '"i1": 123456789012345678901234567890, "nested": {}}')
        proc = self._run("rust", "--url", url, "--call", "echo_mixed",
                         "--args", args, "--secret-env", SECRET_ENV,
                         secret=FAKE_SECRET)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("i64/u64", proc.stderr)

    # -- Identity signing vs require_identity ---------------------------

    def _check_identity(self, lang):
        ident, ident_file = self._identity_file(f"{lang}-client")
        if ident.backend != "ed25519-openssl":
            self.skipTest("openssl Ed25519 not available")
        machine = _register(Machine(f"{lang}-identity-server",
                                    require_identity=True))
        url = self._serve(machine)

        # No identity: refused.
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}')
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["code"],
                         "identity_required")

        # identity.json record: accepted, TOFU-pinned by the server
        # under the record's name (origin), whatever --name says.
        reply = self._call_ok(lang, url, "--identity-key", ident_file,
                              "--name", f"{lang}-binary")
        self.assertEqual(reply["result"], "echo:hello-hum")
        pin = machine.trust.get(f"{lang}-client")
        self.assertIsNotNone(pin)
        self.assertEqual(pin["fingerprint"], ident.fingerprint)
        # Second call against the pin also verifies.
        self._call_ok(lang, url, "--identity-key", ident_file)

        # PEM PKCS#8 form (extracted from the same record): origin
        # falls back to --name.
        record = json.loads(Path(ident_file).read_text())
        pem = base64.b64decode(record["private_material_b64"])
        pem_file = self._write(f"{lang}-identity.pem", pem)
        machine2 = _register(Machine(f"{lang}-identity-server-2",
                                     require_identity=True))
        url2 = self._serve(machine2)
        reply = self._call_ok(lang, url2, "--identity-key", pem_file,
                              "--name", f"{lang}-pem-client")
        self.assertEqual(reply["result"], "echo:hello-hum")
        self.assertEqual(
            machine2.trust.get(f"{lang}-pem-client")["fingerprint"],
            ident.fingerprint)

        # Raw seed form (64 hex chars; seed is the last 32 bytes of
        # the PKCS#8 DER).
        der = base64.b64decode(
            b"".join(pem.splitlines()[1:-1]))
        seed_file = self._write(f"{lang}-identity-seed.txt",
                                der[-32:].hex())
        machine3 = _register(Machine(f"{lang}-identity-server-3",
                                     require_identity=True))
        url3 = self._serve(machine3)
        self._call_ok(lang, url3, "--identity-key", seed_file,
                      "--name", f"{lang}-seed-client")
        self.assertEqual(
            machine3.trust.get(f"{lang}-seed-client")["fingerprint"],
            ident.fingerprint)

        # HMAC-backend identity record: verifies when the server
        # holds the pairwise peer secret.
        hmac_secret = b"fake-hmac-identity-secret-0123456789"
        hmac_ident = MachineIdentity.from_secret(
            f"{lang}-hmac-client", hmac_secret)
        directory = os.path.join(self._tmp, f"identity-hmac-{lang}")
        hmac_ident.save(directory)
        machine4 = _register(Machine(
            f"{lang}-identity-server-4", require_identity=True,
            peer_secrets={f"{lang}-hmac-client": hmac_secret}))
        url4 = self._serve(machine4)
        reply = self._call_ok(
            lang, url4, "--identity-key",
            os.path.join(directory, "identity.json"))
        self.assertEqual(reply["result"], "echo:hello-hum")

        # Missing key file: usage failure, no call.
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}', "--identity-key",
                         os.path.join(self._tmp, "no-such-key.json"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("identity-key", proc.stderr)

    def test_identity_go(self):
        self._check_identity("go")

    def test_identity_rust(self):
        self._check_identity("rust")

    # -- Sealed envelopes vs require_encryption -------------------------

    def _check_sealed(self, lang):
        machine = _register(Machine(
            f"{lang}-sealed-server", encryption=True,
            require_encryption=True))
        url = self._serve(machine)
        record_file = self._write(
            f"{lang}-recipient.json",
            json.dumps(machine.encryption_keypair.public_record()))

        # Plaintext against require_encryption: refused.
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}')
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["code"],
                         "encryption_required")

        # Sealed call, ephemeral receiving key: Python machine
        # opens the request; binary opens the sealed_result reply
        # (Python-sealed) and prints plaintext result only.
        reply = self._call_ok(lang, url, "--seal-to", record_file,
                              "--name", f"{lang}-sealed-client",
                              args='{"text": "sealed-hello"}')
        self.assertEqual(reply["result"], "echo:sealed-hello")
        self.assertNotIn("sealed_result", reply)
        self.assertNotIn("ciphertext", json.dumps(reply))

        # Sealed stream: sealed_item replies opened per line.
        proc = self._run(lang, "--url", url, "--stream", "count_feed",
                         "--args", '{"topic": "sealed-signals"}',
                         "--seal-to", record_file,
                         "--name", f"{lang}-sealed-client")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("sealed_item", proc.stdout)
        self.assertNotIn("ciphertext", proc.stdout)
        events = [json.loads(line)
                  for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual([e["event"] for e in events],
                         ["item", "item", "end"])
        self.assertEqual(events[0]["result"],
                         {"topic": "sealed-signals", "n": 1})
        self.assertEqual(events[1]["result"],
                         {"topic": "sealed-signals", "n": 2})

        # Persistent receiving key from an encryption.json record.
        client_enc = EncryptionKeypair.generate(f"{lang}-enc-client")
        enc_dir = os.path.join(self._tmp, f"encryption-{lang}")
        client_enc.save(enc_dir)
        reply = self._call_ok(
            lang, url, "--seal-to", record_file,
            "--encryption-key", os.path.join(enc_dir,
                                             "encryption.json"),
            "--name", f"{lang}-enc-client",
            args='{"text": "persistent-key"}')
        self.assertEqual(reply["result"], "echo:persistent-key")

        # PEM public key + --recipient-name form.
        pem_file = self._write(
            f"{lang}-recipient.pem",
            machine.encryption_keypair.public_key_pem)
        reply = self._call_ok(
            lang, url, "--seal-to", pem_file,
            "--recipient-name", machine.name,
            args='{"text": "pem-recipient"}')
        self.assertEqual(reply["result"], "echo:pem-recipient")

        # PEM without a recipient name: usage failure.
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}',
                         "--seal-to", pem_file)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("recipient-name", proc.stderr)

        # Sealed to the wrong key (right name, wrong fingerprint):
        # fail closed at the destination, nonzero exit.
        stranger = EncryptionKeypair.generate(machine.name)
        wrong_file = self._write(
            f"{lang}-recipient-wrong.json",
            json.dumps(stranger.public_record()))
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}',
                         "--seal-to", wrong_file)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["code"],
                         "wrong_recipient")

    def test_sealed_go(self):
        self._check_sealed("go")

    def test_sealed_rust(self):
        self._check_sealed("rust")

    # -- Capture-server proof: all three layers at once -----------------

    def _check_capture(self, lang):
        captured = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                captured["raw"] = self.rfile.read(length)
                body = json.dumps(
                    {"hum": "0.2", "from": "capture",
                     "result": "captured"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._servers.append(server)
        threading.Thread(target=server.serve_forever,
                         daemon=True).start()
        url = f"http://127.0.0.1:{server.server_address[1]}"

        ident, ident_file = self._identity_file(f"{lang}-capture")
        if ident.backend != "ed25519-openssl":
            self.skipTest("openssl Ed25519 not available")
        recipient = EncryptionKeypair.generate("capture-server")
        record_file = self._write(
            f"{lang}-capture-recipient.json",
            json.dumps(recipient.public_record()))

        # No --secret-env here: the capture reply is unsigned, and
        # a secret-configured binary rightly refuses it. HMAC is
        # proven against the live machine above and re-checked
        # below on a second captured envelope.
        proc = self._run(
            lang, "--url", url, "--call", "echo_text",
            "--args", '{"text": "capture-secret-text"}',
            "--identity-key", ident_file,
            "--seal-to", record_file,
            "--name", f"{lang}-capture-client")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        env = json.loads(captured["raw"])
        # Args are sealed, not plaintext on the wire.
        self.assertEqual(env["args"], {})
        self.assertNotIn(b"capture-secret-text", captured["raw"])
        self.assertEqual(env["recipient"], "capture-server")
        # Origin signature verifies independently in Python.
        self.assertEqual(env["origin"], f"{lang}-capture")
        self.assertEqual(env["origin_fingerprint"], ident.fingerprint)
        self.assertTrue(MachineIdentity.verify(
            ident.public_record(), _origin_payload(env),
            env["origin_sig"]))
        # Sealed payload opens independently in Python.
        plaintext = open_payload(recipient, env["sealed"],
                                 aad=_sealed_aad(env))
        self.assertEqual(json.loads(plaintext),
                         {"args": {"text": "capture-secret-text"}})
        # Origin encryption record is present and well-formed, so
        # the destination could seal a reply back.
        origin_record = env["origin_encryption_record"]
        self.assertEqual(origin_record["backend"], "x25519-openssl")
        self.assertEqual(origin_record["name"],
                         f"{lang}-capture-client")

        # HMAC layer on the wire: capture a signed envelope and
        # verify with hum.verify_envelope. The binary will refuse
        # the unsigned capture reply (downgrade protection), which
        # is itself asserted; the envelope was still sent.
        proc = self._run(
            lang, "--url", url, "--call", "echo_text",
            "--args", '{"text": "hmac-capture"}',
            "--secret-env", SECRET_ENV, secret=FAKE_SECRET)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unsigned", proc.stderr)
        env = json.loads(captured["raw"])
        self.assertTrue(verify_envelope(env, FAKE_SECRET))
        self.assertFalse(verify_envelope(env, "fake-wrong-secret"))

    def test_capture_go(self):
        self._check_capture("go")

    def test_capture_rust(self):
        self._check_capture("rust")

    # -- TLS vs serve_machine_tls ----------------------------------------

    def _make_ca_and_leaf(self, label):
        """A test CA plus a CA:FALSE server leaf for localhost,
        minted with the openssl CLI. (A CA:TRUE self-signed cert
        presented as the leaf -- generate_self_signed_cert's
        output -- is rejected by rustls/webpki as
        CaUsedAsEndEntity, so pinning is tested the way it is
        meant to be used: pin the CA, serve its leaf.)"""
        directory = os.path.join(self._tmp, f"tls-{label}")
        os.makedirs(directory, exist_ok=True)
        ca_cert = os.path.join(directory, "ca.pem")
        ca_key = os.path.join(directory, "ca-key.pem")
        leaf_cert = os.path.join(directory, "cert.pem")
        leaf_key = os.path.join(directory, "key.pem")
        csr = os.path.join(directory, "leaf.csr")
        ext = os.path.join(directory, "leaf.ext")
        with open(ext, "w") as f:
            f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                    "basicConstraints=critical,CA:FALSE\n"
                    "extendedKeyUsage=serverAuth\n")

        def openssl(*argv):
            proc = subprocess.run(["openssl", *argv],
                                  capture_output=True, text=True)
            if proc.returncode != 0:
                self.skipTest("openssl cannot mint test CA: "
                              + proc.stderr.strip()[:200])

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", ca_key, "-out", ca_cert, "-days", "2",
                "-subj", "/CN=hum-v11-test-ca",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", "-newkey", "rsa:2048", "-nodes",
                "-keyout", leaf_key, "-out", csr,
                "-subj", "/CN=localhost")
        openssl("x509", "-req", "-in", csr, "-CA", ca_cert,
                "-CAkey", ca_key, "-CAcreateserial",
                "-out", leaf_cert, "-days", "2", "-extfile", ext)
        return ca_cert, leaf_cert, leaf_key

    def _check_tls(self, lang):
        machine = _register(Machine(f"{lang}-tls-server"))
        ca_cert, cert, key = self._make_ca_and_leaf(lang)
        server, port = serve_machine_tls(machine, cert, key)
        self._servers.append(server)
        url = f"https://localhost:{port}"

        # Pinned CA bundle: handshake + call over real TLS.
        proc = self._run(lang, "--url", url, "--handshake",
                         "--tls-cafile", ca_cert)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["machine"],
                         f"{lang}-tls-server")
        reply = self._call_ok(lang, url, "--tls-cafile", ca_cert,
                              args='{"text": "over-tls"}')
        self.assertEqual(reply["result"], "echo:over-tls")

        # Self-signed without pinning: refused (no skip-verify).
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}')
        self.assertNotEqual(proc.returncode, 0)

        # Wrong CA pinned: refused.
        wrong_cert, _, _ = self._make_ca_and_leaf(f"wrong-{lang}")
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}',
                         "--tls-cafile", wrong_cert)
        self.assertNotEqual(proc.returncode, 0)

        if lang == "go":
            # Go accepts a CA:TRUE self-signed dev cert pinned as
            # its own root (the generate_self_signed_cert path);
            # rustls/webpki refuses that shape (see helper above).
            dev_cert, dev_key = generate_self_signed_cert(
                os.path.join(self._tmp, "tls-go-dev"), "localhost")
            dev_server, dev_port = serve_machine_tls(
                _register(Machine("go-tls-dev-server")),
                dev_cert, dev_key)
            self._servers.append(dev_server)
            reply = self._call_ok(
                lang, f"https://localhost:{dev_port}",
                "--tls-cafile", dev_cert,
                args='{"text": "dev-cert"}')
            self.assertEqual(reply["result"], "echo:dev-cert")

        # Missing CA file: usage failure naming the flag.
        proc = self._run(lang, "--url", url, "--call", "echo_text",
                         "--args", '{"text": "x"}', "--tls-cafile",
                         os.path.join(self._tmp, "no-ca.pem"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("tls-cafile", proc.stderr)

    def test_tls_go(self):
        self._check_tls("go")

    def test_tls_rust(self):
        self._check_tls("rust")

    # -- Everything at once ----------------------------------------------

    def _check_combined(self, lang):
        ident, ident_file = self._identity_file(f"{lang}-combined")
        if ident.backend != "ed25519-openssl":
            self.skipTest("openssl Ed25519 not available")
        machine = _register(Machine(
            f"{lang}-combined-server", secret=FAKE_SECRET,
            require_signature=True, require_identity=True,
            encryption=True, require_encryption=True))
        url = self._serve(machine)
        record_file = self._write(
            f"{lang}-combined-recipient.json",
            json.dumps(machine.encryption_keypair.public_record()))
        reply = self._call_ok(
            lang, url, "--secret-env", SECRET_ENV,
            "--identity-key", ident_file,
            "--seal-to", record_file,
            "--name", f"{lang}-combined-client",
            secret=FAKE_SECRET,
            args='{"text": "all-layers"}')
        self.assertEqual(reply["result"], "echo:all-layers")
        self.assertNotIn("sealed_result", reply)
        self.assertIn("sig", reply)
        self.assertEqual(
            machine.trust.get(f"{lang}-combined")["fingerprint"],
            ident.fingerprint)

    def test_combined_go(self):
        self._check_combined("go")

    def test_combined_rust(self):
        self._check_combined("rust")


if __name__ == "__main__":
    unittest.main()
