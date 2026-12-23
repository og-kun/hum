import io
import json
import os
import socket
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

import hum as hum_mod
from hum import (Hum, Machine, HumError, ValidationError, EnvelopeError,
                 SignatureError, SSRFError, ApprovalRequired,
                 parse_manifest, render_manifest, validate_envelope,
                 sign_envelope, verify_envelope, web_fetch,
                 _assert_public_url, _coerce, inspect_python, main,
                 serve_machine, __version__)


def fetch_signal(channel: str, limit: int = 10):
    """Fetch recent signal."""
    return [channel] * limit


def collect(items: list, meta: dict, flag: bool = True):
    return items, meta, flag


class TestStrictValidation(unittest.TestCase):
    def setUp(self):
        self.b = Hum(approver=lambda t, a: True)
        self.fetch = self.b.register(fetch_signal)

    def test_unknown_missing_duplicate_too_many(self):
        for call, code in [
                (lambda: self.fetch("a", bogus=1), "unknown_arg"),
                (lambda: self.fetch(), "missing_arg"),
                (lambda: self.fetch("a", 1, 2), "too_many_args"),
                (lambda: self.fetch("a", channel="b"), "duplicate_arg")]:
            with self.assertRaises(ValidationError) as cm:
                call()
            self.assertEqual(cm.exception.code, code)

    def test_type_checking_beyond_coercion(self):
        self.assertEqual(self.fetch("a", "3"), ["a"] * 3)  # coercion kept
        with self.assertRaises(ValidationError):
            self.fetch("a", True)          # bool is not an integer
        with self.assertRaises(ValidationError):
            self.fetch(["a"])              # list is not a string
        with self.assertRaises(ValidationError):
            self.fetch("a", 2.5)           # non-integral float
        self.assertEqual(self.fetch("a", 2.0), ["a", "a"])

    def test_array_object_boolean(self):
        fn = Hum(approver=lambda t, a: True).register(collect)
        self.assertEqual(fn([1], {"x": 1}, "yes"), ([1], {"x": 1}, True))
        self.assertEqual(fn((1, 2), {}, False)[0], [1, 2])
        for bad in [lambda: fn("nope", {}), lambda: fn([], [1]),
                    lambda: fn([], {}, "maybe")]:
            with self.assertRaises(ValidationError):
                bad()

    def test_error_codes_structured(self):
        e = ApprovalRequired("no")
        self.assertEqual(e.code, "approval_required")
        self.assertEqual(e.to_dict(),
                         {"error": "no", "code": "approval_required"})
        self.assertEqual(HumError("x", code="custom").code, "custom")


class TestEnvelope(unittest.TestCase):
    def test_v02_envelope_fields_and_legacy_accepted(self):
        a, b = Machine("machine-a"), Machine("machine-b")
        b.register_tool(fetch_signal)
        env = a.envelope("fetch_signal", {"channel": "ante", "limit": 1})
        self.assertEqual(env["hum"], "0.2")
        self.assertIn("nonce", env)
        self.assertIn("ts", env)
        legacy = {"hum": "0.1", "from": "machine-a", "tool": "fetch_signal",
                  "args": {"channel": "ante", "limit": 1},
                  "register": ".kun", "base": 9}
        self.assertEqual(b.receive(legacy)["result"], ["ante"])

    def test_invalid_envelopes(self):
        b = Machine("machine-b")
        for env, code in [
                ({"hum": "9.9", "from": "a", "tool": "t"}, "bad_version"),
                ({"hum": "0.2", "from": "", "tool": "t"}, "bad_field"),
                ({"hum": "0.2", "from": "a", "tool": "t", "args": []},
                 "bad_args"),
                ({"hum": "0.2", "from": "a", "tool": "t",
                  "register": ".nope"}, "bad_register"),
                ({"hum": "0.2", "from": "a", "tool": "t", "base": 99},
                 "bad_base"),
                ({"hum": "0.2", "from": "a", "tool": "t", "cell": 81},
                 "bad_cell"),
                ("not-a-dict", "bad_envelope")]:
            with self.assertRaises(EnvelopeError) as cm:
                b.receive(env)
            self.assertEqual(cm.exception.code, code)

    def test_unknown_tool_and_tool_error_codes(self):
        a, b = Machine("machine-a"), Machine("machine-b")
        b.register_tool(fetch_signal)
        reply = a.call_peer(b, "nope", {})
        self.assertEqual(reply["code"], "unknown_tool")
        reply = a.call_peer(b, "fetch_signal", {"channel": "x",
                                                "limit": "junk"})
        self.assertEqual(reply["code"], "type_error")

    def test_hmac_signing(self):
        a = Machine("machine-a", secret="shared-secret")
        b = Machine("machine-b", secret="shared-secret",
                    require_signature=True)
        b.register_tool(fetch_signal)
        reply = a.call_peer(b, "fetch_signal",
                            {"channel": "ante", "limit": 1})
        self.assertEqual(reply["result"], ["ante"])
        self.assertTrue(verify_envelope(reply, "shared-secret"))
        # unsigned sender is refused
        unsigned = Machine("machine-c")
        with self.assertRaises(SignatureError):
            unsigned.call_peer(b, "fetch_signal", {"channel": "x"})
        # tampering breaks the signature
        env = a.envelope("fetch_signal", {"channel": "ante"})
        env["args"]["channel"] = "tampered"
        self.assertFalse(verify_envelope(env, "shared-secret"))
        with self.assertRaises(SignatureError):
            b.receive(env)
        # wrong secret
        self.assertFalse(verify_envelope(
            sign_envelope({"hum": "0.2"}, "one"), "two"))


def fake_resolver(ip):
    def resolve(host, port, proto=0):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, proto, "", (ip, port))]
    return resolve


class TestSSRF(unittest.TestCase):
    def test_schemes_and_credentials(self):
        for url in ["file:///etc/passwd", "ftp://example.com/x",
                    "gopher://example.com", "example.com"]:
            with self.assertRaises(SSRFError):
                web_fetch(url)
        with self.assertRaises(SSRFError) as cm:
            _assert_public_url("https://user:pass@example.com/",
                               resolver=fake_resolver("93.184.216.34"))
        self.assertEqual(cm.exception.code, "url_credentials")

    def test_private_loopback_link_local_blocked(self):
        for ip in ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
                   "169.254.169.254", "::1", "fe80::1", "0.0.0.0"]:
            with self.assertRaises(SSRFError) as cm:
                _assert_public_url("http://example.com/",
                                   resolver=fake_resolver(ip))
            self.assertEqual(cm.exception.code, "private_address", ip)

    def test_public_allowed_and_opt_in(self):
        _assert_public_url("https://example.com/",
                           resolver=fake_resolver("93.184.216.34"))
        _assert_public_url("http://127.0.0.1:8909/", allow_private=True)

    def test_timeout_validated(self):
        for bad in [0, -1, 10_000, "soon", True]:
            with self.assertRaises(ValidationError):
                web_fetch("https://example.com/", timeout=bad)


class TestCLI(unittest.TestCase):
    def run_cli(self, argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)), \
                redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_version(self):
        code, out, _ = self.run_cli(["version"])
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)
        self.assertEqual(__version__, "3.7.0")

    def test_manifest_check_and_json(self):
        text = ".kun fetch_signal(channel: string) -> array\n"
        code, out, _ = self.run_cli(["manifest", "--check"], text)
        self.assertEqual((code, "ok" in out), (0, True))
        code, out, _ = self.run_cli(["manifest", "--json"], text)
        self.assertEqual(json.loads(out)[0]["name"], "fetch_signal")
        code, _, err = self.run_cli(["manifest"], "garbage line\n")
        self.assertEqual(code, 1)
        self.assertIn("code", json.loads(err))

    def test_inspect_never_executes(self):
        src = ("raise RuntimeError('must not run')\n"
               "def fetch_signal(channel: str, limit: int = 3):\n"
               "    '''Fetch.'''\n    return []\n")
        with tempfile.NamedTemporaryFile("w", suffix=".py",
                                         delete=False) as f:
            f.write(src)
            path = f.name
        try:
            code, out, _ = self.run_cli(["inspect", "--json", path])
            tools = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(tools[0]["name"], "fetch_signal")
            self.assertEqual(tools[0]["params"][1]["type"], "integer")
            self.assertFalse(tools[0]["params"][1]["required"])
        finally:
            os.unlink(path)
        tools = inspect_python(src)
        self.assertEqual([t.name for t in tools], ["fetch_signal"])

    def test_handshake_and_call_against_server(self):
        machine = Machine("machine-b")
        machine.register_tool(fetch_signal)
        server, port = serve_machine(machine)
        try:
            url = f"http://127.0.0.1:{port}"
            code, out, _ = self.run_cli(["handshake", url])
            self.assertEqual(json.loads(out)["machine"], "machine-b")
            code, out, _ = self.run_cli(
                ["call", url, "fetch_signal",
                 "--args", '{"channel": "ante", "limit": 2}'])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["result"], ["ante", "ante"])
            code, out, _ = self.run_cli(["call", url, "nope"])
            self.assertEqual(code, 1)
            code, _, _ = self.run_cli(["call", url, "fetch_signal",
                                       "--args", "not json"])
            self.assertEqual(code, 1)
        finally:
            server.shutdown()


class TestConformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.join(os.path.dirname(__file__),
                            "conformance", "vectors.json")
        with open(path, encoding="utf-8") as f:
            cls.vectors = json.load(f)

    def test_manifest_vectors(self):
        for v in self.vectors["manifest"]:
            if "error_code" in v:
                with self.assertRaises(HumError) as cm:
                    parse_manifest(v["input"])
                self.assertEqual(cm.exception.code, v["error_code"], v["id"])
                continue
            tools = parse_manifest(v["input"])
            self.assertEqual([t.name for t in tools], v["names"], v["id"])
            self.assertEqual([t.register for t in tools],
                             v["registers"], v["id"])
            if v.get("round_trip"):
                again = parse_manifest(render_manifest(tools))
                self.assertEqual([t.name for t in again], v["names"])
            for expect, param in zip(v.get("params", []), tools[0].params):
                self.assertEqual((param.name, param.type),
                                 (expect["name"], expect["type"]))

    def test_envelope_vectors(self):
        for v in self.vectors["envelope"]:
            if v["valid"]:
                validate_envelope(v["envelope"])
            else:
                with self.assertRaises(EnvelopeError) as cm:
                    validate_envelope(v["envelope"])
                self.assertEqual(cm.exception.code, v["error_code"], v["id"])

    def test_lattice_vectors(self):
        for v in self.vectors["lattice"]:
            self.assertEqual(
                hum_mod.lattice_cell(v["intent"], v["substrate"]),
                v["cell"])
            self.assertEqual(hum_mod.cell_decode(v["cell"]),
                             (v["intent"], v["substrate"]))

    def test_validation_vectors(self):
        for v in self.vectors["validation"]:
            if "error_code" in v:
                with self.assertRaises(ValidationError) as cm:
                    _coerce(v["value"], v["type"])
                self.assertEqual(cm.exception.code, v["error_code"])
            else:
                self.assertEqual(_coerce(v["value"], v["type"]),
                                 v["result"])


if __name__ == "__main__":
    unittest.main()


class TestFailClosedMachine(unittest.TestCase):
    def test_machine_writes_fail_closed_by_default(self):
        m = Machine("m")
        @m.register_tool
        def save_note(text: str) -> str:
            return text
        with self.assertRaises(ApprovalRequired):
            save_note(text="x")
        m2 = Machine("m2", approver=lambda tool, args: True)
        @m2.register_tool
        def save_note2(text: str) -> str:
            return text
        self.assertEqual(save_note2(text="x"), "x")
