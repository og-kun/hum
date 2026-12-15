"""v0.5: federation, persistence, fuzz/property, observability."""
import io
import json
import os
import random
import string
import tempfile
import unittest
from contextlib import redirect_stdout

from hum import (Hum, Machine, HumError, ValidationError, EnvelopeError,
                 ApprovalRequired, WhiteEncyclopedia, parse_manifest,
                 render_manifest, validate_envelope, sign_envelope,
                 verify_envelope, manifest_hash, serve_machine,
                 remote_handshake, main, __version__)
from hum_grammar import validate_gbnf, generate_gbnf


def make(name, approver=None, secret=None):
    return Machine(name, approver=approver, secret=secret)


class TestFederation(unittest.TestCase):
    def test_directory_and_route_local_peer(self):
        a, b = make("machine-a"), make("machine-b")

        @b.register_tool
        def fetch_signal(channel: str) -> str:
            return channel + "!"

        rec = a.register_peer(b)
        self.assertEqual(rec["tools"], ["fetch_signal"])
        self.assertIn("manifest_hash", rec)
        self.assertFalse(rec["drift"])
        self.assertEqual(a.find_tool("fetch_signal"), ["machine-b"])
        self.assertEqual(
            a.route_call("fetch_signal", {"channel": "x"})["result"], "x!")
        self.assertEqual(a.metrics()["routed_calls"], 1)

    def test_transitive_relay_and_gossip(self):
        a, b, c = make("machine-a"), make("machine-b"), make("machine-c")

        @c.register_tool
        def search_web(q: str) -> str:
            return "found " + q

        b.register_peer(c)
        a.register_peer(b)  # learns search_web reachable via b
        # v0.7: transitive peer records name the owner too;
        # routing forwards via machine-b.
        self.assertEqual(a.find_tool("search_web"),
                         ["machine-b", "machine-c"])
        reply = a.route_call("search_web", {"q": "hum"})
        self.assertEqual(reply["result"], "found hum")
        adopted = a.gossip_definitions()
        self.assertTrue(any("search_web" in x for x in adopted))
        self.assertIn("search_web", a.known_definitions)
        # definitions are data, never local callables
        self.assertNotIn("search_web", a.hum.tools)

    def test_drift_detection_and_refresh(self):
        a, b = make("machine-a"), make("machine-b")

        @b.register_tool
        def fetch_signal(channel: str) -> str:
            return channel

        a.register_peer(b)
        self.assertFalse(a.refresh_peer("machine-b")["drift"])

        @b.register_tool
        def search_web(q: str) -> str:
            return q

        rec = a.refresh_peer("machine-b")
        self.assertTrue(rec["drift"])
        self.assertEqual(a.find_tool("search_web"), ["machine-b"])

    def test_manifest_hash_mismatch_rejected(self):
        a, b = make("machine-a"), make("machine-b")
        record = b.handshake_manifest()
        record["manifest_hash"] = "0" * 64
        with self.assertRaises(ValidationError):
            a.register_peer(record)

    def test_hop_limit_and_loop_prevention(self):
        a, b, c = make("machine-a"), make("machine-b"), make("machine-c")

        @c.register_tool
        def search_web(q: str) -> str:
            return q

        b.register_peer(c)
        a.register_peer(b)
        reply = a.route_call("search_web", {"q": "x"}, max_hops=0)
        self.assertEqual(reply["code"], "hop_limit")
        with self.assertRaises(EnvelopeError):
            validate_envelope({"hum": "0.2", "from": "m", "tool": "t",
                               "path": ["m", "n", "m"]})
        with self.assertRaises(EnvelopeError):
            a.envelope("search_web", {"q": "x"}, hops=3, max_hops=2)

    def test_route_write_respects_approval_and_signing(self):
        secret = "shared-secret"
        a = make("machine-a", secret=secret)
        b = make("machine-b", secret=secret)  # no approver: fail closed

        @b.register_tool
        def save_note(text: str) -> str:
            return text

        a.register_peer(b)
        reply = a.route_call("save_note", {"text": "hi"})
        self.assertEqual(reply["code"], "approval_required")
        b2 = make("machine-b", approver=lambda t, args: True,
                  secret=secret)

        @b2.register_tool
        def save_note(text: str) -> str:  # noqa: F811
            return "saved " + text

        a.register_peer(b2)
        self.assertEqual(
            a.route_call("save_note", {"text": "hi"})["result"],
            "saved hi")

    def test_route_unknown_tool(self):
        a = make("machine-a")
        reply = a.route_call("nope_tool", {})
        self.assertEqual(reply["code"], "unknown_tool")

    def test_http_peer_registration_and_route(self):
        b = make("machine-b")

        @b.register_tool
        def fetch_signal(channel: str) -> str:
            return channel + "?"

        server, port = serve_machine(b)
        try:
            url = f"http://127.0.0.1:{port}"
            hs = remote_handshake(url)
            self.assertIn("manifest", hs)
            a = make("machine-a")
            a.register_peer(url)
            self.assertEqual(a.find_tool("fetch_signal"), ["machine-b"])
            reply = a.route_call("fetch_signal", {"channel": "y"})
            self.assertEqual(reply["result"], "y?")
        finally:
            server.shutdown()


class TestPersistence(unittest.TestCase):
    def test_encyclopedia_survives_restart_and_tamper_detected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "enc.jsonl")
            enc = WhiteEncyclopedia(path=path)
            enc.append("author-a", "fact", "t1", "body one", "2026-01-01")
            enc.append("author-b", "wisdom", "t2", "body two", "2026-01-02")
            again = WhiteEncyclopedia.load(path)
            self.assertEqual(len(again.entries), 2)
            self.assertTrue(again.audit())
            lines = open(path).read().splitlines()
            entry = json.loads(lines[0])
            entry["body"] = "forged"
            lines[0] = json.dumps(entry)
            open(path, "w").write("\n".join(lines) + "\n")
            with self.assertRaises(HumError) as cm:
                WhiteEncyclopedia.load(path)
            self.assertEqual(cm.exception.code, "encyclopedia_tampered")

    def test_ledger_hash_chain_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.jsonl")
            h = Hum(ledger_path=path)

            @h.register
            def fetch_signal(channel: str) -> str:
                return channel

            fetch_signal("x")
            self.assertTrue(Hum.verify_ledger(path))
            entries = Hum.load_ledger(path)
            self.assertTrue(all(e.get("hash") for e in entries))
            # reopening continues the chain
            h2 = Hum(ledger_path=path)
            h2._record("call", "fetch_signal", {"args": {}})
            self.assertTrue(Hum.verify_ledger(path))
            lines = open(path).read().splitlines()
            e = json.loads(lines[0])
            e["name"] = "forged"
            lines[0] = json.dumps(e)
            open(path, "w").write("\n".join(lines) + "\n")
            self.assertFalse(Hum.verify_ledger(path))
            with self.assertRaises(HumError):
                Hum(ledger_path=path)

    def test_machine_state_save_load(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "state")
            a = Machine("machine-a", state_dir=state)
            b = make("machine-b")

            @a.register_tool
            def fetch_signal(channel: str) -> str:
                return channel

            a.register_peer(b)
            a.encyclopedia.append("author-a", "fact", "t", "body",
                                  "2026-01-01")
            a.save_state()
            loaded = Machine.load_state(state)
            self.assertEqual(loaded.name, "machine-a")
            self.assertEqual(loaded.identity._held, a.identity._held)
            self.assertIn("fetch_signal", loaded.known_definitions)
            self.assertNotIn("fetch_signal", loaded.hum.tools)
            self.assertEqual([p["machine"] for p in loaded.directory()],
                             ["machine-b"])
            self.assertEqual(len(loaded.encyclopedia.entries), 1)
            self.assertTrue(os.path.exists(
                os.path.join(state, "manifest.hum")))


class TestObservability(unittest.TestCase):
    def test_metrics_and_json_log(self):
        seen = []
        h = Hum(json_log=seen.append, cache_ttl=60)

        @h.register
        def fetch_signal(channel: str) -> str:
            return channel

        @h.register
        def save_note(text: str) -> str:
            return text

        fetch_signal("x")
        fetch_signal("x")  # cache hit
        with self.assertRaises(ApprovalRequired):
            save_note("y")
        m = h.metrics()
        self.assertEqual(m["calls"], 1)
        self.assertEqual(m["cache"]["hits"], 1)
        self.assertEqual(m["approval_denied"], 1)
        self.assertEqual(m["errors_by_code"]["approval_required"], 1)
        self.assertEqual(sum(m["latency_buckets"].values()), 1)
        self.assertTrue(seen and all("kind" in e for e in seen))
        json.dumps(m)  # serializable

    def test_doctor_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = main(["doctor", "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(out.getvalue())
        self.assertTrue(report["ok"])
        names = {c["check"] for c in report["checks"]}
        self.assertEqual(names,
                         {"version", "manifest", "grammar", "handshake"})

    def test_doctor_with_server(self):
        b = make("machine-b")
        server, port = serve_machine(b)
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(["doctor", "--url", f"http://127.0.0.1:{port}"])
            self.assertEqual(rc, 0)
            self.assertIn("machine-b", out.getvalue())
        finally:
            server.shutdown()


class TestFuzzProperty(unittest.TestCase):
    def test_parse_manifest_fuzz_never_non_hum_error(self):
        rng = random.Random(20261214)
        seeds = [".kun fetch_signal(channel: string) -> array { fetch }",
                 ".san save_note(text: string) -> boolean { save }",
                 ".chan stream_items(limit: integer) { stream }",
                 "# comment\n.hum compose(a, b: object) -> hum { x }"]
        alphabet = string.printable
        for _ in range(600):
            text = list(rng.choice(seeds))
            for _ in range(rng.randint(1, 6)):
                op = rng.random()
                if not text:
                    break
                i = rng.randrange(len(text))
                if op < 0.4:
                    text[i] = rng.choice(alphabet)
                elif op < 0.7:
                    text.insert(i, rng.choice(alphabet))
                else:
                    del text[i]
            try:
                tools = parse_manifest("".join(text))
                render_manifest(tools)  # must also be safe
            except HumError:
                pass
        for bad in (None, 42, b".kun x()", ["x"], {"x": 1}):
            with self.assertRaises(HumError):
                parse_manifest(bad)

    def test_validate_envelope_fuzz(self):
        rng = random.Random(7)
        base = {"hum": "0.2", "from": "machine-a", "tool": "fetch_signal",
                "args": {"channel": "x"}, "register": ".kun", "base": 9,
                "cell": 3, "identity": 5, "ts": 1.5, "nonce": "n",
                "hops": 1, "max_hops": 8, "path": ["machine-a"]}
        junk = [None, True, 0, -1, 1e308, float("nan"), float("inf"),
                "", "x", [], {}, [1], {"a": 1}, b"bytes"]
        for _ in range(600):
            env = dict(base)
            for _ in range(rng.randint(1, 3)):
                k = rng.choice(list(env) + ["extra", "sig"])
                if rng.random() < 0.2:
                    env.pop(k, None)
                else:
                    env[k] = rng.choice(junk)
            try:
                validate_envelope(env)
            except HumError:
                pass
        for bad in (None, 42, "env", [], b"{}"):
            with self.assertRaises(HumError):
                validate_envelope(bad)

    def test_sign_verify_tamper_fuzz(self):
        rng = random.Random(11)
        env = {"hum": "0.2", "from": "machine-a", "tool": "fetch_signal",
               "args": {"channel": "x"}, "hops": 0, "path": ["machine-a"]}
        signed = sign_envelope(env, "secret")
        self.assertTrue(verify_envelope(signed, "secret"))
        for _ in range(200):
            mutated = json.loads(json.dumps(signed))
            k = rng.choice([x for x in mutated if x != "sig"])
            mutated[k] = rng.choice([None, 0, "tampered", [], {}])
            if mutated[k] == signed[k]:
                continue
            self.assertFalse(verify_envelope(mutated, "secret"))
        for bad_secret in (None, "", 42, []):
            with self.assertRaises(HumError):
                sign_envelope(env, bad_secret)
            self.assertFalse(verify_envelope(signed, bad_secret))

    def test_gbnf_validator_fuzz(self):
        rng = random.Random(13)
        good = generate_gbnf(parse_manifest(
            ".kun fetch_signal(channel: string) -> array { fetch }"))
        self.assertEqual(validate_gbnf(good), [])
        for _ in range(300):
            text = list(good)
            for _ in range(rng.randint(1, 8)):
                if not text:
                    break
                i = rng.randrange(len(text))
                if rng.random() < 0.5:
                    text[i] = rng.choice(string.printable)
                else:
                    del text[i]
            errors = validate_gbnf("".join(text))
            self.assertIsInstance(errors, list)
        for bad in (None, 42, b"root ::= x", ["root"]):
            self.assertIsInstance(validate_gbnf(bad), list)

    def test_manifest_round_trip_property(self):
        rng = random.Random(17)
        verbs = ["fetch", "search", "read", "save", "stream", "compose"]
        types = ["string", "integer", "number", "boolean", "array",
                 "object", "any"]
        for trial in range(100):
            lines = []
            for i in range(rng.randint(1, 8)):
                reg = rng.choice([".san", ".kun", ".chan", ".hum"])
                params = ", ".join(
                    f"p{j}: {rng.choice(types)}"
                    for j in range(rng.randint(0, 3)))
                lines.append(
                    f"{reg} {rng.choice(verbs)}_tool_{trial}_{i}"
                    f"({params}) -> {rng.choice(types)} "
                    f"{{ doc {i} }}")
            tools = parse_manifest("\n".join(lines))
            again = parse_manifest(render_manifest(tools))
            self.assertEqual(
                [(t.name, t.register, t.returns,
                  [(p.name, p.type) for p in t.params]) for t in tools],
                [(t.name, t.register, t.returns,
                  [(p.name, p.type) for p in t.params]) for t in again])
            self.assertEqual(manifest_hash(tools), manifest_hash(again))


if __name__ == "__main__":
    unittest.main()


class TestFuzzRegressions(unittest.TestCase):
    def test_manifest_whitespace_dos(self):
        # Possessive whitespace (lookahead-capture idiom, since atomic
        # groups need 3.11+ and .hum supports 3.9+): every placement
        # of a long whitespace run before junk must fail fast, not
        # backtrack across the optional params/returns/body groups.
        import time
        evil = [
            ".kun f()" + " " * 3000 + "!",
            ".kun f" + " " * 3000 + "!",
            ".kun f() -> y" + " " * 3000 + "!",
            ".kun" + " " * 3000 + "!",
            ".kun f() {" + " " * 3000 + "!",
            ".kun f() ->" + " " * 3000 + "!",
        ]
        for line in evil:
            start = time.time()
            with self.assertRaises(HumError):
                parse_manifest(line)
            self.assertLess(time.time() - start, 1.0, line[:20])

    def test_manifest_whitespace_forms_still_parse(self):
        # The possessive-whitespace pattern must keep accepting the
        # same spaced forms (and only those) as before.
        tools = parse_manifest(
            ".kun  build(ante)  ->  evolve  { recursive }\n"
            ".chan nurture(seed)->grow\n"
            ".san relay(signal) { hold }\n"
            ".hum emerge(field)")
        self.assertEqual([t.name for t in tools],
                         ["build", "nurture", "relay", "emerge"])
        self.assertEqual(tools[0].returns, "evolve")
        self.assertEqual(tools[1].returns, "grow")

    def test_grammar_name_injection_rejected(self):
        from hum import ToolDef
        with self.assertRaises(ValueError):
            generate_gbnf([ToolDef(
                name='x\ninjected ::= "pwned" #', language="hum")])

    def test_doc_brace_round_trip(self):
        with self.assertRaises(HumError):
            parse_manifest(".kun f() { a { b }")
