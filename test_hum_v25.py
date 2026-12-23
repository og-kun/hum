"""v2.5 tests: OTLP/JSON observability exporter (checklist
section 12 residual) + transcript-bound session keys (session-v2,
section 4 residual).

Exporter: deterministic mapping goldens, bounded queue with drop
accounting, log-injection negatives, SSRF endpoint negatives, and
exporter failure never breaking tool calls.  Session: negotiated
peers derive transcript-bound keys, a MITM transcript swap/strip
fails establishment, unnegotiated sessions are unchanged and
explicitly labelled.
"""
import json
import os
import socket
import tempfile
import unittest

import hum
import hum_algorithms as alg
import hum_observability as obs
import hum_rosetta
from hum_identity import IdentityError, MachineIdentity
from hum_session import (SessionEndpoint, negotiate_session,
                         normalize_negotiation_context,
                         sign_session_handshake)

ROOT = os.path.dirname(os.path.abspath(__file__))
ENTRY = {"t": 1.5, "kind": "call", "name": "fetch_signal",
         "detail": {"args": {"channel": "ante"}}}


def classical_result(a="alice", b="bob"):
    offer = lambda name: alg.make_offer(  # noqa: E731
        name, {"signature": ["ed25519"], "kem": ["x25519"]})
    return alg.negotiate(offer(a), offer(b))


class AuditMappingGoldenTest(unittest.TestCase):
    def test_audit_golden_exact(self):
        payload = obs.audit_to_otlp(ENTRY, service_version="2.6.0")
        self.assertEqual(payload, {"resourceLogs": [{
            "resource": {"attributes": [
                {"key": "service.name",
                 "value": {"stringValue": "hum"}},
                {"key": "service.version",
                 "value": {"stringValue": "2.6.0"}},
                {"key": "telemetry.sdk.language",
                 "value": {"stringValue": "python"}},
                {"key": "telemetry.sdk.name",
                 "value": {"stringValue": "hum"}},
            ]},
            "scopeLogs": [{
                "scope": {"name": "hum",
                          "version": "hum-otlp-exporter/1"},
                "logRecords": [{
                    "timeUnixNano": "1500000000",
                    "observedTimeUnixNano": "1500000000",
                    "severityNumber": 9,
                    "severityText": "INFO",
                    "body": {"stringValue": "call"},
                    "attributes": [
                        {"key": "hum.audit.detail", "value": {
                            "stringValue":
                            '{"args":{"channel":"ante"}}'}},
                        {"key": "hum.audit.kind", "value": {
                            "stringValue": "call"}},
                        {"key": "hum.audit.name", "value": {
                            "stringValue": "fetch_signal"}},
                        {"key": "hum.audit.schema", "value": {
                            "stringValue": "hum-audit/1"}},
                    ],
                }],
            }],
        }]})

    def test_mapping_deterministic_and_severity(self):
        first = json.dumps(obs.audit_to_otlp(ENTRY), sort_keys=True)
        second = json.dumps(obs.audit_to_otlp(dict(ENTRY)),
                            sort_keys=True)
        self.assertEqual(first, second)
        for kind, number, text in (
                ("error", 17, "ERROR"),
                ("quarantine", 13, "WARN"),
                ("approval_denied", 13, "WARN"),
                ("register", 9, "INFO")):
            record = obs.audit_to_otlp(
                {"t": 0, "kind": kind, "name": "x", "detail": {}}
            )["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
            self.assertEqual(
                (record["severityNumber"], record["severityText"]),
                (number, text), kind)
        denied = obs.audit_to_otlp(
            {"t": 0, "kind": "capability_decision", "name": "x",
             "detail": {"decision": "deny"}}
        )["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        self.assertEqual(denied["severityText"], "WARN")

    def test_trace_and_chain_fields_carried(self):
        trace = {"trace_id": "a" * 32, "span_id": "b" * 16}
        entry = dict(ENTRY, prev="genesis", hash="c" * 64,
                     trace=trace)
        record = obs.audit_to_otlp(entry)["resourceLogs"][0][
            "scopeLogs"][0]["logRecords"][0]
        self.assertEqual(record["traceId"], "a" * 32)
        self.assertEqual(record["spanId"], "b" * 16)
        attrs = {a["key"]: a["value"]
                 for a in record["attributes"]}
        self.assertEqual(attrs["hum.audit.prev"],
                         {"stringValue": "genesis"})
        self.assertEqual(attrs["hum.audit.hash"],
                         {"stringValue": "c" * 64})

    def test_detail_truncation_is_recorded_not_silent(self):
        entry = {"t": 0, "kind": "call", "name": "x",
                 "detail": {"blob": "y" * 40000}}
        record = obs.audit_to_otlp(entry)["resourceLogs"][0][
            "scopeLogs"][0]["logRecords"][0]
        attrs = {a["key"]: a["value"]
                 for a in record["attributes"]}
        self.assertEqual(attrs["hum.audit.detail_truncated"],
                         {"boolValue": True})
        self.assertGreater(
            int(attrs["hum.audit.detail_chars"]["intValue"]), 40000)
        self.assertEqual(
            len(attrs["hum.audit.detail"]["stringValue"]), 16384)

    def test_bad_entry_refused(self):
        for bad in (None, {}, {"t": -1, "kind": "call",
                               "name": "x", "detail": {}},
                    {"t": 0, "kind": "call", "name": "x"}):
            with self.assertRaises(obs.ObservabilityError):
                obs.audit_to_otlp(bad)


class MetricsSpanMappingTest(unittest.TestCase):
    def test_metrics_golden_shape(self):
        payload = obs.metrics_to_otlp(
            {"calls": 3, "errors": 1, "tools": 2, "peers": 1,
             "errors_by_code": {"bad": 1, "aaa": 2},
             "latency_buckets": {"<=0.001s": 2, ">5s": 1},
             "unrelated": "ignored"}, t=2.0)
        metrics = payload["resourceMetrics"][0][
            "scopeMetrics"][0]["metrics"]
        by_name = {m["name"]: m for m in metrics}
        self.assertEqual(
            by_name["hum.calls"]["sum"]["dataPoints"][0]["asInt"],
            "3")
        self.assertTrue(by_name["hum.calls"]["sum"]["isMonotonic"])
        self.assertEqual(
            by_name["hum.tools"]["gauge"]["dataPoints"][0]["asInt"],
            "2")
        points = by_name["hum.errors_by_code"]["sum"]["dataPoints"]
        self.assertEqual(
            [p["attributes"][0]["value"]["stringValue"]
             for p in points], ["aaa", "bad"])  # sorted
        hist = by_name["hum.call_latency"]["histogram"][
            "dataPoints"][0]
        self.assertEqual(hist["count"], "3")
        self.assertEqual(hist["bucketCounts"],
                         ["2", "0", "0", "0", "0", "0", "0", "0",
                          "1"])
        self.assertEqual(hist["explicitBounds"],
                         [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0,
                          5.0])
        self.assertNotIn("hum.unrelated", by_name)

    def test_metrics_invalid_refused(self):
        for bad in (None, {"calls": -1}, {"calls": True},
                    {"errors_by_code": {"x": "1"}},
                    {"latency_buckets": {"<=0.001s": -1}}):
            with self.assertRaises(obs.ObservabilityError):
                obs.metrics_to_otlp(bad, t=0)

    def test_span_golden_and_negatives(self):
        trace = {"trace_id": "a" * 32, "span_id": "b" * 16,
                 "parent_span_id": "c" * 16}
        payload = obs.span_to_otlp(
            trace, "tool.call", start_t=1.0, end_t=1.5,
            attributes={"hum.tool": "fetch"}, status="ok")
        span = payload["resourceSpans"][0]["scopeSpans"][0][
            "spans"][0]
        self.assertEqual(span["traceId"], "a" * 32)
        self.assertEqual(span["parentSpanId"], "c" * 16)
        self.assertEqual(span["startTimeUnixNano"], "1000000000")
        self.assertEqual(span["endTimeUnixNano"], "1500000000")
        self.assertEqual(span["status"], {"code": 1})
        for kwargs in ({"start_t": 2.0, "end_t": 1.0},
                       {"start_t": 0, "status": "bogus"},
                       {"start_t": 0,
                        "attributes": {"bad key!": 1}}):
            with self.assertRaises(obs.ObservabilityError):
                obs.span_to_otlp(trace, "x", **kwargs)


class FileExporterTest(unittest.TestCase):
    def test_queue_bounds_and_drop_accounting(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "otlp.jsonl")
            exporter = obs.OtlpFileExporter(path, max_queue=2)
            self.assertTrue(exporter.offer_audit(ENTRY))
            self.assertTrue(exporter.offer_metrics(
                {"calls": 1}, t=1.0))
            self.assertFalse(exporter.offer_audit(ENTRY))
            self.assertFalse(exporter.offer_span(
                obs.new_trace(), "x", start_t=0))
            health = exporter.health()
            self.assertEqual(health["status"], "degraded")
            self.assertEqual(health["offered"], 4)
            self.assertEqual(health["dropped"], 2)
            self.assertEqual(health["dropped_by_signal"],
                             {"logs": 1, "metrics": 0,
                              "traces": 1})
            self.assertEqual(exporter.flush(), 2)
            self.assertEqual(exporter.health()["exported"], 2)
            self.assertEqual(exporter.health()["queued"], 0)
            with open(path, "rb") as f:
                lines = f.read().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("resourceLogs", json.loads(lines[0]))
            self.assertIn("resourceMetrics", json.loads(lines[1]))
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_queue_byte_bound_drops_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            exporter = obs.OtlpFileExporter(
                os.path.join(tmp, "o.jsonl"), max_queue=100,
                max_queue_bytes=1024)
            results = [exporter.offer_audit(ENTRY)
                       for _ in range(5)]
            self.assertIn(False, results)
            health = exporter.health()
            self.assertEqual(
                health["queued"] + health["dropped"], 5)
            self.assertLessEqual(health["queued_bytes"], 1024)

    def test_unmappable_offer_drops_counted_never_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            exporter = obs.OtlpFileExporter(
                os.path.join(tmp, "o.jsonl"))
            self.assertFalse(exporter.offer_audit({"bogus": 1}))
            self.assertFalse(exporter.offer_metrics({"calls": -1}))
            self.assertEqual(exporter.health()["dropped"], 2)

    def test_flush_failure_retains_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Path is a directory: open fails, items retained.
            exporter = obs.OtlpFileExporter(tmp, max_queue=4)
            self.assertTrue(exporter.offer_audit(ENTRY))
            self.assertEqual(exporter.flush(), 0)
            health = exporter.health()
            self.assertEqual(health["queued"], 1)
            self.assertEqual(health["export_errors"], 1)
            self.assertEqual(health["status"], "degraded")
            self.assertIsNotNone(health["last_error"])

    def test_log_injection_cannot_forge_records(self):
        hostile = {"t": 0, "kind": "call",
                   "name": "x\n{\"forged\":true}\r\n\x1b[31mred",
                   "detail": {"note": "a\nb\x1b[2J\x00c"}}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "o.jsonl")
            exporter = obs.OtlpFileExporter(path)
            self.assertTrue(exporter.offer_audit(hostile))
            self.assertTrue(exporter.offer_audit(ENTRY))
            self.assertEqual(exporter.flush(), 2)
            with open(path, "rb") as f:
                raw = f.read()
            lines = raw.split(b"\n")
            self.assertEqual(len(lines), 3)  # 2 records + trailing
            self.assertNotIn(b"\x1b", raw)
            self.assertNotIn(b"\r", raw)
            first = json.loads(lines[0])
            record = first["resourceLogs"][0]["scopeLogs"][0][
                "logRecords"][0]
            attrs = {a["key"]: a["value"]["stringValue"]
                     for a in record["attributes"]
                     if "stringValue" in a["value"]}
            self.assertIn("forged", attrs["hum.audit.name"])


def fake_resolver(address):
    def resolve(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, proto, "",
                 (address, port))]
    return resolve


class EndpointValidationTest(unittest.TestCase):
    def test_public_endpoint_ok_and_normalized(self):
        url = obs.validate_otlp_endpoint(
            "https://collector.example:4318/",
            resolver=fake_resolver("93.184.216.34"))
        self.assertEqual(url, "https://collector.example:4318")

    def test_endpoint_negatives(self):
        public = fake_resolver("93.184.216.34")
        for endpoint, resolver in (
                ("ftp://collector.example", public),
                ("https://user:pass@collector.example", public),
                ("https://collector.example?x=1", public),
                ("https://collector.example#frag", public),
                ("https://", public),
                ("https://collector.example:99999", public),
                ("", public),
                (None, public),
                ("http://127.0.0.1:4318", fake_resolver("127.0.0.1")),
                ("http://10.0.0.5:4318", fake_resolver("10.0.0.5")),
                ("http://[::1]:4318", fake_resolver("::1")),
                ("https://collector.example",
                 fake_resolver("192.168.1.9")),
                ("https://collector.example",
                 fake_resolver("169.254.169.254")),
        ):
            with self.assertRaises(obs.ObservabilityError,
                                   msg=repr(endpoint)):
                obs.validate_otlp_endpoint(endpoint,
                                           resolver=resolver)

    def test_allow_private_is_explicit_owner_choice(self):
        url = obs.validate_otlp_endpoint(
            "http://127.0.0.1:4318", allow_private=True)
        self.assertEqual(url, "http://127.0.0.1:4318")

    def test_dns_failure_refused(self):
        def boom(host, port, proto=0):
            raise OSError("nope")
        with self.assertRaises(obs.ObservabilityError):
            obs.validate_otlp_endpoint(
                "https://collector.example", resolver=boom)


class HttpExporterTest(unittest.TestCase):
    def make(self, opener, **kwargs):
        return obs.OtlpHttpExporter(
            "https://collector.example:4318",
            resolver=fake_resolver("93.184.216.34"),
            opener=opener, **kwargs)

    def test_posts_grouped_by_signal(self):
        calls = []

        def opener(url, body, headers, timeout):
            calls.append((url, json.loads(body), headers))
            return 200

        exporter = self.make(opener)
        exporter.offer_audit(ENTRY)
        exporter.offer_audit(ENTRY)
        exporter.offer_metrics({"calls": 1}, t=1.0)
        self.assertEqual(exporter.flush(), 3)
        self.assertEqual(
            [c[0] for c in calls],
            ["https://collector.example:4318/v1/logs",
             "https://collector.example:4318/v1/metrics"])
        self.assertEqual(
            len(calls[0][1]["resourceLogs"]), 2)
        self.assertEqual(calls[0][2]["Content-Type"],
                         "application/json")

    def test_collector_error_retains_and_counts(self):
        exporter = self.make(lambda *a: 503)
        exporter.offer_audit(ENTRY)
        self.assertEqual(exporter.flush(), 0)
        health = exporter.health()
        self.assertEqual(health["queued"], 1)
        self.assertEqual(health["export_errors"], 1)

    def test_partial_failure_keeps_unexported(self):
        statuses = iter([200, 500])
        exporter = self.make(lambda *a: next(statuses))
        exporter.offer_audit(ENTRY)
        exporter.offer_metrics({"calls": 1}, t=1.0)
        self.assertEqual(exporter.flush(), 1)
        health = exporter.health()
        self.assertEqual(health["exported"], 1)
        self.assertEqual(health["queued"], 1)
        self.assertEqual(health["export_errors"], 1)

    def test_header_injection_refused_and_headers_hidden(self):
        with self.assertRaises(obs.ObservabilityError):
            self.make(lambda *a: 200,
                      headers={"X-Key": "a\r\nInjected: 1"})
        exporter = self.make(lambda *a: 200,
                             headers={"X-Key": "secret-value"})
        self.assertNotIn("secret-value",
                         json.dumps(exporter.health()))

    def test_bad_construction_fails_closed(self):
        with self.assertRaises(obs.ObservabilityError):
            obs.OtlpHttpExporter(
                "http://127.0.0.1:4318",
                resolver=fake_resolver("127.0.0.1"))
        with self.assertRaises(obs.ObservabilityError):
            self.make(lambda *a: 200, timeout=0)
        with self.assertRaises(obs.ObservabilityError):
            obs.OtlpFileExporter("/tmp/x", max_queue=0)


class ExporterIntegrationTest(unittest.TestCase):
    def test_tool_calls_survive_exporter_failure(self):
        class Boom:
            def offer_audit(self, entry):
                raise RuntimeError("boom")

            def health(self):
                raise RuntimeError("boom")

        harness = hum.Hum(observability_exporter=Boom())
        wrapped = harness.register(lambda a: a + 1)
        self.assertEqual(wrapped(a=41), 42)
        self.assertEqual(harness.metrics()["exporter"]["status"],
                         "degraded")

    def test_tool_calls_survive_full_queue_and_bad_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            exporter = obs.OtlpFileExporter(tmp, max_queue=1)
            harness = hum.Hum(observability_exporter=exporter)
            wrapped = harness.register(lambda a: a + 1)
            self.assertEqual([wrapped(a=i) for i in range(5)],
                             [1, 2, 3, 4, 5])
            self.assertGreater(exporter.health()["dropped"], 0)
            self.assertEqual(exporter.flush(), 0)  # path is a dir
            self.assertEqual(wrapped(a=9), 10)

    def test_health_probe_surfaces_drops(self):
        with tempfile.TemporaryDirectory() as tmp:
            exporter = obs.OtlpFileExporter(
                os.path.join(tmp, "o.jsonl"), max_queue=1)
            exporter.offer_audit(ENTRY)
            exporter.offer_audit(ENTRY)
            probe = obs.health_probe({"calls": 2},
                                     exporter=exporter)
            self.assertEqual(probe["status"], "degraded")
            self.assertFalse(probe["checks"]["exporter_ok"])
            self.assertEqual(probe["metrics"]["exporter_dropped"],
                             1)
            ready = obs.health_probe({"calls": 2})
            self.assertEqual(ready["status"], "ready")
            self.assertTrue(ready["checks"]["exporter_ok"])

    def test_machine_exporter_wiring(self):
        with tempfile.TemporaryDirectory() as tmp:
            exporter = obs.OtlpFileExporter(
                os.path.join(tmp, "o.jsonl"))
            machine = hum.Machine(
                "v25-machine", observability_exporter=exporter)
            machine.register_tool(lambda a: a + 1)
            self.assertGreater(exporter.health()["queued"], 0)
            self.assertIn("exporter", machine.metrics())


class TranscriptBoundSessionTest(unittest.TestCase):
    def test_negotiate_session_v2(self):
        self.assertEqual(
            negotiate_session(["session-v1", "session-v2"],
                              ["session-v2", "session-v1"]),
            "session-v2")
        self.assertEqual(
            negotiate_session(["session-v1"],
                              ["session-v1", "session-v2"]),
            "session-v1")
        self.assertEqual(negotiate_session(["session-v2"],
                                           ["session-v1"]),
                         "sealed-v1")

    def test_bound_establishment_and_rekey(self):
        result = classical_result()
        alice = SessionEndpoint("alice", "bob", negotiation=result)
        bob = SessionEndpoint(
            "bob", "alice",
            negotiation=alg.negotiation_context(result))
        self.assertTrue(alice.transcript_bound)
        self.assertEqual(alice.key_derivation,
                         "session-v2-transcript-bound")
        self.assertEqual(alice.transcript_hash,
                         result.transcript_hash)
        hello = alice.start()
        self.assertIn("session-v2", hello["capabilities"])
        self.assertEqual(hello["transcript_hash"],
                         result.transcript_hash)
        reply = bob.accept(hello)
        self.assertEqual(reply["transcript_hash"],
                         result.transcript_hash)
        alice.complete(reply)
        self.assertEqual(bob.open(alice.seal(b"bound")), b"bound")
        self.assertEqual(alice.open(bob.seal(b"back")), b"back")
        reply = bob.accept_rekey(alice.rekey())
        alice.complete_rekey(reply)
        self.assertEqual(bob.open(alice.seal(b"epoch2")), b"epoch2")

    def test_unnegotiated_unchanged_and_labelled(self):
        alice = SessionEndpoint("alice", "bob")
        bob = SessionEndpoint("bob", "alice")
        self.assertFalse(alice.transcript_bound)
        self.assertEqual(alice.key_derivation,
                         "session-v1-unnegotiated")
        self.assertIsNone(alice.transcript_hash)
        hello = alice.start()
        self.assertNotIn("session-v2", hello["capabilities"])
        self.assertNotIn("transcript_hash", hello)
        alice.complete(bob.accept(hello))
        self.assertEqual(bob.open(alice.seal(b"plain")), b"plain")

    def test_mitm_transcript_swap_fails_establishment(self):
        result = classical_result()
        evil = classical_result("alice", "mallory")
        self.assertNotEqual(result.transcript_hash,
                            evil.transcript_hash)
        alice = SessionEndpoint("alice", "bob", negotiation=result)
        bob = SessionEndpoint("bob", "alice", negotiation=result)
        hello = dict(alice.start(),
                     transcript_hash=evil.transcript_hash)
        with self.assertRaises(IdentityError) as ctx:
            bob.accept(hello)
        self.assertEqual(ctx.exception.code, "transcript_mismatch")
        self.assertFalse(bob.established)

    def test_mitm_strip_is_downgrade_refusal(self):
        result = classical_result()
        alice = SessionEndpoint("alice", "bob", negotiation=result)
        bob = SessionEndpoint("bob", "alice", negotiation=result)
        hello = dict(alice.start())
        del hello["transcript_hash"]
        hello["capabilities"] = ["session-v1", "padding"]
        with self.assertRaises(IdentityError) as ctx:
            bob.accept(hello)
        self.assertEqual(ctx.exception.code, "downgrade_stripped")

    def test_tampered_reply_transcript_refused(self):
        result = classical_result()
        evil = classical_result("alice", "mallory")
        alice = SessionEndpoint("alice", "bob", negotiation=result)
        bob = SessionEndpoint("bob", "alice", negotiation=result)
        reply = dict(bob.accept(alice.start()),
                     transcript_hash=evil.transcript_hash)
        with self.assertRaises(IdentityError) as ctx:
            alice.complete(reply)
        self.assertEqual(ctx.exception.code, "transcript_mismatch")
        self.assertFalse(alice.established)

    def test_bound_peer_vs_unnegotiated_refused(self):
        result = classical_result()
        alice = SessionEndpoint("alice", "bob", negotiation=result)
        bob = SessionEndpoint("bob", "alice")
        with self.assertRaises(IdentityError) as ctx:
            bob.accept(alice.start())
        self.assertEqual(ctx.exception.code, "transcript_mismatch")

    def test_derivation_actually_binds_transcript(self):
        # White-box: same ephemeral material + session id, three
        # bindings -> bound keys differ from unnegotiated and from
        # a different transcript; same transcript reproduces.
        from hum_crypto import _generate_keypair
        private, public = _generate_keypair()
        _peer_private, peer_public = _generate_keypair()
        result = classical_result()
        evil = classical_result("alice", "mallory")

        def derive(negotiation):
            endpoint = SessionEndpoint("alice", "bob",
                                       negotiation=negotiation)
            endpoint.session_id = "s" * 32
            return endpoint._derive_keys(
                bytearray(private), public, peer_public,
                epoch=1, i_am_initiator=True)

        unbound = derive(None)
        bound = derive(result)
        bound_again = derive(result.transcript_hash)
        evil_bound = derive(evil)
        for index in range(4):
            self.assertNotEqual(bytes(unbound[index]),
                                bytes(bound[index]))
            self.assertEqual(bytes(bound[index]),
                             bytes(bound_again[index]))
            self.assertNotEqual(bytes(bound[index]),
                                bytes(evil_bound[index]))

    def test_bad_negotiation_binding_refused(self):
        for bad in ("xyz", "AB" * 32, b"short", 42, object()):
            with self.assertRaises(IdentityError):
                normalize_negotiation_context(bad)
            with self.assertRaises(IdentityError):
                SessionEndpoint("alice", "bob", negotiation=bad)

    def test_signed_hello_covers_transcript_hash(self):
        result = classical_result()
        alice = SessionEndpoint("alice", "bob", negotiation=result)
        identity = MachineIdentity.from_secret("alice", b"a" * 32)
        signed = sign_session_handshake(alice.start(), identity)
        from hum_session import session_handshake_payload
        self.assertTrue(MachineIdentity.verify(
            signed["identity_record"],
            session_handshake_payload(signed),
            signed["identity_sig"], peer_secret=b"a" * 32))
        tampered = dict(signed, transcript_hash="0" * 64)
        self.assertFalse(MachineIdentity.verify(
            tampered["identity_record"],
            session_handshake_payload(tampered),
            tampered["identity_sig"], peer_secret=b"a" * 32))

    def test_machine_establish_negotiated_and_plain(self):
        alice = hum.Machine("alice")
        bob = hum.Machine("bob")
        self.assertIn("session-v2", alice.capabilities)
        self.assertEqual(alice.establish_session(bob), "session-v1")
        self.assertEqual(
            alice.sessions["bob"].key_derivation,
            "session-v1-unnegotiated")
        self.assertEqual(
            alice.establish_session(bob,
                                    negotiate_algorithms=True),
            "session-v2")
        self.assertEqual(
            alice.sessions["bob"].key_derivation,
            "session-v2-transcript-bound")
        self.assertEqual(alice.sessions["bob"].transcript_hash,
                         bob.sessions["alice"].transcript_hash)

    def test_machine_negotiated_vs_v1_only_peer_refuses(self):
        alice = hum.Machine("alice")
        bob = hum.Machine("bob")
        bob.capabilities = ["sealed-v1", "session-v1", "padding"]
        with self.assertRaises(Exception) as ctx:
            alice.establish_session(bob,
                                    negotiate_algorithms=True)
        self.assertEqual(getattr(ctx.exception, "code", None),
                         "downgrade_stripped")
        # Unnegotiated still works against the v1-only peer.
        self.assertEqual(alice.establish_session(bob), "session-v1")


class TestVersion(unittest.TestCase):
    def test_version_2_5_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hum_rosetta.HUM_VERSION, "3.7.0")
        self.assertEqual(hum.SPEC_VERSION, "3.0")
        with open(os.path.join(ROOT, "CHANGELOG.md"),
                  encoding="utf-8") as f:
            self.assertIn("## [3.2.0]", f.read())
        with open(os.path.join(ROOT, "SPEC-v2.5-observability-"
                               "session.md"), encoding="utf-8") as f:
            spec = f.read()
        self.assertIn("session-v2", spec)
        self.assertIn("OTLP", spec)


if __name__ == "__main__":
    unittest.main()
