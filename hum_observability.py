"""Observability completion for .hum (v2.0, checklist section 12).

Additive adapter layer; **no wire format changes**.  It versions and
documents shapes that already existed implicitly, and defines the
tracing/health shapes the roadmap left open:

- **Audit/event schema ``hum-audit/1``.**  The reference harness
  (``hum.Hum._record``) has always emitted ledger entries
  ``{"t", "kind", "name", "detail"}`` (plus ``prev``/``hash`` on the
  persisted hash-chained JSONL ledger).  Those entries carry no
  version field, so they are the implicit v0 form.
  :func:`export_audit_entry` wraps any such entry into the explicit,
  versioned v1 export shape without mutating the stored entry (the
  ledger hash chain therefore does not change), and
  :func:`validate_audit_entry` checks either form fail-closed.
  New producers SHOULD emit v1 directly via :func:`audit_entry`.
- **Tracing context propagation (adapter, not wire change).**
  Envelopes are must-ignore for unknown fields (SPEC-v1.8 section
  13) and signatures/AAD cover the whole object, so a ``trace``
  field attached *before* signing is authenticated and ignored by
  peers that do not understand it.  Bundles are must-reject for
  unknown fields, so trace context for a bundle travels either
  inside the wrapped envelope (preferred: it is the payload) or in
  a sidecar record keyed by ``bundle_id`` -- never as an extra
  bundle field.  Trace ids are correlation only: they grant no
  authority, are never consulted by any gate, and a peer MUST NOT
  trust a trace id it did not mint for anything but joining logs.
- **Health/readiness probe shape ``hum-health/1``.**
  :func:`health_probe` derives a probe answer from a metrics dict
  (``Hum.metrics()`` / ``Machine.metrics()``) plus the kill-switch
  and audit-failure state.  It is a shape, not a new endpoint: an
  operator may serve it from any transport; the reference HTTP
  transport deliberately does not grow an unauthenticated route.
- **Log-injection-safe encoding.**  :func:`encode_log_line` renders
  an entry as exactly one physical line: JSON with ASCII escaping,
  so embedded newlines, carriage returns, ANSI escapes, and other
  control characters in hostile names/details can never forge a
  second log record.  Decoding the line reproduces the entry.

Everything here is standard-library only, bounded, and fail-closed:
malformed input raises :class:`ObservabilityError` with a stable
``code`` instead of being repaired or guessed.
"""
from __future__ import annotations

import json
import math
import os
import re
import secrets
import time

AUDIT_SCHEMA = "hum-audit/1"
HEALTH_SCHEMA = "hum-health/1"
TRACE_FIELD = "trace"

# Event kinds the reference harness records (hum.Hum._record call
# sites).  The vocabulary is open for export (unknown kinds validate
# as long as they are bounded strings -- a future harness may record
# more), but these are the kinds a 2.0 consumer will actually see.
KNOWN_EVENT_KINDS = frozenset({
    "register", "emerge", "call", "stream", "error", "quarantine",
    "approval_denied", "capability_decision", "cache_hit",
})

_MAX_NAME_CHARS = 256
_MAX_KIND_CHARS = 64
_MAX_DETAIL_CHARS = 1_000_000
_TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class ObservabilityError(ValueError):
    """Structured refusal; branch on ``code``, never on prose."""

    def __init__(self, message, code="bad_observability"):
        super().__init__(message)
        self.code = code


def _bad(message, code="bad_observability"):
    raise ObservabilityError(message, code=code)


# ----------------------------------------------------------------------
# Audit / event schema (hum-audit/1)
# ----------------------------------------------------------------------

def audit_entry(kind, name, detail=None, *, trace=None, t=None):
    """Build a versioned ``hum-audit/1`` entry (producer side)."""
    entry = {"hum_audit": AUDIT_SCHEMA,
             "t": time.time() if t is None else t,
             "kind": kind, "name": name,
             "detail": {} if detail is None else detail}
    if trace is not None:
        entry[TRACE_FIELD] = validate_trace(trace)
    validate_audit_entry(entry)
    return entry


def export_audit_entry(entry):
    """Wrap a stored ledger entry (implicit v0 or v1) in the
    versioned export shape.  The input is not mutated; ``prev`` /
    ``hash`` chain fields are carried through when present so an
    exported stream stays verifiable against the ledger."""
    if not isinstance(entry, dict):
        _bad("audit entry must be an object", "bad_audit_entry")
    out = {"hum_audit": AUDIT_SCHEMA}
    for key in ("t", "kind", "name", "detail", "prev", "hash",
                "ledger_failed", TRACE_FIELD):
        if key in entry:
            out[key] = entry[key]
    validate_audit_entry(out)
    return out


def validate_audit_entry(entry):
    """Validate an audit entry (v1 export shape, or implicit v0
    stored shape when ``hum_audit`` is absent).  Returns the entry;
    raises :class:`ObservabilityError` fail-closed otherwise."""
    if not isinstance(entry, dict):
        _bad("audit entry must be an object", "bad_audit_entry")
    schema = entry.get("hum_audit")
    if schema is not None and schema != AUDIT_SCHEMA:
        _bad(f"unknown audit schema {schema!r}", "bad_audit_entry")
    t = entry.get("t")
    if not isinstance(t, (int, float)) or isinstance(t, bool) \
            or not math.isfinite(t) or t < 0:
        _bad("audit entry t must be a finite non-negative number",
             "bad_audit_entry")
    kind = entry.get("kind")
    if not isinstance(kind, str) or not 0 < len(kind) <= _MAX_KIND_CHARS:
        _bad("audit entry kind must be a bounded non-empty string",
             "bad_audit_entry")
    name = entry.get("name")
    if not isinstance(name, str) or len(name) > _MAX_NAME_CHARS:
        _bad("audit entry name must be a bounded string",
             "bad_audit_entry")
    if "detail" not in entry:
        _bad("audit entry detail is required", "bad_audit_entry")
    try:
        encoded = json.dumps(entry["detail"], ensure_ascii=False,
                             allow_nan=False)
    except (TypeError, ValueError) as exc:
        _bad(f"audit entry detail is not JSON data: {exc}",
             "bad_audit_entry")
    if len(encoded) > _MAX_DETAIL_CHARS:
        _bad("audit entry detail exceeds size bound",
             "bad_audit_entry")
    for key in ("prev", "hash"):
        value = entry.get(key)
        if value is not None and value != "genesis" and not (
                isinstance(value, str) and _HASH_RE.match(value)):
            _bad(f"audit entry {key} must be a sha256 hex digest",
                 "bad_audit_entry")
    if TRACE_FIELD in entry:
        validate_trace(entry[TRACE_FIELD])
    return entry


# ----------------------------------------------------------------------
# Tracing context propagation (adapter)
# ----------------------------------------------------------------------

def new_trace():
    """Mint a fresh trace context: 128-bit trace id, 64-bit span id,
    both lowercase hex (the W3C trace-context widths, so an adapter
    to that ecosystem is a formatting change, not a re-keying)."""
    return {"trace_id": secrets.token_hex(16),
            "span_id": secrets.token_hex(8)}


def validate_trace(trace):
    """Validate a trace context object; returns a clean copy with
    exactly the known fields.  Unknown fields are refused here (the
    adapter is strict even though envelopes ignore unknown fields),
    so nothing unaudited rides along inside the context."""
    if not isinstance(trace, dict):
        _bad("trace context must be an object", "bad_trace")
    if set(trace) - {"trace_id", "span_id", "parent_span_id"}:
        _bad("trace context carries unknown fields", "bad_trace")
    trace_id = trace.get("trace_id")
    span_id = trace.get("span_id")
    if not isinstance(trace_id, str) or not _TRACE_ID_RE.match(trace_id):
        _bad("trace_id must be 32 lowercase hex chars", "bad_trace")
    if not isinstance(span_id, str) or not _SPAN_ID_RE.match(span_id):
        _bad("span_id must be 16 lowercase hex chars", "bad_trace")
    out = {"trace_id": trace_id, "span_id": span_id}
    parent = trace.get("parent_span_id")
    if parent is not None:
        if not isinstance(parent, str) or not _SPAN_ID_RE.match(parent):
            _bad("parent_span_id must be 16 lowercase hex chars",
                 "bad_trace")
        out["parent_span_id"] = parent
    return out


def child_trace(trace):
    """Derive the child span a receiver records for the same trace."""
    parent = validate_trace(trace)
    return {"trace_id": parent["trace_id"],
            "span_id": secrets.token_hex(8),
            "parent_span_id": parent["span_id"]}


def attach_trace(envelope, trace):
    """Return a copy of ``envelope`` carrying ``trace`` context.

    Attach **before** signing/sealing: the envelope signature and
    sealed AAD cover the whole object, so the context is then
    authenticated; attaching after signing invalidates the signature
    (fail-closed, by design).  Peers that do not implement tracing
    ignore the field (SPEC-v1.8 section 13, must-ignore)."""
    if not isinstance(envelope, dict):
        _bad("envelope must be an object", "bad_trace")
    out = dict(envelope)
    out[TRACE_FIELD] = validate_trace(trace)
    return out


def extract_trace(envelope):
    """Return the validated trace context from an envelope, or
    ``None`` when absent.  A malformed context is refused, never
    silently dropped into logs."""
    if not isinstance(envelope, dict):
        _bad("envelope must be an object", "bad_trace")
    if TRACE_FIELD not in envelope:
        return None
    return validate_trace(envelope[TRACE_FIELD])


def bundle_trace_sidecar(bundle, trace):
    """Trace context for a bundle, as a sidecar record.

    Bundles reject unknown fields (SPEC-v1.8 section 13), so the
    context must not be added to the bundle itself.  Preferred
    carriage is inside the wrapped envelope; when the payload is
    opaque to the relay, carry this sidecar alongside the bundle,
    keyed by its content address.  A sidecar is advisory log
    correlation only -- it is unsigned relay data and grants
    nothing."""
    if not isinstance(bundle, dict):
        _bad("bundle must be an object", "bad_trace")
    bundle_id = bundle.get("bundle_id")
    if not isinstance(bundle_id, str) or not _HASH_RE.match(bundle_id):
        _bad("bundle sidecar needs the bundle_id content address",
             "bad_trace")
    return {"hum_trace_sidecar": "1", "bundle_id": bundle_id,
            TRACE_FIELD: validate_trace(trace)}


# ----------------------------------------------------------------------
# Health / readiness probe shape (hum-health/1)
# ----------------------------------------------------------------------

def health_probe(metrics=None, *, version=None, audit_failed=False,
                 kill_switch=None, exporter=None):
    """Build a ``hum-health/1`` probe answer.

    ``status`` is ``ready`` only when the kill switch is off and the
    audit path has not failed; ``degraded`` when the machine runs
    but audit writes have failed (writes will refuse); ``not_ready``
    when the kill switch is engaged.  ``kill_switch`` defaults to
    reading ``HUM_KILL_SWITCH`` exactly as the harness does.
    Metrics are summarized, never echoed wholesale, so a probe
    answer cannot leak argument data.  ``exporter`` (an exporter
    object or its health dict) surfaces queue/drop/error counts:
    any drop or export error makes the probe ``degraded`` -- loss
    is never silent.  Authenticated-by-design: this is a shape to
    serve behind the operator's own auth, not an endpoint."""
    if kill_switch is None:
        kill_switch = os.environ.get("HUM_KILL_SWITCH") == "1"
    metrics = metrics if isinstance(metrics, dict) else {}
    exporter_health = None
    if exporter is not None:
        exporter_health = exporter.health() \
            if hasattr(exporter, "health") else exporter
        if not isinstance(exporter_health, dict):
            _bad("exporter health must be an object", "bad_health")
    exporter_ok = exporter_health is None or (
        not exporter_health.get("dropped")
        and not exporter_health.get("export_errors"))
    if kill_switch:
        status = "not_ready"
    elif audit_failed or not exporter_ok:
        status = "degraded"
    else:
        status = "ready"
    checks = {
        "kill_switch_off": not kill_switch,
        "audit_ok": not audit_failed,
        "exporter_ok": exporter_ok,
    }
    summary = {}
    for key in ("calls", "errors", "quarantines", "approval_denied",
                "capability_denied", "tools", "peers"):
        value = metrics.get(key)
        if isinstance(value, int) and not isinstance(value, bool) \
                and value >= 0:
            summary[key] = value
    if exporter_health is not None:
        for key, summary_key in (
                ("dropped", "exporter_dropped"),
                ("export_errors", "exporter_export_errors"),
                ("queued", "exporter_queued")):
            value = exporter_health.get(key)
            if isinstance(value, int) \
                    and not isinstance(value, bool) and value >= 0:
                summary[summary_key] = value
    out = {"hum_health": HEALTH_SCHEMA, "status": status,
           "checks": checks, "metrics": summary}
    if version is not None:
        if not isinstance(version, str) or len(version) > 64:
            _bad("health version must be a bounded string",
                 "bad_health")
        out["version"] = version
    return out


# ----------------------------------------------------------------------
# Log-injection-safe encoding
# ----------------------------------------------------------------------

def encode_log_line(entry):
    """Render an entry as exactly one physical log line (no trailing
    newline).  ASCII-escaped JSON: newlines, carriage returns, ANSI
    escapes, and other control characters inside hostile strings are
    escaped, so one entry can never forge a second log record or
    drive a terminal.  ``json.loads`` of the line reproduces the
    entry exactly."""
    if not isinstance(entry, dict):
        _bad("log entry must be an object", "bad_log_entry")
    try:
        line = json.dumps(entry, ensure_ascii=True, allow_nan=False,
                          sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        _bad(f"log entry is not JSON data: {exc}", "bad_log_entry")
    if len(line) > _MAX_DETAIL_CHARS + 4096:
        _bad("log line exceeds size bound", "bad_log_entry")
    # Belt and braces: the encoder already escapes controls; assert
    # the invariant rather than trusting it silently.
    if "\n" in line or "\r" in line or "\x1b" in line:
        _bad("log line would not be a single safe line",
             "bad_log_entry")
    return line


# ----------------------------------------------------------------------
# OTLP/JSON exporter (v2.5, checklist section 12 residual)
# ----------------------------------------------------------------------
# Deterministic mapping from hum-audit/1 + metrics + trace context to
# OpenTelemetry Protocol JSON shapes (resourceLogs / resourceMetrics /
# resourceSpans).  No network by default: the file exporter appends
# one OTLP/JSON object per physical line (JSONL).  Network export
# exists only through OtlpHttpExporter with an explicit
# owner-configured endpoint, validated fail-closed with the same
# SSRF rules as web.fetch (http/https only, no embedded credentials,
# every resolved address public unless the owner explicitly passes
# allow_private=True for e.g. a localhost collector, redirects
# refused, endpoint re-validated before every flush).  The exporter
# queue is bounded in items and bytes; offers never block and never
# raise into tool execution -- overflow and export failures are
# counted (dropped / export_errors) and surfaced via health(), never
# silently lost.  Health/readiness stays authenticated-by-design:
# health_probe() is a shape an operator serves behind their own
# auth; no unauthenticated endpoint is added.

import ipaddress as _ipaddress
import socket as _socket
import threading as _threading
import urllib.parse as _urlparse
from collections import deque as _deque

EXPORTER_SCHEMA = "hum-otlp-exporter/1"
OTLP_SIGNALS = ("logs", "metrics", "traces")
_MAX_QUEUE_ITEMS = 100_000
_MAX_QUEUE_BYTES = 64 * 1024 * 1024
_MAX_ATTR_VALUE_CHARS = 16_384
_ATTR_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")
_SEVERITY = {
    "error": (17, "ERROR"),
    "quarantine": (13, "WARN"),
    "approval_denied": (13, "WARN"),
}
_COUNTER_METRICS = ("calls", "errors", "quarantines",
                    "approval_denied", "capability_denied",
                    "streams", "stream_items")
_GAUGE_METRICS = ("tools", "channels", "history", "peers")
_LATENCY_BOUNDS = (0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0)


def _nanos(t):
    if not isinstance(t, (int, float)) or isinstance(t, bool) \
            or not math.isfinite(t) or t < 0:
        _bad("timestamp must be a finite non-negative number",
             "bad_otlp")
    return str(int(round(t * 1_000_000_000)))


def _attr(key, value):
    """One OTLP KeyValue.  Values are typed (string/int/bool/double);
    anything else is canonical-JSON stringified.  Strings are kept
    verbatim in the object -- the JSON encoder escapes control
    characters, so a hostile value can never forge a second record
    in the JSONL file or a header on the wire."""
    if not isinstance(key, str) or not _ATTR_KEY_RE.match(key):
        _bad(f"attribute key out of bounds: {key!r}", "bad_otlp")
    if isinstance(value, bool):
        typed = {"boolValue": value}
    elif isinstance(value, int):
        typed = {"intValue": str(value)}
    elif isinstance(value, float):
        if not math.isfinite(value):
            _bad("attribute value must be finite", "bad_otlp")
        typed = {"doubleValue": value}
    elif isinstance(value, str):
        typed = {"stringValue": value[:_MAX_ATTR_VALUE_CHARS]}
    else:
        try:
            text = json.dumps(value, ensure_ascii=True,
                              allow_nan=False, sort_keys=True,
                              separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            _bad(f"attribute value is not JSON data: {exc}",
                 "bad_otlp")
        typed = {"stringValue": text[:_MAX_ATTR_VALUE_CHARS]}
    return {"key": key, "value": typed}


def _attrs(pairs):
    return [_attr(k, v) for k, v in sorted(pairs, key=lambda p: p[0])]


def _resource(service_name, service_version):
    if not isinstance(service_name, str) \
            or not 0 < len(service_name) <= 128:
        _bad("service_name must be a bounded string", "bad_otlp")
    pairs = [("service.name", service_name),
             ("telemetry.sdk.name", "hum"),
             ("telemetry.sdk.language", "python")]
    if service_version is not None:
        if not isinstance(service_version, str) \
                or len(service_version) > 64:
            _bad("service_version must be a bounded string",
                 "bad_otlp")
        pairs.append(("service.version", service_version))
    return {"attributes": _attrs(pairs)}


def _scope():
    return {"name": "hum", "version": EXPORTER_SCHEMA}


def audit_to_otlp(entry, *, service_name="hum", service_version=None,
                  _resource_obj=None):
    """Map one audit entry (v0 stored or hum-audit/1) to an
    OTLP/JSON ``resourceLogs`` payload.  Deterministic: same entry
    in, byte-identical JSON out (sorted attributes, int64 timestamps
    as strings per the OTLP/JSON mapping).  ``detail`` travels as a
    canonical-JSON string attribute, truncated at a fixed bound
    with the truncation itself recorded -- never silently."""
    exported = export_audit_entry(entry)
    kind = exported["kind"]
    severity, severity_text = _SEVERITY.get(kind, (9, "INFO"))
    detail = exported.get("detail")
    if kind == "capability_decision" and isinstance(detail, dict) \
            and detail.get("decision") == "deny":
        severity, severity_text = 13, "WARN"
    detail_text = json.dumps(detail, ensure_ascii=True,
                             allow_nan=False, sort_keys=True,
                             separators=(",", ":"))
    pairs = [("hum.audit.kind", kind),
             ("hum.audit.name", exported["name"]),
             ("hum.audit.schema", AUDIT_SCHEMA),
             ("hum.audit.detail",
              detail_text[:_MAX_ATTR_VALUE_CHARS])]
    if len(detail_text) > _MAX_ATTR_VALUE_CHARS:
        pairs.append(("hum.audit.detail_truncated", True))
        pairs.append(("hum.audit.detail_chars", len(detail_text)))
    for key in ("prev", "hash"):
        if exported.get(key) is not None:
            pairs.append((f"hum.audit.{key}", exported[key]))
    if exported.get("ledger_failed"):
        pairs.append(("hum.audit.ledger_failed", True))
    nanos = _nanos(exported["t"])
    record = {
        "timeUnixNano": nanos,
        "observedTimeUnixNano": nanos,
        "severityNumber": severity,
        "severityText": severity_text,
        "body": {"stringValue": kind},
        "attributes": _attrs(pairs),
    }
    trace = exported.get(TRACE_FIELD)
    if trace is not None:
        clean = validate_trace(trace)
        record["traceId"] = clean["trace_id"]
        record["spanId"] = clean["span_id"]
    return {"resourceLogs": [{
        "resource": _resource_obj if _resource_obj is not None
        else _resource(service_name, service_version),
        "scopeLogs": [{"scope": _scope(), "logRecords": [record]}],
    }]}


def _metric_point(t, value, pairs=()):
    point = {"startTimeUnixNano": "0",
             "timeUnixNano": _nanos(t),
             "asInt": str(value)}
    if pairs:
        point["attributes"] = _attrs(pairs)
    return point


def metrics_to_otlp(metrics, *, t=None, service_name="hum",
                    service_version=None, _resource_obj=None):
    """Map a ``Hum.metrics()`` / ``Machine.metrics()`` snapshot to
    OTLP/JSON ``resourceMetrics``: cumulative monotonic sums for the
    counters, gauges for registry sizes, per-code error datapoints,
    and the latency buckets as a histogram.  Unknown/non-integer
    fields are ignored (a snapshot may carry more than we export);
    known fields with invalid values are refused fail-closed."""
    if not isinstance(metrics, dict):
        _bad("metrics must be an object", "bad_otlp")
    t = time.time() if t is None else t
    _nanos(t)  # validate early
    out = []

    def count(key):
        value = metrics.get(key)
        if value is None:
            return None
        if not isinstance(value, int) or isinstance(value, bool) \
                or value < 0:
            _bad(f"metric {key} must be a non-negative integer",
                 "bad_otlp")
        return value

    for key in _COUNTER_METRICS:
        value = count(key)
        if value is not None:
            out.append({
                "name": f"hum.{key}", "unit": "{count}",
                "sum": {"aggregationTemporality": 2,
                        "isMonotonic": True,
                        "dataPoints": [_metric_point(t, value)]}})
    for key in _GAUGE_METRICS:
        value = count(key)
        if value is not None:
            out.append({
                "name": f"hum.{key}", "unit": "{count}",
                "gauge": {"dataPoints": [_metric_point(t, value)]}})
    by_code = metrics.get("errors_by_code")
    if by_code is not None:
        if not isinstance(by_code, dict) or len(by_code) > 256:
            _bad("errors_by_code out of bounds", "bad_otlp")
        points = []
        for code in sorted(by_code):
            if not isinstance(code, str) or len(code) > 64:
                _bad("error code out of bounds", "bad_otlp")
            value = by_code[code]
            if not isinstance(value, int) \
                    or isinstance(value, bool) or value < 0:
                _bad("error count must be a non-negative integer",
                     "bad_otlp")
            points.append(_metric_point(
                t, value, [("hum.error.code", code)]))
        if points:
            out.append({
                "name": "hum.errors_by_code", "unit": "{count}",
                "sum": {"aggregationTemporality": 2,
                        "isMonotonic": True, "dataPoints": points}})
    buckets = metrics.get("latency_buckets")
    if buckets is not None:
        if not isinstance(buckets, dict):
            _bad("latency_buckets must be an object", "bad_otlp")
        counts = []
        for bound in _LATENCY_BOUNDS:
            value = buckets.get(f"<={bound}s", 0)
            if not isinstance(value, int) \
                    or isinstance(value, bool) or value < 0:
                _bad("latency bucket must be a non-negative integer",
                     "bad_otlp")
            counts.append(value)
        overflow = buckets.get(">5s", 0)
        if not isinstance(overflow, int) \
                or isinstance(overflow, bool) or overflow < 0:
            _bad("latency bucket must be a non-negative integer",
                 "bad_otlp")
        counts.append(overflow)
        out.append({
            "name": "hum.call_latency", "unit": "s",
            "histogram": {
                "aggregationTemporality": 2,
                "dataPoints": [{
                    "startTimeUnixNano": "0",
                    "timeUnixNano": _nanos(t),
                    "count": str(sum(counts)),
                    "bucketCounts": [str(c) for c in counts],
                    "explicitBounds": list(_LATENCY_BOUNDS),
                }]}})
    return {"resourceMetrics": [{
        "resource": _resource_obj if _resource_obj is not None
        else _resource(service_name, service_version),
        "scopeMetrics": [{"scope": _scope(), "metrics": out}],
    }]}


def span_to_otlp(trace, name, *, start_t, end_t=None,
                 attributes=None, status="unset",
                 service_name="hum", service_version=None,
                 _resource_obj=None):
    """Map a trace context + span facts to OTLP/JSON
    ``resourceSpans``.  Trace ids are correlation only (see module
    docstring); exporting one grants nothing."""
    clean = validate_trace(trace)
    if not isinstance(name, str) or not 0 < len(name) <= 256:
        _bad("span name must be a bounded string", "bad_otlp")
    if status not in ("unset", "ok", "error"):
        _bad("span status must be unset/ok/error", "bad_otlp")
    if end_t is not None and (not isinstance(end_t, (int, float))
                              or isinstance(end_t, bool)
                              or end_t < start_t):
        _bad("span end_t must not precede start_t", "bad_otlp")
    pairs = []
    if attributes is not None:
        if not isinstance(attributes, dict) \
                or len(attributes) > 64:
            _bad("span attributes out of bounds", "bad_otlp")
        pairs = list(attributes.items())
    span = {
        "traceId": clean["trace_id"],
        "spanId": clean["span_id"],
        "name": name,
        "kind": 1,  # SPAN_KIND_INTERNAL
        "startTimeUnixNano": _nanos(start_t),
        "endTimeUnixNano": _nanos(
            start_t if end_t is None else end_t),
        "status": {"code": {"unset": 0, "ok": 1,
                            "error": 2}[status]},
    }
    if clean.get("parent_span_id"):
        span["parentSpanId"] = clean["parent_span_id"]
    if pairs:
        span["attributes"] = _attrs(pairs)
    return {"resourceSpans": [{
        "resource": _resource_obj if _resource_obj is not None
        else _resource(service_name, service_version),
        "scopeSpans": [{"scope": _scope(), "spans": [span]}],
    }]}


def validate_otlp_endpoint(endpoint, *, allow_private=False,
                           resolver=None):
    """Validate an owner-configured OTLP/HTTP endpoint, SSRF-guarded
    exactly like web.fetch: http/https only, no embedded
    credentials, no query/fragment, bounded length, and every
    resolved address public unless the owner explicitly passes
    ``allow_private=True`` (e.g. a localhost collector they run).
    Returns the normalized base URL (no trailing slash; signal
    paths /v1/logs etc. are appended by the exporter, a base
    already ending in /v1 is respected).  Raises ObservabilityError
    fail-closed; DNS is re-checked before every flush, though a
    hostile resolver rebinding between check and connect remains
    the documented TOCTOU residual shared with web.fetch."""
    if not isinstance(endpoint, str) \
            or not 0 < len(endpoint) <= 2048:
        _bad("OTLP endpoint out of bounds", "bad_endpoint")
    parsed = _urlparse.urlparse(endpoint)
    if parsed.scheme not in ("http", "https"):
        _bad(f"OTLP endpoint: only http/https, got "
             f"{parsed.scheme or 'none'!r}", "bad_endpoint")
    if parsed.username or parsed.password:
        _bad("OTLP endpoint: embedded credentials are refused",
             "bad_endpoint")
    if parsed.query or parsed.fragment:
        _bad("OTLP endpoint: query/fragment are refused",
             "bad_endpoint")
    host = parsed.hostname
    if not host:
        _bad("OTLP endpoint has no host", "bad_endpoint")
    try:
        port = parsed.port
    except ValueError:
        _bad("OTLP endpoint port invalid", "bad_endpoint")
    path = parsed.path.rstrip("/")
    if path and not re.fullmatch(r"[A-Za-z0-9_.\-/]+", path):
        _bad("OTLP endpoint path out of bounds", "bad_endpoint")
    if not allow_private:
        resolver = resolver or _socket.getaddrinfo
        try:
            infos = resolver(
                host, port or (443 if parsed.scheme == "https"
                               else 80),
                proto=_socket.IPPROTO_TCP)
        except OSError as exc:
            _bad(f"OTLP endpoint: cannot resolve {host!r}: {exc}",
                 "bad_endpoint")
        if not infos or len(infos) > 64:
            _bad(f"OTLP endpoint: cannot resolve {host!r}",
                 "bad_endpoint")
        for info in infos:
            ip = _ipaddress.ip_address(info[4][0])
            if (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast
                    or ip.is_unspecified):
                _bad(f"OTLP endpoint {host!r} resolves to "
                     f"non-public address {ip}; pass "
                     f"allow_private=True only for a collector "
                     f"you run yourself", "bad_endpoint")
    netloc = host if port is None else f"{host}:{port}"
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]" + (f":{port}" if port else "")
    return f"{parsed.scheme}://{netloc}{path}"


class _BoundedOtlpExporter:
    """Bounded-queue exporter core.  Offers never block and never
    raise: a full queue or an unmappable record increments the drop
    counters and returns False.  Flush failures retain the queued
    items (bounded, so later offers drop-and-count) and increment
    export_errors; health() surfaces all of it."""

    kind = "base"

    def __init__(self, *, max_queue=1024,
                 max_queue_bytes=8 * 1024 * 1024,
                 service_name="hum", service_version=None):
        if type(max_queue) is not int \
                or not 1 <= max_queue <= _MAX_QUEUE_ITEMS:
            _bad("max_queue out of bounds", "bad_exporter")
        if type(max_queue_bytes) is not int \
                or not 1024 <= max_queue_bytes <= _MAX_QUEUE_BYTES:
            _bad("max_queue_bytes out of bounds", "bad_exporter")
        self._resource_obj = _resource(service_name,
                                       service_version)
        self.max_queue = max_queue
        self.max_queue_bytes = max_queue_bytes
        self.service_name = service_name
        self.service_version = service_version
        self._queue = _deque()
        self._queued_bytes = 0
        self._lock = _threading.Lock()
        self._offered = 0
        self._exported = 0
        self._dropped = {signal: 0 for signal in OTLP_SIGNALS}
        self._export_errors = 0
        self._last_error = None

    # -- offers (never raise, never block) ---------------------------
    def _offer(self, signal, payload):
        try:
            # Insertion order is deterministic by construction
            # (attributes sorted in the mapping), so no sort_keys.
            line = json.dumps(payload, ensure_ascii=True,
                              allow_nan=False,
                              separators=(",", ":")).encode("ascii")
        except (TypeError, ValueError):
            with self._lock:
                self._offered += 1
                self._dropped[signal] += 1
            return False
        with self._lock:
            self._offered += 1
            if len(self._queue) >= self.max_queue \
                    or self._queued_bytes + len(line) \
                    > self.max_queue_bytes:
                self._dropped[signal] += 1
                return False
            self._queue.append((signal, payload, line))
            self._queued_bytes += len(line)
            return True

    def offer_audit(self, entry):
        try:
            payload = audit_to_otlp(
                entry, _resource_obj=self._resource_obj)
        except Exception:
            with self._lock:
                self._offered += 1
                self._dropped["logs"] += 1
            return False
        return self._offer("logs", payload)

    def offer_metrics(self, metrics, *, t=None):
        try:
            payload = metrics_to_otlp(
                metrics, t=t, _resource_obj=self._resource_obj)
        except Exception:
            with self._lock:
                self._offered += 1
                self._dropped["metrics"] += 1
            return False
        return self._offer("metrics", payload)

    def offer_span(self, trace, name, *, start_t, end_t=None,
                   attributes=None, status="unset"):
        try:
            payload = span_to_otlp(
                trace, name, start_t=start_t, end_t=end_t,
                attributes=attributes, status=status,
                _resource_obj=self._resource_obj)
        except Exception:
            with self._lock:
                self._offered += 1
                self._dropped["traces"] += 1
            return False
        return self._offer("traces", payload)

    # -- flush / health ------------------------------------------------
    def _drain(self, max_items):
        with self._lock:
            items = []
            while self._queue and len(items) < max_items:
                item = self._queue.popleft()
                self._queued_bytes -= len(item[2])
                items.append(item)
            return items

    def _requeue(self, items):
        with self._lock:
            for item in reversed(items):
                self._queue.appendleft(item)
                self._queued_bytes += len(item[2])

    def _note_exported(self, count):
        with self._lock:
            self._exported += count

    def _note_error(self, exc):
        with self._lock:
            self._export_errors += 1
            self._last_error = type(exc).__name__

    def flush(self, max_items=None):
        """Export queued items; returns how many were exported.
        Never raises: failures retain items and count in health."""
        if max_items is None:
            max_items = self.max_queue
        if type(max_items) is not int or max_items < 0:
            return 0
        items = self._drain(max_items)
        if not items:
            return 0
        try:
            exported = self._export(items)
        except Exception as exc:  # retained + counted, never raised
            self._requeue(items)
            self._note_error(exc)
            return 0
        if exported < len(items):
            self._requeue(items[exported:])
        self._note_exported(exported)
        return exported

    def _export(self, items):  # pragma: no cover - overridden
        raise NotImplementedError

    def close(self):
        return self.flush()

    def health(self):
        with self._lock:
            dropped = dict(self._dropped)
            total_dropped = sum(dropped.values())
            return {
                "hum_exporter": EXPORTER_SCHEMA,
                "kind": self.kind,
                "status": ("degraded" if total_dropped
                           or self._export_errors else "ready"),
                "queued": len(self._queue),
                "capacity": self.max_queue,
                "queued_bytes": self._queued_bytes,
                "offered": self._offered,
                "exported": self._exported,
                "dropped": total_dropped,
                "dropped_by_signal": dropped,
                "export_errors": self._export_errors,
                "last_error": self._last_error,
            }

    stats = health


class OtlpFileExporter(_BoundedOtlpExporter):
    """Append OTLP/JSON lines to a local file (the default, no
    network).  One payload per physical line, ASCII-escaped, so
    hostile names/details cannot forge records.  File created
    0600; parent directories created like the audit ledger's."""

    kind = "file"

    def __init__(self, path, *, fsync=False, **kwargs):
        if not isinstance(path, str) or not path \
                or len(path) > 4096 or "\x00" in path:
            _bad("exporter path out of bounds", "bad_exporter")
        super().__init__(**kwargs)
        self.path = path
        self.fsync = bool(fsync)

    def _export(self, items):
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        fd = os.open(self.path,
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            for _signal, _payload, line in items:
                os.write(fd, line + b"\n")
            if self.fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        return len(items)


class OtlpHttpExporter(_BoundedOtlpExporter):
    """POST OTLP/JSON to an explicit owner-configured collector
    endpoint.  Fail-closed construction (SSRF validation), endpoint
    re-validated before every flush, redirects refused, bounded
    timeout/response, header values injection-checked and never
    surfaced in health.  ``opener`` is injectable for tests:
    callable(url, body_bytes, headers, timeout) -> HTTP status."""

    kind = "http"

    def __init__(self, endpoint, *, allow_private=False,
                 timeout=5.0, headers=None, resolver=None,
                 opener=None, **kwargs):
        if not isinstance(timeout, (int, float)) \
                or isinstance(timeout, bool) \
                or not 0 < timeout <= 30:
            _bad("exporter timeout out of bounds", "bad_exporter")
        clean_headers = {}
        if headers is not None:
            if not isinstance(headers, dict) or len(headers) > 16:
                _bad("exporter headers out of bounds",
                     "bad_exporter")
            for key, value in headers.items():
                if not isinstance(key, str) \
                        or not re.fullmatch(
                            r"[A-Za-z0-9\-]{1,64}", key) \
                        or not isinstance(value, str) \
                        or len(value) > 4096 \
                        or any(c in value for c in "\r\n\x00"):
                    _bad("exporter header out of bounds",
                         "bad_exporter")
                clean_headers[key] = value
        self.endpoint = validate_otlp_endpoint(
            endpoint, allow_private=allow_private, resolver=resolver)
        self.allow_private = bool(allow_private)
        self.timeout = float(timeout)
        self._headers = clean_headers
        self._resolver = resolver
        self._opener = opener
        super().__init__(**kwargs)

    def _signal_url(self, signal):
        base = self.endpoint
        if base.endswith("/v1"):
            return f"{base}/{signal}"
        return f"{base}/v1/{signal}"

    def _post(self, url, body):
        headers = {"Content-Type": "application/json",
                   "User-Agent": EXPORTER_SCHEMA}
        headers.update(self._headers)
        if self._opener is not None:
            return self._opener(url, body, headers, self.timeout)
        import urllib.error
        import urllib.request

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg,
                                 hdrs, newurl):
                raise ObservabilityError(
                    "OTLP endpoint redirect refused",
                    code="bad_endpoint")

        opener = urllib.request.build_opener(_NoRedirect)
        request = urllib.request.Request(
            url, data=body, headers=headers, method="POST")
        try:
            with opener.open(request,
                             timeout=self.timeout) as response:
                response.read(65536)
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code

    def _export(self, items):
        # Re-validate (DNS may have changed since construction).
        validate_otlp_endpoint(
            self.endpoint, allow_private=self.allow_private,
            resolver=self._resolver)
        exported = 0
        index = 0
        while index < len(items):
            signal = items[index][0]
            group = []
            while index < len(items) \
                    and items[index][0] == signal:
                group.append(items[index])
                index += 1
            key = {"logs": "resourceLogs",
                   "metrics": "resourceMetrics",
                   "traces": "resourceSpans"}[signal]
            merged = {key: [entry for _s, payload, _l in group
                            for entry in payload[key]]}
            body = json.dumps(
                merged, ensure_ascii=True, allow_nan=False,
                separators=(",", ":")).encode("ascii")
            status = self._post(self._signal_url(signal), body)
            if not isinstance(status, int) \
                    or not 200 <= status < 300:
                if exported:
                    # Earlier groups landed; flush() retains rest.
                    self._note_error(ObservabilityError(
                        f"OTLP collector returned {status!r}",
                        code="export_failed"))
                    return exported
                raise ObservabilityError(
                    f"OTLP collector returned {status!r}",
                    code="export_failed")
            exported += len(group)
        return exported
