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
                 kill_switch=None):
    """Build a ``hum-health/1`` probe answer.

    ``status`` is ``ready`` only when the kill switch is off and the
    audit path has not failed; ``degraded`` when the machine runs
    but audit writes have failed (writes will refuse); ``not_ready``
    when the kill switch is engaged.  ``kill_switch`` defaults to
    reading ``HUM_KILL_SWITCH`` exactly as the harness does.
    Metrics are summarized, never echoed wholesale, so a probe
    answer cannot leak argument data."""
    if kill_switch is None:
        kill_switch = os.environ.get("HUM_KILL_SWITCH") == "1"
    metrics = metrics if isinstance(metrics, dict) else {}
    if kill_switch:
        status = "not_ready"
    elif audit_failed:
        status = "degraded"
    else:
        status = "ready"
    checks = {
        "kill_switch_off": not kill_switch,
        "audit_ok": not audit_failed,
    }
    summary = {}
    for key in ("calls", "errors", "quarantines", "approval_denied",
                "capability_denied", "tools", "peers"):
        value = metrics.get(key)
        if isinstance(value, int) and not isinstance(value, bool) \
                and value >= 0:
            summary[key] = value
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
