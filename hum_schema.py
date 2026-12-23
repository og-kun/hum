"""Machine-readable schemas for .hum wire formats (v1.8).

The JSON Schema (draft 2020-12) documents under ``schema/`` are
*generated* from the code constants that define the formats --
registers, effects, algorithm ids, error codes, version strings,
and resource caps are read from their owning modules by
:func:`build_schemas`, never re-typed here. A drift test
(``test_hum_v18_spec.py``) fails if a checked-in ``schema/*.json``
file differs from :func:`build_schemas` output, if a schema enum
differs from its code registry, or if a schema accepts/rejects a
conformance vector contrary to the shipped validator (structural
cases; integrity checks such as hashes and signatures are not
expressible in JSON Schema and remain the validators' job -- see
SPEC-v1.8.md section 15).

This module also carries a minimal, stdlib-only JSON Schema subset
validator (:func:`validate`) so the schemas are executable without
downloading the ``jsonschema`` package (the core is stdlib-only;
no runtime dependencies, ever). Subset limits, honestly:

- Supported keywords: ``$ref`` (local ``#/$defs/...`` only),
  ``type``, ``enum``, ``const``, ``required``, ``properties``,
  ``additionalProperties`` (boolean or schema),
  ``dependentRequired``, ``items``, ``minItems``, ``maxItems``,
  ``uniqueItems``, ``minLength``, ``maxLength``, ``pattern``
  (Python ``re`` search semantics, as JSON Schema specifies
  unanchored matching), ``minimum``, ``maximum``,
  ``exclusiveMinimum``, ``exclusiveMaximum``, ``multipleOf``,
  ``allOf``, ``anyOf``, ``oneOf``, ``not``.
- ``format`` is annotation-only here (as in draft 2020-12 without
  the format-assertion vocabulary); schemas in this tree do not
  rely on it.
- ``integer`` means a JSON integer with no fractional part *and*
  spelled without one: Python ``int`` only, ``bool`` excluded.
  Draft 2020-12 would also accept ``1.0``; .hum validators reject
  floats where integers are required, so the subset is stricter
  in the same direction as the code. A schema-valid instance is
  therefore never rejected by a .hum validator for that reason.
- Not supported (schemas here must not use them; the validator
  refuses unknown keywords rather than ignoring them):
  ``if``/``then``/``else``, ``contains``, ``propertyNames``,
  ``patternProperties``, ``prefixItems``, ``unevaluatedProperties``,
  remote ``$ref``, ``$dynamicRef``.

Schemas are structural. They cannot express hash equality,
signature validity, canonical ordering of lists, attenuation, or
replay state; passing a schema never implies a .hum validator
will accept the artifact, only that its shape is well-formed.
"""
from __future__ import annotations

import copy
import math
import re

try:
    from hum import REGISTERS, SUPPORTED_ENVELOPE_VERSIONS
    from hum_algorithms import PURPOSES, REGISTRY as _ALG_REGISTRY
    from hum_bundle import BUNDLE_KINDS, BUNDLE_VERSION, PRIORITIES
    from hum_capability import (CAPABILITY_VERSION, CAVEAT_KINDS,
                                EFFECTS)
    from hum_crypto import SEALED_ALG, SEALED_VERSION
    from hum_deploy import BACKUP_FILES, BACKUP_FORMAT, EXCLUDED_SECRET_FILES
    from hum_errors import ERROR_CODES
    from hum_evolve import (
        COMPONENT_KINDS, EFFECTS as _EVOLVE_EFFECTS, OPERATIONS,
        PROBE_FORMAT, PROPOSAL_FORMAT, REGISTERS as _EVOLVE_REGISTERS,
        SELF_DESCRIPTION_FORMAT, VERSION_FORMAT)
    from hum_harness import (
        AGENT_FORMAT, EFFECTS as _HARNESS_EFFECTS,
        MAX_BUDGET as _HARNESS_MAX_BUDGET,
        MAX_STRENGTH_MILLI, REGISTERS as _HARNESS_REGISTERS,
        RESULT_FORMAT, RESULT_STATUSES, SIGNAL_FORMAT,
        TASK_FORMAT, TASK_STATUSES, VOTE_FORMAT)
    from hum_limits import (MAX_FINGERPRINT_CHARS, MAX_MANIFEST_TOOLS,
                            MAX_NAME_CHARS, MAX_NONCE_CHARS,
                            MAX_PARAMS_PER_TOOL, MAX_PUBLIC_KEY_CHARS,
                            MAX_SIGNATURE_CHARS, MAX_TOOL_CHARS)
    from hum_rosetta import ENTRY_KINDS, ROSETTA_VERSION
    from hum_session import SESSION_ALG, SESSION_VERSION
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum import REGISTERS, SUPPORTED_ENVELOPE_VERSIONS
    from .hum_algorithms import PURPOSES, REGISTRY as _ALG_REGISTRY
    from .hum_bundle import BUNDLE_KINDS, BUNDLE_VERSION, PRIORITIES
    from .hum_capability import (CAPABILITY_VERSION, CAVEAT_KINDS,
                                 EFFECTS)
    from .hum_crypto import SEALED_ALG, SEALED_VERSION
    from .hum_deploy import BACKUP_FILES, BACKUP_FORMAT, EXCLUDED_SECRET_FILES
    from .hum_errors import ERROR_CODES
    from .hum_evolve import (
        COMPONENT_KINDS, EFFECTS as _EVOLVE_EFFECTS, OPERATIONS,
        PROBE_FORMAT, PROPOSAL_FORMAT, REGISTERS as _EVOLVE_REGISTERS,
        SELF_DESCRIPTION_FORMAT, VERSION_FORMAT)
    from .hum_harness import (
        AGENT_FORMAT, EFFECTS as _HARNESS_EFFECTS,
        MAX_BUDGET as _HARNESS_MAX_BUDGET,
        MAX_STRENGTH_MILLI, REGISTERS as _HARNESS_REGISTERS,
        RESULT_FORMAT, RESULT_STATUSES, SIGNAL_FORMAT,
        TASK_FORMAT, TASK_STATUSES, VOTE_FORMAT)
    from .hum_limits import (MAX_FINGERPRINT_CHARS, MAX_MANIFEST_TOOLS,
                            MAX_NAME_CHARS, MAX_NONCE_CHARS,
                            MAX_PARAMS_PER_TOOL, MAX_PUBLIC_KEY_CHARS,
                            MAX_SIGNATURE_CHARS, MAX_TOOL_CHARS)
    from .hum_rosetta import ENTRY_KINDS, ROSETTA_VERSION
    from .hum_session import SESSION_ALG, SESSION_VERSION

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_VERSION = "1.8"

_IDENTITY_BACKENDS = ["ed25519-openssl", "hmac", "x25519-openssl"]
_HEX64 = "^[0-9a-f]{64}$"


def _str(min_len=0, max_len=None, pattern=None):
    schema = {"type": "string", "minLength": min_len}
    if max_len is not None:
        schema["maxLength"] = max_len
    if pattern is not None:
        schema["pattern"] = pattern
    return schema


def _identity_record_schema():
    return {
        "type": "object",
        "required": ["name", "backend", "fingerprint", "public_key"],
        "additionalProperties": False,
        "properties": {
            "name": _str(1, MAX_NAME_CHARS),
            # ed25519-openssl / hmac are identity backends;
            # x25519-openssl is the encryption-record backend. The
            # record shape is shared; which backends a given slot
            # accepts is a validator rule (SPEC-v1.8 section 8).
            "backend": {"enum": list(_IDENTITY_BACKENDS)},
            "fingerprint": _str(64, 64, _HEX64),
            "public_key": {"anyOf": [_str(1, MAX_PUBLIC_KEY_CHARS),
                                     {"const": None}]},
        },
    }


def _sealed_schema():
    return {
        "type": "object",
        "required": ["v", "alg", "recipient", "recipient_fingerprint",
                     "ephemeral_public_key", "iv", "ciphertext", "tag"],
        # validate_sealed ignores unknown fields (must-ignore
        # class, SPEC-v1.8 section 13).
        "additionalProperties": True,
        "properties": {
            "v": {"const": SEALED_VERSION},
            "alg": {"const": SEALED_ALG},
            "recipient": _str(1, MAX_NAME_CHARS),
            "recipient_fingerprint": _str(1, MAX_FINGERPRINT_CHARS),
            "ephemeral_public_key": _str(1, MAX_PUBLIC_KEY_CHARS),
            "iv": _str(1, 24),
            "ciphertext": _str(1),
            "tag": _str(1, 44),
            "padding": {"type": "integer", "minimum": 1},
        },
    }


def _session_sealed_schema():
    return {
        "type": "object",
        "required": ["v", "alg", "session_id", "epoch", "seq", "iv",
                     "ciphertext", "tag"],
        "additionalProperties": True,
        "properties": {
            "v": {"const": SESSION_VERSION},
            "alg": {"const": SESSION_ALG},
            "session_id": _str(1, 128),
            "epoch": {"type": "integer", "minimum": 1,
                      "maximum": 2 ** 31 - 1},
            "seq": {"type": "integer", "minimum": 1,
                    "maximum": 2 ** 63 - 1},
            "iv": _str(1, 24),
            "ciphertext": _str(1),
            "tag": _str(1, 44),
            "padding": {"type": "integer", "minimum": 0},
        },
    }


def _envelope_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/envelope.schema.json",
        "title": ".hum envelope (call and reply forms)",
        "description": "Structural schema for hum.validate_envelope. "
                       "Unknown fields are must-ignore (additionalProperties "
                       "true); integrity, replay, and approval are not "
                       "schema-expressible.",
        "type": "object",
        "required": ["hum", "from"],
        "additionalProperties": True,
        "$defs": {
            "identity_record": _identity_record_schema(),
            "sealed": _sealed_schema(),
            "session_sealed": _session_sealed_schema(),
        },
        "properties": {
            "hum": {"enum": list(SUPPORTED_ENVELOPE_VERSIONS)},
            "from": _str(1, MAX_NAME_CHARS),
            "tool": _str(1, MAX_TOOL_CHARS),
            "args": {"type": "object"},
            "register": {"enum": list(REGISTERS)},
            "base": {"type": "integer", "minimum": 2, "maximum": 36},
            "cell": {"type": "integer", "minimum": 0, "maximum": 80},
            "identity": {"type": "integer"},
            "ts": {"type": "number"},
            "nonce": _str(0, MAX_NONCE_CHARS),
            "sig": _str(0, MAX_SIGNATURE_CHARS),
            "sig_bin": _str(0, MAX_SIGNATURE_CHARS),
            "hops": {"type": "integer", "minimum": 0, "maximum": 64},
            "max_hops": {"type": "integer", "minimum": 0,
                         "maximum": 64},
            "path": {"type": "array", "maxItems": 64,
                     "uniqueItems": True,
                     "items": _str(1, MAX_NAME_CHARS)},
            "origin": _str(0, MAX_NAME_CHARS),
            "origin_fingerprint": _str(0, MAX_FINGERPRINT_CHARS),
            "origin_backend": {"enum": ["ed25519-openssl", "hmac"]},
            "origin_public_key": _str(0, MAX_PUBLIC_KEY_CHARS),
            "origin_sig": _str(0, MAX_SIGNATURE_CHARS),
            "origin_encryption_record": {
                "$ref": "#/$defs/identity_record"},
            "recipient": _str(0, MAX_NAME_CHARS),
            "recipient_fingerprint": _str(0, MAX_FINGERPRINT_CHARS),
            "padding": {"anyOf": [{"const": True},
                                  {"enum": [256, 1024, 4096]}]},
            "sealed": {"$ref": "#/$defs/sealed"},
            "sealed_result": {"$ref": "#/$defs/sealed"},
            "sealed_item": {"$ref": "#/$defs/sealed"},
            "session_sealed": {"$ref": "#/$defs/session_sealed"},
            "hop_sigs": {
                "type": "array", "maxItems": 64,
                "items": {
                    "type": "object",
                    "required": ["by", "sig"],
                    "additionalProperties": True,
                    "properties": {
                        "by": _str(0, MAX_NAME_CHARS),
                        "sig": _str(0, MAX_SIGNATURE_CHARS),
                        "fingerprint": {
                            "anyOf": [
                                _str(0, MAX_FINGERPRINT_CHARS),
                                {"const": None}]},
                        "hops": {"type": "integer", "minimum": 0,
                                 "maximum": 64},
                        "path": {"type": "array", "maxItems": 64,
                                 "items": _str(1, MAX_NAME_CHARS)},
                    },
                },
            },
            # Reply-form fields (SPEC-v1.8 section 6.3).
            "result": True,
            "error": {"type": "string"},
            "code": {"enum": list(ERROR_CODES)},
            "hint": {"type": "string"},
            "event": {"enum": ["item", "end", "error"]},
            "executed": {"type": "boolean"},
        },
    }


def _manifest_schema():
    param = {
        "type": "object",
        "required": ["name", "type", "required", "default"],
        "additionalProperties": False,
        "properties": {
            "name": _str(1, MAX_TOOL_CHARS, "^[A-Za-z_]\\w*$"),
            # Param types are an open vocabulary in the grammar
            # (string/integer/number/boolean/array/object/any are
            # the built-ins; manifests may name substrate types).
            "type": _str(1, 512),
            "required": {"type": "boolean"},
            "default": True,
        },
    }
    tool = {
        "type": "object",
        "required": ["name", "language", "register", "effect",
                     "params", "returns", "doc", "rhythm", "layers"],
        "additionalProperties": False,
        "properties": {
            "name": _str(1, MAX_TOOL_CHARS),
            "language": _str(1, 64),
            "register": {"enum": list(REGISTERS)},
            "effect": {"enum": list(EFFECTS)},
            "params": {"type": "array",
                       "maxItems": MAX_PARAMS_PER_TOOL,
                       "items": param},
            "returns": _str(1, 512),
            "doc": {"type": "string"},
            "rhythm": {"type": "object"},
            "layers": {"type": "array", "items": {"type": "string"}},
        },
    }
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/manifest.schema.json",
        "title": ".hum manifest (JSON projection of ToolDefs)",
        "description": "The manifest wire form is text (SPEC-v1.8 "
                       "section 5); this schema covers its canonical "
                       "JSON projection {tools: [ToolDef.to_dict(), ...]}. "
                       "Text grammar conformance is checked by parsing, "
                       "not by this schema.",
        "type": "object",
        "required": ["tools"],
        "additionalProperties": False,
        "properties": {
            "tools": {"type": "array", "maxItems": MAX_MANIFEST_TOOLS,
                      "items": tool},
        },
    }


def _bundle_schema():
    name = _str(1, 128)
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/bundle.schema.json",
        "title": ".hum delay-tolerant bundle",
        "description": "Structural schema for hum_bundle.validate_bundle. "
                       "Unknown fields are must-reject. bundle_id and "
                       "payload_size integrity are validator checks, not "
                       "schema checks.",
        "type": "object",
        "required": ["hum_bundle", "kind", "source", "destination",
                     "created", "lifetime", "priority", "custody",
                     "payload", "payload_size", "fragment",
                     "hops_remaining", "age", "custodian", "wall_hint",
                     "bundle_id"],
        "additionalProperties": False,
        "properties": {
            "hum_bundle": {"const": BUNDLE_VERSION},
            "kind": {"enum": list(BUNDLE_KINDS)},
            "source": name,
            "destination": name,
            "created": {
                "type": "object",
                "required": ["node", "lamport", "vector"],
                "additionalProperties": False,
                "properties": {
                    "node": name,
                    "lamport": {"type": "integer", "minimum": 0,
                                "maximum": 10 ** 12},
                    "vector": {"type": "object",
                               "additionalProperties": {
                                   "type": "integer", "minimum": 0,
                                   "maximum": 10 ** 12}},
                },
            },
            "lifetime": {
                "type": "object",
                "required": ["max_hops", "max_age"],
                "additionalProperties": False,
                "properties": {
                    "max_hops": {"type": "integer", "minimum": 0,
                                 "maximum": 10_000},
                    "max_age": {"anyOf": [
                        {"type": "integer", "minimum": 0,
                         "maximum": 10 ** 12},
                        {"const": None}]},
                },
            },
            "priority": {"enum": list(PRIORITIES)},
            "custody": {"type": "boolean"},
            "payload": {"anyOf": [{"type": "object"},
                                  {"const": None}]},
            "payload_size": {"type": "integer", "minimum": 0,
                             "maximum": 1_000_000},
            "fragment": {"anyOf": [{"type": "object"},
                                   {"const": None}]},
            "hops_remaining": {"type": "integer", "minimum": 0,
                               "maximum": 10_000},
            "age": {"type": "integer", "minimum": 0,
                    "maximum": 10 ** 12},
            "custodian": {"anyOf": [name, {"const": None}]},
            "wall_hint": {"anyOf": [{"type": "number"},
                                    {"const": None}]},
            "bundle_id": _str(64, 64, _HEX64),
            "sig": {
                "type": "object",
                "required": ["signer", "backend", "fingerprint",
                             "public_key", "signature"],
                "additionalProperties": False,
                "properties": {
                    "signer": name,
                    "backend": {"enum": ["ed25519-openssl", "hmac"]},
                    "fingerprint": _str(1, MAX_FINGERPRINT_CHARS),
                    "public_key": {"anyOf": [
                        _str(0, MAX_PUBLIC_KEY_CHARS),
                        {"const": None}]},
                    "signature": _str(1, MAX_SIGNATURE_CHARS),
                },
            },
        },
    }


def _capability_token_schema():
    identity = _identity_record_schema()
    # Capability issuer/subject records accept identity backends
    # only (hum_capability._identity_record).
    identity["properties"]["backend"] = {
        "enum": ["ed25519-openssl", "hmac"]}
    caveat = {
        "type": "object",
        "required": ["kind", "value"],
        "additionalProperties": True,
        "properties": {
            "kind": {"enum": list(CAVEAT_KINDS)},
            "value": True,
            "arg": _str(1, 128),
        },
    }
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/capability-token.schema.json",
        "title": ".hum capability token",
        "description": "Structural schema for hum_capability.validate_token. "
                       "Exact field set: unknown fields are must-reject. "
                       "Canonical ordering, attenuation, and signature "
                       "validity are validator checks.",
        "type": "object",
        "required": ["hum_capability", "token_id", "issuer", "subject",
                     "audience", "scope", "effects", "registers",
                     "caveats", "parent", "wall_hint", "sig"],
        "additionalProperties": False,
        "properties": {
            "hum_capability": {"const": CAPABILITY_VERSION},
            "token_id": _str(32, 64, "^[0-9a-f]{32,64}$"),
            "issuer": identity,
            "subject": copy.deepcopy(identity),
            "audience": {
                "type": "object",
                "required": ["name", "fingerprint"],
                "additionalProperties": False,
                "properties": {
                    "name": _str(1, 128),
                    "fingerprint": _str(64, 64, _HEX64),
                },
            },
            "scope": {"type": "array", "minItems": 1, "maxItems": 64,
                      "uniqueItems": True,
                      "items": _str(1, 512)},
            "effects": {"type": "array", "minItems": 1,
                        "maxItems": len(EFFECTS), "uniqueItems": True,
                        "items": {"enum": list(EFFECTS)}},
            "registers": {"type": "array", "minItems": 1,
                          "maxItems": len(REGISTERS),
                          "uniqueItems": True,
                          "items": {"enum": list(REGISTERS)}},
            "caveats": {"type": "array", "maxItems": 64,
                        "items": caveat},
            "parent": {"anyOf": [
                {"type": "object",
                 "required": ["token_id", "hash"],
                 "additionalProperties": False,
                 "properties": {
                     "token_id": _str(32, 64, "^[0-9a-f]{32,64}$"),
                     "hash": _str(64, 64, _HEX64)}},
                {"const": None}]},
            "wall_hint": {"anyOf": [
                {"type": "number", "minimum": 0}, {"const": None}]},
            "sig": _str(1, 8192),
        },
    }


def _identity_schema():
    schema = _identity_record_schema()
    schema.update({
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/identity-record.schema.json",
        "title": ".hum identity / encryption public record",
        "description": "Public record {name, backend, fingerprint, "
                       "public_key}. Fingerprint-to-key binding is a "
                       "validator check, not a schema check.",
    })
    return schema


def _session_hello_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/session-hello.schema.json",
        "title": ".hum forward-secret session hello/reply",
        "description": "Structural schema for hum_session hellos. "
                       "Unknown fields are must-ignore at the shape "
                       "layer; identity_sig, when present, covers every "
                       "other field, so an unknown field still breaks "
                       "the signature (SPEC-v1.8 section 13).",
        "type": "object",
        "required": ["type", "v", "session_id", "from",
                     "ephemeral_public_key"],
        "additionalProperties": True,
        "$defs": {"identity_record": _identity_record_schema()},
        "properties": {
            "type": {"enum": ["hum-session-hello",
                              "hum-session-reply"]},
            "v": {"const": SESSION_VERSION},
            "session_id": _str(1, 128),
            "epoch": {"type": "integer", "minimum": 1,
                      "maximum": 2 ** 31 - 1},
            "from": _str(1, MAX_NAME_CHARS),
            "to": {"anyOf": [_str(1, MAX_NAME_CHARS),
                             {"const": None}]},
            "ephemeral_public_key": _str(1, MAX_PUBLIC_KEY_CHARS),
            # Capability strings are an open vocabulary; whether
            # session-v1 was advertised is a negotiation rule.
            "capabilities": {"type": "array", "maxItems": 32,
                             "items": _str(1, 64)},
            "identity_record": {"$ref": "#/$defs/identity_record"},
            "identity_sig": _str(1, MAX_SIGNATURE_CHARS),
        },
    }


def _algorithm_offer_schema():
    # Only current, implemented ids may be offered for negotiation
    # (hum_algorithms.validate_offer); the enum per purpose is
    # generated from the registry so a reserved/deprecated id in an
    # offer is schema-invalid, matching the validator.
    purposes = {}
    for purpose in PURPOSES:
        ids = sorted(e.id for e in _ALG_REGISTRY.values()
                     if e.purpose == purpose
                     and e.status == "current" and e.implemented)
        if ids:
            purposes[purpose] = {
                "type": "array", "minItems": 1, "maxItems": 32,
                "uniqueItems": True, "items": {"enum": ids}}
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/algorithm-offer.schema.json",
        "title": ".hum algorithm negotiation offer",
        "description": "Structural schema for hum_algorithms.validate_offer. "
                       "Exact field set; per-purpose enums are the "
                       "negotiable (current, implemented) registry ids.",
        "type": "object",
        "required": ["type", "v", "from", "nonce", "algorithms"],
        "additionalProperties": False,
        "properties": {
            "type": {"const": "hum-alg-offer"},
            "v": {"const": 1},
            "from": _str(1, 128),
            "nonce": _str(1, 128),
            "algorithms": {
                "type": "object", "additionalProperties": False,
                "properties": purposes,
            },
        },
    }


def _rosetta_manifest_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/rosetta-manifest.schema.json",
        "title": ".hum Rosetta archive manifest",
        "description": "Structural schema for the manifest section of a "
                       "Rosetta archive. Unknown fields are must-reject. "
                       "Hash agreement with archive sections is a reader "
                       "check, not a schema check.",
        "type": "object",
        "required": ["hum_rosetta", "hum_version", "migration_note",
                     "creation_hint", "block_size", "payload_size",
                     "payload_sha256", "parity_sha256", "block_sha256",
                     "critical_sha256", "entries"],
        "additionalProperties": False,
        "properties": {
            "hum_rosetta": {"const": ROSETTA_VERSION},
            "hum_version": _str(1, 64),
            "migration_note": _str(1, 4096),
            "creation_hint": {"anyOf": [_str(0, 256),
                                       {"const": None}]},
            "block_size": {"type": "integer", "minimum": 1},
            "payload_size": {"type": "integer", "minimum": 0},
            "payload_sha256": _str(64, 64, _HEX64),
            "parity_sha256": _str(64, 64, _HEX64),
            "block_sha256": {"type": "array",
                             "items": _str(64, 64, _HEX64)},
            "critical_sha256": {
                "type": "object",
                "additionalProperties": _str(64, 64, _HEX64)},
            "entries": {
                "type": "array", "maxItems": 4096,
                "items": {
                    "type": "object",
                    "required": ["name", "kind", "size", "sha256"],
                    "additionalProperties": False,
                    "properties": {
                        "name": _str(1, 256),
                        "kind": {"enum": list(ENTRY_KINDS)},
                        "size": {"type": "integer", "minimum": 0},
                        "sha256": _str(64, 64, _HEX64),
                    },
                },
            },
        },
    }


def _error_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/error.schema.json",
        "title": ".hum structured error object",
        "description": "The {error, code, hint?} refusal shape. The code "
                       "enum is the hum_errors registry, generated.",
        "type": "object",
        "required": ["error", "code"],
        "additionalProperties": True,
        "properties": {
            "error": {"type": "string"},
            "code": {"enum": list(ERROR_CODES)},
            "hint": {"type": "string"},
        },
    }


def _harness_identity_schema():
    identity = _identity_record_schema()
    identity["properties"]["backend"] = {
        "enum": ["ed25519-openssl", "hmac"]}
    return identity


def _harness_agent_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/harness-agent.schema.json",
        "title": ".hum harness agent record",
        "description": "Structural schema for "
                       "hum_harness.validate_agent_record. Exact "
                       "field set: unknown fields are must-reject. "
                       "Signature validity and fingerprint pinning "
                       "are validator/registry checks.",
        "type": "object",
        "required": ["format", "name", "identity", "tools",
                     "roles", "status", "registered_logical",
                     "sig"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": AGENT_FORMAT},
            "name": _str(1, 128),
            "identity": _harness_identity_schema(),
            "tools": {"type": "array", "maxItems": 1024,
                      "uniqueItems": True,
                      "items": _str(1, 128)},
            "roles": {"type": "array", "maxItems": 32,
                      "uniqueItems": True,
                      "items": _str(1, 128)},
            "status": {"enum": ["active", "revoked"]},
            "registered_logical": {"type": "integer",
                                   "minimum": 0},
            "sig": _str(1, 8192),
        },
    }


def _harness_task_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/harness-task.schema.json",
        "title": ".hum harness task record",
        "description": "Structural schema for "
                       "hum_harness.validate_task. Exact field "
                       "set: unknown fields are must-reject. "
                       "Capability attenuation, budget accounting, "
                       "and signature validity are validator "
                       "checks.",
        "type": "object",
        "required": ["format", "task_id", "title", "tool",
                     "args", "effect", "register", "assignee",
                     "delegator", "parent_task", "dependencies",
                     "budget", "cost", "created_logical",
                     "expires_logical", "capability_chain",
                     "status", "sig"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": TASK_FORMAT},
            "task_id": _str(32, 64, "^[0-9a-f]{32,64}$"),
            "title": _str(1, 256),
            "tool": _str(1, 128),
            "args": {"type": "object"},
            "effect": {"enum": list(_HARNESS_EFFECTS)},
            "register": {"enum": list(_HARNESS_REGISTERS)},
            "assignee": _str(1, 128),
            "delegator": {"anyOf": [_str(1, 128),
                                    {"const": None}]},
            "parent_task": {"anyOf": [
                _str(32, 64, "^[0-9a-f]{32,64}$"),
                {"const": None}]},
            "dependencies": {
                "type": "array", "maxItems": 256,
                "uniqueItems": True,
                "items": _str(32, 64, "^[0-9a-f]{32,64}$")},
            "budget": {"type": "integer", "minimum": 0,
                       "maximum": _HARNESS_MAX_BUDGET},
            "cost": {"type": "integer", "minimum": 0,
                     "maximum": _HARNESS_MAX_BUDGET},
            "created_logical": {"type": "integer",
                                "minimum": 0},
            "expires_logical": {"type": "integer",
                                "minimum": 0},
            "capability_chain": {"anyOf": [
                {"type": "array", "minItems": 1,
                 "maxItems": 17, "items": {"type": "object"}},
                {"const": None}]},
            "status": {"enum": list(TASK_STATUSES)},
            "sig": {"anyOf": [
                {"type": "object",
                 "required": ["signer", "signature"],
                 "additionalProperties": False,
                 "properties": {
                     "signer": _harness_identity_schema(),
                     "signature": _str(1, 8192)}},
                {"const": None}]},
        },
    }


def _harness_result_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/harness-result.schema.json",
        "title": ".hum harness result attestation",
        "description": "Structural schema for "
                       "hum_harness.validate_result. Exact field "
                       "set: unknown fields are must-reject. "
                       "Output-hash agreement and signature "
                       "validity are validator checks; an unsigned "
                       "result is schema-valid but never verifies.",
        "type": "object",
        "required": ["format", "task_id", "agent", "status",
                     "output", "error", "output_hash",
                     "logical_tick", "capability_token_id",
                     "signer", "sig"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": RESULT_FORMAT},
            "task_id": _str(32, 64, "^[0-9a-f]{32,64}$"),
            "agent": _str(1, 128),
            "status": {"enum": list(RESULT_STATUSES)},
            "output": True,
            "error": {"anyOf": [
                {"type": "object",
                 "required": ["error", "code"],
                 "additionalProperties": True,
                 "properties": {
                     "error": {"type": "string"},
                     "code": {"enum": list(ERROR_CODES)},
                     "hint": {"type": "string"}}},
                {"const": None}]},
            "output_hash": _str(64, 64, _HEX64),
            "logical_tick": {"type": "integer", "minimum": 0},
            "capability_token_id": {"anyOf": [
                _str(32, 64, "^[0-9a-f]{32,64}$"),
                {"const": None}]},
            "signer": {"anyOf": [_harness_identity_schema(),
                                 {"const": None}]},
            "sig": {"anyOf": [_str(1, 8192), {"const": None}]},
        },
    }


def _harness_signal_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/harness-signal.schema.json",
        "title": ".hum harness swarm signal",
        "description": "Structural schema for "
                       "hum_harness.validate_signal. Exact field "
                       "set: unknown fields are must-reject. "
                       "Content-id agreement, decay, and signature "
                       "validity are validator checks.",
        "type": "object",
        "required": ["format", "signal_id", "channel", "kind",
                     "strength_milli", "decay_per_tick_milli",
                     "created_logical", "expires_logical",
                     "payload", "author", "sig"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": SIGNAL_FORMAT},
            "signal_id": _str(64, 64, _HEX64),
            "channel": _str(1, 128),
            "kind": _str(1, 64),
            "strength_milli": {"type": "integer", "minimum": 1,
                               "maximum": MAX_STRENGTH_MILLI},
            "decay_per_tick_milli": {
                "type": "integer", "minimum": 0,
                "maximum": MAX_STRENGTH_MILLI},
            "created_logical": {"type": "integer",
                                "minimum": 0},
            "expires_logical": {"type": "integer",
                                "minimum": 0},
            "payload": {"type": "object"},
            "author": _harness_identity_schema(),
            "sig": _str(1, 8192),
        },
    }


def _harness_vote_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/harness-vote.schema.json",
        "title": ".hum harness quorum vote",
        "description": "Structural schema for "
                       "hum_harness.validate_vote. Exact field "
                       "set: unknown fields are must-reject. "
                       "Roster eligibility, equivocation, and "
                       "signature validity are validator checks.",
        "type": "object",
        "required": ["format", "proposal_id", "voter",
                     "choice", "logical_tick", "signer", "sig"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": VOTE_FORMAT},
            "proposal_id": _str(1, 256),
            "voter": _str(1, 128),
            "choice": _str(1, 128),
            "logical_tick": {"type": "integer", "minimum": 0},
            "signer": _harness_identity_schema(),
            "sig": _str(1, 8192),
        },
    }


def _evolve_proposal_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/evolve-proposal.schema.json",
        "title": ".hum evolve proposal record",
        "description": "Structural schema for "
                       "hum_evolve.validate_proposal. Exact field "
                       "set: unknown fields are must-reject. "
                       "Attenuation, scope coverage, base-state "
                       "agreement, and signature validity are "
                       "validator checks. Proposals are data, "
                       "never code.",
        "type": "object",
        "required": ["format", "proposal_id", "proposer",
                     "component", "kind", "operation",
                     "base_version", "base_hash", "content",
                     "content_hash", "rationale",
                     "created_logical", "expires_logical",
                     "budget", "capability_chain", "task_id",
                     "sig"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": PROPOSAL_FORMAT},
            "proposal_id": _str(32, 64, "^[0-9a-f]{32,64}$"),
            "proposer": _harness_identity_schema(),
            "component": _str(1, 128),
            "kind": {"enum": list(COMPONENT_KINDS)},
            "operation": {"enum": list(OPERATIONS)},
            "base_version": {"type": "integer", "minimum": 0},
            "base_hash": {"anyOf": [_str(64, 64, _HEX64),
                                    {"const": None}]},
            "content": {"anyOf": [_str(0, 262144),
                                  {"const": None}]},
            "content_hash": {"anyOf": [_str(64, 64, _HEX64),
                                       {"const": None}]},
            "rationale": _str(0, 512),
            "created_logical": {"type": "integer", "minimum": 0},
            "expires_logical": {"type": "integer", "minimum": 0},
            "budget": {"type": "integer", "minimum": 2},
            "capability_chain": {
                "type": "array", "minItems": 1, "maxItems": 17,
                "items": {"type": "object"}},
            "task_id": {"anyOf": [
                _str(32, 64, "^[0-9a-f]{32,64}$"),
                {"const": None}]},
            "sig": {"type": "object",
                    "required": ["signer", "signature"],
                    "additionalProperties": False,
                    "properties": {
                        "signer": _harness_identity_schema(),
                        "signature": _str(1, 8192)}},
        },
    }


def _evolve_probe_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/evolve-probe.schema.json",
        "title": ".hum evolve probe report",
        "description": "Structural schema for a stored "
                       "hum_evolve probe report. Exact field set: "
                       "unknown fields are must-reject. Score "
                       "agreement and candidate binding are "
                       "validator checks; only a stored passing "
                       "report lets apply request approval.",
        "type": "object",
        "required": ["format", "proposal_id", "suite_name",
                     "suite_hash", "base_version",
                     "candidate_hash", "baseline_score_milli",
                     "candidate_score_milli", "threshold_milli",
                     "min_gain_milli", "passed", "results",
                     "logical_tick", "probe_hash"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": PROBE_FORMAT},
            "proposal_id": _str(32, 64, "^[0-9a-f]{32,64}$"),
            "suite_name": _str(1, 128),
            "suite_hash": _str(64, 64, _HEX64),
            "base_version": {"type": "integer", "minimum": 0},
            "candidate_hash": _str(64, 64, _HEX64),
            "baseline_score_milli": {"type": "integer",
                                     "minimum": 0,
                                     "maximum": 1000},
            "candidate_score_milli": {"type": "integer",
                                      "minimum": 0,
                                      "maximum": 1000},
            "threshold_milli": {"type": "integer", "minimum": 0,
                                "maximum": 1000},
            "min_gain_milli": {"type": "integer", "minimum": 0,
                               "maximum": 1000},
            "passed": {"type": "boolean"},
            "results": {
                "type": "array", "minItems": 1, "maxItems": 256,
                "items": {
                    "type": "object",
                    "required": ["task", "passed", "weight"],
                    "additionalProperties": False,
                    "properties": {
                        "task": _str(1, 128),
                        "passed": {"type": "boolean"},
                        "weight": {"type": "integer",
                                   "minimum": 1,
                                   "maximum": 1000}}}},
            "logical_tick": {"type": "integer", "minimum": 0},
            "probe_hash": _str(64, 64, _HEX64),
        },
    }


def _evolve_version_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/evolve-version.schema.json",
        "title": ".hum evolve version record",
        "description": "Structural schema for one hash-chained "
                       "hum_evolve version record. Exact field "
                       "set: unknown fields are must-reject. "
                       "Chain linkage and hash agreement are "
                       "validator checks (history_tampered).",
        "type": "object",
        "required": ["format", "version", "parent_version",
                     "prev_hash", "state_hash", "components",
                     "change", "logical_tick", "hash"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": VERSION_FORMAT},
            "version": {"type": "integer", "minimum": 0},
            "parent_version": {"anyOf": [
                {"type": "integer", "minimum": 0},
                {"const": None}]},
            "prev_hash": _str(64, 64, _HEX64),
            "state_hash": _str(64, 64, _HEX64),
            "components": {
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "required": ["kind", "content",
                                 "content_hash"],
                    "additionalProperties": False,
                    "properties": {
                        "kind": {"enum": list(COMPONENT_KINDS)},
                        "content": _str(0, 262144),
                        "content_hash": _str(64, 64, _HEX64)}}},
            "change": {
                "type": "object",
                "required": ["kind", "proposal_id", "component",
                             "source_version", "rationale"],
                "additionalProperties": False,
                "properties": {
                    "kind": {"enum": ["genesis", "apply",
                                      "rollback"]},
                    "proposal_id": {"anyOf": [
                        _str(32, 64, "^[0-9a-f]{32,64}$"),
                        {"const": None}]},
                    "component": {"anyOf": [_str(1, 128),
                                            {"const": None}]},
                    "source_version": {"anyOf": [
                        {"type": "integer", "minimum": 0},
                        {"const": None}]},
                    "rationale": _str(0, 512)}},
            "logical_tick": {"type": "integer", "minimum": 0},
            "hash": _str(64, 64, _HEX64),
        },
    }


def _evolve_self_description_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/evolve-self-description.schema.json",
        "title": ".hum self-description record",
        "description": "Structural schema for "
                       "hum_evolve.self_description: .hum "
                       "describing .hum, generated from the "
                       "registries. Exact field set: unknown "
                       "fields are must-reject. Drift against "
                       "the generating build is "
                       "self_description_drift.",
        "type": "object",
        "required": ["format", "name", "version", "spec_version",
                     "envelope_version", "registers",
                     "register_glosses", "effects", "tools",
                     "manifest", "manifest_hash", "modules",
                     "component_kinds", "capabilities",
                     "error_codes", "schemas", "spine",
                     "description_hash"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": SELF_DESCRIPTION_FORMAT},
            "name": {"const": "hum"},
            "version": _str(1, 32),
            "spec_version": _str(1, 32),
            "envelope_version": _str(1, 32),
            "registers": {"type": "array", "uniqueItems": True,
                          "items": {"enum":
                                    list(_EVOLVE_REGISTERS)}},
            "register_glosses": {
                "type": "object",
                "additionalProperties": {"type": "string"}},
            "effects": {"type": "array", "uniqueItems": True,
                        "items": {"enum": list(_EVOLVE_EFFECTS)}},
            "tools": {
                "type": "array", "minItems": 1, "maxItems": 64,
                "items": {
                    "type": "object",
                    "required": ["name", "register", "effect",
                                 "returns", "doc", "params",
                                 "callable_via"],
                    "additionalProperties": False,
                    "properties": {
                        "name": _str(1, 128),
                        "register": {"enum":
                                     list(_EVOLVE_REGISTERS)},
                        "effect": {"enum":
                                   list(_EVOLVE_EFFECTS)},
                        "returns": _str(1, 128),
                        "doc": _str(0, 4096),
                        "params": {
                            "type": "array", "maxItems": 64,
                            "items": {
                                "type": "object",
                                "required": ["name", "type",
                                             "required",
                                             "default"],
                                "additionalProperties": False,
                                "properties": {
                                    "name": _str(1, 128),
                                    "type": _str(1, 128),
                                    "required": {
                                        "type": "boolean"},
                                    "default": True}}},
                        "callable_via": {"enum": ["hum", "api"]}}}},
            "manifest": _str(1, 65536),
            "manifest_hash": _str(64, 64, _HEX64),
            "modules": {"type": "array", "uniqueItems": True,
                        "items": _str(1, 128)},
            "component_kinds": {
                "type": "array", "uniqueItems": True,
                "items": {"enum": list(COMPONENT_KINDS)}},
            "capabilities": {
                "type": "object",
                "required": ["machine", "evolve",
                             "protocol_versions"],
                "additionalProperties": False,
                "properties": {
                    "machine": {"type": "array",
                                "items": _str(1, 128)},
                    "evolve": {"type": "array",
                               "items": _str(1, 128)},
                    "protocol_versions": {
                        "type": "object",
                        "additionalProperties": {
                            "type": "array",
                            "items": _str(1, 32)}}}},
            "error_codes": {"type": "array", "uniqueItems": True,
                            "items": {"enum": list(ERROR_CODES)}},
            "schemas": {"type": "array", "uniqueItems": True,
                        "items": _str(1, 128)},
            "spine": {
                "type": "object",
                "required": ["manifests_are_data",
                             "registered_tools_only",
                             "owner_approval_for_writes",
                             "approval_bypassed_by_evolution",
                             "fail_closed", "audited",
                             "defensive_only"],
                "additionalProperties": False,
                "properties": {
                    "manifests_are_data": {"type": "boolean"},
                    "registered_tools_only": {"type": "boolean"},
                    "owner_approval_for_writes": {
                        "type": "boolean"},
                    "approval_bypassed_by_evolution": {
                        "type": "boolean"},
                    "fail_closed": {"type": "boolean"},
                    "audited": {"type": "boolean"},
                    "defensive_only": {"type": "boolean"}}},
            "description_hash": _str(64, 64, _HEX64),
        },
    }

def _backup_schema():
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "hum/backup.schema.json",
        "title": ".hum signed state backup archive",
        "description": "Structural schema for hum_deploy "
                       "hum-backup/1 archives. Exact field set: "
                       "unknown fields are must-reject. Private "
                       "identity files are excluded by design and "
                       "named in excluded. Hash-chain and "
                       "signature validity are hum_deploy."
                       "verify_backup, not schema.",
        "type": "object",
        "required": ["format", "machine", "created_tick",
                     "entries", "excluded", "head", "signer",
                     "sig"],
        "additionalProperties": False,
        "properties": {
            "format": {"const": BACKUP_FORMAT},
            "machine": {"anyOf": [_str(1, 128),
                                  {"type": "null"}]},
            "created_tick": {"type": "integer", "minimum": 0},
            "entries": {
                "type": "array", "minItems": 1, "maxItems": 16,
                "items": {
                    "type": "object",
                    "required": ["name", "size", "sha256", "prev",
                                 "hash", "content_b64"],
                    "additionalProperties": False,
                    "properties": {
                        "name": {"enum": list(BACKUP_FILES)},
                        "size": {"type": "integer",
                                 "minimum": 0},
                        "sha256": _str(64, 64, _HEX64),
                        "prev": _str(1, 64),
                        "hash": _str(64, 64, _HEX64),
                        "content_b64": {"type": "string"}}}},
            "excluded": {"const": list(EXCLUDED_SECRET_FILES)},
            "head": _str(64, 64, _HEX64),
            "signer": {"anyOf": [{"type": "object"},
                                 {"type": "null"}]},
            "sig": {"anyOf": [_str(1, 8192), {"type": "null"}]},
        },
    }


def build_schemas() -> dict:
    """All shipped schemas, filename -> schema dict, generated from
    code constants. The checked-in ``schema/*.json`` files must
    equal this output (drift-tested)."""
    return {
        "envelope.schema.json": _envelope_schema(),
        "manifest.schema.json": _manifest_schema(),
        "bundle.schema.json": _bundle_schema(),
        "capability-token.schema.json": _capability_token_schema(),
        "identity-record.schema.json": _identity_schema(),
        "session-hello.schema.json": _session_hello_schema(),
        "algorithm-offer.schema.json": _algorithm_offer_schema(),
        "rosetta-manifest.schema.json": _rosetta_manifest_schema(),
        "error.schema.json": _error_schema(),
        "harness-agent.schema.json": _harness_agent_schema(),
        "harness-task.schema.json": _harness_task_schema(),
        "harness-result.schema.json": _harness_result_schema(),
        "harness-signal.schema.json": _harness_signal_schema(),
        "harness-vote.schema.json": _harness_vote_schema(),
        "evolve-proposal.schema.json":
            _evolve_proposal_schema(),
        "evolve-probe.schema.json": _evolve_probe_schema(),
        "evolve-version.schema.json": _evolve_version_schema(),
        "evolve-self-description.schema.json":
            _evolve_self_description_schema(),
        "backup.schema.json": _backup_schema(),
    }


# ---------------------------------------------------------------------------
# Minimal JSON Schema subset validator (see module docstring for limits)
# ---------------------------------------------------------------------------

_SUPPORTED = {
    "$schema", "$id", "$defs", "$ref", "title", "description",
    "type", "enum", "const", "required", "properties",
    "additionalProperties", "dependentRequired", "items",
    "minItems", "maxItems", "uniqueItems", "minLength", "maxLength",
    "pattern", "minimum", "maximum", "exclusiveMinimum",
    "exclusiveMaximum", "multipleOf", "allOf", "anyOf", "oneOf",
    "not", "format", "default", "examples",
}

_MAX_DEPTH = 128


def _type_ok(instance, type_name) -> bool:
    if type_name == "object":
        return isinstance(instance, dict)
    if type_name == "array":
        return isinstance(instance, (list, tuple))
    if type_name == "string":
        return isinstance(instance, str)
    if type_name == "boolean":
        return isinstance(instance, bool)
    if type_name == "null":
        return instance is None
    if type_name == "integer":
        return isinstance(instance, int) \
            and not isinstance(instance, bool)
    if type_name == "number":
        return isinstance(instance, (int, float)) \
            and not isinstance(instance, bool) \
            and math.isfinite(instance)
    return False


def validate(instance, schema, _root=None, _path="$", _depth=0):
    """Validate ``instance`` against the supported JSON Schema
    subset. Returns a list of human-readable error strings; an
    empty list means valid. Raises ValueError for a schema using
    keywords outside the subset -- never silently ignores them."""
    if _depth > _MAX_DEPTH:
        return [f"{_path}: schema/instance nesting too deep"]
    if schema is True:
        return []
    if schema is False:
        return [f"{_path}: value not allowed here"]
    if not isinstance(schema, dict):
        raise ValueError(f"schema at {_path} is not an object")
    unknown = set(schema) - _SUPPORTED
    if unknown:
        raise ValueError(
            f"unsupported JSON Schema keywords at {_path}: "
            f"{sorted(unknown)} (subset limits are documented in "
            f"hum_schema)")
    if _root is None:
        _root = schema
    errors = []

    ref = schema.get("$ref")
    if ref is not None:
        if not isinstance(ref, str) \
                or not ref.startswith("#/$defs/"):
            raise ValueError(f"unsupported $ref {ref!r}: local "
                             f"#/$defs/ only")
        target = (_root.get("$defs") or {}).get(ref[len("#/$defs/"):])
        if target is None:
            raise ValueError(f"unresolvable $ref {ref!r}")
        errors += validate(instance, target, _root, _path, _depth + 1)

    if "const" in schema and instance != schema["const"] \
            or ("const" in schema
                and isinstance(instance, bool)
                is not isinstance(schema["const"], bool)):
        errors.append(f"{_path}: must equal {schema['const']!r}")
    if "enum" in schema and not any(
            instance == choice
            and isinstance(instance, bool) is isinstance(choice, bool)
            for choice in schema["enum"]):
        errors.append(f"{_path}: {instance!r} not in enum")

    type_name = schema.get("type")
    if type_name is not None:
        names = type_name if isinstance(type_name, list) else [type_name]
        if not any(_type_ok(instance, n) for n in names):
            errors.append(f"{_path}: expected type {type_name}, got "
                          f"{type(instance).__name__}")
            return errors  # further checks would only cascade

    if isinstance(instance, str):
        if len(instance) < schema.get("minLength", 0):
            errors.append(f"{_path}: shorter than minLength "
                          f"{schema['minLength']}")
        if "maxLength" in schema \
                and len(instance) > schema["maxLength"]:
            errors.append(f"{_path}: longer than maxLength "
                          f"{schema['maxLength']}")
        if "pattern" in schema \
                and not re.search(schema["pattern"], instance):
            errors.append(f"{_path}: does not match pattern "
                          f"{schema['pattern']!r}")

    if isinstance(instance, (int, float)) \
            and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{_path}: below minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{_path}: above maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema \
                and instance <= schema["exclusiveMinimum"]:
            errors.append(f"{_path}: not above exclusiveMinimum")
        if "exclusiveMaximum" in schema \
                and instance >= schema["exclusiveMaximum"]:
            errors.append(f"{_path}: not below exclusiveMaximum")
        if "multipleOf" in schema:
            quotient = instance / schema["multipleOf"]
            if abs(quotient - round(quotient)) > 1e-9:
                errors.append(f"{_path}: not a multiple of "
                              f"{schema['multipleOf']}")

    if isinstance(instance, (list, tuple)):
        if len(instance) < schema.get("minItems", 0):
            errors.append(f"{_path}: fewer than minItems")
        if "maxItems" in schema \
                and len(instance) > schema["maxItems"]:
            errors.append(f"{_path}: more than maxItems")
        if schema.get("uniqueItems"):
            seen = []
            for item in instance:
                if any(item == s and isinstance(item, bool)
                       is isinstance(s, bool) for s in seen):
                    errors.append(f"{_path}: items are not unique")
                    break
                seen.append(item)
        if "items" in schema:
            for i, item in enumerate(instance):
                errors += validate(item, schema["items"], _root,
                                   f"{_path}[{i}]", _depth + 1)

    if isinstance(instance, dict):
        for field_name in schema.get("required", []):
            if field_name not in instance:
                errors.append(f"{_path}: missing required field "
                              f"{field_name!r}")
        properties = schema.get("properties", {})
        for field_name, subschema in properties.items():
            if field_name in instance:
                errors += validate(instance[field_name], subschema,
                                   _root, f"{_path}.{field_name}",
                                   _depth + 1)
        if "additionalProperties" in schema:
            extra = [k for k in instance if k not in properties]
            additional = schema["additionalProperties"]
            if additional is False and extra:
                errors.append(f"{_path}: unknown fields "
                              f"{sorted(extra)} (must-reject)")
            elif isinstance(additional, dict):
                for field_name in extra:
                    errors += validate(
                        instance[field_name], additional, _root,
                        f"{_path}.{field_name}", _depth + 1)
        for field_name, deps in schema.get(
                "dependentRequired", {}).items():
            if field_name in instance:
                for dep in deps:
                    if dep not in instance:
                        errors.append(
                            f"{_path}: field {field_name!r} requires "
                            f"{dep!r}")

    for i, subschema in enumerate(schema.get("allOf", [])):
        errors += validate(instance, subschema, _root, _path,
                           _depth + 1)
    if "anyOf" in schema and not any(
            not validate(instance, s, _root, _path, _depth + 1)
            for s in schema["anyOf"]):
        errors.append(f"{_path}: matches no anyOf alternative")
    if "oneOf" in schema:
        matches = sum(1 for s in schema["oneOf"]
                      if not validate(instance, s, _root, _path,
                                      _depth + 1))
        if matches != 1:
            errors.append(f"{_path}: matches {matches} oneOf "
                          f"alternatives, expected exactly 1")
    if "not" in schema and not validate(
            instance, schema["not"], _root, _path, _depth + 1):
        errors.append(f"{_path}: matches forbidden 'not' schema")
    return errors


def is_valid(instance, schema) -> bool:
    """True when :func:`validate` reports no errors."""
    return not validate(instance, schema)


__all__ = ["SCHEMA_DIALECT", "SCHEMA_VERSION", "build_schemas",
           "validate", "is_valid"]
