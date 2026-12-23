"""DRAFT — Binary v2 draft codec (not a spec, not merged).

This module is a compat shim over hum_binary_reconciled, the single
Binary v2 DRAFT wire format. The earlier standalone draft renumbered
core tags (bool=0x01+payload, int=0x02, string=0x04, bytes=0x05,
list=0x06, dict=0x07) while claiming to continue v1 — its encodings
silently transplanted into reconciled values ([] decoded as b"",
{} as [], b"" as ""), it accepted unbounded integers, and it crashed
(RecursionError/UnicodeDecodeError/AttributeError) instead of
refusing adversarial input. Two codecs for one format was the
defect; there is now exactly one. Names here are the reconciled
objects themselves, so isinstance/identity agree across modules and
every bound (canonical encoding, schema expectation, extension,
depth/node/size caps) is the reconciled bound.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
"""
from hum_binary_reconciled import (  # noqa: F401
    Decimal, Duration, ErrorValue, Extension, Refuse, SchemaBound,
    Time, decode, decode_v1, encode, frame, hash_value, manifest_hash,
    signing_bytes, unframe, verify_schema_bound,
)

__all__ = ["Decimal", "Duration", "ErrorValue", "Extension", "Refuse",
           "SchemaBound", "Time", "decode", "decode_v1", "encode",
           "frame", "hash_value", "manifest_hash", "signing_bytes",
           "unframe", "verify_schema_bound"]
