"""Rosetta archival format for .hum (v1.3).

A self-describing archive: a single bytes artifact that embeds, in
layers from most primitive to richest, everything a future machine
with zero context needs to decode it -- a bootstrap primer (counting,
bytes, framing, the SHA-256 checksum algorithm in full, the JSON data
model), the .hum specification essentials, worked examples with
golden vectors, a manifest, and the payload entries themselves.

Design rules, in line with the constitutional spine:

- Payloads are data. This layer never executes, imports, or approves
  an entry; extraction returns bytes and the owner decides what they
  mean. Entry names are validated so they cannot be path traversal,
  and this module never writes files.
- Fail closed. Corruption that redundancy cannot repair raises a
  structured ``RosettaError``; wrong data is never returned silently.
  Every section body, every payload block, every entry, the payload
  as a whole, and the archive as a whole carry SHA-256 hashes.
- No hand-rolled cryptography. Integrity is SHA-256 from ``hashlib``.
  The error-correcting code is not cryptography: repetition (mirrored
  critical sections, hash-arbitrated) plus one XOR parity block over
  the payload, both fully specified in the embedded primer so a
  stranger can re-derive them with arithmetic alone.
- No compression, deliberately. A compressor is one more algorithm a
  future decoder must re-derive exactly, and compressed data turns a
  single flipped byte into a long run of wrong output. Raw bytes
  localise damage to the block that contains it. The cost is size:
  mirrored critical sections plus a fixed primer/spec overhead (see
  ``benchmarks/rosetta_overhead.py`` for measured ratios). Archival
  longevity is worth more than compactness here.
- Deterministic. Same entries and same caller-supplied hint/note
  produce a byte-identical archive. No clock is read; the only time
  field is an optional caller-supplied ``creation_hint`` string that
  nothing interprets.
- Standalone. This module imports only the standard library and not
  even ``hum`` itself, so it can be lifted out and read alone. Its
  canonical JSON is byte-identical to ``hum._canonical`` for the
  values used here (sorted keys, no insignificant whitespace, UTF-8).

Honest limits are in SPEC-v1.3-rosetta.md section 9. In short: hashes
detect rot and naive edits, they do not authenticate -- anyone can
mint a fresh valid archive, so authenticity needs a signature layer
this version does not add. The primer assumes a decoder that can do
arithmetic, pattern matching, and (for the ASCII copy) read English;
the numeric copy removes the character-encoding assumption, not the
language one.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field

try:
    from hum_errors import ERROR_CODES
    from hum_limits import LimitsError, check_json
except ImportError:  # pragma: no cover
    from .hum_errors import ERROR_CODES
    from .hum_limits import LimitsError, check_json

ROSETTA_VERSION = "1"
HUM_VERSION = "3.7.0"

# Resource caps: a hostile archive must not allocate unboundedly.
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_ENTRY_BYTES = 16 * 1024 * 1024
MAX_PAYLOAD_BYTES = 32 * 1024 * 1024
MAX_SECTION_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_NAME_LEN = 256
MAX_SECTIONS = 8192
MAX_HEADER_BYTES = 512
BLOCK_SIZE = 4096

ENTRY_KINDS = ("manifest", "envelope", "bundle", "identity",
               "audit", "data")
CRITICAL_SECTIONS = ("primer-ascii", "primer-numeric",
                     "spec-essentials", "examples", "manifest",
                     "parity")
DEFAULT_MIGRATION_NOTE = (
    "hum_rosetta format 1. A future format 2 must keep a format-1 "
    "reader: primer, framing, and hashes in this archive are frozen. "
    "Unknown versions and unknown manifest fields fail closed.")

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEADER_RE = re.compile(
    r"^@@HUM-ROSETTA-SECTION 1 name=([A-Za-z0-9][A-Za-z0-9._:/-]*) "
    r"copy=([01]) length=([0-9]{1,10}) sha256=([0-9a-f]{64})$")
_TRAILER_RE = re.compile(
    r"^@@HUM-ROSETTA-END 1 length=([0-9]{1,12}) "
    r"sha256=([0-9a-f]{64}) sections=([0-9]{1,6})$")
_SECTION_MAGIC = b"@@HUM-ROSETTA-SECTION "
_TRAILER_MAGIC = b"@@HUM-ROSETTA-END "


class RosettaError(Exception):
    """Structured error with a stable machine-readable ``code``,
    matching the .hum error convention without importing ``hum``."""
    code = "rosetta_error"

    def __init__(self, message="", code=None):
        super().__init__(message)
        if code:
            self.code = code

    def to_dict(self):
        return {"error": str(self), "code": self.code}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value) -> bytes:
    """Canonical JSON bytes: object keys sorted, no insignificant
    whitespace, UTF-8, finite numbers only, string keys only. Same
    rules as the .hum envelope canonical encoding."""
    # Iterative + bounded (v1.7): deep/huge values refuse cleanly
    # instead of RecursionError.
    try:
        check_json(value, max_depth=64, max_nodes=1_000_000,
                   max_total_chars=MAX_MANIFEST_BYTES,
                   max_string_chars=MAX_MANIFEST_BYTES,
                   max_key_chars=4096, max_int_bits=4096)
    except LimitsError as exc:
        raise RosettaError(str(exc), code="bad_entry") from exc
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (ValueError, UnicodeEncodeError) as exc:
        raise RosettaError(f"value is not canonicalizable: {exc}",
                           code="bad_entry") from exc


# ---------------------------------------------------------------------------
# Bootstrap primer. This text is embedded verbatim in every archive,
# twice: once as ASCII (primer-ascii) and once as decimal byte values
# (primer-numeric). It must stay pure ASCII so the two encodings are
# trivially cross-checkable.
# ---------------------------------------------------------------------------

PRIMER_TEXT = """\
HUM ROSETTA PRIMER -- READ THIS FIRST
=====================================
This archive teaches you to read itself. It assumes only counting,
addition, and pattern matching. A second copy of this exact text,
as decimal numbers (section primer-numeric, at the end), covers the
case where these symbols are unknown to you.

1. COUNTING
-----------
One mark is one: |  Two: ||  Three: |||  Four: ||||  Five: |||||
Ten marks: ||||||||||  Zero is no marks; we write 0. Grouping marks
by ten gives decimal numbers. Symbols 0 1 2 3 4 5 6 7 8 9 are counts
zero to nine. Number ab means a groups of ten plus b: 42 = 4*10+2.
Number abc means a*100 + b*10 + c. All lengths here are decimal.

2. BITS AND BYTES
-----------------
A bit is 0 or 1. Eight bits make one byte, value 0 to 255: bits left
to right are worth 128, 64, 32, 16, 8, 4, 2, 1. Example: 01000001
= 64+1 = 65. The archive is a sequence of bytes; the first is at
position 0. Hexadecimal writes a byte as two symbols from
0123456789abcdef worth 0..15 each: 65 decimal is 41 hex (4*16+1).

3. CHARACTERS (ASCII)
---------------------
Text byte values: space=32, !=33, "=34, #=35, $=36, %=37, &=38,
'=39, (=40, )=41, *=42, +=43, ,=44, -=45, .=46, /=47, 0..9 are
48..57, :=58, ;=59, <=60, ==61, >=62, ?=63, @=64, A..Z are 65..90,
[=91, backslash=92, ]=93, ^=94, _=95, `=96, a..z are 97..122,
{=123, |=124, }=125, ~=126. Newline is byte 10, ending a line.
Bytes above 127 in text are UTF-8: 110xxxxx starts a 2-byte
character, 1110xxxx a 3-byte one, 11110xxx a 4-byte one, following
bytes start 10xxxxxx, and the x bits joined are the character
number. Primer and specification use only bytes below 128.

4. THE NUMERIC COPY OF THIS PRIMER
----------------------------------
Section primer-numeric holds this same text as decimal byte values,
each exactly three digits with leading zeros, 16 values (48 digits)
per line. Example: 072085077 is values 072 085 077, letters H U M.
Decoding must give this text byte for byte. The two encodings are
each other's mirror, at opposite ends of the archive: if one is
damaged, rebuild it from the other and check its hash (section 6).

5. FRAMING
----------
After a short banner: a sequence of sections, then two identical
trailer lines. A section is exactly:
  @@HUM-ROSETTA-SECTION 1 name=NAME copy=C length=L sha256=H
  <exactly L bytes of body>
  @@END-SECTION NAME C
Header is one line ending in newline. NAME uses letters, digits,
and . _ / : - with no space. C is 0 (first copy) or 1 (mirror).
L is body length in decimal. H is 64 hex symbols: SHA-256 (section
6) of the body only. After the body: one newline, the footer line,
a newline. A body may contain any bytes, even text like a header;
inside a body trust L, not pattern matching.
Names: primer-ascii, primer-numeric (this primer, two encodings),
spec-essentials (the .hum rules), examples (worked examples),
manifest (JSON, section 7, listing each payload entry with size and
hash), parity (error correction, section 8), entry:NAME per payload
entry. Critical sections appear twice (copy 0 near the start, copy
1 near the end) except the primer pair above. Entries appear once,
protected by parity. Trailer, written twice at the very end:
  @@HUM-ROSETTA-END 1 length=T sha256=H sections=S
T = bytes before the first trailer line, H = SHA-256 of those T
bytes, S = number of sections. No trailer at the end means the
archive was truncated: refuse it.

6. SHA-256, THE CHECKSUM
------------------------
SHA-256 maps any bytes to 32 bytes (64 hex symbols). It detects
damage; it does not prove who made the archive. Arithmetic is
modulo 2^32. ROTR(x,n) rotates 32 bits right by n; SHR shifts right
filling zeros; XOR: 0^0=0, 0^1=1, 1^0=1, 1^1=0; AND OR NOT usual.
Padding: append byte 128, then zero bytes until length is 8 short
of a multiple of 64, then original length in bits as 8-byte
big-endian (most significant byte first). Each 64-byte block splits
into 16 big-endian 32-bit words W[0..15]; for i in 16..63:
  s0 = ROTR(W[i-15],7) XOR ROTR(W[i-15],18) XOR SHR(W[i-15],3)
  s1 = ROTR(W[i-2],17) XOR ROTR(W[i-2],19) XOR SHR(W[i-2],10)
  W[i] = W[i-16] + s0 + W[i-7] + s1
Start H (hex):
H = 6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19
Per block set a..h = H[0]..H[7]; repeat for i in 0..63:
  S1 = ROTR(e,6) XOR ROTR(e,11) XOR ROTR(e,25)
  ch = (e AND f) XOR ((NOT e) AND g)
  t1 = h + S1 + ch + K[i] + W[i]
  S0 = ROTR(a,2) XOR ROTR(a,13) XOR ROTR(a,22)
  maj = (a AND b) XOR (a AND c) XOR (b AND c)
  t2 = S0 + maj
  h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2
Then add a..h into H[0]..H[7]. Constants K (hex):
K = 428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da 983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85 a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2
Final H as 8 hex symbols per word is the hash. Check: SHA-256 of
empty input is
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
and of bytes 97 98 99 (abc) is
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

7. JSON, THE DATA MODEL
-----------------------
Manifest and examples are JSON: values null, true, false, number
(decimal, optional minus/fraction/exponent), string in double
quotes (escapes \\" \\\\ \\/ \\b \\f \\n \\r \\t, \\uXXXX hex character
number), array [value, value], object {"key": value} with string
keys. Canonical JSON, for every hash over JSON in .hum: keys sorted
by UTF-8 bytes, no spaces except inside strings, UTF-8 strings with
only required escapes, finite numbers. Example:
{"b":1,"a":[true,null]} canonicalises to {"a":[true,null],"b":1}.

8. ERROR CORRECTION: MIRRORS AND XOR PARITY
-------------------------------------------
If copy 0 of a critical section fails its hash and copy 1 passes,
use copy 1, and reverse. Both fail: refuse, never guess. Primer:
rebuild either encoding from the other, then check the hash.
Parity: join entry bodies in manifest order (the payload), cut into
4096-byte blocks, pad the last with zero bytes to 4096. Parity body
is 4096 bytes; byte j is XOR of byte j of every block. Manifest
lists SHA-256 of each padded block. A block whose hash matches is
good. Exactly one bad/missing block equals parity XOR all good
blocks; verify its hash after repair. Two or more bad: refuse.
Empty payload: no blocks, empty parity.

9. HOW TO DECODE
----------------
1. Check a trailer ends the archive; note T, H, S.
2. Scan for section headers; read L body bytes and footer. A copy
   is good only if SHA-256(body) equals its header hash. Skip a
   body by L even if its hash fails.
3. Take a good manifest copy; both good copies must agree. Read
   entries, block hashes, critical-section hashes from it.
4. For each critical section take a good copy also matching the
   manifest hash; rebuild primer from its other encoding if needed;
   cross-check the two primer encodings.
5. Check each entry size/hash against the manifest. Repair at most
   one bad payload block with parity; re-check entry hashes and
   whole-payload hash.
6. Anything needed still bad or missing: refuse. Report repairs;
   never return wrong bytes quietly.
Enforce limits: archive <= 67108864 bytes, entries <= 4096, entry
<= 16777216 bytes, payload <= 33554432 bytes, names <= 256 chars
with no ".." part. Refuse larger instead of allocating for it.
Then read spec-essentials and examples to learn .hum itself.
"""

# ---------------------------------------------------------------------------
# .hum specification essentials, embedded verbatim. Enough to
# implement a conforming peer's data formats and safety spine; it is
# not the full prose specifications.
# ---------------------------------------------------------------------------

SPEC_TEXT = """\
HUM SPECIFICATION ESSENTIALS (embedded in every Rosetta archive)
================================================================
Hum is a synthetic-first harness language for machine-to-machine
conversation. Machines register tools, describe them in manifests
(data, never code), and call each other's tools through declared
envelopes. The receiver runs a tool only under its own harness: its
own approval, audit, sentinel. No machine surrenders its substrate.

1. CONSTITUTIONAL SPINE (non-negotiable)
----------------------------------------
- Manifests are data, never code. Parsing executes nothing.
  Envelopes/gossip can only name tools the receiving owner already
  registered; else refused, code unknown_tool.
- Writes require owner approval: the approver affirms each write
  call with exact bound arguments; no approver means writes refused
  (approval_required). Every registration, call, denial, quarantine,
  and error is audit-logged.
- Fail closed: malformed input, unknown versions/fields, bad
  signatures, corrupt state refused with structured error codes.
- Defensive only: a sentinel may quarantine hostile argument
  verbiage inside the owner's own harness (real tool never runs,
  attempt ledgered). It never intercepts third-party traffic.
- Identity held outside the self: identity record/fingerprint are
  pinned by peers; a changed identity for a known name is rejected
  (identity_changed). Kill switch HUM_KILL_SWITCH=1 refuses all
  wrapped calls immediately.

2. REGISTERS, EFFECTS, LATTICE
------------------------------
Registers: .san humble-stateful least-privilege declared+approved;
.kun direct initiating; .chan receiving/channel/streaming; .hum
composition, harness over harness. Effects: read, write (approval
gated, .san), channel (streams items). Lattice: 9 intents x 9
substrates = 81 cells 0..80; an envelope may carry its cell. Base:
a machine thinks in base 2..36 (default 9), lossless translation.

3. MANIFESTS
------------
One tool per line:
  .san relay(signal, to: comrads) { hold frequency }
  .kun fetch_signal(channel: string, limit: integer) -> array
Grammar: REGISTER NAME '(' params ')' ('->' TYPE)? ('{' words '}')?
Params comma-separated name or name: type; types string, integer,
number, boolean, array, object, any. Duplicate tool/param refused
(duplicate_tool, duplicate_param). Parse-render-parse must
round-trip. Caps: 1000000 chars, 4096 per line. No code in a
manifest, ever.

4. ENVELOPES
------------
JSON object. Field "hum" is "0.2" (current) or "0.1" (legacy,
accepted); else bad_version. Call fields: hum, from (non-empty
sender), tool (non-empty), args (object, default {}), register
(one of four, default .kun), base (int 2..36, default 9), cell
(optional int 0..80), identity (optional int), ts (optional finite
number), nonce (optional string), hops/max_hops (ints 0..64, hops
<= max_hops else hop_limit), path (<=64 distinct names; repeat is
loop_detected). A boolean is never an integer. Reply: hum, from,
tool, plus result or error object {"error": msg, "code": code}
with optional "hint". Transport bodies capped at 1000000 bytes.
Streaming (.chan) replies: newline-delimited JSON items, ending
with end/error item. Strict argument validation: unknown_arg,
missing_arg, duplicate_arg, type_error refused; only lossless
coercion (string "42" for integer), nothing silently mangled.

5. CANONICAL ENCODING, SIGNING, IDENTITY, SEALING
-------------------------------------------------
Canonical JSON (primer section 7) is the byte form hashes and
signatures cover. Canonical binary (v1.6) is the second canonical
form, for constrained links: one tag byte per value (00 null, 01
false, 02 true, 03 int, 04 float, 05 string, 06 bytes, 07 list,
08 dict), minimal LEB128 varints, ints zigzag signed-128-bit,
floats finite IEEE 754 binary64 big-endian (-0.0 normalises to
+0.0; NaN/infinity refused), strings/keys UTF-8 unnormalised,
dict keys strictly increasing by UTF-8 bytes, strict decoder
(overlong varints, unsorted/duplicate keys, trailing bytes,
invalid UTF-8, reserved tags, over-cap size/depth/nodes refused).
One value, one byte string, identical in every language. Hashes
and signatures over it cover ".hum/binary-canonical/v1" + NUL +
encoding -- a domain prefix canonical JSON never carries, so the
two signature domains cannot cross. sig = HMAC-SHA256(secret, canonical(envelope
without sig)) hex; receivers with a secret or require_signature
refuse unsigned/badly signed (signature_error), constant-time
compare. Origin signing covers envelope minus relay-mutable fields
(sig, origin_sig, hop_sigs, hops, path, from), surviving relay;
relays append hop signatures. Identity backends: ed25519-openssl
(real library) or hmac (fingerprint pins; verification needs the
pairwise secret). Handshakes pin fingerprints TOFU-style; signed
revocations gossip and are checked (identity_revoked); rotation is
a signed statement verified before re-pinning. Replay protection:
nonce cache + timestamp window (replay_detected, stale_envelope).
Sealed payloads hide args/results from relays (ephemeral X25519 +
HKDF-SHA256 + AES-256-CTR/HMAC encrypt-then-MAC; no hand-rolled
primitive); metadata stays visible. Forward-secret sessions:
per-session ephemeral keys, directional keys, increasing sequence
numbers, rekey epochs; hellos identity-signed, verified against
pins before key derivation. Algorithm agility (v1.5): every
algorithm has a stable registry id with purpose class and status
(current, legacy-verify-only, deprecated, reserved-future); peers
exchange offers per purpose and select the strongest common id at
or above the local policy floor; unknown/reserved ids and
below-floor selections fail closed; the negotiated transcript is
identity-signed, so stripping strong options in flight is detected
(downgrade_stripped), never obeyed. Hybrid key establishment
(x25519+ml-kem-768) combines both shared secrets via HKDF-SHA256;
hybrid signatures (ed25519+ml-dsa-65) require both to verify.
ML-KEM/ML-DSA come from a real library backend where available
(Go stdlib; SLH-DSA via OpenSSL >= 3.5) and are reserved-only where not.
No hand-rolled cryptography, ever: an unavailable primitive is a
recorded dependency, not a fake.

6. ERROR CODES (stable strings; branch on code, not prose)
----------------------------------------------------------
Core: hum_error, approval_required, validation_error,
envelope_error, signature_error, ssrf_blocked, timeout,
identity_changed, replay_detected, rate_limited, identity_revoked,
decrypt_failed, unknown_tool, unknown_arg, missing_arg,
duplicate_arg, too_many_args, type_error, bad_version, bad_field,
bad_args, bad_register, bad_base, bad_cell, bad_identity, bad_ts,
bad_nonce, bad_sig, bad_hops, hop_limit, bad_path, loop_detected,
bad_manifest, duplicate_tool, duplicate_param, bad_param,
bad_param_type, too_large, private_address, url_credentials,
dns_error, remote_unreachable, encryption_required,
encryption_unavailable, crypto_unavailable, bad_sealed,
wrong_recipient, bad_session, session_closed,
session_identity_error, session_not_established,
session_rekey_required, session_replay, origin_signature_error,
hop_signature_error, missing_secret, missing_nonce, bad_secret,
bad_backend, bad_rotation, manifest_drift, ledger_tampered,
ledger_unreadable, encyclopedia_tampered, encyclopedia_unreadable,
state_corrupt, state_unreadable, circuit_open, async_tool,
parse_error, round_trip_failed, bad_entry, bad_max_bytes, bad_name,
bad_payload, bad_peer, bad_queue_size, bad_rate, bad_recipient,
bad_scheme, bad_state_dir, bad_timeout, bad_tool, bad_tool_doc,
bad_tools, bad_url, unknown_peer, too_deep, audit_unavailable,
approval_error, result_too_large, too_many_peers,
too_many_sessions, bad_reply, too_many_connections.
Bundle: bad_bundle, bad_bundle_version, bundle_tampered,
bundle_too_large, bad_fragment, fragment_missing, bad_clock,
bad_signature, store_full, quota_exceeded, custody_refused,
bundle_expired, unknown_bundle, store_corrupt, store_io,
custody_ack_untrusted.
Rosetta: rosetta_error, bad_archive, bad_rosetta_version,
truncated_archive, corrupt_archive, unrecoverable_archive,
ambiguous_archive, archive_too_large, bad_entry,
bad_manifest_section, primer_mismatch.
Algorithms: unknown_algorithm, algorithm_purpose_mismatch,
algorithm_not_negotiable, malformed_offer, no_common_algorithm,
below_policy_floor, downgrade_stripped, transcript_mismatch,
malformed_confirmation, bad_confirmation_signature,
bad_hybrid_secret, malformed_share, pq_unavailable,
pq_operation_failed, bad_policy.
Binary: bad_binary, binary_type, binary_int_range, binary_float,
binary_bad_utf8, binary_bad_tag, binary_noncanonical,
binary_truncated, binary_trailing, binary_too_large,
binary_too_deep, bad_binary_frame.

7. BUNDLES (delay-tolerant, hum_bundle format "1")
--------------------------------------------------
A bundle wraps one opaque envelope for store-carry-forward across
latency/partitions, no shared wall clock. Immutable core:
hum_bundle, kind (data, fragment, custody-ack), source, destination,
created {node, lamport, vector}, lifetime {max_hops, max_age},
priority (bulk < normal < expedited), custody, payload,
payload_size, fragment. bundle_id = SHA-256 hex of canonical core.
Relay-mutable hops_remaining, age, custodian, wall_hint sit outside
the core, range-checked; wall_hint is never read for a decision.
Lamport: tick locally, on receipt max(local, remote)+1, total order
(lamport, node). Vector: component-wise max merge; compare gives
before/after/equal/concurrent. Bounded stores (count, bytes,
per-source quota); eviction expired then lowest-priority/oldest,
never custody-held or higher-priority-than-incoming. Custody:
accept moves responsibility with a custody-ack; refuse leaves it
with sender, explicitly. Anti-entropy transfers only missing
bundles. Fragmentation: per-fragment + whole-payload hashes, no
partial delivery, rebuilt bundle must hash to original id.
Hash-only bundles are tamper-evident, not authentic; optional
signing reuses machine identity over the core.

8. CAPABILITY MODEL
-------------------
Capability = registered tool on the owning machine + arguments
validating against declared params + register/effect owner policy
allows + approval for writes + configured signature/identity/
encryption/rate-limit/circuit-breaker policy. Delegation never
widens it: routing never bypasses the owner's approval/signing,
gossip carries definitions as data (never callables), a relay
cannot widen a bundle budget or alter content without breaking its
id. Rate limits: per-peer/per-tool token buckets (rate_limited).
Circuit breakers per peer, half-open probes (circuit_open).

9. VERSIONING, SPEC FREEZE, MIGRATION (v1.8)
---------------------------------------------
Package and envelope versions tracked separately. Envelope 0.2
current, 0.1 accepted. Unknown versions fail closed. Formats carry
explicit versions (hum, hum_bundle, hum_capability, hum_rosetta,
session/sealed/binary/algorithms v1). SPEC-v1.8 is the single
frozen consolidated specification; it changes only as a new spec
version with a migration note. Handshakes advertise supported
versions per format; peers agree the highest common version or
refuse (version_not_negotiable), never silently misinterpret.
Unknown fields: envelopes, session hellos, and sealed payloads
are must-ignore (ignore unknown fields (but signatures/AAD cover them, so tampering
still breaks verification); bundles, capability tokens, algorithm
offers, identity records, and Rosetta manifests are must-reject
(reject unknown fields). Historical artifacts translate forward with a report of
every lossy step (envelope/reply/handshake 0.1, manifest v0
'@register' spelling, bundle wrapping a 0.1 payload); signatures
never survive translation. A version is read while supported;
removal needs a major package version, a migration note, and the
translator retained one further major version. Machine-readable
JSON Schemas for every wire format ship in schema/ and are
generated from code constants so they cannot drift silently.

10. RESOURCE BOUNDS AND CHAOS RULES (v1.7)
------------------------------------------
Every externally influenced allocation, loop, and recursion is
bounded and refuses before large allocation (too_large, too_deep):
envelope <= 1000000 chars total, depth <= 64, nodes <= 100000,
names/tools/nonces <= 256 chars, signatures/keys <= 8192 chars,
manifest <= 1000000 chars and <= 4096 tools, batch <= 1024 calls,
peers/sessions <= 1024 each (too_many_peers, too_many_sessions),
known definitions <= 16384, stream items <= 100000, sealed
plaintext/ciphertext/padding <= 16 MiB, session seq < 2^63,
capability chain <= 17, bundle payload <= 1000000 bytes, archive
<= 64 MiB. Declared lengths are checked against actual remaining
bytes before decoding. Exactly-once: signed envelopes are
replay-checked; a duplicated unsigned write envelope with nonce+ts
is deduped (replay_detected), unsigned reads keep legacy replay;
bundles deliver once (duplicate status, no payload); custody acks
from the wire must be signed (custody_ack_untrusted). Audit: a
write whose ledger cannot be written refuses before execution
(audit_unavailable); approver refusal/exception/timeout refuses
(approval_required, approval_error). Persistence is atomic;
corrupt trust/store/tracker state refuses (state_corrupt,
store_corrupt) and never silently resets. Logical clocks govern
bundle lifetime and capability expiry; wall hints never grant
authority. Floods meet rate limits/quotas (rate_limited,
quota_exceeded, store_full) with legitimate peers still served.

12. SPEC-v3.0 CONSOLIDATION + HUM-CORE PRIMER (v3.3.0)
-------------------------------------------------------
SPEC-v3.0.md is the single frozen consolidated specification. It
supersedes SPEC-v1.8.md and the per-feature specs v1.2-v2.9 as the
current spec; those files remain as historical record and are
normative only where SPEC-v3.0 incorporates them by reference. No
wire format changed in the consolidation: envelope 0.2 (0.1 read),
bundle/capability/session/sealed/binary/algorithms/Rosetta format
1, schema set 1.8, error registry and algorithm registry ids,
strengths, and statuses are exactly as in 2.9.0. Handshakes now
advertise spec versions ["1.8", "3.0"] and current spec "3.0"; a
2.x peer and a 3.0 peer negotiate spec 1.8 and exchange identical
bytes on every wire surface. Migration v2.x to v3.0 is therefore:
upgrade the package, keep every artifact, key, pin, ledger, store,
and token; nothing is re-issued and no signature is invalidated.
The only bytes that change are self-describing ones that name the
version: handshake spec_version/versions, Rosetta manifest
hum_version, and these essentials (archive format still 1).
Surfaces consolidated in SPEC-v3.0: envelope and replies, manifest
grammar and GBNF, canonical JSON and canonical binary, signing,
identity, sealing, sessions (v1 and transcript-bound session-v2),
capability tokens, algorithm registry and PQ negotiation, bundles
and routing/custody, sandbox capability matrix, observability
(OTLP/JSON, health), poly-verbiage codegen and compiled binaries,
INFRAS testnet design layer, Rosetta archive, resource bounds,
unknown-field rules, error/algorithm/schema/grammar registries,
version negotiation and migration, conformance and hum-core.
INFRAS remains design plus testnet prototype only: no token
launch, no sale, no mainnet, no promise of value to anyone. Its
ledger entries, Merkle proofs, commitments, nullifiers, metering
hooks, and finality reporting are specified so a stranger can
audit a testnet trace end to end; finality reporting is not
consensus, and privacy is commitment privacy, not zero-knowledge
proofs. Sandbox mechanisms are capability-detected per platform
and fail closed when a required mechanism is unavailable;
observability export is bounded, drop-counted, and never blocks a
tool call, and health/readiness stays authenticated-by-design.

HUM-CORE/1 STRANGER PRIMER: the smallest honest .hum peer. To
reimplement hum-core from this archive alone, build in this order
and prove each step against the examples section and, if you have
them, the 110 hum-core conformance vectors (of 173 full):
(1) Canonical JSON (primer section 7) and canonical binary
(section 5 above): one value, one byte string, strict decoder.
All 61 binary vectors are core; byte-exactness is the hard part.
(2) Manifest parser for the four registers (.san/.kun/.chan/.hum)
with round-trip rendering; manifests are data, never code.
(3) Envelope validation in order: bounds, version (emit 0.2,
accept 0.1/0.2, else bad_version), field shape, signature/
identity/replay policy, tool lookup (unknown_tool). Defaults
args {}, register .kun, base 9; cell 0..80 when present; unknown
envelope fields must-ignore but signature-covered; argument
validation lossless-coercion only, boolean is never an integer.
(4) HMAC-SHA256 signing (sig over canonical JSON, sig_bin over
domain-prefixed canonical binary), constant-time compare, refuse
unsigned across a trust boundary (signature_error); identity
records, fingerprint pinning, identity_changed refusal,
revocation shape, nonce+timestamp replay guard. Ed25519 only
from a real library; HMAC identity is the labelled weaker
fallback. No hand-rolled cryptography, in core or anywhere.
(5) The spine, with no core exemption: registered tools only,
owner approval for every write (no approver, no write), audit
every call/denial (cannot audit, refuse writes,
audit_unavailable), fail closed with registered error codes,
kill switch, defensive sentinel only inside your own harness.
Execute read/write in .san/.kun; parse but refuse to execute
.chan streaming and .hum composition. Refuse, never ignore,
extensions you do not implement: sealed payloads, sessions,
bundles, Rosetta, capability tokens, PQ/hybrid algorithm offers
(classical ids only, below-floor/unknown/reserved refused).
Enforce the section 10 bounds or tighter local caps with the same
error codes, never looser for externally influenced input.
Claim exactly what you proved: "hum-core/1 (SPEC 3.0), 110/110
profile vectors" only when measured; never claim full .hum
conformance (173/173) for a core peer.

13. HARNESS ORCHESTRATION (v3.2.0)
------------------------------------------
SPEC-v3.2-harness.md is the additive harness profile beside the
frozen SPEC-v3.0: SPEC_VERSION stays 3.0 and every pre-3.2 wire
format is byte-unchanged. hum_harness.py coordinates registered
agents and registered tools only -- no autonomous external
action, task/signal/vote records are data never code, execution
only through the owner's executor under the owner's spine.
Agent records bind a name to a pinned identity fingerprint and
are signed proof of possession. Delegated tasks carry a
capability token narrowed by attenuation (scope, effects,
registers, expiry, uses, depth only shrink), a budget deducted
from the parent's remaining budget, and an expiry no later than
the parent's. The task graph schedules deterministically
(topological, lexicographic tie-break), refuses cycles, and
blocks dependents of failed tasks without executing them.
Results are signed attestation envelopes verified against the
registered fingerprint; unsigned results never verify. The
stigmergy signal board holds signed signals whose integer
milliunit strength decays linearly over logical ticks (no wall
clock); merge is verified set union and boards cross partitions
inside DTN bundles. Quorum voting is m-of-n signed votes with
equivocation detection: a voter signing two choices is excluded
from the tally and both votes are kept as evidence -- attributable
agreement, not Byzantine consensus. Every harness write needs
owner approval, is audited by hash, and fails closed. Budgets
are abstract accounting units; no token, sale, mainnet, or value
promise is added by the harness.

14. RECURSIVE SELF-IMPROVEMENT (v3.3.0)
------------------------------------------
SPEC-v3.3-evolve.md is the additive evolve profile beside the
frozen SPEC-v3.0: SPEC_VERSION stays 3.0 and every pre-3.3 wire
format is byte-unchanged. hum_evolve.py is the harness improving
the harness inside the spine. Components (manifests, policies,
prompts-as-data, tool registrations) are versioned data. A
proposal is signed, capability-attenuated data -- never code --
probed in a sandbox against a scored declarative task suite
before approval is requested; only a stored passing probe lets
apply ask. Apply and rollback are .san writes requiring owner
approval, fail-closed: evolution never bypasses approval, never
mints or widens a capability, and cannot redefine the reserved
evolve.* surface. Proposer tokens cover evolve.propose only;
budget and expiry are enforced via hum_harness delegation
(attenuated token, deducted budget, narrowed expiry). Applied
versions form an append-only hash-chained history; rollback to
any prior version appends a new version with byte-identical
component bytes, and tampered history refuses. Self-description
(hum-self-description/1) generates the .hum manifest describing
.hum itself -- tools, registers, capabilities, modules, error
registry, schemas -- from the registries, drift-tested; a
machine can handshake with itself and enumerate its own surface.
No token, sale, mainnet, or value promise is added by evolution.

15. DEPLOYMENT + DISASTER RECOVERY (v3.4.0)
------------------------------------------
SPEC-v3.4-deploy.md is the additive deploy profile beside the
frozen SPEC-v3.0: SPEC_VERSION stays 3.0 and every pre-3.4 wire
format is byte-unchanged. hum_deploy.py generates and validates
deployment templates (minimal non-root Dockerfile fetching only
its base image at build, hardened systemd unit, launchd plist;
no personal paths, no baked secrets; rendering deploys nothing).
hum backup produces a signed, hash-chained hum-backup/1 archive
of machine state (state, manifest, audit ledger, encyclopedia);
private identity files are excluded by design and named in the
archive, so a backup is never a key-exfiltration format --
restore without the owner re-supplying identity from their own
vault yields the same state under a new identity, labelled, and
peers re-pin out of band. Restore is an owner-approved write:
tampered archives refuse before any byte lands, non-empty
targets refuse without explicit force, files land atomically,
and audit-ledger chain continuity is re-verified. Upgrade from
v2.1-era artifacts runs the real migration translators with
lossy steps reported; downgrade that would silently drop
features refuses (downgrade_unsafe). The chaos drill suite
(kill-mid-write, disk-full audit, clock jump, partition heal)
measures the real code paths; runbook entries carry the
measured outcomes. No token, sale, mainnet, or value promise is
added by deployment maturity.

16. LANGUAGE EXPANSION TIER (v3.5.0)
-----------------------------------
SPEC-v3.5-languages.md is the additive language profile beside
the frozen SPEC-v3.0: SPEC_VERSION stays 3.0 and every pre-3.5
wire format is byte-unchanged. docs/LANGUAGES.md is the tier
table: Python reference; TypeScript/Go/Rust/C/C++ executed
(binary codec 61/61 vectors each); PHP/Ruby/Solidity/HTML
golden-or-declarative with toolchains absent on the build host,
listed unavailable-with-reason by the conformance runner, never
counted as pass. Ruby (owner direction: Ruby first) is a typed
skeleton client over caller transport callables plus a canonical
binary codec (sdk/ruby/hum_binary.rb) mirroring Python semantics
and error codes; serialisation fails closed. Solidity/EVM is
the first blockchain-imperative target: a contract interface
plus an abstract spine-adapter contract where a .san write
function never executes the write -- it records a pending
request, owner approval is recorded on-chain (onlyOwner,
capability never substitutes), and executeWrite requires that
approval plus a capability check before the derived hook runs;
the capability hook defaults to false, every call emits an
audit event, and no function accepts or moves Ether or tokens.
Planned blockchain-imperative languages (Move, Cairo, Vyper,
Tact, Anchor, CosmWasm) follow the same spine-adapter pattern
and claim nothing until implemented and measured. No token
launch, sale, mainnet, or value promise is added by language
expansion; INFRAS remains design/spec/testnet only.

17. LANGUAGE EXPANSION BATCH 2 (v3.6.0)
--------------------------------------
SPEC-v3.6-languages.md is the additive profile for Move
(Aptos-style module + spine resource; Sui's object model
differs and no Sui claim is made), Vyper (contract; internal
hooks fail closed, no inheritance), and Cairo (Starknet
interface trait + contract module). SPEC_VERSION stays 3.0 and
every pre-3.6 wire format is byte-unchanged. Each target
follows the Solidity spine-adapter pattern: a .san write
function never executes the write -- it records a pending
request, owner approval is recorded in state (owner-only,
capability never substitutes), and execute_write requires that
approval plus a capability check before the operator hook
runs; the capability hook defaults to false, every call emits
an audit event, ownership transfer is two-step, and no
function accepts or moves coins, Ether, tokens, or value. All
three are golden/structure tested only on the build host (no
Move, Vyper, or Cairo toolchain), listed
unavailable-with-reason by the conformance runner, never
counted as pass. Tact and Anchor remain planned
and claim nothing. No token launch, sale, mainnet, or value
promise is added; INFRAS remains design/spec/testnet only.

18. LANGUAGE EXPANSION BATCH 3 (v3.7.0)
--------------------------------------
SPEC-v3.7-languages.md is the additive profile for CosmWasm
(Rust entry points: instantiate/execute/query; ExecuteMsg one
variant per tool plus spine variants, QueryMsg getters only).
SPEC_VERSION stays 3.0 and every pre-3.7 wire format is
byte-unchanged. Execute rejects attached funds outright; a
.san write variant never executes the write -- it records a
pending request, owner approval is recorded in state
(owner-only, capability never substitutes), and ExecuteWrite
requires that approval plus a capability check before the
operator hook runs; the capability hook defaults to false,
every execute emits an audit event, ownership transfer is
two-step, reads run through execute so they are capability-
checked and audit-logged, and no function accepts or moves
tokens or value. Golden/structure tested only on the build
host (no CosmWasm toolchain/deps), listed
unavailable-with-reason by the conformance runner, never
counted as pass. Tact and Anchor remain planned and claim
nothing. No token launch, sale, mainnet, or value promise is
added; INFRAS remains design/spec/testnet only.
"""

# Section 11 is generated from the authoritative registry
# (hum_errors) so the embedded essentials can never drift from the
# codes the code emits; a test asserts every registered code
# appears here and no unregistered code is listed as registered.
def _error_registry_section() -> str:
    lines = ["", "11. ERROR CODE REGISTRY (v3.0, complete)",
             "------------------------------------------",
             "Every structured code this build emits, generated from",
             "the registry. Branch on code, not prose. Retryable",
             "means retrying the same request later may succeed",
             "(transient conditions only). Meanings, retryability,",
             "and emitting layer per code are in SPEC-v3.0.md",
             "section 18; the code list itself is:"]
    current = ""
    for code in ERROR_CODES:
        piece = code if not current else current + ", " + code
        if len(piece) > 72:
            lines.append(current + ",")
            current = code
        else:
            current = piece
    if current:
        lines.append(current + ".")
    return "\n".join(lines) + "\n"


SPEC_TEXT = SPEC_TEXT + _error_registry_section()

BANNER = (
    "HUM ROSETTA ARCHIVE -- a self-describing .hum archive.\n"
    "Counting: | = 1, || = 2, ||| = 3, |||| = 4, ||||| = 5,\n"
    "|||||||||| = 10. The first section below is a primer that\n"
    "teaches numbers, bytes, framing, checksums, and JSON, then\n"
    "the .hum rules, examples, a manifest, and the payload.\n"
    "Critical sections are mirrored; payload has XOR parity.\n"
    "If a hash does not match and redundancy cannot repair it,\n"
    "refuse the archive. Never guess. Fail closed.\n"
)


def _examples() -> dict:
    envelope = {"hum": "0.2", "from": "machine-a",
                "tool": "fetch_signal", "args": {"channel": "ante"},
                "register": ".kun", "base": 9}
    canonical = canonical_json(envelope)
    import hum_binary
    return {
        "about": "Worked examples. A stranger implementation must "
                 "reproduce every expected output exactly.",
        "sha256": [
            {"input_utf8": "", "hex": _sha256(b"")},
            {"input_utf8": "abc", "hex": _sha256(b"abc")},
            {"input_bytes": [0, 1, 2], "hex": _sha256(bytes([0, 1, 2]))},
        ],
        "canonical_json": [
            {"input": {"b": 1, "a": [True, None]},
             "canonical_utf8": '{"a":[true,null],"b":1}'},
            {"input": envelope,
             "canonical_utf8": canonical.decode("utf-8"),
             "sha256_hex": _sha256(canonical)},
        ],
        "canonical_binary": [
            {"input": {"b": 1, "a": [True, None]},
             "hex": hum_binary.encode(
                 {"b": 1, "a": [True, None]}).hex()},
            {"input": envelope,
             "hex": hum_binary.encode(envelope).hex(),
             "domain_hash_sha256": hum_binary.hash_value(envelope)},
        ],
        "manifest": {
            "input": ".kun fetch_signal(channel: string, "
                     "limit: integer) -> array\n"
                     ".san relay(signal, to: comrads) { hold }\n",
            "tool_names": ["fetch_signal", "relay"],
            "registers": [".kun", ".san"],
            "effects": ["read", "write"],
        },
        "envelope_error_reply": {
            "hum": "0.2", "from": "machine-a", "tool": "nope",
            "error": "no such tool: nope", "code": "unknown_tool",
        },
        "xor_parity": {
            "block_size": 4,
            "blocks_hex": ["41424344", "45464748"],
            "parity_hex": bytes(
                a ^ b for a, b in zip(b"ABCD", b"EFGH")).hex(),
            "note": "parity byte j is XOR of byte j of every block; "
                    "a missing block is parity XOR the other blocks",
        },
        "framing": {
            "section_for_body_utf8": "hi",
            "header": "@@HUM-ROSETTA-SECTION 1 name=entry:demo "
                      "copy=0 length=2 sha256=" + _sha256(b"hi"),
            "footer": "@@END-SECTION entry:demo 0",
        },
        "primer_numeric": {
            "text_utf8": "HUM",
            "numeric": "072085077",
        },
    }


EXAMPLES = _examples()

_FIXED_CACHE = None
_CRITICAL_HASHES = {}


def _fixed_sections():
    """Primer (both encodings), spec, examples: identical in every
    archive, so encode and hash them once per process."""
    global _FIXED_CACHE
    if _FIXED_CACHE is None:
        primer = PRIMER_TEXT.encode("ascii")
        numeric = encode_primer_numeric(primer)
        spec = SPEC_TEXT.encode("ascii")
        examples = canonical_json(EXAMPLES)
        _CRITICAL_HASHES.update({
            "primer-ascii": _sha256(primer),
            "primer-numeric": _sha256(numeric),
            "spec-essentials": _sha256(spec),
            "examples": _sha256(examples),
        })
        _FIXED_CACHE = (primer, numeric, spec, examples)
    return _FIXED_CACHE


def encode_primer_numeric(text: bytes) -> bytes:
    """Each byte as exactly three decimal digits, 16 values per
    line. Fixed width means a stranger needs no separator rules:
    read groups of three digits, each group is one byte value."""
    groups = [f"{b:03d}" for b in text]
    lines = ["".join(groups[i:i + 16])
             for i in range(0, len(groups), 16)]
    return ("\n".join(lines) + "\n").encode("ascii")


def decode_primer_numeric(data: bytes) -> bytes:
    """Inverse of ``encode_primer_numeric``. Strict: only digits and
    whitespace, digit count a multiple of three, each group a byte
    value 0..255; anything else fails closed."""
    if not isinstance(data, (bytes, bytearray)):
        raise RosettaError("numeric primer must be bytes",
                           code="primer_mismatch")
    if len(data) > MAX_SECTION_BYTES:
        raise RosettaError("numeric primer too large",
                           code="archive_too_large")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise RosettaError("numeric primer is not ASCII",
                           code="primer_mismatch") from exc
    digits = "".join(text.split())
    if not digits.isdigit() or len(digits) % 3:
        raise RosettaError("numeric primer is not 3-digit groups",
                           code="primer_mismatch")
    out = bytearray()
    for i in range(0, len(digits), 3):
        value = int(digits[i:i + 3])
        if value > 255:
            raise RosettaError("numeric primer value above 255",
                               code="primer_mismatch")
        out.append(value)
    return bytes(out)


def xor_parity(payload: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """One XOR parity block over ``payload`` cut into ``block_size``
    blocks (last block zero-padded). Empty payload -> empty parity.
    Fully specified in primer section 8."""
    if not isinstance(payload, (bytes, bytearray)) \
            or len(payload) > MAX_PAYLOAD_BYTES \
            or type(block_size) is not int \
            or not 1 <= block_size <= MAX_SECTION_BYTES:
        raise RosettaError("parity input out of bounds",
                           code="archive_too_large")
    if not payload:
        return b""
    # XOR as big integers: same result as the primer's byte-wise
    # rule, computed by the substrate's arithmetic.
    acc = 0
    for start in range(0, len(payload), block_size):
        block = payload[start:start + block_size]
        acc ^= int.from_bytes(block.ljust(block_size, b"\x00"), "big")
    return acc.to_bytes(block_size, "big")


def _block_hashes(payload: bytes) -> list:
    hashes = []
    for start in range(0, len(payload), BLOCK_SIZE):
        block = payload[start:start + BLOCK_SIZE]
        hashes.append(_sha256(block.ljust(BLOCK_SIZE, b"\x00")))
    return hashes


def _validate_entry_name(name) -> str:
    if not isinstance(name, str) or not name \
            or len(name) > MAX_NAME_LEN \
            or not _NAME_RE.match(name) \
            or ".." in name.split("/") or name.endswith("/") \
            or "//" in name:
        raise RosettaError(f"bad entry name {name!r}", code="bad_entry")
    return name


def _normalise_entries(entries) -> list:
    """Accept a mapping name->bytes/str, or an iterable of
    (name, data) pairs / {"name", "kind", "data"} dicts. Returns a
    name-sorted list of (name, kind, bytes)."""
    items = []
    if isinstance(entries, dict):
        if len(entries) > MAX_ENTRIES:
            raise RosettaError("too many entries",
                               code="archive_too_large")
        raw = [(name, "data", data) for name, data in entries.items()]
    else:
        try:
            iterator = iter(entries)
        except TypeError:
            raise RosettaError("entries must be a mapping or iterable",
                               code="bad_entry") from None
        raw = []
        for item in iterator:
            if len(raw) > MAX_ENTRIES:
                raise RosettaError("too many entries",
                                   code="archive_too_large")
            if isinstance(item, dict):
                raw.append((item.get("name"), item.get("kind", "data"),
                            item.get("data")))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                raw.append((item[0], "data", item[1]))
            elif isinstance(item, (list, tuple)) and len(item) == 3:
                raw.append((item[0], item[1], item[2]))
            else:
                raise RosettaError(f"bad entry {item!r}",
                                   code="bad_entry")
    seen = set()
    total = 0
    for name, kind, data in raw:
        _validate_entry_name(name)
        if name in seen:
            raise RosettaError(f"duplicate entry name {name!r}",
                               code="bad_entry")
        seen.add(name)
        if kind not in ENTRY_KINDS:
            raise RosettaError(f"bad entry kind {kind!r}",
                               code="bad_entry")
        if isinstance(data, str):
            try:
                data = data.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise RosettaError("entry text is not valid UTF-8",
                                   code="bad_entry") from exc
        if isinstance(data, bytearray):
            data = bytes(data)
        if not isinstance(data, bytes):
            raise RosettaError(f"entry {name!r} data must be bytes",
                               code="bad_entry")
        if len(data) > MAX_ENTRY_BYTES:
            raise RosettaError(f"entry {name!r} too large",
                               code="archive_too_large")
        total += len(data)
        if total > MAX_PAYLOAD_BYTES:
            raise RosettaError("payload too large",
                               code="archive_too_large")
        items.append((name, kind, data))
    if len(items) > MAX_ENTRIES:
        raise RosettaError("too many entries", code="archive_too_large")
    items.sort(key=lambda item: item[0])
    return items


def _section(name: str, copy: int, body: bytes) -> bytes:
    header = (f"@@HUM-ROSETTA-SECTION 1 name={name} copy={copy} "
              f"length={len(body)} sha256={_sha256(body)}\n")
    footer = f"@@END-SECTION {name} {copy}\n"
    return header.encode("ascii") + body + b"\n" + footer.encode("ascii")


def create_archive(entries, *, creation_hint=None,
                   migration_note=DEFAULT_MIGRATION_NOTE) -> bytes:
    """Build a deterministic Rosetta archive from ``entries``.

    ``creation_hint`` is an optional caller-supplied string stored
    verbatim and never interpreted (no clock is read, so identical
    inputs give a byte-identical archive)."""
    if creation_hint is not None and (
            not isinstance(creation_hint, str)
            or len(creation_hint) > 256):
        raise RosettaError("creation_hint must be a short string",
                           code="bad_entry")
    if not isinstance(migration_note, str) or not migration_note \
            or len(migration_note) > 4096:
        raise RosettaError("migration_note must be a non-empty string",
                           code="bad_entry")
    items = _normalise_entries(entries)
    payload = b"".join(data for _, _, data in items)
    parity = xor_parity(payload)
    primer, numeric, spec, examples = _fixed_sections()
    manifest = {
        "hum_rosetta": ROSETTA_VERSION,
        "hum_version": HUM_VERSION,
        "migration_note": migration_note,
        "creation_hint": creation_hint,
        "block_size": BLOCK_SIZE,
        "payload_size": len(payload),
        "payload_sha256": _sha256(payload),
        "parity_sha256": _sha256(parity),
        "block_sha256": _block_hashes(payload),
        "critical_sha256": dict(_CRITICAL_HASHES),
        "entries": [
            {"name": name, "kind": kind, "size": len(data),
             "sha256": _sha256(data)}
            for name, kind, data in items
        ],
    }
    manifest_bytes = canonical_json(manifest)
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise RosettaError("manifest too large",
                           code="archive_too_large")
    # Layout, most primitive first, mirrors separated from primaries
    # so localised damage hits at most one copy: banner, primer
    # (ASCII), spec, examples, manifest, entries, parity, then the
    # mirror copies, then the primer again in numeric encoding at
    # the very end -- the two primer encodings mirror each other.
    primary = [("primer-ascii", primer), ("spec-essentials", spec),
               ("examples", examples), ("manifest", manifest_bytes)]
    mirrors = [("spec-essentials", spec), ("examples", examples),
               ("manifest", manifest_bytes), ("parity", parity)]
    parts = [BANNER.encode("ascii")]
    section_count = 0
    for name, body in primary:
        parts.append(_section(name, 0, body))
        section_count += 1
    for name, _, data in items:
        parts.append(_section(f"entry:{name}", 0, data))
        section_count += 1
    parts.append(_section("parity", 0, parity))
    section_count += 1
    for name, body in mirrors:
        parts.append(_section(name, 1, body))
        section_count += 1
    parts.append(_section("primer-numeric", 0, numeric))
    section_count += 1
    body = b"".join(parts)
    trailer = (f"@@HUM-ROSETTA-END 1 length={len(body)} "
               f"sha256={_sha256(body)} sections={section_count}\n"
               ).encode("ascii")
    archive = body + trailer + trailer
    if len(archive) > MAX_ARCHIVE_BYTES:
        raise RosettaError("archive too large",
                           code="archive_too_large")
    return archive


@dataclass
class RosettaArchive:
    manifest: dict
    entries: dict
    entry_kinds: dict
    primer: bytes
    spec: bytes
    examples: dict
    recovered: tuple = ()
    issues: tuple = field(default=())

    @property
    def intact(self) -> bool:
        return not self.issues


class _Candidate:
    __slots__ = ("name", "copy", "body", "valid", "start", "end")

    def __init__(self, name, copy, body, valid, start, end):
        self.name = name
        self.copy = copy
        self.body = body
        self.valid = valid
        self.start = start
        self.end = end


def _scan_sections(data: bytes, issues: list) -> list:
    """Find section records. A structurally intact record (header,
    length, footer) is skipped over by length even when its body hash
    fails, so magic bytes inside a body are never mistaken for a
    header. A record whose framing is damaged is noted and scanning
    resumes at the next magic."""
    candidates = []
    pos = 0
    occurrences = 0
    while True:
        start = data.find(_SECTION_MAGIC, pos)
        if start < 0:
            break
        occurrences += 1
        if occurrences > MAX_SECTIONS:
            raise RosettaError("too many section headers",
                               code="archive_too_large")
        newline = data.find(b"\n", start, start + MAX_HEADER_BYTES)
        if newline < 0:
            issues.append("damaged section header (no line end)")
            pos = start + len(_SECTION_MAGIC)
            continue
        try:
            header = data[start:newline].decode("ascii")
        except UnicodeDecodeError:
            issues.append("damaged section header (not ASCII)")
            pos = start + len(_SECTION_MAGIC)
            continue
        match = _HEADER_RE.match(header)
        if not match:
            issues.append("damaged section header (bad format)")
            pos = start + len(_SECTION_MAGIC)
            continue
        name, copy, length, digest = (match.group(1),
                                      int(match.group(2)),
                                      int(match.group(3)),
                                      match.group(4))
        if length > MAX_SECTION_BYTES:
            issues.append(f"section {name} declares oversize length")
            pos = start + len(_SECTION_MAGIC)
            continue
        body_start = newline + 1
        body_end = body_start + length
        footer = f"@@END-SECTION {name} {copy}\n".encode("ascii")
        if body_end + 1 + len(footer) > len(data) \
                or data[body_end:body_end + 1] != b"\n" \
                or data[body_end + 1:body_end + 1 + len(footer)] != footer:
            issues.append(f"section {name} copy {copy} framing damaged")
            # Body may still be recoverable by length if it fits;
            # record it as an invalid candidate for block repair.
            if body_end <= len(data):
                candidates.append(_Candidate(
                    name, copy, data[body_start:body_end], False,
                    start, body_end))
            pos = start + len(_SECTION_MAGIC)
            continue
        body = data[body_start:body_end]
        valid = _sha256(body) == digest
        if not valid:
            issues.append(f"section {name} copy {copy} hash mismatch")
        candidates.append(_Candidate(
            name, copy, body, valid, start,
            body_end + 1 + len(footer)))
        pos = body_end + 1 + len(footer)
    return candidates


def _parse_trailer(data: bytes, issues: list) -> bytes:
    """Validate the duplicated trailer; return the archive body
    (everything before the first trailer line). Truncation -- no
    trailer line at the end -- always fails closed. A hash/length
    mismatch is recorded as an issue: section hashes arbitrate
    recovery, and strict mode refuses on any issue."""
    if not data.endswith(b"\n"):
        raise RosettaError("archive does not end with a trailer line; "
                           "truncated", code="truncated_archive")
    lines = data[:-1].split(b"\n")
    if len(lines) < 2:
        raise RosettaError("archive too short; truncated",
                           code="truncated_archive")

    def parse(line):
        try:
            match = _TRAILER_RE.match(line.decode("ascii"))
        except UnicodeDecodeError:
            return None
        if not match:
            return None
        return (int(match.group(1)), match.group(2),
                int(match.group(3)))

    last = parse(lines[-1])
    if last is None:
        raise RosettaError("no trailer line at end of archive; "
                           "truncated or trailing garbage",
                           code="truncated_archive")
    second = parse(lines[-2])
    trailer_len = len(lines[-1]) + 1
    if second is not None and second == last:
        body = data[:-2 * trailer_len]
    elif second is not None:
        issues.append("trailer copies disagree")
        # Prefer the copy whose length matches the bytes before it.
        body_two = data[:-(len(lines[-2]) + 1) - trailer_len]
        body_one = data[:-trailer_len]
        if second[0] == len(body_two):
            body = body_two
            last = second
        elif last[0] == len(body_one):
            body = body_one
        else:
            body = body_two
    else:
        issues.append("duplicate trailer line missing")
        body = data[:-trailer_len]
    if last[0] != len(body):
        issues.append("trailer length does not match archive body "
                      "(truncation or damage)")
    if _sha256(body) != last[1]:
        issues.append("whole-archive hash mismatch")
    return body, last[2]


_MANIFEST_FIELDS = {"hum_rosetta", "hum_version", "migration_note",
                    "creation_hint", "block_size", "payload_size",
                    "payload_sha256", "parity_sha256", "block_sha256",
                    "critical_sha256", "entries"}


def _validate_manifest(raw: bytes) -> dict:
    if len(raw) > MAX_MANIFEST_BYTES:
        raise RosettaError("manifest section too large",
                           code="archive_too_large")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise RosettaError("manifest is not valid JSON",
                           code="bad_manifest_section") from exc
    if not isinstance(manifest, dict) \
            or set(manifest) != _MANIFEST_FIELDS:
        raise RosettaError("manifest fields do not match format 1",
                           code="bad_manifest_section")
    if manifest["hum_rosetta"] != ROSETTA_VERSION:
        raise RosettaError(
            f"unknown rosetta format {manifest['hum_rosetta']!r}",
            code="bad_rosetta_version")
    if manifest["block_size"] != BLOCK_SIZE:
        raise RosettaError("manifest block_size does not match "
                           "format 1", code="bad_manifest_section")
    for key in ("payload_sha256", "parity_sha256"):
        if not isinstance(manifest[key], str) \
                or not _HEX64_RE.match(manifest[key]):
            raise RosettaError(f"manifest {key} is not a hash",
                               code="bad_manifest_section")
    if not isinstance(manifest["payload_size"], int) \
            or isinstance(manifest["payload_size"], bool) \
            or not 0 <= manifest["payload_size"] <= MAX_PAYLOAD_BYTES:
        raise RosettaError("manifest payload_size out of range",
                           code="bad_manifest_section")
    blocks = manifest["block_sha256"]
    expected_blocks = (manifest["payload_size"] + BLOCK_SIZE - 1) \
        // BLOCK_SIZE
    if not isinstance(blocks, list) or len(blocks) != expected_blocks \
            or any(not isinstance(h, str) or not _HEX64_RE.match(h)
                   for h in blocks):
        raise RosettaError("manifest block hashes do not match "
                           "payload size", code="bad_manifest_section")
    critical = manifest["critical_sha256"]
    if not isinstance(critical, dict) or set(critical) != {
            "primer-ascii", "primer-numeric", "spec-essentials",
            "examples"} or any(
            not isinstance(h, str) or not _HEX64_RE.match(h)
            for h in critical.values()):
        raise RosettaError("manifest critical hashes malformed",
                           code="bad_manifest_section")
    entries = manifest["entries"]
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise RosettaError("manifest entries malformed",
                           code="bad_manifest_section")
    names = []
    total = 0
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {
                "name", "kind", "size", "sha256"}:
            raise RosettaError("manifest entry malformed",
                               code="bad_manifest_section")
        _validate_entry_name(entry["name"])
        if entry["kind"] not in ENTRY_KINDS \
                or not isinstance(entry["size"], int) \
                or isinstance(entry["size"], bool) \
                or not 0 <= entry["size"] <= MAX_ENTRY_BYTES \
                or not isinstance(entry["sha256"], str) \
                or not _HEX64_RE.match(entry["sha256"]):
            raise RosettaError("manifest entry malformed",
                               code="bad_manifest_section")
        names.append(entry["name"])
        total += entry["size"]
    if names != sorted(names) or len(set(names)) != len(names):
        raise RosettaError("manifest entries not sorted/unique",
                           code="bad_manifest_section")
    if total != manifest["payload_size"]:
        raise RosettaError("manifest entry sizes do not sum to "
                           "payload size", code="bad_manifest_section")
    if not isinstance(manifest["migration_note"], str) \
            or not manifest["migration_note"]:
        raise RosettaError("manifest migration note missing",
                           code="bad_manifest_section")
    if manifest["creation_hint"] is not None and not isinstance(
            manifest["creation_hint"], str):
        raise RosettaError("manifest creation hint malformed",
                           code="bad_manifest_section")
    if not isinstance(manifest["hum_version"], str):
        raise RosettaError("manifest hum_version malformed",
                           code="bad_manifest_section")
    return manifest


def read_archive(data, *, recover=True) -> RosettaArchive:
    """Parse and verify an archive, repairing damage from redundancy
    when ``recover`` is true (the default) and reporting every repair
    in ``.recovered`` / ``.issues``. With ``recover=False`` any
    damage at all raises ``corrupt_archive``. Damage beyond the
    redundancy always raises ``unrecoverable_archive``; truncation
    raises ``truncated_archive``. Wrong bytes are never returned."""
    if isinstance(data, bytearray):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise RosettaError("archive must be bytes", code="bad_archive")
    if len(data) > MAX_ARCHIVE_BYTES:
        raise RosettaError("archive too large",
                           code="archive_too_large")
    if not data:
        raise RosettaError("archive is empty; truncated",
                           code="truncated_archive")
    issues = []
    recovered = []
    body, declared_sections = _parse_trailer(data, issues)
    if not body.startswith(BANNER.encode("ascii")):
        issues.append("banner damaged or missing")
    candidates = _scan_sections(body, issues)
    if len(candidates) != declared_sections:
        issues.append(f"section count {len(candidates)} != trailer "
                      f"{declared_sections}")
    # Bytes outside section records must be banner + nothing else.
    spans = sorted((c.start, c.end) for c in candidates)
    cursor = len(BANNER.encode("ascii")) \
        if body.startswith(BANNER.encode("ascii")) else 0
    for start, end in spans:
        if start < cursor:
            continue  # overlapping resync candidate inside a body
        if body[cursor:start].strip(b"\n"):
            issues.append("unexpected bytes between sections")
            break
        cursor = max(cursor, end)
    if body[cursor:].strip(b"\n"):
        issues.append("unexpected bytes after last section")

    by_name = {}
    for cand in candidates:
        by_name.setdefault(cand.name, []).append(cand)

    def good_bodies(name):
        """Distinct hash-valid bodies for a section name."""
        bodies = []
        for cand in by_name.get(name, []):
            if cand.valid and cand.body not in bodies:
                bodies.append(cand.body)
        return bodies

    # Manifest first: it arbitrates everything else. Both good copies
    # must agree byte for byte, else the archive is ambiguous.
    manifest_bodies = good_bodies("manifest")
    if not manifest_bodies:
        raise RosettaError("no intact manifest copy; unrecoverable",
                           code="unrecoverable_archive")
    if len(manifest_bodies) > 1:
        raise RosettaError("manifest copies disagree; ambiguous",
                           code="ambiguous_archive")
    manifest = _validate_manifest(manifest_bodies[0])

    known = set(CRITICAL_SECTIONS) | {
        f"entry:{e['name']}" for e in manifest["entries"]}
    for name in by_name:
        if name not in known and good_bodies(name):
            raise RosettaError(f"unknown section {name!r}",
                               code="bad_archive")

    def critical_body(name):
        """A hash-valid copy whose hash also matches the manifest."""
        expected = manifest["critical_sha256"].get(name)
        for cand in by_name.get(name, []):
            if cand.valid and (expected is None
                               or _sha256(cand.body) == expected):
                return cand.body
        return None

    primer = critical_body("primer-ascii")
    numeric = critical_body("primer-numeric")
    _fixed_sections()  # populate known critical hashes
    if primer is not None and numeric is not None:
        if manifest["critical_sha256"]["primer-ascii"] == \
                _CRITICAL_HASHES["primer-ascii"] and \
                manifest["critical_sha256"]["primer-numeric"] == \
                _CRITICAL_HASHES["primer-numeric"]:
            pass  # canonical pair: cross-check proven by hashes
        else:
            try:
                if decode_primer_numeric(numeric) != primer:
                    raise RosettaError(
                        "primer encodings disagree",
                        code="primer_mismatch")
            except RosettaError as exc:
                if exc.code == "primer_mismatch":
                    raise
                raise RosettaError("numeric primer undecodable",
                                   code="primer_mismatch") from exc
    elif primer is None and numeric is not None:
        primer = decode_primer_numeric(numeric)
        if _sha256(primer) != manifest["critical_sha256"]["primer-ascii"]:
            raise RosettaError("rebuilt primer fails manifest hash",
                               code="unrecoverable_archive")
        recovered.append("primer-ascii rebuilt from primer-numeric")
    elif numeric is None and primer is not None:
        numeric = encode_primer_numeric(primer)
        if _sha256(numeric) != \
                manifest["critical_sha256"]["primer-numeric"]:
            raise RosettaError("rebuilt numeric primer fails hash",
                               code="unrecoverable_archive")
        recovered.append("primer-numeric rebuilt from primer-ascii")
    else:
        raise RosettaError("both primer encodings lost; unrecoverable",
                           code="unrecoverable_archive")

    spec = critical_body("spec-essentials")
    if spec is None:
        raise RosettaError("spec-essentials lost; unrecoverable",
                           code="unrecoverable_archive")
    examples_raw = critical_body("examples")
    if examples_raw is None:
        raise RosettaError("examples lost; unrecoverable",
                           code="unrecoverable_archive")
    try:
        examples = json.loads(examples_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise RosettaError("examples section is not JSON",
                           code="corrupt_archive") from exc
    for name in CRITICAL_SECTIONS:
        copies = by_name.get(name, [])
        expected_copies = 1 if name.startswith("primer-") else 2
        if len(copies) < expected_copies:
            issues.append(f"section {name} mirror copy missing")
        elif len(copies) > expected_copies:
            issues.append(f"section {name} has extra copies")
        elif not all(c.valid for c in copies):
            recovered.append(f"section {name} repaired from mirror")

    # Payload: assemble blocks from entry candidates (even a damaged
    # entry body contributes its intact blocks), repair at most one
    # bad block from parity, then verify every hash.
    entries_meta = manifest["entries"]
    offsets = {}
    cursor = 0
    for entry in entries_meta:
        offsets[entry["name"]] = cursor
        cursor += entry["size"]
    payload_size = manifest["payload_size"]
    n_blocks = len(manifest["block_sha256"])
    blocks = [None] * n_blocks
    entry_bodies = {}
    for entry in entries_meta:
        name = entry["name"]
        for cand in by_name.get(f"entry:{name}", []):
            if cand.valid and len(cand.body) == entry["size"] \
                    and _sha256(cand.body) == entry["sha256"]:
                entry_bodies[name] = cand.body
                break
        # Harvest verified blocks from any candidate body of the
        # right size, valid or not.
        for cand in by_name.get(f"entry:{name}", []):
            if len(cand.body) != entry["size"]:
                continue
            base = offsets[name]
            for i in range(n_blocks):
                if blocks[i] is not None:
                    continue
                block_start = i * BLOCK_SIZE
                lo = max(block_start, base)
                hi = min(block_start + BLOCK_SIZE, base + entry["size"])
                if lo >= hi:
                    continue
                # Only harvest a block wholly inside this entry, or
                # assemble it below from the payload buffer instead.
                if block_start >= base and \
                        block_start + BLOCK_SIZE <= base + entry["size"]:
                    chunk = cand.body[block_start - base:
                                      block_start - base + BLOCK_SIZE]
                    if _sha256(chunk) == manifest["block_sha256"][i]:
                        blocks[i] = chunk
    # Blocks spanning entry boundaries: assemble from known entries.
    buffer = bytearray(payload_size)
    known_mask = bytearray(payload_size)
    for entry in entries_meta:
        body_bytes = entry_bodies.get(entry["name"])
        if body_bytes is None:
            # Use a right-sized damaged candidate as tentative bytes;
            # block hashes decide what is actually good.
            for cand in by_name.get(f"entry:{entry['name']}", []):
                if len(cand.body) == entry["size"]:
                    body_bytes = cand.body
                    break
        if body_bytes is not None:
            base = offsets[entry["name"]]
            buffer[base:base + entry["size"]] = body_bytes
            known_mask[base:base + entry["size"]] = \
                b"\x01" * entry["size"]
    for i in range(n_blocks):
        if blocks[i] is not None:
            continue
        block_start = i * BLOCK_SIZE
        block_end = min(block_start + BLOCK_SIZE, payload_size)
        if all(known_mask[block_start:block_end]):
            chunk = bytes(buffer[block_start:block_end]).ljust(
                BLOCK_SIZE, b"\x00")
            if _sha256(chunk) == manifest["block_sha256"][i]:
                blocks[i] = chunk
    bad_blocks = [i for i in range(n_blocks) if blocks[i] is None]
    if bad_blocks:
        parity = None
        for cand in by_name.get("parity", []):
            if cand.valid and _sha256(cand.body) == \
                    manifest["parity_sha256"]:
                parity = cand.body
                break
        if len(bad_blocks) > 1 or parity is None \
                or len(parity) != BLOCK_SIZE:
            raise RosettaError(
                f"{len(bad_blocks)} payload block(s) damaged; "
                "beyond parity redundancy",
                code="unrecoverable_archive")
        acc = int.from_bytes(parity, "big")
        for block in blocks:
            if block is not None:
                acc ^= int.from_bytes(block, "big")
        repaired = acc.to_bytes(BLOCK_SIZE, "big")
        index = bad_blocks[0]
        if _sha256(repaired) != manifest["block_sha256"][index]:
            raise RosettaError("parity repair fails block hash",
                               code="unrecoverable_archive")
        blocks[index] = repaired
        recovered.append(f"payload block {index} repaired from parity")
    payload = b"".join(blocks)[:payload_size] if n_blocks else b""
    if _sha256(payload) != manifest["payload_sha256"]:
        raise RosettaError("payload hash mismatch after repair",
                           code="unrecoverable_archive")
    entries = {}
    kinds = {}
    for entry in entries_meta:
        base = offsets[entry["name"]]
        data_bytes = payload[base:base + entry["size"]]
        if _sha256(data_bytes) != entry["sha256"]:
            raise RosettaError(
                f"entry {entry['name']!r} hash mismatch after repair",
                code="unrecoverable_archive")
        entries[entry["name"]] = data_bytes
        kinds[entry["name"]] = entry["kind"]
    if issues and not recover:
        raise RosettaError(
            "archive is damaged (strict mode): " + "; ".join(issues),
            code="corrupt_archive")
    return RosettaArchive(manifest=manifest, entries=entries,
                          entry_kinds=kinds, primer=primer, spec=spec,
                          examples=examples,
                          recovered=tuple(dict.fromkeys(recovered)),
                          issues=tuple(dict.fromkeys(issues)))


def extract_entries(data, *, recover=True) -> dict:
    """Verified payload entries as {name: bytes}. Raises on any
    unrecoverable damage; never returns wrong bytes."""
    return read_archive(data, recover=recover).entries


def verify_archive(data) -> dict:
    """Non-raising verification report for bytes input. ``ok`` means
    readable (repairs applied and listed); ``intact`` means no damage
    was detected at all."""
    report = {"ok": False, "intact": False, "format_version": None,
              "entries": [], "recovered": [], "issues": [],
              "error": None, "error_code": None}
    try:
        archive = read_archive(data, recover=True)
    except RosettaError as exc:
        report["error"] = str(exc)
        report["error_code"] = exc.code
        return report
    report.update({
        "ok": True,
        "intact": archive.intact,
        "format_version": archive.manifest["hum_rosetta"],
        "hum_version": archive.manifest["hum_version"],
        "entries": sorted(archive.entries),
        "payload_size": archive.manifest["payload_size"],
        "recovered": list(archive.recovered),
        "issues": list(archive.issues),
    })
    return report
