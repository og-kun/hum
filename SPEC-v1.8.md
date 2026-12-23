# .hum Specification v1.8 (frozen)

**Status: FROZEN for spec version 1.8** (package `og-hum` 1.8.0).
This is the single consolidated specification of the current .hum
protocol. A stranger -- human or machine, present or future --
implements from this document first. Per-feature specifications
(SPEC-v1.2-bundle.md through SPEC-v1.7-hardening.md) remain
normative where this document incorporates them by reference;
where they conflict with this document on current behavior, this
document and the conformance vectors win, and the discrepancy is
recorded in section 18.

**How this spec changes.** This file is never edited in place to
change protocol behavior. A behavior change ships as a new spec
version (`SPEC-v1.9.md`, `SPEC-v2.0.md`, ...) with a migration
note stating what changed, which historical forms translate, and
what is refused. Editorial corrections that change no behavior
may be made here and must say so in the changelog. Wire formats
did not change in 1.8: this release freezes and describes the
formats as shipped through 1.7, adds machine-readable schemas,
an error-code registry, and migration translators, and makes
version negotiation explicit.

**Truth order.** Where prose, code, and vectors disagree, the
order of authority for *behavior* is: conformance vectors
(`conformance/vectors.json`, run by `hum conformance`), then the
reference implementation's validators, then this prose. Section
18 lists every known disagreement found during the freeze.

The key words MUST, MUST NOT, SHOULD, and MAY are normative.

## 1. Constitutional spine (security model)

These rules are not features; a conforming implementation MUST
NOT violate them for any peer, manifest, envelope, or bundle:

1. **Manifests are data, never code.** Parsing a manifest executes
   nothing. An envelope, gossip record, or bundle can only name
   tools the receiving owner already registered; anything else is
   refused (`unknown_tool`).
2. **Registered tools only.** Only owner-registered callables run,
   under the receiving machine's own harness: strict argument
   validation, sentinel, approval, audit, rate limits.
3. **Owner-approved writes.** A write-effect call requires the
   owner's approver to affirm the exact bound arguments. No
   approver means writes are refused (`approval_required`). An
   approver that raises or times out refuses (`approval_error`);
   the write does not run. A capability token never overrides
   owner approval (section 10).
4. **Fail closed.** Malformed input, unknown versions, bad
   signatures, corrupt persisted state, and exhausted resource
   bounds are refused with a structured error code (section 14),
   never repaired, guessed, or silently reset.
5. **Audited.** Registrations, calls, denials, quarantines, and
   errors are audit-logged. A write whose audit record cannot be
   written refuses before execution (`audit_unavailable`).
6. **Defensive only.** A sentinel may quarantine hostile argument
   verbiage inside the owner's own harness (the real tool never
   runs; the attempt is ledgered). .hum never intercepts,
   hijacks, or masks third-party traffic.
7. **Identity outside self.** Machine identity is a record peers
   pin and verify (section 8); drift from the pinned fingerprint
   is a refusal (`identity_changed`), not a silent update.
8. **No hand-rolled cryptography.** Primitives come from real
   libraries (Python stdlib, OpenSSL, Go stdlib). Where a
   primitive is unavailable, the implementation MUST say so
   (`crypto_unavailable`, `pq_unavailable`) and MUST NOT fake it.
9. **Kill switch.** `HUM_KILL_SWITCH=1` refuses all wrapped calls
   immediately.

## 2. Data model

The .hum data model is JSON values: `null`, `true`, `false`,
numbers, strings (Unicode, unnormalised -- normalisation would
make distinct strings collide under one signature), arrays, and
objects with string keys. The canonical binary form (section 7.2)
adds a distinct `bytes` type. Rules that hold everywhere:

- A boolean is never an integer, in any validator.
- Numbers in signed/hashed forms MUST be finite; NaN and
  infinities have no canonical form and are refused.
- Integers in canonical JSON are bounded (4096 bits in the
  reference implementation); integers in canonical binary are
  signed 128-bit (section 7.2).
- Duplicate object keys in received JSON text: parsers keep the
  last value (standard JSON behavior); signatures cover the
  canonical form of the parsed value, so a duplicate-key spelling
  cannot smuggle a second meaning past a signature.
- Every externally influenced allocation, loop, and recursion is
  bounded (section 16). Declared lengths are checked against
  caps and actual remaining bytes before allocating or decoding.

## 3. Registers, effects, lattice, base

**Registers** (the verbiage layer a definition speaks in):

| Register | Meaning |
|---|---|
| `.san` | humble-stateful, least privilege, declared + approved |
| `.kun` | direct, initiating, imperative |
| `.chan` | receiving, channel/streaming |
| `.hum` | composition, harness over harness |

**Effects:** `read`, `write` (approval-gated), `channel`
(streams items). Effect and register are inferred from verbiage
when definitions emerge from code; a manifest declares the
register explicitly.

**Outcome lattice:** 9 intents (`read write channel compose
transform verify approve emerge quarantine`) x 9 substrates
(`python javascript shell hum http webhook stream ledger ui`) =
81 cells, numbered `intent_index * 9 + substrate_index`
(0..80). An envelope MAY carry its `cell`.

**Base:** a machine thinks in base 2..36 (default 9). Values
translate losslessly between bases; negotiation meets at the
base-9 commons (`shared_base: 9`). Base is presentation, never
authority.

Recursive layering dominance is rock-paper-scissors
(`.kun > .chan > .san > .hum > .kun`): no apex; context decides;
history is never deleted. The register VM, swarm stigmergy, and
White Encyclopedia are local-machine semantics specified in
SPEC-v0.2.md sections 7, 8, 9, 12, incorporated by reference;
they do not change the wire formats in this document.

## 4. Canonical definitions (ToolDef)

A tool definition is data: `{name, language, register, effect,
params: [{name, type, required, default}], returns, doc, rhythm,
layers}`. Definitions emerge from Python (AST/introspection),
JavaScript (parse), shell templates (declared data), or manifests
-- after the fact, without rewriting the original code. The JSON
projection is `schema/manifest.schema.json`.

Argument validation is strict: unknown arguments
(`unknown_arg`), duplicates (`duplicate_arg`), excess positionals
(`too_many_args`), missing required arguments (`missing_arg`),
and values that cannot satisfy the declared type (`type_error`)
are refused before execution. Only lossless coercions apply
(numeric string to integer; `true`/`1`/`yes`/`false`/`0`/`no` to
boolean; integral number to integer). Built-in types: `string`,
`integer`, `number`, `boolean`, `array`, `object`, `any`;
manifests MAY name substrate types, which validate as `any`
unless the substrate registers a checker.

## 5. Manifest grammar

One tool per line; `#` starts a comment; blank lines are ignored:

```
manifest  := line*
line      := REGISTER NAME ["(" params ")"] ["->" TYPE] ["{" doc "}"]
REGISTER  := ".san" | ".kun" | ".chan" | ".hum"
NAME      := [\w.-]+
params    := param ("," param)*
param     := NAME [":" TYPE]
TYPE      := [\w.\[\]]+
doc       := free text without "{" or "}", single line
```

Example:

```
.san relay(signal, to: comrads) { hold frequency }
.kun fetch_signal(channel: string, limit: integer) -> array
.chan nurture(seed) -> grow
```

Parse -> render -> parse MUST round-trip tool names, registers,
params, returns, and docs. Duplicate tool or param names are
refused (`duplicate_tool`, `duplicate_param`). Caps: 1,000,000
chars total, 4,096 chars per line, 4,096 tools, 128 params per
tool. The historical v0 spelling `@san` (SPEC-v0.md) is refused
by the parser and translated by `hum_migrate` (section 12).
Manifest hash: SHA-256 hex of the sorted rendered lines joined
by `\n`; peers use it to detect definition drift
(`manifest_drift`).

## 6. Envelopes

### 6.1 Call envelope

A JSON object. Senders emit `"hum": "0.2"`; receivers accept
`"0.2"` and legacy `"0.1"` and refuse anything else
(`bad_version`). Structural schema:
`schema/envelope.schema.json`.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `hum` | string | yes | envelope version, `"0.2"` current, `"0.1"` legacy |
| `from` | string 1..256 | yes | sender machine name (relay-mutable) |
| `tool` | string 1..256 | yes for calls | registered tool name |
| `args` | object | no, default `{}` | arguments; MUST be `{}`/absent when `sealed`/`session_sealed` present |
| `register` | register | no, default `.kun` | verbiage register |
| `base` | int 2..36 | no, default 9 | sender base |
| `cell` | int 0..80 | no | lattice cell |
| `identity` | int, <=128 bits | no | sender's held identity value (not the section 8 record) |
| `ts` | finite number, \|ts\| <= 10^15 | no | sender timestamp (replay window input) |
| `nonce` | string <=256 | no | replay-protection nonce |
| `sig` | string <=8192 | no | HMAC-SHA256 hex over canonical JSON of all other fields |
| `sig_bin` | string <=8192 | no | HMAC over canonical binary form (section 7.2) |
| `hops` / `max_hops` | int 0..64 | no, defaults 0 / 8 | relay budget; `hops > max_hops` is `hop_limit` |
| `path` | array of <=64 distinct names | no | relay path; a repeat is `loop_detected` |
| `origin`, `origin_fingerprint`, `origin_backend`, `origin_public_key`, `origin_sig` | strings, bounded | no | origin identity + signature (section 8); backend is `ed25519-openssl` or `hmac` |
| `origin_encryption_record` | identity record | no | where sealed replies go |
| `recipient`, `recipient_fingerprint` | strings, bounded | no | sealed/session destination |
| `padding` | `true` or 256/1024/4096 | no | sealed payload padding bucket |
| `sealed` | object | no | sealed payload (section 9.1) |
| `session_sealed` | object | no | session payload (section 9.2) |
| `hop_sigs` | array of <=64 `{by, fingerprint?, sig, hops?, path?}` | no | relay hop signatures |

Validation order matters for error codes: whole-envelope
resource bounds first, then version, then field shape, then
signature/identity/replay policy, then tool lookup. A sealed
envelope carrying plaintext `args` is refused (`bad_args`):
relays must never see both.

### 6.2 Defaults and legacy 0.1

A 0.1 envelope is the same object minus the fields added after
0.1 (signing, sealing, sessions, identity records). Defaults on
receive: `args` `{}`, `register` `.kun`, `base` 9. Validation of
declared fields is identical for 0.1 and 0.2. See section 12 for
translation and section 13 for unknown-field rules.

### 6.3 Replies, errors, streaming

Replies are envelopes with `hum`, `from`, `base`, `identity`,
`ts`, `nonce`, `tool`, plus `result` on success or
`{error, code, hint?}` on refusal (schema:
`schema/error.schema.json`). **Replies are always emitted as
0.2**, including to 0.1 senders (frozen behavior since 0.2.0; a
0.1-only peer refuses the reply version fail-closed -- see
sections 12 and 18). `executed: true` MAY accompany
`result_too_large` to state plainly that the tool ran.

Streaming (`.chan`): `POST /hum/stream` takes one envelope and
returns chunked NDJSON reply envelopes `{event: "item", result}`,
`{event: "end"}`, `{event: "error", error, code, hint?}`. Sealed
requests get `sealed_item` payloads with the event name visible
for framing. Disconnect cancels the producer.

### 6.4 Transport

HTTP: `GET /hum/handshake` returns the handshake record
(section 11); `POST /hum` takes a call envelope and returns a
reply envelope; `POST /hum/stream` as above. Bodies are capped
at 1,000,000 bytes; duplicate `Content-Length` is refused;
handler concurrency is capped with an explicit 503
(`too_many_connections`). TLS transport with verified clients
and optional mutual TLS is specified in docs/SECURITY-IDENTITY.md
by reference. Transport never grants authority: every envelope
is verified and executed under the receiver's harness regardless
of how it arrived.

## 7. Canonical encodings

### 7.1 Canonical JSON

The byte form every JSON hash and signature covers: object keys
sorted, no insignificant whitespace, UTF-8, `ensure_ascii`
off (non-ASCII is raw UTF-8), finite numbers only, string keys
only, lone surrogates refused. Example: `{"b":1,"a":[true,null]}`
canonicalises to `{"a":[true,null],"b":1}`. Number spelling
follows the host JSON encoder's shortest round-trip form;
implementations MUST NOT sign values whose number spelling they
cannot reproduce exactly (integers and short decimals are the
safe interoperable subset; the binary form, section 7.2, pins
floats exactly).

### 7.2 Canonical binary (v1.6, incorporated)

Normative detail: SPEC-v1.6-binary.md. Essentials, frozen:

- One tag byte per value: `00` null, `01` false, `02` true,
  `03` int, `04` float, `05` string, `06` bytes, `07` list,
  `08` dict. Tags `09`..`FF` are reserved; decoders MUST refuse
  them (`binary_bad_tag`).
- Ints: zigzag, minimal LEB128 varint, signed 128-bit range
  (`binary_int_range` outside). Floats: IEEE 754 binary64
  big-endian, finite only, `-0.0` normalises to `+0.0` on encode
  and is refused on decode (`binary_float`). A float is never an
  integer: `1.0` and `1` encode differently.
- Strings/keys: UTF-8, unnormalised, length-prefixed by minimal
  varint. Dict keys strictly increasing by UTF-8 bytes;
  duplicate/unsorted keys, overlong varints, trailing bytes,
  invalid UTF-8, and over-cap inputs are refused
  (`binary_noncanonical`, `binary_trailing`, `binary_bad_utf8`,
  `binary_too_large`, `binary_too_deep`, `binary_truncated`).
- Caps: 16 MiB encoded, depth 64, 1,000,000 nodes/items,
  1 MiB per key. Lengths are checked against remaining bytes
  before allocating.
- Domain separation: hashes/signatures over the binary form
  cover `".hum/binary-canonical/v1" + NUL + encoding`, a prefix
  canonical JSON never carries, so the two signature domains
  cannot cross. Envelope field `sig_bin` is the binary-form
  parallel of `sig`.
- Optional framing for constrained links: magic `HUMB`, version
  byte `1`, uvarint payload length, payload. Framing is
  carriage, never covered by hashes. Unknown frame version is
  refused (`bad_binary_frame`).

One value, one byte string, identical in every conforming
implementation; the binary conformance vectors pin byte equality
across the Python, Go, TypeScript, and Rust implementations.

## 8. Signing, identity, revocation, rotation

**Envelope signing (shared secret).** `sig` is HMAC-SHA256 hex
over the canonical JSON of every field except `sig`. Receivers
configured with a secret or `require_signature` refuse unsigned
or badly signed envelopes (`signature_error`); comparison is
constant-time. Unsigned operation exists for loopback/trusted
networks and grants no authority beyond the harness spine.

**Identity record:** `{name, backend, fingerprint, public_key}`
(schema: `schema/identity-record.schema.json`). Backends:
`ed25519-openssl` (real Ed25519 via OpenSSL) and `hmac` (weaker,
symmetric; verification needs the pairwise secret). Encryption
records share the shape with backend `x25519-openssl`.
Fingerprint: SHA-256 hex over the backend name and public
material as defined by `hum_identity.fingerprint_of` and pinned
by the identity conformance vectors. First handshake pins the
fingerprint (TOFU); a changed fingerprint for a known name is
`identity_changed`. Corrupt stored identity refuses
(`identity_corrupt`) and is never silently regenerated.

**Origin signing.** `origin_sig` covers the envelope minus
relay-mutable fields (`sig`, `origin_sig`, `hop_sigs`, `hops`,
`path`, `from`), so origin authentication survives forwarding.
Each relay MAY append a hop signature binding the routing state
at its hop (`hop_signature_error` on failure).

**Revocation:** a signed record `{type: "revocation", name,
backend, fingerprint, public_key, reason, revoked_at, issuer,
issuer_backend, issuer_fingerprint, issuer_public_key, sig}`.
Self-revocation verifies from the record alone; third-party
revocation only from a pinned issuer. Revocations gossip with
handshakes and are checked on handshake and signed envelopes
(`identity_revoked`).

**Rotation:** `{type: "rotation", name, old_backend,
old_fingerprint, old_public_key, new_record, rotated_at, sig,
new_sig}`, signed by the old key and countersigned by the new;
peers verify before re-pinning. The name MUST NOT change.

**Replay protection.** Signed envelopes carry `ts` + `nonce`;
receivers enforce a timestamp window (default 300 s,
`stale_envelope`) and reject nonce reuse (`replay_detected`). A
duplicated unsigned *write* envelope carrying nonce+ts is deduped
within the window; unsigned reads keep legacy replay behavior
(unsigned is not authority; see section 18).

## 9. Sealing and sessions

### 9.1 Sealed payloads (v0.7, padding v0.8)

`sealed`: `{v: 1, alg: "x25519-hkdf-sha256-aes256ctr-hmacsha256",
recipient, recipient_fingerprint, ephemeral_public_key, iv,
ciphertext, tag, padding?}`. Ephemeral-static X25519,
HKDF-SHA256, AES-256-CTR + HMAC-SHA256 encrypt-then-MAC; the tag
verifies before any plaintext is released (`decrypt_failed`,
`wrong_recipient`). AAD binds `hum`, `tool`, `register`, `nonce`,
`ts`, `recipient`, `recipient_fingerprint`, so routing fields
cannot be swapped under the ciphertext. Replies use
`sealed_result`, stream items `sealed_item`, same shape.
Padding: `padding: true` pads the framed plaintext to the
smallest bucket (256/1024/4096) that fits, else the next 4096
multiple; an integer pads to exactly that bucket and fails
(`bad_padding`) if the payload does not fit. Framing is a 4-byte
big-endian length inside the ciphertext. Padding hides exact
size up to bucket granularity; it does not hide tool, origin,
recipient, timing, or item count. Sealed metadata (tool, origin,
recipient) remains visible to relays by design.

### 9.2 Forward-secret sessions (v0.8, identity-bound v0.10)

Hello/reply: `{type: "hum-session-hello" | "hum-session-reply",
v: 1, session_id, epoch, from, to, ephemeral_public_key,
capabilities, identity_record?, identity_sig?}` (schema:
`schema/session-hello.schema.json`). Both sides contribute
ephemeral X25519 keys; directional keys derive via HKDF-SHA256
over the shared secret, salted with both ephemeral public keys,
the session id, and the epoch, with info strings distinguishing
direction and epoch. Later compromise of either static key does
not expose past sessions. When the sender has an identity, the
hello is identity-signed over every other field (ephemeral key
included) and receivers verify against trust pins before key
derivation (`session_identity_error`).

Session-sealed: `{v: 1, alg:
"x25519-session-hkdf-sha256-aes256ctr-hmacsha256", session_id,
epoch, seq, iv, ciphertext, tag, padding}`. `seq` is strictly
increasing per direction across epochs; reuse or regression is
`session_replay`. Rekey after a message-count or age limit: new
ephemeral exchange, epoch increments, old key material is wiped,
old-epoch payloads no longer open (`session_rekey_required`).
`close()` wipes keys; further use is `session_closed`.

Negotiation: handshakes advertise `capabilities`. If both peers
advertise `session-v1`, sessions are available; otherwise peers
fall back to sealed payloads (`sealed-v1`). Fallback is explicit
in negotiation results, never a silent downgrade of an
established session. Current capability strings: `sealed-v1`,
`session-v1`, `padding`, `sealed-stream`. Capability strings are
an open vocabulary; unknown strings are ignored by negotiation.

## 10. Capability tokens (v1.4, incorporated)

Normative detail: SPEC-v1.4-capability.md. Essentials, frozen:

A token is an exact-field-set JSON object (schema:
`schema/capability-token.schema.json`): `{hum_capability: "1",
token_id, issuer, subject, audience, scope, effects, registers,
caveats, parent, wall_hint, sig}`. Unknown fields, versions
(`bad_token_version`), or caveat kinds (`unknown_caveat`) fail
closed. Lists are in canonical order; the signed form is unique.

- **Attenuation:** delegation only narrows. Scope patterns,
  effects, registers, expiry, not-before, depth, uses, and
  caveats may tighten, never widen (`widening_*` codes);
  audience is equality, never re-targeting (`audience_changed`).
  Chain length <= 17 (root + 16 delegations).
- **Caveats (closed vocabulary):** `expires_logical`,
  `not_before_logical`, `max_uses`, `max_depth`, `request_hash`,
  `arg_min`, `arg_max`, `arg_prefix`, `arg_enum`, `arg_max_len`.
  Expiry is logical time; `wall_hint` is never consulted.
- **Policy decision point:** deny-by-default; every decision
  returns `{allow, code, ...}` with a registry code (`allowed`
  or a deny code) and an audit entry. Proof of possession and
  use-count tracking are enforced where the token requires them
  (`proof_required`, `proof_invalid`, `tracker_required`,
  `uses_exhausted`, `replay_detected`).
- **Gate order:** capability check runs before owner approval,
  and capability never overrides approval, signing, identity, or
  encryption policy. A token grants nothing the spine forbids.

## 11. Handshake, discovery, gossip

`handshake_manifest` (the `GET /hum/handshake` record):
`{machine, base, tools, channels, identity, hum, version,
spec_version, supported_envelope_versions, versions, manifest,
manifest_hash, max_hops, capabilities, identity_record,
encryption_record, revocations, peer_records}`. Gossiped
definitions and peer records are data; adoption is local and
declared. A manifest whose hash does not match its claimed
`manifest_hash` is refused (`manifest_drift`). Revocations are
ingested before identity pinning, so a revoked identity is
refused, never pinned.

## 12. Version negotiation, migration, deprecation

### 12.1 Version map (frozen for 1.8)

| Format | Supported (read) | Emitted |
|---|---|---|
| spec | 1.8 | 1.8 |
| envelope | 0.1, 0.2 | 0.2 |
| bundle | 1 | 1 |
| capability | 1 | 1 |
| binary | 1 | 1 |
| binary_frame | 1 | 1 |
| session | 1 | 1 |
| sealed | 1 | 1 |
| algorithms | 1 | 1 |
| rosetta | 1 | 1 |

Handshakes advertise this map as `versions` plus
`supported_envelope_versions` and `spec_version` (section 11).
Negotiation selects, per format, the highest version both sides
support. The envelope format is required: no common envelope
version refuses the peer at handshake time
(`version_not_negotiable`) -- peers never silently
misinterpret each other. Optional formats with no common version
are explicitly unavailable, never assumed. A legacy peer
advertising only `"hum": "0.1"` negotiates envelope 0.1; a record
advertising no version at all is a bare directory entry and is
recorded unnegotiated (it makes no wire claim). Mixed-version
behavior is test-pinned (`test_hum_v18_spec.py`): old peer + new
peer agree 0.1, protected envelopes refuse to downgrade, and an
unknown-version peer is refused before any trust state changes.

Speaking 0.1 to a negotiated legacy peer is explicit
(`envelope_version="0.1"`): exactly the 0.1 fields, unsigned, no
ts/nonce, hence no replay protection. Sealed, session, padded,
or signed envelopes MUST NOT be downgraded
(`version_not_negotiable`): a 0.1 peer would silently ignore
those fields, which is misinterpretation, not compatibility.

### 12.2 Migration translators

`hum_migrate` translates historical artifacts to current form.
Each translator is a pure function returning the artifact plus a
migration report; **lossy steps are listed in the report, never
silent**; untranslatable input fails closed
(`migration_failed`) with a reason. Supported paths, which are
exactly the historical forms that exist in this tree:

| From | To | Lossy steps (reported) |
|---|---|---|
| envelope 0.1 | envelope 0.2 | signatures dropped (they cover the version field); defaults filled explicitly |
| reply 0.1 | reply 0.2 | `code: "hum_error"` added (0.1 had no code); signatures dropped |
| manifest v0 (`@san` spelling) | current manifest text | comments/whitespace not preserved by canonical rendering |
| handshake 0.1 | current handshake shape | absent manifest/identity/capabilities reported, never invented; peer still recorded as speaking 0.1 |
| bundle "1" wrapping envelope 0.1 | bundle "1" wrapping envelope 0.2 | `bundle_id` recomputed; core signature dropped |
| bundle / capability / session-hello / identity-record / algorithm-offer / rosetta-manifest at current version | same | validated no-op; unknown versions refused (no historical form exists) |

A 0.1 envelope carrying sealed/session payloads is
untranslatable (the AAD binds the version field) and is refused,
not translated into undecryptable form.

### 12.3 Deprecation policy

A format version is read for as long as it is listed in the
version map. Removing a version from the read set requires a
major package version, a migration note in the changelog, and
the translator for that version remaining available for at least
one further major version. Senders always emit the current
version. Unknown versions are refused fail-closed, never
guessed. Algorithm ids deprecate through the registry status
lifecycle (SPEC-v1.5-algorithms.md sections 2 and 8): `current`
-> `legacy-verify-only` (verify/open only, never negotiate) ->
`deprecated` (neither) after a grace period.

## 13. Unknown-field rules (must-ignore vs must-reject)

Stated explicitly per field class. "Ignore" never means
"unauthenticated": where a signature or AAD covers the whole
object, an unknown field still breaks verification if altered.

| Artifact | Unknown fields | Rationale |
|---|---|---|
| Call/reply envelope | **must-ignore** | forward compatibility; `sig`/origin/AAD cover them |
| Sealed payload object | **must-ignore** | tag + AAD authenticate the payload; shape fields are checked |
| Session-sealed object | **must-ignore** beyond checked fields | MAC + AAD authenticate |
| Session hello/reply | **must-ignore** at shape layer | `identity_sig`, when present, covers every other field |
| Handshake record | **must-ignore** | directory data; trust fields are individually verified |
| Error object | **must-ignore** | `error`/`code`/`hint` are the contract; extra fields are advisory |
| Bundle | **must-reject** (`bad_bundle`) | immutable core is content-addressed; unknown fields have no defined place |
| Capability token | **must-reject** (`malformed_token`) | exact field set makes the signed form unique |
| Algorithm offer/confirmation | **must-reject** (`malformed_offer`/`malformed_confirmation`) | negotiation transcript must be unambiguous |
| Identity/encryption record | **must-reject** in capability tokens; shape-checked elsewhere | fingerprint binding must be exact |
| Rosetta archive manifest | **must-reject** (`bad_manifest_section`) | archive integrity is hash-pinned per section |
| Manifest text line | **must-reject** (unparseable line) | grammar is closed; data, never code |
| Caveat kinds, registers, effects, algorithm ids, padding values, versions | **must-reject** | closed vocabularies; unknown values fail closed |

## 14. Error-code registry

Every structured refusal carries `{error, code, hint?}`. Branch
on `code`, never on prose. Codes are stable: once shipped, a
code never changes meaning; a new meaning gets a new code.
`retryable` means retrying the same request later may succeed
(transient conditions only); a refusal needing changed input,
changed policy, or a human decision is not retryable. The table
below is generated from `hum_errors.ERROR_REGISTRY` and
drift-tested against it field for field; an AST scan of the
codebase fails the test suite if any emitted code is missing
from the registry.

| Code | Layer | Retryable | Meaning |
|---|---|---|---|
| `agency_mismatch` | infras | no | INFRAS flow entry agency does not match its flow parent agency |
| `agent_identity_mismatch` | harness | no | Harness record signer fingerprint is not the registered agent identity |
| `algorithm_not_negotiable` | algorithms | no | Algorithm id is reserved, deprecated, legacy-verify-only, or unimplemented and must not be negotiated |
| `algorithm_purpose_mismatch` | algorithms | no | Algorithm id offered under the wrong purpose class |
| `allowed` | capability | no | Not an error: capability policy decision allows the request |
| `ambiguous_archive` | rosetta | no | Rosetta archive copies disagree and neither can be trusted |
| `approval_denied` | infras | no | Owner approver refused the INFRAS write; nothing was appended |
| `approval_error` | core | yes | Approver raised or timed out; the write did not run |
| `approval_required` | core | yes | Write tool refused: owner approval was not given |
| `archive_too_large` | rosetta | no | Rosetta archive or a section/entry exceeds its size bound |
| `async_tool` | core | no | Async tool called through the synchronous path (or the reverse) |
| `audience_changed` | capability | no | Delegated capability token re-targeted to a different audience |
| `audience_mismatch` | capability | no | Capability token audience is not this machine |
| `audit_unavailable` | core | yes | Audit ledger cannot be written; the write refuses before execution |
| `backup_tampered` | deploy | no | Backup archive hash chain or signature does not verify; refused, never repaired silently |
| `bad_agent` | harness | no | Harness agent record is malformed or out of bounds |
| `bad_amount` | infras | no | INFRAS amount_minor is malformed or out of bounds |
| `bad_archive` | rosetta | no | The archive is malformed, unknown, or out of bounds |
| `bad_args` | core | no | The args is malformed, unknown, or out of bounds |
| `bad_audience` | capability | no | The audience is malformed, unknown, or out of bounds |
| `bad_author` | infras | no | INFRAS entry author record is malformed or out of bounds |
| `bad_backend` | algorithms,identity | no | The backend is malformed, unknown, or out of bounds |
| `bad_backup` | deploy | no | Backup archive or backup request is malformed, unsigned without owner acceptance, or out of bounds |
| `bad_base` | core | no | The base is malformed, unknown, or out of bounds |
| `bad_based_value` | core | no | The based value is malformed, unknown, or out of bounds |
| `bad_binary` | binary | no | The binary is malformed, unknown, or out of bounds |
| `bad_binary_frame` | binary | no | The binary frame is malformed, unknown, or out of bounds |
| `bad_budget` | core | no | The budget is malformed, unknown, or out of bounds |
| `bad_bundle` | bundle | no | The bundle is malformed, unknown, or out of bounds |
| `bad_bundle_version` | bundle | no | The bundle version is malformed, unknown, or out of bounds |
| `bad_cache_ttl` | core | no | The cache ttl is malformed, unknown, or out of bounds |
| `bad_calls` | core | no | The calls is malformed, unknown, or out of bounds |
| `bad_cell` | core | no | The cell is malformed, unknown, or out of bounds |
| `bad_checkpoint` | infras | no | INFRAS checkpoint is malformed or out of bounds |
| `bad_circuit` | identity | no | The circuit is malformed, unknown, or out of bounds |
| `bad_clock` | bundle | no | The clock is malformed, unknown, or out of bounds |
| `bad_commitment_kind` | infras | no | INFRAS commitment kind is unknown |
| `bad_component` | evolve | no | Evolve component record is malformed, redefines the reserved evolve surface, or is out of bounds |
| `bad_confirmation_signature` | algorithms | no | The confirmation signature is malformed, unknown, or out of bounds |
| `bad_coords` | core | no | The coords is malformed, unknown, or out of bounds |
| `bad_crypto` | crypto | no | The crypto is malformed, unknown, or out of bounds |
| `bad_definitions` | core | no | The definitions is malformed, unknown, or out of bounds |
| `bad_delegation` | harness | no | Harness task delegation is malformed or not permitted |
| `bad_deploy_artifact` | deploy | no | Deployment artifact template is malformed, runs as root, fetches beyond its base, or carries a personal path or secret |
| `bad_deposit` | core | no | The deposit is malformed, unknown, or out of bounds |
| `bad_endpoint` | observability | no | OTLP exporter endpoint is malformed or SSRF-refused |
| `bad_entry` | core,rosetta | no | The entry is malformed, unknown, or out of bounds |
| `bad_entry_fields` | infras | no | INFRAS entry field set is wrong; unknown or missing fields fail closed |
| `bad_entry_kind` | infras | no | INFRAS entry kind is unknown |
| `bad_entry_kind_fields` | infras | no | INFRAS entry fields are inconsistent with its kind |
| `bad_envelope` | core,limits | no | The envelope is malformed, unknown, or out of bounds |
| `bad_events` | core | no | The events is malformed, unknown, or out of bounds |
| `bad_exporter` | core,observability | no | Observability exporter configuration is malformed or out of bounds |
| `bad_field` | core | no | The field is malformed, unknown, or out of bounds |
| `bad_fingerprint` | conformance | no | The fingerprint is malformed, unknown, or out of bounds |
| `bad_fragment` | bundle | no | The fragment is malformed, unknown, or out of bounds |
| `bad_history_limit` | core | no | The history limit is malformed, unknown, or out of bounds |
| `bad_hops` | core | no | The hops is malformed, unknown, or out of bounds |
| `bad_hybrid_secret` | algorithms | no | The hybrid secret is malformed, unknown, or out of bounds |
| `bad_identifier` | infras | no | INFRAS commitment identifier is malformed or out of bounds |
| `bad_identity` | core,crypto,identity | no | The identity is malformed, unknown, or out of bounds |
| `bad_identity_record` | capability | no | The identity record is malformed, unknown, or out of bounds |
| `bad_infras_version` | infras | no | INFRAS entry version is unknown; refused fail-closed |
| `bad_issuer` | capability | no | The issuer is malformed, unknown, or out of bounds |
| `bad_language` | compile | no | The language is malformed, unknown, or out of bounds |
| `bad_layer` | core | no | The layer is malformed, unknown, or out of bounds |
| `bad_logical_now` | infras | no | INFRAS logical tick is malformed or out of bounds |
| `bad_manifest` | core | no | The manifest is malformed, unknown, or out of bounds |
| `bad_manifest_section` | rosetta | no | The manifest section is malformed, unknown, or out of bounds |
| `bad_max_bytes` | core | no | The max bytes is malformed, unknown, or out of bounds |
| `bad_memo` | infras | no | INFRAS entry memo is malformed or out of bounds |
| `bad_merge` | infras | no | INFRAS merge entry does not join at least two heads |
| `bad_merkle_leaf` | infras | no | INFRAS Merkle leaf is not an entry hash |
| `bad_meter` | infras | no | INFRAS meter record is malformed or out of bounds |
| `bad_name` | core | no | The name is malformed, unknown, or out of bounds |
| `bad_node` | infras | no | INFRAS node name is malformed or out of bounds |
| `bad_nonce` | core | no | The nonce is malformed, unknown, or out of bounds |
| `bad_padding` | core,crypto,session | no | The padding is malformed, unknown, or out of bounds |
| `bad_param` | core | no | The param is malformed, unknown, or out of bounds |
| `bad_param_type` | core | no | The param type is malformed, unknown, or out of bounds |
| `bad_path` | core | no | The path is malformed, unknown, or out of bounds |
| `bad_payload` | crypto | no | The payload is malformed, unknown, or out of bounds |
| `bad_peer` | core | no | The peer is malformed, unknown, or out of bounds |
| `bad_pipeline` | core | no | The pipeline is malformed, unknown, or out of bounds |
| `bad_policy` | algorithms | no | The policy is malformed, unknown, or out of bounds |
| `bad_probe` | evolve | no | Evolve probe suite or probe request is malformed or out of bounds |
| `bad_proposal` | evolve | no | Evolve proposal record is malformed, unsigned, or not permitted |
| `bad_queue` | core | no | The queue is malformed, unknown, or out of bounds |
| `bad_queue_size` | core | no | The queue size is malformed, unknown, or out of bounds |
| `bad_quorum` | harness | no | Harness quorum definition is malformed or out of bounds |
| `bad_rate` | identity | no | The rate is malformed, unknown, or out of bounds |
| `bad_recipient` | core,crypto | no | The recipient is malformed, unknown, or out of bounds |
| `bad_register` | core | no | The register is malformed, unknown, or out of bounds |
| `bad_reply` | core | no | The reply is malformed, unknown, or out of bounds |
| `bad_request` | capability,core | no | The request is malformed, unknown, or out of bounds |
| `bad_result` | harness | no | Harness result envelope is malformed or out of bounds |
| `bad_revocation` | identity | no | The revocation is malformed, unknown, or out of bounds |
| `bad_rosetta_version` | rosetta | no | The rosetta version is malformed, unknown, or out of bounds |
| `bad_rotation` | identity | no | The rotation is malformed, unknown, or out of bounds |
| `bad_route` | bundle | no | Route/peer definition invalid |
| `bad_salt` | infras | no | INFRAS commitment salt is malformed or out of bounds |
| `bad_sandbox_policy` | sandbox | no | Sandbox policy is malformed, unknown, or out of bounds |
| `bad_schema` | core | no | The schema is malformed, unknown, or out of bounds |
| `bad_scheme` | core | no | The scheme is malformed, unknown, or out of bounds |
| `bad_scope` | infras | no | INFRAS nullifier scope is malformed or out of bounds |
| `bad_sealed` | core,crypto | no | The sealed is malformed, unknown, or out of bounds |
| `bad_secret` | core,identity | no | The secret is malformed, unknown, or out of bounds |
| `bad_segment` | infras | no | INFRAS ledger segment is malformed or out of bounds |
| `bad_segment_bundle` | infras | no | DTN bundle payload is not an INFRAS ledger segment |
| `bad_self_description` | evolve | no | Self-description record is malformed or its hash does not agree |
| `bad_session` | core,session | no | The session is malformed, unknown, or out of bounds |
| `bad_session_hello` | conformance | no | The session hello is malformed, unknown, or out of bounds |
| `bad_session_sealed` | conformance | no | The session sealed is malformed, unknown, or out of bounds |
| `bad_sig` | core | no | The sig is malformed, unknown, or out of bounds |
| `bad_signal` | harness | no | Harness swarm signal is malformed, unverifiable, or out of bounds |
| `bad_signature` | bundle,capability | no | The signature is malformed, unknown, or out of bounds |
| `bad_source` | core | no | Registered source does not parse |
| `bad_state_dir` | core | no | The state dir is malformed, unknown, or out of bounds |
| `bad_strategy` | harness2 | no | Unknown harness improvement strategy |
| `bad_target` | compile | no | The target is malformed, unknown, or out of bounds |
| `bad_task` | harness | no | Harness task record is malformed or out of bounds |
| `bad_timeout` | core | no | The timeout is malformed, unknown, or out of bounds |
| `bad_token_version` | capability | no | The token version is malformed, unknown, or out of bounds |
| `bad_tool` | core | no | The tool is malformed, unknown, or out of bounds |
| `bad_tool_doc` | core | no | The tool doc is malformed, unknown, or out of bounds |
| `bad_tools` | core | no | The tools is malformed, unknown, or out of bounds |
| `bad_tracker` | capability | no | The tracker is malformed, unknown, or out of bounds |
| `bad_ts` | core | no | The ts is malformed, unknown, or out of bounds |
| `bad_upgrade` | deploy | no | Upgrade fixture or source version is unknown or malformed; no upgrade path is guessed |
| `bad_url` | core | no | The url is malformed, unknown, or out of bounds |
| `bad_version` | core | no | The version is malformed, unknown, or out of bounds |
| `bad_vm` | core | no | The vm is malformed, unknown, or out of bounds |
| `bad_vote` | harness | no | Harness quorum vote is malformed, unverifiable, or not eligible |
| `bad_waggle` | core | no | The waggle is malformed, unknown, or out of bounds |
| `bad_window` | identity | no | The window is malformed, unknown, or out of bounds |
| `below_policy_floor` | algorithms | no | Strongest common algorithm is below the local policy floor; downgrade refused |
| `binary_bad_tag` | binary | no | Binary encoding carries a reserved or unknown tag byte |
| `binary_bad_utf8` | binary | no | Binary string/key bytes are not valid UTF-8 |
| `binary_float` | binary | no | Binary float is NaN, infinite, or the non-canonical -0.0 pattern |
| `binary_int_range` | binary | no | Binary integer outside the signed 128-bit range |
| `binary_noncanonical` | binary | no | Binary encoding is not the unique canonical form (overlong varint, unsorted or duplicate keys) |
| `binary_too_deep` | binary | no | Binary value nesting exceeds the depth cap |
| `binary_too_large` | binary | no | Binary encoding exceeds a size, node, or item cap |
| `binary_trailing` | binary | no | Extra bytes follow a complete binary value |
| `binary_truncated` | binary | no | Binary encoding ends before the value is complete |
| `binary_type` | binary | no | Value type has no binary canonical encoding |
| `broken_chain` | capability | no | Capability chain parent link does not match the parent token hash |
| `budget_exhausted` | harness | no | Harness task budget is exhausted; the task or delegation was refused |
| `bundle_error` | bundle | no | Generic bundle-layer refusal |
| `bundle_expired` | bundle | no | Bundle hop or age budget is exhausted |
| `bundle_tampered` | bundle | no | Bundle content does not match its bundle_id, payload size, or fragment hash |
| `bundle_too_large` | bundle | no | Bundle exceeds the bundle size cap |
| `capability_denied` | core | no | Capability gate denied the call; see the decision code for the reason |
| `capability_error` | capability | no | Generic capability-layer refusal |
| `capability_gate_error` | core | yes | Capability gate raised unexpectedly; call refused fail-closed |
| `capability_internal_error` | capability | yes | Capability policy decision point raised unexpectedly; denied fail-closed |
| `capability_required` | infras | no | INFRAS capability gate is configured but chain, subject, or audience is missing |
| `caveat_violation` | capability | no | Request arguments violate a capability caveat |
| `chain_too_long` | capability | no | Capability delegation chain exceeds the maximum length |
| `circuit_open` | core | yes | Circuit breaker for the peer is open; calls refuse until cooldown |
| `compile_failed` | compile | yes | Native client compilation failed |
| `compiler_missing` | compile | yes | Required Go or Rust compiler not found on this machine |
| `corrupt_archive` | rosetta | no | Rosetta archive section hashes do not verify and cannot be repaired |
| `crypto_unavailable` | crypto,identity | yes | Required cryptographic primitive or backend is unavailable; nothing was faked |
| `custody_ack_untrusted` | bundle | no | Custody acknowledgement from the wire is not signed by the custodian |
| `custody_refused` | bundle | yes | Custodian refused to accept custody of the bundle |
| `decrypt_failed` | core,crypto,session | no | Sealed or session payload could not be opened; no plaintext released |
| `deploy_error` | deploy | no | Deployment, backup, restore, or upgrade failure |
| `depth_exhausted` | capability | no | Capability delegation depth budget is exhausted |
| `dns_error` | core | yes | Name resolution for the target failed |
| `double_disbursement` | infras | no | INFRAS nullifier already present; a second disbursement for one entitlement is refused or flagged |
| `downgrade_stripped` | algorithms | no | Negotiation transcript shows stronger options were stripped in flight |
| `downgrade_unsafe` | deploy | no | Downgrade would silently drop features the target version cannot read; refused |
| `duplicate_agent` | harness | no | Harness agent already registered with different tools or roles |
| `duplicate_arg` | core | no | Argument supplied more than once |
| `duplicate_disbursement_id` | infras | no | INFRAS disbursement_id already present |
| `duplicate_entry` | infras | no | INFRAS entry set carries the same entry hash twice |
| `duplicate_param` | core | no | Manifest declares the same parameter twice |
| `duplicate_proposal` | evolve | no | Evolve proposal id already exists with different content |
| `duplicate_task` | harness | no | Harness task id already exists with different content |
| `duplicate_token` | capability | no | Capability token id appears twice in a chain |
| `duplicate_tool` | core | no | Manifest or registry declares the same tool twice |
| `duplicate_vote` | harness | no | Harness voter already cast a vote for the same choice |
| `effect_denied` | capability | no | Capability token does not grant the requested effect |
| `encryption_required` | core | no | Machine requires end-to-end encrypted envelopes; plaintext refused |
| `encryption_unavailable` | core | yes | Destination has no known encryption record to seal to |
| `encyclopedia_tampered` | core | no | White Encyclopedia hash chain does not verify |
| `encyclopedia_unreadable` | core | no | White Encyclopedia cannot be read or parsed |
| `envelope_error` | core | no | Generic envelope refusal |
| `equivocation_detected` | harness | no | Harness voter signed two different choices; voter excluded from tally |
| `evolve_error` | evolve | no | Evolve self-improvement failure |
| `expired` | capability | no | Capability token expiry (logical time) has passed |
| `export_failed` | observability | yes | OTLP collector refused the export; items retained and counted |
| `flow_mismatch` | infras | no | INFRAS flow entry belongs to a different flow than its flow parent |
| `flow_overspend` | infras | no | INFRAS flow children would exceed the parent entry amount |
| `fragment_missing` | bundle | yes | Bundle fragments needed for reassembly are missing |
| `harness_empty` | harness2 | no | Harness directory contains no recognized harness components |
| `harness_error` | harness | no | Harness orchestration failure |
| `harness_not_found` | harness2 | no | Harness directory does not exist or is not a directory |
| `hash_mismatch` | infras | no | INFRAS entry hash does not match its canonical contents |
| `height_mismatch` | infras | no | INFRAS entry height is not one above its tallest parent |
| `height_not_after_parent` | infras | no | INFRAS entry height is not after a parent height |
| `history_tampered` | evolve | no | Evolve version history hash chain does not verify; refused, never repaired silently |
| `hop_limit` | bundle,core | no | Envelope or bundle hop budget exceeded |
| `hop_signature_error` | core | no | Relay hop signature does not verify |
| `hum_error` | core | no | Generic .hum refusal |
| `identity_changed` | core,crypto,identity | no | Fingerprint for a known name changed; re-pinning requires an explicit rotation |
| `identity_corrupt` | crypto,identity | no | Stored identity or encryption state is corrupt; never silently regenerated |
| `identity_error` | identity | no | Generic identity-layer refusal |
| `identity_required` | core | no | Machine requires an identity-signed envelope or handshake |
| `identity_revoked` | capability,core,identity | no | Identity fingerprint is revoked |
| `import_unverified` | infras | no | Imported INFRAS entry fails hash or signature verification; whole import refused |
| `infras_error` | infras | no | Generic INFRAS-layer refusal |
| `integrity_refused` | fuzz | no | Fuzz harness invariant: corrupted integrity field was refused as required |
| `internal_error` | core | yes | Unexpected internal failure; request refused fail-closed |
| `io_error` | core | yes | Local input/output operation failed |
| `ledger_full` | infras | no | INFRAS ledger entry cap reached |
| `ledger_tampered` | core | no | Audit ledger hash chain does not verify |
| `ledger_unreadable` | core | no | Audit ledger cannot be read or parsed |
| `loop_detected` | core | no | Envelope path revisits a machine (routing loop) |
| `malformed_caveat` | capability | no | Capability caveat is structurally invalid or non-canonical |
| `malformed_chain` | capability | no | Capability chain is structurally invalid |
| `malformed_confirmation` | algorithms | no | Algorithm negotiation confirmation is structurally invalid |
| `malformed_offer` | algorithms | no | Algorithm offer is structurally invalid |
| `malformed_revocation` | capability | no | Capability or identity revocation record is structurally invalid |
| `malformed_share` | algorithms | no | Hybrid key-establishment share is structurally invalid |
| `malformed_token` | capability | no | Capability token is structurally invalid or non-canonical |
| `manifest_drift` | core | no | Peer manifest does not match its claimed manifest hash |
| `merge_required` | infras | yes | INFRAS ledger has multiple heads after a partition merge; append a merge entry first |
| `meter_counter_reuse` | infras | no | INFRAS meter counter reuse or regression for one meter commitment |
| `migration_failed` | migration | no | Historical artifact cannot be translated to the current form; refused with reason, never guessed |
| `missing_arg` | core | no | Required tool argument was not supplied |
| `missing_correction_target` | infras | no | INFRAS correction target is not in the ledger |
| `missing_flow_parent` | infras | no | INFRAS flow_parent entry is not in the ledger |
| `missing_logical_clock` | capability | no | Capability check needs a logical clock value and none was supplied |
| `missing_nonce` | identity | no | Signed envelope or proof lacks the required nonce |
| `missing_parent` | infras | no | INFRAS entry parent is not in the entry set |
| `missing_secret` | core | no | Signing secret is missing, empty, or out of bounds |
| `no_candidates` | harness2 | no | Harness improvement produced no candidate edits |
| `no_common_algorithm` | algorithms | no | Peers share no algorithm id for a required purpose class |
| `not_in_tree` | infras | no | INFRAS entry hash is not in the Merkle tree |
| `not_testnet` | infras | no | INFRAS entry is not labelled testnet; refused fail-closed |
| `not_yet_valid` | capability | no | Capability token not-before (logical time) has not been reached |
| `origin_signature_error` | core | no | Origin identity signature does not verify |
| `parse_error` | core | no | Input text could not be parsed |
| `pq_operation_failed` | algorithms | yes | Post-quantum backend operation failed |
| `pq_unavailable` | algorithms | yes | Post-quantum algorithm selected or requested but no PQ backend is available |
| `primer_mismatch` | rosetta | no | Rosetta primer encodings disagree or are malformed |
| `private_address` | core | no | Target resolves to a private, loopback, or otherwise non-public address; SSRF guard refused |
| `probe_failed` | evolve | no | Evolve probe did not pass; proposal rejected before approval is requested |
| `probe_required` | evolve | yes | Evolve apply refused: no stored passing probe report binds this proposal |
| `program_mismatch` | infras | no | INFRAS disbursement program does not match its allocation program |
| `proof_invalid` | capability | no | Capability proof of possession does not verify |
| `proof_required` | capability | no | Capability token requires a proof of possession and none was supplied |
| `proposal_expired` | evolve | no | Evolve proposal logical expiry passed before probe or apply |
| `proposal_stale` | evolve | no | Evolve proposal base version or base hash is not the current state |
| `quarantined` | harness2 | no | Edit quarantined by the defensive sentinel; not applied |
| `quorum_not_reached` | harness | yes | Harness quorum threshold not reached by counted votes |
| `quota_exceeded` | bundle | yes | Per-source bundle quota exceeded |
| `rate_limited` | core | yes | Per-peer or per-tool rate limit exceeded; token bucket refills over time |
| `register_denied` | capability | no | Capability token does not grant the requested register |
| `remote_unreachable` | core | yes | Peer machine could not be reached |
| `replay_detected` | capability,core,identity | no | Nonce or proof was already seen inside the replay window |
| `restore_conflict` | deploy | no | Restore target state directory is not empty and force was not explicitly given |
| `result_attestation_invalid` | harness | no | Harness result attestation is unsigned or does not verify |
| `result_too_large` | core | no | Tool executed but its result exceeds the reply size bound and was not returned |
| `revocation_full` | capability | yes | Capability revocation store is at capacity |
| `rosetta_error` | rosetta | no | Generic Rosetta archive refusal |
| `round_trip_failed` | core | no | Manifest render/parse round-trip did not reproduce the definitions |
| `routing_error` | bundle | no | Generic bundle-routing refusal |
| `sandbox_failed` | sandbox | yes | Sandboxed command could not be spawned or executed |
| `sandbox_output_too_large` | sandbox | no | Sandboxed command output exceeded the cap and was killed |
| `sandbox_timeout` | sandbox | yes | Sandboxed command exceeded its wall-clock timeout and was killed |
| `sandbox_unavailable` | sandbox | no | Required sandbox mechanism unavailable; tool was not executed |
| `scope_denied` | capability | no | Capability token scope does not cover the requested tool |
| `segment_conflict` | infras | no | INFRAS segment carries two different entries under one hash |
| `segment_too_large` | infras | no | INFRAS segment exceeds the per-segment entry cap; export in slices |
| `self_description_drift` | evolve | no | Self-description record differs from what this build generates |
| `session_closed` | session | no | Session is closed; key material was wiped |
| `session_identity_error` | core | no | Session hello identity signature or pin verification failed |
| `session_not_established` | core,session | no | No established session with the peer |
| `session_rekey_required` | core,session | yes | Session reached its message or age limit and must rekey before sending |
| `session_replay` | session | no | Session sequence number was reused or regressed |
| `signature_error` | bundle,core | no | Envelope signature is missing or does not verify |
| `signature_invalid` | infras | no | INFRAS author signature does not verify |
| `signature_unverifiable` | infras | no | INFRAS HMAC author signature cannot be verified without the pairwise secret |
| `ssrf_blocked` | core | no | Outbound fetch refused by the SSRF guard |
| `stale_envelope` | identity | no | Envelope timestamp is outside the accepted window |
| `state_corrupt` | core | no | Persisted machine or trust state is corrupt; refused, never silently reset |
| `state_unreadable` | core | no | Persisted machine state cannot be read or parsed |
| `store_corrupt` | bundle | no | Bundle store state is corrupt; refused, never silently reset |
| `store_full` | bundle | yes | Bundle store is at capacity |
| `store_io` | bundle | yes | Bundle store persistence failed; in-memory state was rolled back |
| `stream_too_large` | core | no | Stream exceeds its item or size bound |
| `subject_mismatch` | capability | no | Capability token subject does not match the presenter |
| `target_unavailable` | compile | yes | Requested compile target is not available with the installed toolchain |
| `task_cycle` | harness | no | Harness task dependency graph contains a cycle |
| `task_dependency_failed` | harness | no | Harness task blocked because a dependency did not complete |
| `task_expired` | harness | no | Harness task logical expiry passed before execution |
| `timeout` | core | yes | Operation exceeded its time bound |
| `token_too_large` | capability | no | Capability token exceeds the token size cap |
| `too_deep` | limits | no | Value nesting exceeds the depth bound |
| `too_large` | core,crypto,identity,limits | no | Input exceeds a documented size, count, or magnitude bound |
| `too_many_args` | core | no | More positional arguments than the tool declares |
| `too_many_connections` | core | yes | HTTP handler concurrency cap reached |
| `too_many_peers` | core,identity | yes | Peer registry cap exceeded |
| `too_many_routes` | bundle | no | Route/peer registry cap exceeded |
| `too_many_sessions` | core | yes | Live plus pending session cap exceeded |
| `too_many_tools` | core | no | Tool count exceeds the manifest or registry cap |
| `tool_error` | core | yes | Registered tool raised an exception |
| `tracker_full` | capability | yes | Capability use/proof tracker is at capacity |
| `tracker_required` | capability | no | Capability token has use limits but no tracker was supplied to enforce them |
| `transcript_mismatch` | algorithms | no | Peer negotiation transcript does not match the local transcript |
| `transport_error` | bundle | yes | Bundle transport peer refused the request |
| `transport_unreachable` | bundle | yes | Bundle transport peer unreachable; bundle retained |
| `truncated_archive` | rosetta | no | Rosetta archive ends without its trailer; truncated |
| `type_error` | core | no | Argument value cannot satisfy its declared type |
| `unknown_agent` | harness | no | Harness agent is not registered or is revoked |
| `unknown_algorithm` | algorithms | no | Algorithm id is not in the registry |
| `unknown_arg` | core | no | Argument is not declared by the tool |
| `unknown_bundle` | bundle | no | Bundle id is not known to this store |
| `unknown_caveat` | capability | no | Capability caveat kind is not in the closed vocabulary |
| `unknown_component` | evolve | no | Evolve component name is not in the current state |
| `unknown_peer` | core | no | Named peer is not in the directory |
| `unknown_proposal` | evolve | no | Evolve proposal id is not known to this evolver |
| `unknown_task` | harness | no | Harness task id is not in the task graph |
| `unknown_tool` | core,rosetta | no | Tool is not registered on the receiving machine |
| `unknown_version` | evolve | no | Evolve rollback target version is not in the history |
| `unrecoverable_archive` | rosetta | no | Rosetta archive damage exceeds mirror plus parity repair |
| `untrusted_root` | capability | no | Untrusted root |
| `url_credentials` | core | no | URL carries embedded credentials; refused |
| `uses_exhausted` | capability | no | Capability token use budget is exhausted |
| `validation_error` | core | no | Generic validation refusal |
| `version_not_negotiable` | core | no | Peers share no common protocol version for a required format; refused rather than misinterpreted |
| `widening_caveat` | capability | no | Delegated capability token widens the parent caveat; delegation may only narrow |
| `widening_depth` | capability | no | Delegated capability token widens the parent depth; delegation may only narrow |
| `widening_effect` | capability | no | Delegated capability token widens the parent effect; delegation may only narrow |
| `widening_expiry` | capability | no | Delegated capability token widens the parent expiry; delegation may only narrow |
| `widening_not_before` | capability | no | Delegated capability token widens the parent not before; delegation may only narrow |
| `widening_register` | capability | no | Delegated capability token widens the parent register; delegation may only narrow |
| `widening_scope` | capability | no | Delegated capability token widens the parent scope; delegation may only narrow |
| `widening_uses` | capability | no | Delegated capability token widens the parent uses; delegation may only narrow |
| `wrong_recipient` | core,crypto | no | Sealed payload is addressed to a different machine or key |

## 15. Machine-readable schemas

JSON Schema draft 2020-12 documents ship in `schema/`:
`envelope`, `manifest` (JSON projection of ToolDefs), `bundle`,
`capability-token`, `identity-record`, `session-hello`,
`algorithm-offer`, `rosetta-manifest`, and `error`. They are
generated from code constants by `hum_schema.build_schemas()`
(registers, effects, algorithm ids, error codes, versions, caps
are read from their owning modules) and drift-tested: checked-in
files must equal generated output, schema enums must equal code
registries, and schemas must accept/reject conformance vectors
consistently with the shipped validators on structural cases.

Schemas are structural. They cannot express hash equality,
signature validity, canonical list ordering, attenuation, or
replay state; schema-valid never implies validator-accepted.
`hum_schema.validate` is a minimal stdlib subset validator (no
downloaded `jsonschema` dependency); its supported keywords and
limits are documented in the module docstring. It refuses
schemas using unsupported keywords rather than ignoring them.

## 16. Resource bounds

Normative bounds table: SPEC-v1.7-hardening.md section 2,
incorporated by reference. Headline bounds, frozen: envelope
<= 1,000,000 chars total, depth <= 64, nodes <= 100,000;
names/tools/nonces <= 256 chars; signatures/keys <= 8,192 chars;
manifest <= 1,000,000 chars and <= 4,096 tools; batch <= 1,024
calls; peers/sessions <= 1,024 each; known definitions <=
16,384; stream items <= 100,000; sealed plaintext/ciphertext/
padding <= 16 MiB; session seq < 2^63, epoch < 2^31; capability
chain <= 17, token <= 65,536 bytes; bundle payload <= 1,000,000
bytes; archive <= 64 MiB. Bounds refuse before large allocation
(`too_large`, `too_deep`, and peers) wherever declared sizes make
that possible. Exactly-once and audit-under-failure rules are in
SPEC-v1.7-hardening.md sections 4-6.

## 17. Bundles, algorithms, Rosetta (incorporated)

**Bundle/DTN (v1.2).** Normative: SPEC-v1.2-bundle.md. A bundle
(schema: `schema/bundle.schema.json`) wraps one opaque envelope
for store-carry-forward across latency and partitions, with no
shared wall clock: immutable core (`hum_bundle: "1"`, kind
`data`/`fragment`/`custody-ack`, source, destination, logical
`created {node, lamport, vector}`, `lifetime`, priority,
custody, payload, payload_size, fragment), `bundle_id` =
SHA-256 hex of the canonical core, relay-mutable fields outside
the core, custody transfer with signed wire acks
(`custody_ack_untrusted`), fragmentation with per-fragment and
whole-payload hashes and no partial delivery, anti-entropy sync
of missing bundles only, bounded stores with explicit eviction.
Hash-only bundles are tamper-evident, not authentic; optional
core signing reuses machine identity.

**Algorithm agility (v1.5).** Normative:
SPEC-v1.5-algorithms.md. Every algorithm has a stable registry
id, purpose class (`hash`, `mac`, `signature`, `kem`, `kdf`,
`aead-or-composite`, `transport`), status (`current`,
`legacy-verify-only`, `deprecated`, `reserved-future`), and
strength rank within its class. Offers (schema:
`schema/algorithm-offer.schema.json`) carry only current,
implemented ids; negotiation selects the strongest common id at
or above the local policy floor per purpose; unknown/reserved
ids (`unknown_algorithm`, `algorithm_not_negotiable`) and
below-floor selections (`below_policy_floor`) fail closed. The
negotiated transcript is identity-signed, so stripping strong
options in flight is detected (`downgrade_stripped`), never
obeyed. Hybrid key establishment combines classical and
post-quantum shared secrets via HKDF-SHA256; hybrid signatures
require both components to verify. ML-KEM/ML-DSA come from a real
library backend where available (Go stdlib) and are
reserved-only where not; SLH-DSA-SHA2-128s likewise comes from
OpenSSL >= 3.5 where available. The registry as frozen (SLH-DSA
rows amended post-freeze when its backend landed, Unreleased):

| Id | Purpose | Status | Strength | Implemented |
|---|---|---|---|---|
| `sha-256` | hash | current | 100 | yes |
| `hmac-sha-256` | mac | current | 100 | yes |
| `hmac-sha-256-identity` | signature | current | 10 | yes |
| `ed25519` | signature | current | 100 | yes |
| `ml-dsa-65` | signature | current | 200 | yes |
| `ed25519+ml-dsa-65` | signature | current | 300 | yes |
| `slh-dsa-sha2-128s` | signature | current | 190 | yes |
| `ed25519+slh-dsa-sha2-128s` | signature | current | 290 | yes |
| `x25519` | kem | current | 100 | yes |
| `ml-kem-768` | kem | current | 200 | yes |
| `ml-kem-1024` | kem | current | 210 | yes |
| `x25519+ml-kem-768` | kem | current | 300 | yes |
| `x25519+ml-kem-1024` | kem | current | 310 | yes |
| `hkdf-sha-256` | kdf | current | 100 | yes |
| `aes-256-ctr+hmac-sha-256` | aead-or-composite | current | 100 | yes |
| `x25519-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | current | 110 | yes |
| `x25519-session-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | current | 120 | yes |
| `x25519+ml-kem-768-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | reserved-future | 220 | no (reserved) |
| `tls-1.2+` | transport | current | 100 | yes |

**Rosetta archive (v1.3).** Normative: SPEC-v1.3-rosetta.md. A
self-describing archive a future machine with zero context can
decode: bootstrap primer in two encodings (ASCII and decimal
byte values), embedded spec essentials, worked examples,
manifest (schema: `schema/rosetta-manifest.schema.json`),
mirrored critical sections, XOR parity repairing one damaged
payload block, duplicated trailer; truncation refuses. The
embedded essentials are aligned with this spec: section 9 states
the freeze/migration/unknown-field rules and section 11 lists
the complete error registry, generated from `hum_errors` so it
cannot drift. Archive hashes in the conformance vectors were
regenerated for 1.8 (essentials changed; format unchanged).
Hashes detect rot; they do not authenticate.

## 18. Known discrepancies and limits (honest list)

Found during the 1.8 freeze audit; behavior is unchanged in
every case (code + vectors are truth), and each item is either
documented here or fixed in prose:

1. **Replies to 0.1 senders are 0.2** (section 6.3). A 0.1-only
   peer therefore cannot consume replies from a current machine;
   it refuses the version fail-closed. Migration path: upgrade,
   or translate replies at the boundary (`migrate_reply`).
   Changing reply versioning would be a behavior change and is
   not smuggled into a freeze release.
2. **SPEC-v0.8 compatibility matrix** claims v0.2-v0.5 peers
   accept 0.1 envelopes "yes" without noting the reply-version
   asymmetry above. This spec supersedes that matrix.
3. **Conformance session-hello shape** accepts capability lists
   without `session-v1` (vector `hello-valid` advertises
   `sealed-session`), while `hum_session` refuses such hellos at
   establishment (`bad_session`). Shape-valid is not
   establishment-valid; the schema follows the shape layer.
4. **Identity-record schema** allows the `x25519-openssl`
   backend because encryption records share the record shape;
   identity slots proper accept only `ed25519-openssl`/`hmac`,
   enforced by validators, not the schema.
5. **Schemas cannot express integrity** (bundle_id, payload_size,
   fingerprint binding, canonical ordering, attenuation). The
   drift test pins the exact list of integrity-only invalid
   vectors instead of pretending schema rejection.
6. **Unsigned envelopes are unauthenticated by design.**
   Unsigned reads keep legacy replay behavior; only unsigned
   writes with nonce+ts are deduped. Authority-bearing paths are
   signed, identity-signed, sealed/session, or capability-gated.
7. **HMAC identity is symmetric**: verification needs the
   pairwise secret and proves less than Ed25519. It exists for
   substrates without OpenSSL Ed25519 and is labelled weaker
   everywhere it appears.
8. **Post-quantum primitives need a real backend** on the host
   (Go stdlib helper for ML-KEM/ML-DSA, OpenSSL >= 3.5 for
   SLH-DSA, detected independently); without its backend a PQ id
   is reserved-only in practice and negotiation refuses it
   (`pq_unavailable`) rather than faking it.
9. **Canonical JSON number spelling** follows the host encoder
   (section 7.1); the binary form is the pinned-float form.
10. **Session/algorithm negotiation inside compiled binaries and
    some adapters is adapter-level** (SPEC-v1.5 section 10);
    envelope, bundle, capability, and binary versions negotiate
    as in section 12.
11. **Rosetta essentials are a summary**, not this spec; the
    parts that must match (error registry, versioning,
    unknown-field rules, bounds headlines) are generated or
    test-checked, the rest is prose kept honest by review.

## 19. Conformance

`hum conformance [--vectors PATH] [--json]` runs
`conformance/vectors.json`: manifest, envelope, lattice,
validation, identity, revocation, sealed, session, bundle,
rosetta, capability, algorithms, and binary sections. Exit 0
means every vector passed. A second implementation is conformant
with spec 1.8 when it passes the same vectors, honors the
unknown-field rules in section 13, refuses unknown versions
fail-closed, and emits only registered error codes (section 14)
for the refusals it produces. Schema drift, error-registry
completeness, migration goldens, and mixed-version negotiation
are pinned by `test_hum_v18_spec.py`.

## 20. Security spine, restated for implementers

Manifests are data. Registered tools only. Owner-approved
writes. Fail closed. Audited. Defensive only. Identity outside
self. No hand-rolled cryptography. Every machine conversing --
without any machine surrendering its substrate, its approval,
or itself.
