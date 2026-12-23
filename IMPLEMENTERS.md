# Implementing .hum from the specification

A step-by-step guide to building a conforming .hum peer from
[SPEC-v3.0.md](SPEC-v3.0.md) alone — no reference-implementation
source required. Every step names the spec section that defines it
and the conformance vectors in `conformance/vectors.json` that
prove it. If a claim in this guide and the spec disagree, the spec
and the vectors win (SPEC-v3.0 section 1, "Truth order": vectors, then the
reference validators, then prose).

You do not need all of .hum to be useful. The smallest conforming
subset is the **hum-core profile** ([PROFILE-CORE.md](PROFILE-CORE.md),
110 of the 173 vectors). Steps 1–6 below are core; steps 7–10 are
extensions a core peer must refuse cleanly rather than ignore.

## Before you write code

- Read SPEC-v3.0 §2 (constitutional spine) and §25 (honest limits). These are not
  features: manifests are data, only registered tools run, writes
  require owner approval, fail closed, audited, defensive only,
  identity outside self, no hand-rolled cryptography, kill switch.
  A peer that violates the spine is not a .hum peer however well it
  parses envelopes.
- Decide your substrate honestly. You need: SHA-256, HMAC-SHA256,
  a constant-time comparison, and (for identity/sealing) Ed25519
  and X25519 + HKDF-SHA256 + AES-256-CTR from a real library. If a
  primitive is unavailable, say so with `crypto_unavailable` /
  `pq_unavailable`; never fake it (SPEC-v3.0 §2, §10).
- Fetch the vectors and run them against the reference first, so
  you know what green looks like:

  ```sh
  python3 -m hum conformance            # 173/173 on the reference
  python3 tools/check_profile.py        # 110/110 hum-core subset
  ```

## Step 1 — Data model (SPEC-v3.0 §3)

Implement JSON values: null, booleans, numbers, Unicode strings
(unnormalised — normalisation would make distinct strings collide
under one signature), arrays, objects with string keys. The binary
form adds a distinct `bytes` type.

Rules that bite implementers:

- A boolean is never an integer, in any validator. In languages
  where `bool` subclasses `int` (Python) or truthiness is loose
  (JavaScript), check boolean first, explicitly.
- Signed/hashed numbers must be finite. NaN and infinities have no
  canonical form; refuse them.
- Duplicate object keys in received JSON: parsers keep the last
  value; signatures cover the canonical form of the parsed value,
  so a duplicate-key spelling cannot smuggle a second meaning.
- Every externally influenced allocation, loop, and recursion is
  bounded (SPEC-v3.0 §17). Check declared lengths against caps and actual
  remaining bytes *before* allocating.

Registers are `.san`, `.kun`, `.chan`, `.hum`; effects are `read`,
`write`, `channel`; the outcome lattice is 9 intents × 9 substrates
= 81 cells (`intent_index * 9 + substrate_index`). Vectors:
`lattice/0` … `lattice/3` pin cell numbering (e.g. quarantine/ui
is cell 80).

## Step 2 — Canonical JSON (SPEC-v3.0 §6)

The byte form every JSON hash and signature covers: object keys
sorted, no insignificant whitespace, UTF-8, non-ASCII as raw UTF-8
(`ensure_ascii` off), finite numbers only, string keys only, lone
surrogates refused. `{"b":1,"a":[true,null]}` canonicalises to
`{"a":[true,null],"b":1}`.

Traps:

- **Float spelling.** Number spelling follows the host encoder's
  shortest round-trip form, and hosts differ. Do not sign values
  whose spelling you cannot reproduce exactly; integers and short
  decimals are the safe interoperable subset. When exact floats
  matter, use the binary form (step 3), which pins the bit
  pattern. This is SPEC-v3.0 §25, stated plainly.
- **Unicode keys.** Sort by the string's code points for canonical
  JSON as the reference does; do not normalise (NFC/NFD) keys or
  values — `é` as one code point and as `e` + combining accent are
  different strings and must hash differently. The binary vectors
  `binary/string-combining` and `binary/dict-unicode-key-order`
  pin the same principle byte-exactly.
- **BOM.** A leading U+FEFF is data, not framing. In JavaScript,
  `TextDecoder` strips a leading BOM by default — pass
  `ignoreBOM: true` — and `TextEncoder` silently replaces lone
  surrogates with U+FFFD, which you must detect and refuse instead
  (SPEC-v1.6-binary.md §6). Vector `binary/string-bom` exists
  because this trap is real.

There are no canonical-JSON-only vectors; it is proven indirectly
by every signed artifact below (identity fingerprints, capability
chains, bundle ids). Test it against the example above plus your
own key-order/unicode cases before moving on.

## Step 3 — Canonical binary (SPEC-v3.0 §6, SPEC-v1.6-binary.md)

One tag byte per value: `00` null, `01` false, `02` true, `03`
int, `04` float, `05` string, `06` bytes, `07` list, `08` dict.
Tags `09`–`FF` are reserved; refuse them (`binary_bad_tag`).

- Ints: zigzag, minimal LEB128 varint, signed 128-bit range.
  **Varint canonicality:** overlong encodings (leading zero groups)
  are refused (`binary_noncanonical`) — one value, one byte string.
  Vectors: `binary/int-zero`, `binary/int-minus-one`,
  `binary/int-300`, `binary/int-i128-max`,
  `binary/reject-overlong-varint`, `binary/reject-int-overflow`.
- Floats: IEEE 754 binary64 big-endian, finite only; `-0.0`
  normalises to `+0.0` on encode and is refused on decode
  (`binary_float`). `1.0` and `1` encode differently — a float is
  never an integer. Vectors: `binary/float-one`,
  `binary/float-subnormal-min`, `binary/float-neg-zero-normalised`,
  `binary/reject-neg-zero`, `binary/reject-nan`,
  `binary/reject-infinity`.
- Strings/keys: UTF-8, unnormalised, minimal-varint length prefix.
  Dict keys strictly increasing by UTF-8 bytes; duplicate or
  unsorted keys, trailing bytes, invalid UTF-8 (including overlong
  forms and encoded surrogates) are refused. Vectors:
  `binary/string-unicode`, `binary/string-astral`,
  `binary/dict-key-order`, `binary/reject-unsorted-keys`,
  `binary/reject-duplicate-keys`, `binary/reject-trailing`,
  `binary/reject-invalid-utf8`, `binary/reject-overlong-utf8`,
  `binary/reject-surrogate-utf8`, `binary/reject-huge-length`.
- Caps: 16 MiB encoded, depth 64, 1,000,000 nodes/items, 1 MiB per
  key. Check lengths against remaining bytes before allocating.
- Domain separation: hashes/signatures over the binary form cover
  `".hum/binary-canonical/v1" + NUL + encoding`, so JSON and binary
  signature domains cannot cross. Vector `binary/domain-hash`.
- Optional framing for constrained links: magic `HUMB`, version
  byte `1`, uvarint payload length, payload. Framing is carriage,
  never hashed. Vector `binary/framed-envelope`.

All 61 `binary/*` vectors are hum-core. Byte equality with the
reference on these vectors is the single strongest early signal
your implementation is on the rails; the Go, TypeScript, and Rust
SDKs in `sdk/` pass the same vectors.

## Step 4 — Manifest grammar (SPEC-v3.0 §4)

A manifest is data: one tool definition per line, register first
(`.kun fetch_signal(channel: string, limit: integer) -> array`).
Parsing executes nothing. Parse → render → parse must round-trip;
that round-trip is a conformance requirement. Unparseable lines
are refused — the grammar is closed (SPEC-v3.0 §4). Vectors:
`manifest/registers` (all four registers), `manifest/typed`,
`manifest/invalid`.

A tool definition is data `{name, language, register, effect,
params, returns, doc, rhythm, …}` (§4). Only tools the receiving
owner registered can ever run; a manifest or envelope naming
anything else is refused (`unknown_tool`).

## Step 5 — Envelope validation (SPEC-v3.0 §5, §17)

Senders emit `"hum": "0.2"`; receivers accept `"0.2"` and legacy
`"0.1"` and refuse anything else (`bad_version`). The field table
is SPEC-v3.0 §5; structural schema is `schema/envelope.schema.json`
(schemas are structural only — §20; schema-valid never implies
validator-accepted).

Validation order matters for error codes: whole-envelope resource
bounds first, then version, then field shape, then
signature/identity/replay policy, then tool lookup. Defaults on
receive: `args` `{}`, `register` `.kun`, `base` 9. A sealed
envelope carrying plaintext `args` is refused (`bad_args`): relays
must never see both.

Unknown fields in envelopes are **must-ignore** (§17) — but ignore
never means unauthenticated: `sig`, origin signatures, and sealed
AAD cover the whole object, so an unknown field still breaks
verification if altered. Bundles, capability tokens, algorithm
offers, and Rosetta manifests are **must-reject** for unknown
fields. Closed vocabularies (registers, effects, caveat kinds,
algorithm ids, versions) always fail closed.

Argument validation is strict: unknown arguments, missing required
arguments, and type mismatches are refused with structured codes;
only lossless coercions are performed (a numeric string for an
integer parameter); a boolean is never an integer. Vectors:
`envelope/v02-valid`, `envelope/v01-legacy`,
`envelope/bad-version`, `envelope/bad-args`,
`envelope/bad-register`, `envelope/bad-cell`,
`envelope/v17-sender-too-long`, and `validation/0` …
`validation/7` for coercion rules.

Replies are always emitted as 0.2, including to 0.1 senders
(§25 — a 0.1-only peer refuses the reply version
fail-closed; translate at the boundary with the §22 migration
rules if you must serve one).

## Step 6 — Signing, identity, revocation (SPEC-v3.0 §7)

- `sig` is HMAC-SHA256 hex over the canonical JSON of every field
  except `sig`; `sig_bin` is the same over the canonical binary
  form with its domain prefix. Compare in constant time. A
  receiver configured with a secret or `require_signature` refuses
  unsigned or badly signed envelopes (`signature_error`). Unsigned
  operation is for loopback/trusted networks and grants no
  authority beyond the spine (§25).
- Identity record `{name, backend, fingerprint, public_key}`;
  backends `ed25519-openssl` (real Ed25519) and `hmac` (weaker,
  symmetric — labelled weaker everywhere, §25). Fingerprint
  is SHA-256 hex over backend name and public material. First
  handshake pins the fingerprint (TOFU); a changed fingerprint for
  a known name is `identity_changed`, never a silent update.
  Corrupt stored identity refuses (`identity_corrupt`) and is
  never silently regenerated. Vectors: `identity/fingerprint-ed25519`,
  `identity/fingerprint-wrong`, `identity/fingerprint-uppercase`,
  `identity/record-ed25519`, `identity/record-hmac`,
  `identity/record-fingerprint-mismatch`,
  `identity/record-bad-backend`.
- Origin signing covers the envelope minus relay-mutable fields
  (`sig`, `origin_sig`, `hop_sigs`, `hops`, `path`, `from`), so
  origin authentication survives forwarding; relays may append hop
  signatures.
- Revocation and rotation records are signed as §7 defines;
  self-revocation verifies from the record alone, third-party only
  from a pinned issuer; revocations are ingested before identity
  pinning so a revoked identity is refused, never pinned. Vectors:
  `revocation/self-ed25519-shape`,
  `revocation/third-party-hmac-shape`, `revocation/wrong-type`,
  `revocation/missing-sig` (shape-valid is not signature-valid —
  the shipped vectors carry fake signatures on purpose).
- Replay: signed envelopes carry `ts` + `nonce`; enforce the
  timestamp window (default 300 s, `stale_envelope`) and reject
  nonce reuse (`replay_detected`). A duplicated unsigned *write*
  with nonce+ts is deduped; unsigned reads keep legacy behavior.

Steps 1–6 plus algorithm-offer refusal (step 10, first half) are
the hum-core profile. A core peer additionally refuses — never
ignores — envelopes carrying `sealed` or `session_sealed` payloads
it cannot open.

## Step 7 — Capability tokens (SPEC-v3.0 §9, SPEC-v1.4-capability.md)

Exact-field-set token `{hum_capability: "1", token_id, issuer,
subject, audience, scope, effects, registers, caveats, parent,
wall_hint, sig}`. Unknown fields, versions, or caveat kinds fail
closed. Delegation only narrows: scope, effects, registers,
expiry, depth, uses, and caveats may tighten, never widen
(`widening_*`); audience is equality, never re-targeting. Expiry is
logical time; `wall_hint` is never consulted. The policy decision
point is deny-by-default, returns `{allow, code, …}` with a
registry code, and audits every decision. Gate order: capability
check runs before owner approval, and a capability never overrides
approval, signing, identity, or encryption policy. Vectors:
`capability/root-allow`, `capability/attenuated-allow`,
`capability/widening-scope-deny`, `capability/expired-deny`,
`capability/audience-mismatch-deny`,
`capability/unknown-caveat-deny`, `capability/bad-signature-deny`,
`capability/revoked-deny`.

## Step 8 — Sealing and sessions (SPEC-v3.0 §8)

Sealed payload: ephemeral-static X25519, HKDF-SHA256, AES-256-CTR
+ HMAC-SHA256 encrypt-then-MAC; the tag verifies before any
plaintext is released. AAD binds `hum`, `tool`, `register`,
`nonce`, `ts`, `recipient`, `recipient_fingerprint`, so routing
fields cannot be swapped under the ciphertext. Padding buckets
(256/1024/4096) hide exact size, not tool, origin, recipient,
timing, or item count — sealed metadata remains visible to relays
by design. Vectors: `sealed/valid`, `sealed/bad-alg`,
`sealed/bad-version`, `sealed/iv-wrong-length`,
`sealed/tag-wrong-length`, `sealed/ciphertext-not-base64`,
`sealed/missing-tag`.

Sessions: both sides contribute ephemeral X25519 keys; directional
keys derive via HKDF-SHA256 salted with both ephemeral public
keys, session id, and epoch. `seq` is strictly increasing per
direction across epochs; reuse is `session_replay`. Rekey
increments the epoch and wipes old key material; `close()` wipes
keys. When the sender has an identity, the hello is
identity-signed over every other field and verified against trust
pins before key derivation. Shape-valid is not
establishment-valid: a hello advertising no `session-v1`
capability is shape-valid but refused at establishment
(`bad_session`, §25). Vectors: `session/hello-valid`,
`session/hello-version-bool`, `session/sealed-valid-first`,
`session/sealed-seq-bool`, `session/v17-seq-overflow`, and the
rest of the 24 `session/*` vectors.

## Step 9 — Bundles and Rosetta (SPEC-v3.0 §11, §16)

Bundle/DTN (SPEC-v1.2-bundle.md): store-carry-forward with no
shared wall clock. Immutable core, `bundle_id` = SHA-256 hex of
the canonical core, relay-mutable fields outside the core, custody
transfer with signed wire acks, fragmentation with per-fragment
and whole-payload hashes and no partial delivery, anti-entropy
sync of missing bundles only, bounded stores with explicit
eviction. Hash-only bundles are tamper-evident, not authentic;
optional core signing reuses machine identity. Vectors:
`bundle/bundle-valid`, `bundle/bundle-fragment-valid`,
`bundle/bundle-tampered-payload`, `bundle/bundle-bad-version`,
`bundle/vector-clock-concurrent`, `bundle/lamport-order-tiebreak`.

Rosetta archive (SPEC-v1.3-rosetta.md): a self-describing archive
a zero-context future machine can decode — bootstrap primer in two
encodings, embedded spec essentials, worked examples, mirrored
critical sections, XOR parity repairing one damaged payload block,
duplicated trailer; truncation refuses. Hashes detect rot; they
do not authenticate. Vectors: `rosetta/empty-archive`,
`rosetta/single-entry`, `rosetta/primer-numeric`,
`rosetta/xor-parity`, `rosetta/truncated`,
`rosetta/parity-repair`.

## Step 10 — Negotiation and migration (SPEC-v3.0 §10, §22)

Handshakes advertise supported versions per format (`versions`,
`supported_envelope_versions`, `spec_version`) and capabilities.
Negotiation selects, per format, the highest version both sides
support; no common envelope version refuses the peer at handshake
time (`version_not_negotiable`) before any trust state changes.
Optional formats with no common version are explicitly
unavailable, never assumed. Protected (sealed/session/signed)
envelopes refuse to downgrade to 0.1: a legacy peer would silently
ignore those fields, which is misinterpretation, not
compatibility.

Algorithm negotiation (SPEC-v1.5-algorithms.md): offers carry only
current, implemented ids; selection is the strongest common id at
or above the local policy floor per purpose; unknown/reserved ids
and below-floor selections fail closed; the negotiated transcript
is identity-signed so stripping strong options in flight is
detected (`downgrade_stripped`). Hybrid key establishment combines
classical and post-quantum secrets via HKDF-SHA256; hybrid
signatures require both components. ML-KEM/ML-DSA need a real
backend (Go stdlib in the reference); without one they are
reserved-only and negotiation refuses them (`pq_unavailable`).
SLH-DSA needs OpenSSL >= 3.5, detected independently. Backend
discovery and the session-hello exchange (offer in hello,
selection + transcript + signed confirmation verified by the
initiator, in-binary for the compiled Go/Rust clients) are
specified in SPEC-v2.3-pq-negotiation.md. Since v2.8 the Go
compiled client offers and performs the hybrid PQ ids in-binary
(`--pq-exchange` / `POST /hum/pq-exchange`, SPEC-v2.8-compiled-
binary.md), the Rust compiled client offers classical ids only
and refuses PQ operations `pq_unavailable`, and both binaries
derive session-v2 transcript-bound keys in-binary
(`--session-derive`, byte-identical to the Python reference).
Vectors:
`algorithms/classical-select`, `algorithms/strongest-common`,
`algorithms/below-floor`, `algorithms/no-common`,
`algorithms/unknown-id`, `algorithms/reserved-id`,
`algorithms/hybrid-combiner`.

Migration translators (§22) are pure functions returning the
artifact plus a report; every lossy step is listed, never silent;
signatures never carry across a version translation;
untranslatable input fails closed (`migration_failed`).

## Errors, bounds, schemas (SPEC-v3.0 §17, §18, §20)

Every structured refusal carries `{error, code, hint?}`; branch on
`code`, never on prose. The registry has 343 codes, generated into
§18 from `hum_errors.ERROR_REGISTRY` and drift-tested; emit only
registered codes, and never change a shipped code's meaning.
Bounds (§17; historical table in SPEC-v1.7-hardening.md §2):
envelope ≤ 1,000,000 chars, depth ≤ 64, nodes ≤ 100,000; names ≤
256 chars; signatures/keys ≤ 8,192 chars; manifest ≤ 1,000,000
chars and ≤ 4,096 tools; capability chain ≤ 17; bundle payload ≤
1,000,000 bytes; archive ≤ 64 MiB. Refuse before large allocation
wherever declared sizes allow. JSON Schemas in `schema/` are
structural aids, generated and drift-tested; they cannot express
hash equality, signature validity, attenuation, or replay state.

## Minimal interop test against the reference

1. **Vectors.** Run your validator over `conformance/vectors.json`
   (or the hum-core subset in `conformance/profile-core.json`).
   Every selected vector must match its expectation exactly,
   including error codes. This is the conformance definition
   (§23), together with the unknown-field rules, fail-closed
   unknown versions, and registered error codes only.
2. **Manifest round-trip.** Parse the reference demo manifest,
   render it, re-parse; definitions must be identical.
   `python3 -m hum manifest --check <file>` does this on the
   reference side.
3. **Live call.** Start the reference machine and call it; then
   serve yours and call it from the reference:

   ```sh
   python3 -m hum serve --name machine-a --port 8909
   python3 -m hum handshake http://127.0.0.1:8909
   python3 -m hum call http://127.0.0.1:8909 web_fetch \
       --args '{"url": "https://example.com/"}'
   ```

   Repeat with `--secret-env` on both sides so envelopes must be
   signed, and confirm an unsigned or tampered envelope is refused
   with `signature_error`.
4. **Negative interop.** Send the reference a bad-version envelope
   (`bad_version`), a sealed envelope with plaintext args
   (`bad_args`), and an oversized envelope (`too_large`); confirm
   your peer refuses the same inputs with the same codes.
5. **Doctor.** `python3 -m hum doctor --url http://127.0.0.1:<port>`
   checks version, manifest, grammar, and a server handshake
   against your peer.

## Common traps, collected

- Boolean-as-integer acceptance (step 1, `validation/1`).
- Float spelling in canonical JSON; `-0.0`, NaN, infinity in
  binary (steps 2–3).
- BOM stripping and lone-surrogate replacement in JavaScript
  text codecs (step 2).
- Unicode normalisation of keys/values; sorting dict keys by
  locale or code unit instead of UTF-8 bytes in binary form
  (steps 2–3, `binary/dict-unicode-key-order`).
- Overlong varints and other non-canonical spellings accepted by
  a lenient decoder (step 3).
- Allocating from a declared length before checking it against
  caps and remaining bytes (steps 3, 5).
- Treating schema-valid as validator-accepted (§20), or
  shape-valid session hellos as establishment-valid (§25).
- Ignoring unknown fields in must-reject artifacts, or treating
  must-ignore envelope fields as unauthenticated (§17).
- Downgrading protected envelopes to 0.1 for a legacy peer (§22).
- Silent repair: regenerating corrupt identity, resetting corrupt
  stores, guessing unknown versions. .hum refuses; so must you
  (§2).
- Hand-rolling a primitive your substrate lacks instead of
  reporting `crypto_unavailable` / `pq_unavailable` (§2).
