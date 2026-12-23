# .hum Specification v3.0 (frozen, consolidated)

Status: **frozen**. Package version 3.0.0, `SPEC_VERSION = "3.0"`.
This is the single consolidated specification of the current .hum
surfaces. It changes only as a new spec version with a migration
note. The key words MUST, MUST NOT, SHOULD, and MAY are normative.

## 1. Status, supersession, and how to read this spec

SPEC-v3.0.md **supersedes** SPEC-v1.8.md and the per-feature specs
SPEC-v1.2 through SPEC-v2.9 as the current specification. The
historical specs remain in the tree as the record of how each
surface arrived, and remain normative **only where this spec
incorporates them by reference** (each section names its source).
Where a historical spec and this spec disagree, this spec wins.
Appendix B lists every historical spec file; a drift test fails if
a `SPEC-*.md` file exists that is not listed there or linked from
README.md and mkdocs.yml.

The consolidation is **wire-compatible**: no wire format, registry
id, strength, status, error code, schema, or grammar rule changed
between 2.9.0 and 3.0.0. Section 22 states the migration and the
evidence. Implementers start here, then IMPLEMENTERS.md for the
step-by-step build order and PROFILE-CORE.md for the minimal core.

Conformance language: a **full** peer passes all
173 vectors in `conformance/vectors.json`
(section 23); a **hum-core/1** peer passes the
110-vector profile subset and the behavioral
rules of PROFILE-CORE.md. Claims must state the measured count.

## 2. Constitutional spine (non-negotiable)

- Manifests are data, never code. Parsing executes nothing. An
  envelope, gossip record, bundle, or archive can only name tools
  the receiving owner already registered; anything else is refused
  (`unknown_tool`).
- Only registered tools run, under the receiving machine's own
  harness: its approval, audit, sentinel, and policy. No machine
  surrenders its substrate, its approval, or itself.
- Writes require owner approval of the exact bound arguments. No
  approver means writes are refused (`approval_required`); an
  approver refusal, exception, or timeout refuses
  (`approval_required` / `approval_error`). Capability tokens,
  routing, and relaying never substitute for owner approval.
- Every registration, call, denial, quarantine, and error is
  audit-logged. A write whose audit ledger cannot be written
  refuses before execution (`audit_unavailable`).
- Fail closed: malformed input, unknown versions, unknown fields
  in must-reject formats, bad signatures, and corrupt state are
  refused with structured error codes (section 18), never guessed.
- Defensive only: a sentinel may quarantine hostile argument
  verbiage inside the owner's own harness. It MUST NOT intercept,
  hijack, or mask third-party streams.
- Identity is held outside the self: identity records and
  fingerprints are pinned by peers; a changed identity for a known
  name is rejected (`identity_changed`).
- Kill switch: `HUM_KILL_SWITCH=1` refuses all wrapped calls
  immediately.
- No hand-rolled cryptography, ever. Every primitive comes from a
  real library or a self-test-verified helper; an unavailable
  primitive is a recorded dependency that refuses
  (`pq_unavailable`, `crypto_unavailable`), never a fake.

## 3. Data model, registers, effects, lattice, base

The data model is JSON values (null, boolean, finite number,
string, array, object with string keys) plus, in canonical binary
only, raw bytes and signed-128-bit integers (section 6). A boolean
is never an integer. Numbers that are not finite are refused.

Registers (postures, equal billing, no apex):
`.san`, `.kun`, `.chan`, `.hum` — `.san`
humble-stateful declared writes, `.kun` direct initiating reads,
`.chan` receiving/channel streaming, `.hum` combined composition.
Effects: `read`, `write` (approval-gated), `channel` (streams).
A channel that writes stays `.san`; the open channel is never a
side door around approval.

The outcome lattice is 9 intents x 9 substrates = 81 cells
(0..80); an envelope MAY carry its `cell`. Intents:
read, write, channel, compose, transform, verify, approve, emerge, quarantine. Substrates:
python, javascript, shell, hum, http, webhook, stream, ledger, ui. Layering is rock-paper-scissors
recursive (`.kun > .chan > .san > .hum > .kun`); history is never
deleted. A machine thinks in a base 2..36 (default 9); values
translate losslessly between bases. Numbers are shadows of the
whole; identity is invariant under permutation, and drift from the
pinned identity is the homeostatic error signal.

## 4. Manifest grammar and GBNF

One tool per line; grammar (incorporating SPEC-v1.8 section 5):

```
REGISTER NAME '(' params ')' ('->' TYPE)? ('{' words '}')?
```

Params are comma-separated `name` or `name: type`; types are
`string`, `integer`, `number`, `boolean`, `array`, `object`,
`any`, plus domain verbiage treated as `any`. Duplicate tool or
param names are refused (`duplicate_tool`, `duplicate_param`).
Parse-render-parse MUST round-trip (`round_trip_failed` otherwise).
Caps: manifest at most 1,000,000 chars, 4,096 chars per line,
4,096 tools, 128 params per tool. The canonical definition
(ToolDef) carries name, language, register, effect, params,
returns, doc, rhythm, and layers; its JSON projection is covered
by `schema/manifest.schema.json`.

`grammar/hum.gbnf` is the static GBNF grammar (llama.cpp dialect)
constraining a model to emit a manifest or one envelope call;
`hum_grammar.generate_gbnf` emits a tool-specific grammar with
exact tool names and typed args. Grammar-constrained decoding
guarantees shape, not meaning: the receiver still validates,
coerces, and requires approval. Section 21 registers every rule
name in the static grammar, drift-tested against the file.

## 5. Envelopes

Envelope version `"0.2"` is current; `"0.1"` is legacy and still
accepted; anything else is `bad_version`. Senders emit 0.2 only.

Call fields: `hum`, `from` (non-empty sender), `tool` (non-empty),
`args` (object, default `{}`), `register` (default `.kun`),
`base` (int 2..36, default 9), optional `cell` (0..80),
`identity`, `ts` (finite number), `nonce`, `hops`/`max_hops`
(ints 0..64, `hops <= max_hops` else `hop_limit`), `path` (at
most 64 distinct names; a repeat is `loop_detected`), plus
signature/sealing/session/capability/trace fields defined by
their sections. Validation order is normative: whole-envelope
bounds first, then version, field shape, signature/identity/replay
policy, then tool lookup — so error codes match across peers.
Strict argument validation refuses `unknown_arg`, `missing_arg`,
`duplicate_arg`, `too_many_args`, and `type_error`; only lossless
coercion is allowed (for example string `"42"` for an integer),
nothing is silently mangled.

Replies carry `hum`, `from`, `tool`, and `result` or an error
object `{"error": msg, "code": code}` with optional `hint`.
Branch on `code`, never on prose. Streaming (`.chan`) replies are
newline-delimited JSON items ending with an end or error item.
Transport bodies are capped at 1,000,000 bytes; HTTP transport is
`POST /hum` and `POST /hum/stream`, loopback by default. Unknown
envelope fields are must-ignore but signature-covered (section
17). The structural schema is `schema/envelope.schema.json`;
integrity rules (signatures, replay, approval) are behavioral and
not schema-expressible.

## 6. Canonical encodings

**Canonical JSON**: object keys sorted by UTF-8 bytes, no
insignificant whitespace, UTF-8 strings with only required
escapes, finite numbers only. It is the byte form hashes and
JSON-form signatures cover. Example: `{"b":1,"a":[true,null]}`
canonicalises to `{"a":[true,null],"b":1}`.

**Canonical binary** (format 1, incorporating
SPEC-v1.6-binary.md): one tag byte per value (00 null, 01 false,
02 true, 03 int, 04 float, 05 string, 06 bytes, 07 list, 08
dict), minimal LEB128 varints, integers zigzag signed-128-bit,
floats finite IEEE 754 binary64 big-endian (-0.0 normalises to
+0.0; NaN/infinity refused), strings and keys UTF-8 unnormalised,
dict keys strictly increasing by UTF-8 bytes. The decoder is
strict: overlong varints, unsorted or duplicate keys, trailing
bytes, invalid UTF-8, reserved tags, and over-cap size, depth, or
node counts are refused with the `binary_*` codes. One value, one
byte string, identical in every language; all 61 binary
conformance vectors execute byte-for-byte on the Python, Go,
TypeScript, Rust, C++, and C codecs. Hashes and signatures over
the binary form cover the domain prefix
`.hum/binary-canonical/v1` + NUL + encoding, which canonical JSON
never carries, so the two signature domains cannot cross
(`sig` vs `sig_bin`). Caps: encoded at most 16 MiB, depth at most
64, nodes/items at most 1,000,000. A framed form (magic + version
1) exists for constrained links; a bad frame is
`bad_binary_frame`.

## 7. Signing, identity, revocation, rotation, replay

Envelope signing is HMAC-SHA256 over canonical JSON of the
envelope without `sig` (hex), or over the domain-prefixed binary
form in `sig_bin`. Receivers with a secret or `require_signature`
refuse unsigned or badly signed envelopes (`signature_error`),
compared in constant time. Origin signing covers the envelope
minus relay-mutable fields (`sig`, `origin_sig`, `hop_sigs`,
`hops`, `path`, `from`) and survives relay; relays append hop
signatures (`origin_signature_error`, `hop_signature_error`).

Identity backends: `ed25519-openssl` (real library) or `hmac`
(fingerprint pins; verification needs the pairwise secret and is
labelled weaker). Identity records are
`{name, backend, fingerprint, public_key}`
(`schema/identity-record.schema.json`, must-reject unknown
fields); the fingerprint binds the key. Handshakes pin
fingerprints TOFU-style; signed revocations gossip and are checked
(`identity_revoked`); rotation is a signed statement verified
before re-pinning (`bad_rotation`). Replay protection is a nonce
cache plus a timestamp window (`replay_detected`,
`stale_envelope`); a duplicated unsigned write envelope carrying
nonce and timestamp is deduped, unsigned reads keep legacy replay
behavior. Secrets are supplied by environment-variable name, never
on a command line. TLS transport (minimum TLS 1.2, verified
clients, optional mutual TLS) is available where configured;
plain HTTP is loopback/trusted-network only.

## 8. Sealing and sessions

Sealed payloads (format 1) hide args and results from relays:
ephemeral X25519 + HKDF-SHA256 + AES-256-CTR with HMAC-SHA256
encrypt-then-MAC, tag verified before any plaintext is released,
length padding to buckets (256, 1024, 4096). Metadata stays
visible. Construction id:
`x25519-hkdf-sha256-aes256ctr-hmacsha256`. Wrong recipient,
tampering, and unavailable crypto refuse (`wrong_recipient`,
`decrypt_failed`, `encryption_unavailable`, `bad_sealed`).
Ephemeral-static sealing means recipient static-key compromise
exposes past payloads; that limit is documented, not hidden.

Forward-secret sessions (format 1): per-session ephemeral X25519
both sides, directional HKDF keys, increasing sequence numbers,
rekey epochs, identity-signed hellos verified against pins before
key derivation (`schema/session-hello.schema.json`, must-ignore
unknown fields at the shape layer). Construction id:
`x25519-session-hkdf-sha256-aes256ctr-hmacsha256`; capabilities
`session-v1` and `padding`. Session-v2 (incorporating
SPEC-v2.5-observability-session.md) binds derived keys to the
algorithm-negotiation transcript: hello/reply carriage of the
negotiation, downgrade refusal, and capability `session-v2`.
Unnegotiated sessions are unchanged and labelled
`session-v1-unnegotiated`. Replay, closed, unestablished, and
rekey-required states refuse with the `session_*` codes. Sequence
numbers are below 2^63; epochs and message counts are capped
(section 17). Since v2.8 both compiled binaries derive session-v2
keys byte-identical to Python (`--session-derive`); that is a
derivation surface, not a full compiled session endpoint.

## 9. Capability tokens

Capability tokens (format 1, incorporating
SPEC-v1.4-capability.md) are attenuable delegation: authority only
ever narrows. A token names issuer, subject, audience, scope
patterns, effects, registers, caveats, and a signature; unknown
fields are must-reject (`schema/capability-token.schema.json`).
Caveat kinds: `expires_logical`, `not_before_logical`, `max_uses`,
`max_depth`, `request_hash`, `arg_min`, `arg_max`, `arg_prefix`,
`arg_enum`, `arg_max_len`. Delegation MUST NOT widen scope,
effects, registers, expiry, uses, depth, or any arg caveat;
widening in any dimension is refused, and chain verification runs
on the narrowed chain (chain length at most 17). The policy
decision point checks proof of possession, revocation, use-count
and proof-nonce replay (as strong as the shared, persisted
tracker), and logical-time validity, then owner approval still
applies: a capability never overrides approval. Tokens are signed,
not encrypted; HMAC-backend tokens verify only where the issuer
secret was shared out of band. Capability revocation gossip is not
provided; revocation freshness is an operator responsibility.

## 10. Algorithm registry and PQ negotiation

Every algorithm has a stable registry id, purpose class, status
(`current`, `legacy-verify-only`, `deprecated`,
`reserved-future`), strength, and implementation state (section
19, drift-tested against `hum_algorithms.REGISTRY`). Peers
exchange offers per purpose (at most 32 ids per purpose, 7
purposes; `schema/algorithm-offer.schema.json`, must-reject) and
select the strongest common id at or above the local policy floor.
Unknown, reserved, purpose-mismatched, and below-floor selections
fail closed (`unknown_algorithm`, `algorithm_not_negotiable`,
`below_policy_floor`, `no_common_algorithm`). The negotiated
transcript is identity-signed, so stripping strong options in
flight is detected (`downgrade_stripped`, `transcript_mismatch`),
never obeyed. Session-hello negotiation is verified end to end in
Python and in the compiled clients (incorporating
SPEC-v2.3-pq-negotiation.md).

Hybrid key establishment (`x25519+ml-kem-768`) combines both
shared secrets via HKDF-SHA256; hybrid signatures
(`ed25519+ml-dsa-65`, `ed25519+slh-dsa-sha2-128s`) require both
components to verify. ML-KEM/ML-DSA come from a real library
backend where available (Go stdlib `crypto/mlkem` /
`crypto/mldsa`, via a self-test-verified helper with reproducible
builds, or in-binary in the compiled Go client since v2.8);
SLH-DSA comes from OpenSSL >= 3.5. Where no backend exists the PQ
ids MUST NOT be offered and PQ operations refuse `pq_unavailable`
precisely; the Rust compiled client offers classical ids only.
ML-DSA exchange keys are ephemeral per exchange (no stored PQ
identity; TOFU unless pinned or confirmation-bound). Recorded
classical-only traffic cannot be retro-protected.

## 11. Bundles, routing, and custody

Bundles (format 1, incorporating SPEC-v1.2-bundle.md and
SPEC-v2.2-routing.md) wrap one opaque envelope for
store-carry-forward across latency and partitions, with no shared
wall clock. Kinds: `data`, `fragment`, `custody-ack`; priorities
`bulk < normal < expedited`. The immutable core carries
`hum_bundle`, kind, source, destination, created
`{node, lamport, vector}`, lifetime `{max_hops, max_age}`,
priority, custody, payload, `payload_size`, and fragment data;
`bundle_id` is the SHA-256 hex of the canonical core. Unknown
fields are must-reject (`schema/bundle.schema.json`).
Relay-mutable `hops_remaining`, `age`, `custodian`, and
`wall_hint` sit outside the core and are range-checked;
`wall_hint` is never read for a decision. Lamport clocks tick
locally and merge as max(local, remote)+1; vector clocks merge
component-wise and compare as before/after/equal/concurrent.
Stores are bounded by count, bytes, and per-source quota;
eviction is expired first, then lowest-priority/oldest, never
custody-held or higher-priority-than-incoming. Custody acceptance
moves responsibility with a custody-ack; refusal leaves it with
the sender, explicitly; custody acks from the wire must be signed
(`custody_ack_untrusted`). Anti-entropy transfers only missing
bundles; delivery is exactly-once (a duplicate returns duplicate
status with no payload). Fragmentation carries per-fragment and
whole-payload hashes, no partial delivery, and the rebuilt bundle
must hash to the original id. Hash-only bundles are
tamper-evident, not authentic; optional signing reuses machine
identity over the core. Routing is a contact-graph route table
with Dijkstra selection and HTTP transport binding; routing never
bypasses the owning machine's approval or signing, and a relay
cannot widen a bundle budget or alter content without breaking
its id. Finality reporting is not consensus.

## 12. Sandbox

Subprocess tools can run under an OS-level sandbox
(incorporating SPEC-v2.4-sandbox-conformance.md): mechanisms
`subprocess`, `rlimits`, `no_new_privs`, `landlock`, `seccomp`,
`seatbelt`, `job_object`; modes `off`, `auto`, `required`. The
mechanism-by-platform capability matrix reports exactly what each
host enforces; `required` mode fails closed before execution when
a required mechanism is unavailable. Linux layers are rlimits,
no-new-privs, Landlock filesystem confinement, and a seccomp
denylist. macOS uses a deny-by-default Seatbelt profile via
`sandbox-exec` (Apple-deprecated; detection fails closed if
removed). Windows Job Objects bound resources and processes only,
not filesystem or network. Honest limit: the macOS/Windows
invocation paths are capability-detected with unit-tested pure
parts but were not exercised on their own OSes; first deployment
there is a verification step. In-process callables remain
trusted-by-registration by design.

## 13. Observability

Observability (incorporating SPEC-v2.5-observability-session.md)
is additive and changes no wire format. Audit entries use schema
`hum-audit/1`; the OTLP/JSON exporter (`hum-otlp-exporter/1`)
maps logs, metrics, and traces deterministically, with a bounded
queue, drop accounting, and failure isolation: export never blocks
a tool call. The file exporter is the default (no network); the
HTTP exporter takes an explicit owner endpoint, is SSRF-guarded
like `web_fetch`, refuses redirects, and re-validates the endpoint
per flush (DNS-rebinding TOCTOU residual as `web_fetch`). Health
and readiness (`hum-health/1`) stay authenticated-by-design; there
is no unauthenticated health endpoint. Trace ids are correlation
only and grant no authority. Metrics cover calls, errors by code,
latency histogram buckets, cache stats, and quarantine/approval
counts; structured JSON log lines are available. Audit entry
hashes are byte-identical across the v2.9 encoder optimisation, so
existing ledgers still verify.

## 14. Poly-verbiage, codegen, and compiled binaries

One manifest generates typed clients and renderings through a
language-agnostic IR (`hum-ir/1` JSON), incorporating
SPEC-v2.6-poly-verbiage.md and SPEC-v2.8-compiled-binary.md:
TypeScript (dependency-free runtime, compiler-verified
`tsc --strict`), Go, Rust, C++ (client plus canonical binary
codec), C (header-only client plus canonical binary codec since
v2.8), PHP 8 (golden-output tested only; no PHP interpreter on the
build host, no execution claim), and HTML declarative
`<hum-machine>`/`<hum-tool>`/`<hum-param>` rendering (escaping-safe,
no runtime, calls no tools). Generation is deterministic;
regenerating and diffing is a drift check.

`hum compile` turns a manifest into a native Go or Rust client
binary with a real envelope transport: handshake, call, and
stream against a live machine; http and https; `--tls-cafile`
pinning; HMAC signing via `--secret-env NAME` (secret from the
environment, never argv; signed replies required in return);
identity signing via `--identity-key FILE`; end-to-end sealing via
`--seal-to FILE`, wire-compatible with Python sealing. Without
those flags the binaries send plain 0.2 envelopes and peers
requiring signatures, identity, or encryption refuse them,
fail-closed. Go cross-compiles for linux/amd64, linux/arm64,
darwin/arm64, and windows/amd64; Rust takes a rustup target
triple. The Go binary performs hybrid PQ operations in-binary
(`--pq-exchange`, `--pq-selftest`); the Rust binary refuses PQ
operations `pq_unavailable`. Both derive session-v2 keys
byte-identical to Python. Generated clients are compiler-verified
and end-to-end tested against a live Python machine. The
standalone multi-language conformance runner reports per-language,
per-section results with unavailable surfaces named
unavailable-with-reason, never silently skipped.

## 15. INFRAS design layer (testnet only)

INFRAS (incorporating SPEC-v2.7-infras.md) is a design layer plus
a workspace testnet prototype. **Hard limit: no token launch, no
sale, no mainnet, no promise of value to anyone.** The testnet
label is `INFRAS TESTNET PROTOTYPE -- no token launch, no sale,
no mainnet, no value`; the unit is `testnet-unit`. Any real
deployment would additionally need the owner's rulings on the
open questions (Logos relationship, privacy mechanism, consensus
and Sybil resistance) and independent security, legal, and
economic review. No deployment is claimed or implied.

The prototype is a transparent audit ledger
(`hum-infras-ledger/1`, version 1) of hash-chained entries. Entry
kinds: `appropriation`, `allocation`, `disbursement`, `metering`,
`correction`, `merge`. Entries carry parents (at most 64),
author, logical ordering, amounts in minor units (bounded by
2^63-1), and memo (at most 512 chars); canonical order is
deterministic, so partitioned ledgers converge on merge and merge
entries do not change totals. Conservation holds under randomised
entry/partition/merge sequences; `flow_overspend` is flagged
exactly on overspend and re-import is idempotent. Segments
(`hum-infras-segment/1`, at most 4,096 entries) and checkpoints
(`hum-infras-checkpoint/1`) anchor Merkle roots; Merkle proofs
(`hum-infras-merkle-proof/1`) let a non-expert verify one
disbursement end to end: appropriation to allocation to
disbursement to metering, each step hash-linked. Selective
disclosure is commitment privacy: recipient commitments with
openings (salt 16..64 bytes), nullifiers preventing double
disbursement; it is not zero-knowledge proof of amount or
eligibility, and a real ZK mechanism would be a reviewed
dependency, never hand-rolled. Commodity and utility metering
hooks record quantity against a disbursement. Finality levels are
`provisional`, `partition-final`, `anchored`; finality reporting
over delay-tolerant carriage is not consensus, and witness
selection is undecided. INFRAS is Python-only until a second
implementation re-derives it from this spec.

## 16. Rosetta archive

The Rosetta archive (format 1, incorporating
SPEC-v1.3-rosetta.md) is a single self-describing bytes artifact
embedding, from most primitive to richest: a bootstrap primer
(counting, bytes, framing, SHA-256 in full, the JSON data model)
in ASCII and numeric encodings, the specification essentials
(including the SPEC-v3.0 consolidation and hum-core primer of
section 12 of the embedded essentials), worked examples with
golden vectors, a manifest, XOR parity, and the payload entries.
Critical sections are mirrored and hash-arbitrated; exactly one
bad payload block is repairable by parity; two or more bad blocks,
a missing trailer, or both mirror copies failing means refuse,
never guess. Entry kinds: `manifest`, `envelope`, `bundle`,
`identity`, `audit`, `data`. Payloads are data; extraction returns
bytes and never executes, imports, or approves an entry. No
compression, deliberately. Deterministic: same entries and hint
produce a byte-identical archive; no clock is read. Hashes detect
rot and naive edits; they do not authenticate. Caps: archive at
most 64 MiB, entries at most 4,096, entry at most 16 MiB, payload
at most 32 MiB, names at most 256 chars with no `..` part.

Measured size, honestly (3.7.0, this build): embedded spec
essentials 31477 bytes; an
empty archive is 102664 bytes; a 64 KiB payload archive
is 181296 bytes (overhead ratio
2.766357x), up from 176494 bytes at 3.5.0
because the essentials grew (language-expansion batch-2 section) and are mirrored. The fixed cost
amortises as payload grows; archival longevity is worth more than
compactness here. A stranger-decoder test, written from the
primer's stated rules and importing nothing from the decoder,
extracts and repairs entries and rebuilds SHA-256 from the
primer's printed constants; a v3.0 test additionally proves the
embedded essentials carry the current spec and hum-core primer.

## 17. Resource bounds and unknown-field rules

Every externally influenced allocation, loop, and recursion is
bounded and refuses before large allocation (`too_large`,
`too_deep`). Headline ceilings: envelope at most 1,000,000 chars
total, depth at most 64, nodes at most 100,000; names, tools, and
nonces at most 256 chars; signatures and public keys at most
8,192 chars; manifest at most 1,000,000 chars and 4,096 tools;
batch at most 1,024 calls; peers and sessions at most 1,024 each
(`too_many_peers`, `too_many_sessions`); known definitions at
most 16,384; stream items at most 100,000; sealed plaintext,
ciphertext, and padding at most 16 MiB; session sequence below
2^63; capability chain at most 17; bundle payload at most
1,000,000 bytes; archive at most 64 MiB; algorithm offers at most
32 ids per purpose. Declared lengths are checked against actual
remaining bytes before decoding. Persistence is atomic; corrupt
trust, store, or tracker state refuses (`state_corrupt`,
`store_corrupt`) and never silently resets. Logical clocks govern
bundle lifetime and capability expiry; wall hints never grant
authority. Floods meet rate limits and quotas (`rate_limited`,
`quota_exceeded`, `store_full`) with legitimate peers still
served. A tiny machine MAY enforce tighter local caps with the
same error codes, never looser ones for externally influenced
input.

Unknown fields: envelopes, session hellos, and sealed payloads
are **must-ignore** (ignored, but signatures and AAD cover them,
so tampering still breaks verification); bundles, capability
tokens, algorithm offers, identity records, and Rosetta manifests
are **must-reject**. Unknown versions, registers, effects, and
algorithm ids fail closed everywhere.

## 18. Error-code registry

Every structured code this build emits, generated from
`hum_errors.ERROR_REGISTRY` (343 codes; 21 harness
codes added in 3.2, SPEC-v3.2-harness.md section 9;
15 evolve codes added in 3.3, SPEC-v3.3-evolve.md section 9;
7 deploy codes added in 3.4, SPEC-v3.4-deploy.md section 8)
and drift-tested: this table must equal the registry, and every
code emitted anywhere in `hum*.py` must be registered. Branch on
code, not prose. Retryable means retrying the same request later
may succeed (transient conditions only).

| Code | Layer | Retryable | Meaning |
| --- | --- | --- | --- |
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

## 19. Algorithm registry

Generated from `hum_algorithms.REGISTRY`
(19 ids) and drift-tested. Strength is
a relative ordering for negotiation floors, not a security claim.
A reserved-future or unimplemented id MUST NOT be offered.

| Id | Purpose | Status | Strength | Implemented | PQ |
| --- | --- | --- | --- | --- | --- |
| `sha-256` | hash | current | 100 | yes | no |
| `hmac-sha-256` | mac | current | 100 | yes | no |
| `hmac-sha-256-identity` | signature | current | 10 | yes | no |
| `ed25519` | signature | current | 100 | yes | no |
| `ml-dsa-65` | signature | current | 200 | yes | yes |
| `ed25519+ml-dsa-65` | signature | current | 300 | yes | yes |
| `slh-dsa-sha2-128s` | signature | current | 190 | yes | yes |
| `ed25519+slh-dsa-sha2-128s` | signature | current | 290 | yes | yes |
| `x25519` | kem | current | 100 | yes | no |
| `ml-kem-768` | kem | current | 200 | yes | yes |
| `ml-kem-1024` | kem | current | 210 | yes | yes |
| `x25519+ml-kem-768` | kem | current | 300 | yes | yes |
| `x25519+ml-kem-1024` | kem | current | 310 | yes | yes |
| `hkdf-sha-256` | kdf | current | 100 | yes | no |
| `aes-256-ctr+hmac-sha-256` | aead-or-composite | current | 100 | yes | no |
| `x25519-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | current | 110 | yes | no |
| `x25519-session-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | current | 120 | yes | no |
| `x25519+ml-kem-768-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | reserved-future | 220 | no | yes |
| `tls-1.2+` | transport | current | 100 | yes | no |

Purposes: hash, mac, signature, kem, kdf, aead-or-composite, transport. Statuses:
current, legacy-verify-only, deprecated, reserved-future. Policy floors select by id;
the default floor prefers `ed25519` for signature and `x25519` for
kem, the PQ floor prefers the hybrid ids where a backend exists.

## 20. Schema registry

Machine-readable JSON Schemas (draft 2020-12) for every wire
format live in `schema/`, generated from code constants by
`hum_schema.build_schemas()` (schema set version
`1.8`, unchanged in 3.0 because no wire
format changed) and drift-tested byte-for-byte against the
checked-in files. Schemas are structural; integrity rules are
behavioral (sections 5-15).

| File | $id | Title |
| --- | --- | --- |
| `backup.schema.json` | `hum/backup.schema.json` | .hum signed state backup archive |
| `algorithm-offer.schema.json` | `hum/algorithm-offer.schema.json` | .hum algorithm negotiation offer |
| `bundle.schema.json` | `hum/bundle.schema.json` | .hum delay-tolerant bundle |
| `capability-token.schema.json` | `hum/capability-token.schema.json` | .hum capability token |
| `envelope.schema.json` | `hum/envelope.schema.json` | .hum envelope (call and reply forms) |
| `error.schema.json` | `hum/error.schema.json` | .hum structured error object |
| `evolve-probe.schema.json` | `hum/evolve-probe.schema.json` | .hum evolve probe report |
| `evolve-proposal.schema.json` | `hum/evolve-proposal.schema.json` | .hum evolve proposal record |
| `evolve-self-description.schema.json` | `hum/evolve-self-description.schema.json` | .hum self-description record |
| `evolve-version.schema.json` | `hum/evolve-version.schema.json` | .hum evolve version record |
| `harness-agent.schema.json` | `hum/harness-agent.schema.json` | .hum harness agent record |
| `harness-result.schema.json` | `hum/harness-result.schema.json` | .hum harness result attestation |
| `harness-signal.schema.json` | `hum/harness-signal.schema.json` | .hum harness swarm signal |
| `harness-task.schema.json` | `hum/harness-task.schema.json` | .hum harness task record |
| `harness-vote.schema.json` | `hum/harness-vote.schema.json` | .hum harness quorum vote |
| `identity-record.schema.json` | `hum/identity-record.schema.json` | .hum identity / encryption public record |
| `manifest.schema.json` | `hum/manifest.schema.json` | .hum manifest (JSON projection of ToolDefs) |
| `rosetta-manifest.schema.json` | `hum/rosetta-manifest.schema.json` | .hum Rosetta archive manifest |
| `session-hello.schema.json` | `hum/session-hello.schema.json` | .hum forward-secret session hello/reply |

## 21. Grammar registry

Every rule name defined in the static GBNF grammar
`grammar/hum.gbnf`, drift-tested against the file. Tool-specific
grammars generated by `hum_grammar` reuse these rule shapes with
exact tool names.

| Rule |
| --- |
| `root` |
| `manifest` |
| `manifest-line` |
| `register` |
| `name` |
| `name-char` |
| `params` |
| `param` |
| `returns` |
| `type` |
| `domain-type` |
| `type-char` |
| `doc-body` |
| `envelope` |
| `hum-field` |
| `from-field` |
| `tool-field` |
| `args-field` |
| `register-field` |
| `register-json` |
| `base-field` |
| `base` |
| `extra-field` |
| `json-value` |
| `json-object` |
| `json-member` |
| `json-array` |
| `json-string` |
| `json-char` |
| `hex` |
| `json-number` |
| `json-integer` |
| `json-boolean` |
| `json-null` |
| `ws` |
| `sp` |
| `nl` |

## 22. Version negotiation and migration v2.x -> v3.0

Package and envelope versions are tracked separately. Current
versions: package 3.0.0, spec 3.0, envelope 0.2 (0.1 read),
bundle 1, capability 1, binary 1, binary frame 1, session 1,
sealed 1, algorithms 1, Rosetta 1, schema set
1.8, hum-core/1, INFRAS testnet 1.
Handshakes advertise supported versions per format
(`versions` map, plus `spec_version`); peers agree the highest
common version per format or refuse (`version_not_negotiable`),
never silently misinterpret. Supported spec versions are
`["1.8", "3.0"]` (oldest first); current is `"3.0"`.

**Migration v2.x -> v3.0:** upgrade the package; keep every
artifact, key, pin, ledger, store, token, and archive. Nothing is
re-issued and no signature is invalidated. A 2.x peer and a 3.0
peer negotiate spec 1.8 and exchange identical bytes on every
wire surface; two 3.0 peers negotiate spec 3.0. The only bytes
that change are self-describing ones that name the version:
handshake `spec_version`/`versions`, the Rosetta manifest
`hum_version`, and the embedded Rosetta essentials (archive
format still 1, readable by the same reader rules).

Wire-compatibility evidence: the conformance vectors are
unchanged except the three Rosetta create-verify archive hashes,
which are regenerated because the archive embeds the version and
the grown essentials (the same regeneration every release since
the archive existed has performed; format unchanged). Every other
vector entry — manifest, envelope, lattice, validation, identity,
revocation, sealed, session, bundle, capability, algorithms, and
all 61 binary vectors — is byte-identical to 2.9.0, and the full
suite, conformance runner, and hum-core profile pass against
them. Historical artifacts translate forward with a report of
every lossy step (envelope/reply/handshake 0.1, manifest v0
`@register` spelling, bundle wrapping a 0.1 payload); signatures
never survive translation. A version is read while supported;
removal needs a major package version, a migration note, and the
translator retained one further major version.

## 23. Conformance, hum-core, and minimal-core measurement

Conformance vectors by section (`conformance/vectors.json`,
173 total):

| Section | Vectors |
| --- | --- |
| manifest | 3 |
| envelope | 7 |
| lattice | 4 |
| validation | 8 |
| identity | 11 |
| revocation | 10 |
| sealed | 10 |
| session | 24 |
| bundle | 8 |
| rosetta | 8 |
| capability | 8 |
| algorithms | 11 |
| binary | 61 |

hum-core/1 (PROFILE-CORE.md) selects 110 of
173 vectors (`conformance/profile-core.json`,
checked by `tools/check_profile.py`, fail-closed on a missing or
duplicate name): all manifest, envelope, lattice, validation,
identity, revocation, and binary vectors, plus the classical
algorithm-refusal vectors. Sealed, session, bundle, Rosetta,
capability, and PQ/hybrid surfaces are extensions a core peer
refuses cleanly. The binary section dominates because byte-exact
canonical encoding is where independent implementations actually
diverge.

Minimal-core measurement (3.0.0, measured from the tree; total
lines / non-blank lines / bytes of each canonical binary codec,
the one component every core peer must implement byte-exactly):

| Language | Codec | Lines | Non-blank | Bytes |
| --- | --- | --- | --- | --- |
| Python | `hum_binary.py` | 827 | 737 | 34707 |
| Go | `sdk/go/humbinary.go` | 528 | 500 | 13225 |
| TypeScript | `sdk/typescript/hum-binary.ts` | 465 | 437 | 15574 |
| Rust | `sdk/rust/hum_binary.rs` | 459 | 434 | 16368 |
| C++ | `sdk/cpp/hum_binary.hpp` | 955 | 895 | 33219 |
| C | `sdk/c/hum_binary.h` | 1434 | 1381 | 52196 |
| Ruby | `sdk/ruby/hum_binary.rb` | 571 | 519 | 16982 |

Tiny-machine guidance, with the measured numbers: budget roughly
450-550 lines for the binary codec in a Rust, TypeScript, or Go
core (459, 465, and 528 total lines respectively in the reference
codecs; C++ and C are larger because they are header-only and
carry their own containers and tests of shape). The codec is the
largest single core component; canonical JSON, manifest parsing,
and envelope validation are each smaller in every reference
surface. A core peer needs no heap beyond the section 17 caps it
chooses to enforce (tighter caps are conforming), no clock beyond
a timestamp window for replay, and no crypto beyond HMAC-SHA256
plus, where the substrate provides it from a real library,
Ed25519. Line counts measure source size, not compiled size or
speed; no compiled-size claim is made here. What the profile does
not prove — approval, audit, sentinel, bounds under hostile
input — is behavioral and must be tested against sections 2, 5,
and 17 directly.

## 24. Documentation completeness

At 3.0.0 the documentation was audited as a release gate, and the
audit is drift-tested (`test_hum_v30.py`): every public module
(`hum*.py`) has a module docstring and is named in the README
module index; every `SPEC-*.md` file is listed in Appendix B and
linked from README.md and mkdocs.yml (with a `docs/` symlink for
the site build); every example under `examples/` (Python files
and language subdirectories) appears in `examples/index.md`.
Gaps found and fixed in this release are recorded in
CHECKLIST-AUDIT-v3.0.md. `docs/DRAFT-harness2-story.md` is the one
deliberate exclusion: a draft, excluded from the sdist and the
site nav by name.

## 25. Honest limits and known discrepancies

- A PQ backend must exist somewhere: a self-test-verified helper,
  a Go toolchain carrying `crypto/mlkem`/`crypto/mldsa`, or
  OpenSSL >= 3.5 for SLH-DSA. Fail-closed elsewhere (section 10).
- The Rust compiled client has no ML-KEM/ML-DSA backend in its
  offline crate set: classical offer only, PQ refuses
  `pq_unavailable`.
- ML-DSA exchange keys are ephemeral per exchange; first contact
  is TOFU unless pinned or confirmation-bound.
- `--session-derive` is not a full compiled session endpoint (no
  hello, rekey, or replay state in the binary).
- macOS/Windows sandbox invocation paths are not exercised on
  their own OSes; Windows Job Objects bound resources/processes
  only; `sandbox-exec` is Apple-deprecated (section 12).
- PHP execution is unverified (golden-output only); HTML is
  declarative. Non-binary conformance surfaces have no non-Python
  implementation yet; INFRAS is Python-only.
- In-process callables are trusted-by-registration. Capability
  revocation freshness and use-tracker sharing are operator
  responsibilities. OTLP export is JSON, not protobuf/gRPC.
- INFRAS open questions (Logos relationship, privacy mechanism,
  consensus/Sybil resistance) gate any real deployment, which
  additionally needs independent review. Design + testnet only.
- Timed benchmark numbers are this-machine medians with a few
  percent noise; advisory, never a conformance requirement.
  Property tests are seeded and bounded: deeper confidence, not a
  proof. Reproducible builds are scoped to the recorded toolchain.

## Appendix A. Surface and version map

| Surface | Version | Source spec | Module |
| --- | --- | --- | --- |
| Envelope | 0.2 (0.1 read) | SPEC-v0.2.md, SPEC-v1.8.md | `hum.py` |
| Manifest grammar | current | SPEC-v1.8.md | `hum.py`, `hum_grammar.py` |
| Canonical binary | 1 | SPEC-v1.6-binary.md | `hum_binary.py` |
| Signing/identity | current | SPEC-v0.2.md, SPEC-v1.8.md | `hum_identity.py` |
| Sealing | 1 | SPEC-v1.8.md | `hum_crypto.py` |
| Sessions | 1 (+ session-v2) | SPEC-v2.5-observability-session.md | `hum_session.py` |
| Capability tokens | 1 | SPEC-v1.4-capability.md | `hum_capability.py` |
| Algorithms | 1 | SPEC-v1.5-algorithms.md, SPEC-v2.3-pq-negotiation.md | `hum_algorithms.py` |
| Bundles | 1 | SPEC-v1.2-bundle.md | `hum_bundle.py` |
| Routing | current | SPEC-v2.2-routing.md | `hum_routing.py` |
| Sandbox | current | SPEC-v2.4-sandbox-conformance.md | `hum_sandbox.py` |
| Observability | current | SPEC-v2.5-observability-session.md | `hum_observability.py` |
| Poly-verbiage/codegen | current | SPEC-v2.6-poly-verbiage.md | `hum_codegen.py`, `hum_ir.py` |
| Compiled binaries | current | SPEC-v2.8-compiled-binary.md | `hum_compile.py` |
| INFRAS testnet | 1 | SPEC-v2.7-infras.md | `hum_infras.py` |
| Rosetta archive | 1 | SPEC-v1.3-rosetta.md | `hum_rosetta.py` |
| Efficiency/verification | current | SPEC-v2.9-efficiency-verification.md | `hum_fuzz.py`, `benchmarks/` |
| Schemas | 1.8 | SPEC-v1.8.md | `hum_schema.py` |
| Error registry | current | SPEC-v1.8.md | `hum_errors.py` |
| Migration | current | SPEC-v1.8.md | `hum_migrate.py` |
| Conformance | current | SPEC-v0.8.md, SPEC-v2.4-sandbox-conformance.md | `hum_conformance.py` |
| hum-core profile | hum-core/1 | PROFILE-CORE.md | `tools/check_profile.py` |
| Harness orchestration | 1 | SPEC-v3.2-harness.md | `hum_harness.py` |
| Recursive self-improvement | 1 | SPEC-v3.3-evolve.md | `hum_evolve.py` |
| Deployment + disaster recovery | 1 | SPEC-v3.4-deploy.md | `hum_deploy.py` |

## Appendix B. Historical specifications

| `SPEC-v0.2.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v0.8.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v0.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v1.2-bundle.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v1.3-rosetta.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v1.4-capability.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v1.5-algorithms.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v1.6-binary.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v1.7-hardening.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v1.8.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.2-routing.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.3-pq-negotiation.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.4-sandbox-conformance.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.5-observability-session.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.6-poly-verbiage.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.7-infras.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.8-compiled-binary.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v2.9-efficiency-verification.md` | historical; superseded as current spec by SPEC-v3.0.md |
| `SPEC-v3.0.md` | **current frozen consolidated spec** |
| `SPEC-v3.2-harness.md` | additive harness profile (v3.2); SPEC-v3.0 remains the frozen consolidated spec |
| `SPEC-v3.3-evolve.md` | additive evolve profile (v3.3); SPEC-v3.0 remains the frozen consolidated spec |
| `SPEC-v3.4-deploy.md` | additive deploy profile (v3.4); SPEC-v3.0 remains the frozen consolidated spec |
| `SPEC-v3.5-languages.md` | additive language-expansion profile (v3.5); SPEC-v3.0 remains the frozen consolidated spec |
| `SPEC-v3.6-languages.md` | additive language-expansion batch-2 profile (v3.6); SPEC-v3.0 remains the frozen consolidated spec |
| `SPEC-v3.7-languages.md` | additive language-expansion batch-3 profile (v3.7, CosmWasm); SPEC-v3.0 remains the frozen consolidated spec |
