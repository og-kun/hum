# .hum Specification v0.8 (freeze candidate)

Status: freeze candidate. This document consolidates the wire formats
introduced in v0.2–v0.7 and adds forward-secret sessions, sealed
streaming, and padding. It is the reference a second implementation
should code against; `conformance/vectors.json` plus
`hum conformance` are the executable check.

## 1. Manifests

A manifest is data, never code. One tool per line:

```
.register name(param: type, opt: type) -> returns { doc }
```

Registers: `.san` (state-bearing, approval), `.kun` (direct),
`.chan` (channel/stream), `.hum` (composition). Types: `string`,
`integer`, `number`, `boolean`, `array`, `object`, `any`.
Parse → render → parse must round-trip tool names, registers,
params, and returns.

## 2. Envelopes

JSON object, `hum` field is the envelope version (`0.1` legacy,
`0.2` current). Required: `from`, `tool`. Optional: `args`
(object), `register`, `base` (2–36), `cell` (0–80), `ts`,
`nonce`, `hops`/`max_hops` (0–64), `path` (no repeats),
`sig` (HMAC over canonical form), origin identity fields
(`origin`, `origin_fingerprint`, `origin_backend`,
`origin_public_key`, `origin_sig`), `hop_sigs`, `recipient`,
`recipient_fingerprint`, `origin_encryption_record`, `sealed`,
`session_sealed`, `padding` (`true` or 256/1024/4096).
A sealed envelope must not also carry plaintext `args`.
Structured errors are `{error, code, hint?}`; codes are stable
strings (see conformance vectors).

Canonical form for signatures/AAD: JSON, sorted keys, no
insignificant whitespace, UTF-8.

## 3. Identity, revocation, rotation (v0.6/v0.7)

Identity record: `{name, backend, fingerprint, public_key}`.
Backends: `ed25519-openssl`, `hmac` (weaker, symmetric). First
handshake pins the fingerprint (TOFU); a changed fingerprint for a
known name is `identity_changed`. Origin signatures cover
relay-immutable fields and survive forwarding; each relay may add a
hop signature binding routing state at its hop.
Revocation record: signed statement naming a fingerprint;
self-revocation verifies from the record alone, third-party
revocation only from a pinned issuer. Revocations gossip with
handshakes and are checked on handshake and signed envelopes
(`identity_revoked`). Rotation statements are signed by the old
key and countersigned by the new.

Replay protection: signed envelopes carry `ts` + `nonce`; receivers
enforce a timestamp window (default 300s) and reject nonce reuse
(`replay_detected`, `stale_envelope`).

## 4. Sealed payloads (v0.7, padding v0.8)

`sealed`: `{v:1, alg:"x25519-hkdf-sha256-aes256ctr-hmacsha256",
recipient, recipient_fingerprint, ephemeral_public_key, iv,
ciphertext, tag, padding?}`. Ephemeral-static X25519, HKDF-SHA256,
AES-256-CTR + HMAC-SHA256 encrypt-then-MAC; tag verified before
plaintext release. AAD binds tool/register/nonce/ts/recipient.
Replies use `sealed_result` with the same shape.

Padding (v0.8): `padding: true` pads the framed plaintext to the
smallest bucket (256/1024/4096) that fits, else the next 4096
multiple; an integer pads to exactly that bucket and fails
(`bad_padding`) if the payload does not fit. Framing is a 4-byte
big-endian length inside the ciphertext. Padding hides exact
payload size up to bucket granularity; it costs bandwidth and does
not hide tool, origin, recipient, timing, or item count.

## 5. Forward-secret sessions (v0.8)

Both sides contribute ephemeral X25519 keys, so later compromise
of either static key does not expose past sessions.

Hello: `{type:"hum-session-hello", v:1, session_id, from, epoch,
ephemeral_public_key, capabilities}`. The responder replies with
its own hello; both derive directional keys via HKDF-SHA256 over
the shared secret, salted with both ephemeral public keys and the
session id, info strings distinguishing direction and epoch.

Session-sealed: `{v:1,
alg:"x25519-session-hkdf-sha256-aes256ctr-hmacsha256", session_id,
epoch, seq, iv, ciphertext, tag, padding}`. `seq` is strictly
increasing per direction; reuse or regression is
`session_replay`. AAD binds session id, epoch, seq, and caller AAD.
Rekey after a message count or age limit: new ephemeral exchange,
epoch increments, old key material is wiped, and old-epoch
payloads no longer open. `close()` wipes keys; further use is
`session_closed`.

Negotiation: handshakes advertise `capabilities`. If both peers
advertise `session-v1`, sessions are available; otherwise peers
fall back to v0.7 sealed payloads (`sealed-v1`). Fallback is
explicit in negotiation results, never silent downgrade of an
established session.

## 6. Streaming (v0.4, sealed v0.8)

`POST /hum/stream` takes one envelope, returns chunked NDJSON
reply envelopes: `{event:"item", result}`, `{event:"end"}`,
`{event:"error", error, code, hint?}`. When the request envelope
is sealed, item/error/end payloads are sealed back to the origin
as `sealed_item` (same shape as `sealed`), with the event name
visible for framing and the payload encrypted; padding applies
per item when requested. Clients decrypt incrementally as lines
arrive. Disconnect cancels the producer.

## 7. Compatibility matrix

| Peer A \ Peer B | 0.1 env | 0.2 env | sealed v1 | session v1 |
|---|---|---|---|---|
| v0.2–v0.5 | yes | yes | no (plaintext) | no |
| v0.6 | yes | yes | no | no |
| v0.7 | yes | yes | yes | fallback sealed |
| v0.8 | yes | yes | yes | yes |

Envelope `0.1` remains accepted. Unknown fields are ignored by
validators except where this spec says otherwise; unknown
versions, registers, algorithms, and padding values fail closed.

## 8. Conformance

`hum conformance [--vectors PATH] [--json]` runs
`conformance/vectors.json`: manifest, envelope, lattice,
validation, identity, revocation, sealed, and session sections.
Exit 0 means every vector passed. A second implementation is
conformant when it passes the same vectors.
