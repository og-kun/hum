# End-to-end encryption, revocation, rotation (v0.7)

TLS protects a hop. It does not protect args from the relay at the
end of that hop. v0.7 seals args to the **destination machine**, so
federation relays carry ciphertext plus routing metadata, plaintext
exists only at the destination, and the approval spine decides
writes on plaintext there — never at a relay.

## Construction

No primitive is implemented in this codebase. Python's stdlib has
no X25519/AES and `cryptography` is not a dependency, so, as with
Ed25519 identity in v0.6, the OpenSSL CLI provides the primitives:

- **Key agreement:** ephemeral-static X25519 (`openssl pkeyutl
  -derive`). A fresh ephemeral keypair per payload.
- **KDF:** HKDF-SHA256 (RFC 5869) over stdlib HMAC, salt bound to
  both public keys, info `hum-e2e-v1`, deriving independent
  encryption and MAC keys.
- **Bulk + authenticity:** AES-256-CTR (`openssl enc`) with
  HMAC-SHA256 encrypt-then-MAC over `AAD || IV || ciphertext`.
  `openssl enc` refuses AEAD ciphers, so this standard EtM
  composition stands in for AES-GCM/ChaCha20-Poly1305; the tag is
  verified (constant-time) before any plaintext is released.

AAD binds the sealed payload to tool, register, nonce, timestamp,
and recipient fingerprint, so ciphertext cannot be transplanted
into another envelope. Relay-mutable fields (from/hops/path) are
excluded, so forwarding cannot break decryption.

Without OpenSSL/X25519, sealing raises `crypto_unavailable`. There
is deliberately no symmetric fallback: a shared secret a relay might
also hold is not end-to-end.

## Using it

```python
from hum import Machine

a = Machine("a", identity=True, encryption=True)
b = Machine("b", identity=True, encryption=True)   # relay
c = Machine("c", identity=True, encryption=True,
            approver=lambda tool, args: True)       # destination

@c.register_tool
def save_secret(text: str) -> str: ...

a.handshake(b); b.handshake(c); a.refresh_peer("b")
reply = a.route_call("save_secret", {"text": "..."})
```

- `route_call` / `call_peer` seal by default whenever the owning
  machine's encryption record is known (directly or transitively
  through handshake peer records). `encrypt=True` fails closed when
  it is not; `encrypt=False` forces plaintext on trusted links.
- Replies are sealed back to the origin the same way
  (`sealed_result`); relays see neither args nor result.
- `Machine(require_encryption=True)` refuses plaintext envelopes
  for local tools (`encryption_required`).
- With `state_dir`, the X25519 keypair persists in
  `encryption.json` (0600), loaded or generated at startup.
- Wrong recipient, tampering, and AAD mismatch fail closed:
  `wrong_recipient`, `decrypt_failed`. A sealed envelope addressed
  to this machine's name but an unknown key fingerprint is refused,
  not relayed.

## Key rotation

`machine.rotate_identity()` rotates signing and encryption keys
together and returns a signed rotation statement (old key signs,
new key countersigns). Peers call `accept_rotation(statement)` to
verify and re-pin; the old fingerprint is revoked locally. Retired
encryption keys are kept (default 3) so payloads sealed to the old
fingerprint still open during the grace period; new payloads always
seal to the current fingerprint.

## Revocation

A revocation is a signed record naming a fingerprint that must no
longer be trusted:

- `machine.revoke_self(reason=...)` — self-revocation, signed by
  the revoked key; verifiable by anyone from the record alone.
- Third-party revocation is accepted only when the issuer is
  already pinned in the verifier's trust registry. Anyone-can-
  revoke-anyone is refused by construction.
- Revocations gossip through federation handshakes and
  `gossip_definitions()`, persist in machine state, and are checked
  on every handshake and signed envelope (`identity_revoked`).
- CLI: `hum identity show|rotate|revoke --state-dir DIR`.

## Performance

Measured by `benchmarks/crypto_overhead.py` (openssl subprocess
path, median): sign ~5.6 ms, verify ~6.0 ms, seal ~11.7 ms, open
~11.8 ms. v0.7 caches identity key files per process (private
0700 tempdir, removed at exit) and pools single-use ephemeral
keypairs so keygen is off the seal critical path; that roughly
halved verify and seal versus v0.6. A native crypto library would
still be ~100x faster — the subprocess is the floor.

## Honest limits

- Ephemeral-static X25519 gives forward secrecy against sender
  compromise, not recipient compromise: stealing the destination's
  static private key exposes past payloads sealed to it. Rotate
  and revoke on suspicion; retired keys widen that window during
  grace.
- Metadata is visible to relays: tool name, register, origin,
  recipient, timing, ciphertext size. Args and results are not.
- Streamed `.chan` items seal when the stream request is sealed
  (`sealed_item` replies, v0.8); an unsealed stream request gets
  plaintext items.
- TOFU still trusts the first handshake for both identity and
  encryption records; pin fingerprints out of band for high-value
  peers. Revocation gossip is eventually consistent — a partitioned
  peer keeps trusting a revoked key until it gossips again.
- Error replies are plaintext (they carry codes/hints, never args).
