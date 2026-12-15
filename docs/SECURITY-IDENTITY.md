# Identity and transport security (v0.6)

## Crypto path taken

Python's standard library has no Ed25519, and the `cryptography`
package is not a .hum dependency. .hum therefore never implements a
primitive itself:

- **Preferred:** if an `openssl` binary with Ed25519 support is
  present, each machine identity is a real Ed25519 keypair generated,
  signed, and verified through OpenSSL's CLI (`hum_identity.py`).
  Anyone holding the public key can verify.
- **Fallback:** HMAC-SHA256 with a per-machine secret. The identity
  fingerprint can be pinned, but verifying an origin signature
  requires holding that machine's secret (shared pairwise out of
  band via `peer_secrets={name: secret}`). Without the secret,
  verification honestly fails rather than pretending.

Check which path a machine took via `machine.metrics()
["identity_backend"]`.

## Per-machine identity and TOFU

```python
from hum import Machine

a = Machine("machine-a", identity=True)          # generate
b = Machine("machine-b", identity=True,
            require_identity=True)               # refuse unsigned
b.register_tool(fetch_signal)
a.call_peer(b, "fetch_signal", {"channel": "ante"})
```

- Handshakes carry `identity_record` (name, backend, fingerprint,
  public key). The first handshake **pins** the fingerprint (trust
  on first use). A later different fingerprint for the same name is
  rejected with `identity_changed` — on handshake and on envelopes.
- Key rotation is explicit: verify the new fingerprint out of band,
  then `machine.trust.pin(record, replace=True)`.
- With `state_dir=...`, identity is loaded or generated in
  `identity.json` (mode 0600). Private material never appears in
  `state.json`, manifests, ledgers, or envelopes. Trust pins persist
  in `state.json`.

## Origin signatures survive relay

Envelopes from an identity machine carry `origin`,
`origin_fingerprint`, `origin_backend`, `origin_public_key`
(Ed25519), and `origin_sig` over the canonical envelope minus
relay-mutable fields (`from`, `hops`, `path`, hop/shared signatures).
A relay preserves origin fields untouched and appends its own entry
to `hop_sigs`, binding the routing state at its hop. The final
receiver verifies origin end to end plus every hop signature from a
pinned relay. Tampering with args in transit fails with
`origin_signature_error`.

## Replay protection

Signed envelopes (shared-secret `sig` or `origin_sig`) are checked
against a nonce cache and a timestamp window (default 300 s,
`replay_window=`; `None` disables). Reused `(origin, nonce)` is
`replay_detected`; stale or far-future timestamps are
`stale_envelope`. Unsigned legacy envelopes are not replay-checked —
another reason to require identity or signing across trust
boundaries. Clocks must be roughly synchronized.

## TLS transport

```python
from hum import (Machine, serve_machine_tls, call_remote,
                 generate_self_signed_cert)

cert, key = generate_self_signed_cert("certs", "localhost")  # dev only
server, port = serve_machine_tls(machine, cert, key)
reply = call_remote(client, f"https://127.0.0.1:{port}",
                    "fetch_signal", {"channel": "ante"},
                    tls_cafile=cert)   # pin the self-signed CA
```

- TLS 1.2+ minimum. `client_cafile=` on the server requires client
  certificates (mutual TLS); `tls_certfile/tls_keyfile` on
  `RemoteClient` presents one.
- Clients verify by default (`tls_verify=True`, system CA or
  `tls_cafile`). `tls_verify=False` exists for dev and disables
  authentication of the server — do not use it across a network you
  do not control.
- Self-signed generation shells out to `openssl req`; production
  should use a real CA. Identity signatures and TLS are
  complementary: TLS protects the hop, origin signatures protect
  the message across relays.

## Rate limiting, circuit breaking, load-aware routing

```python
machine = Machine("machine-b",
                  peer_rate=(10, 20),    # 10/s per peer, burst 20
                  tool_rate=(5, 5),      # 5/s per tool, burst 5
                  circuit_threshold=3, circuit_cooldown=30)
```

- Token buckets per peer and per tool; excess calls get a structured
  `rate_limited` reply, never a dropped socket.
- `route_call` skips peers whose circuit is open (repeated
  `remote_unreachable`/`internal_error`), allows one half-open probe
  after cooldown, fails over to the next candidate, and orders
  candidates round-robin with lower observed latency preferred.
  Approval refusals and other application errors do not trip the
  breaker and are not retried elsewhere.

## Honest limits

- Ed25519 via OpenSSL subprocess: correct, but slower than a native
  library and dependent on the binary being present; the HMAC
  fallback is symmetric and weaker (see above).
- TOFU trusts the first handshake. Pin fingerprints out of band for
  high-value peers before first contact.
- Replay protection is per-receiver and in-memory; a restarted
  receiver forgets nonces inside the window.
- Rate limits are per-machine, not global; a distributed flood
  still needs network-level controls.
- Revocation and E2E sealing arrived in v0.7 (docs/E2E.md);
  remaining limits there: metadata visibility, unsealed streams,
  ephemeral-static forward-secrecy scope.
