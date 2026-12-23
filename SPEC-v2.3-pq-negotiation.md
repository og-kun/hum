# .hum v2.3 — PQ backend independence + in-binary negotiation

Status: package 2.3.0. Spec frozen at 1.8; no existing wire
format changes. This document specifies the two additive
mechanisms v2.3 adds on top of SPEC-v1.5 (algorithm agility):
how a machine finds a post-quantum backend it can trust, and
how compiled clients negotiate algorithms inside the session
hello and verify the result in-binary. The fuzz corpus text
encoding is specified in docs/FUZZING.md.

## 1. PQ backend discovery (ML-KEM / ML-DSA)

The ML-KEM-768/1024 and ML-DSA-65 primitives come from the Go
standard library (`crypto/mlkem`, `crypto/mldsa`, FIPS 203/204)
through the small helper program whose source is embedded in
`hum_algorithms.py`. No primitive is hand-rolled, and no helper
binary is vendored in the repository. Discovery is an ordered
chain; the first candidate that passes its self-test serves:

1. **`$HUM_PQ_HELPER`** — an owner-pinned helper binary path.
2. **Adjacent/bundled** — `hum-pq-helper` beside
   `hum_algorithms.py`, in a `bin/` beside it, or under
   `<prefix>/share/og-hum/` (the wheel data-files location),
   for deployments that ship a prebuilt helper.
3. **Build-on-demand** — compile the embedded source with the
   local Go toolchain (`$HUM_GO` or `go` on PATH) into a
   private per-process temp directory. Nothing is downloaded
   (`GOPROXY=off`, `GOTOOLCHAIN=local`).

Every candidate is **capability-verified by an actual
self-test** before use: probe, an ML-KEM-768
keygen/encapsulate/decapsulate round trip (shared secrets must
match, sizes must match the registry), and an ML-DSA-65
keygen/sign/verify round trip. A helper that merely claims
capabilities in its probe is rejected. If no candidate passes,
PQ entry points fail closed with `pq_unavailable` and
negotiation never offers the PQ ids — never a silent downgrade
to classical algorithms the caller did not ask for.

`pq_status()` reports the whole chain: `available` and
`detail` (their v1.5 meaning), plus `active` (which candidate
is serving: `env:HUM_PQ_HELPER`, `adjacent`, or
`build-on-demand`) and `backends` (every candidate tried, with
path, outcome, and reason). SLH-DSA remains an independent
backend (OpenSSL >= 3.5 CLI); either may be present without
the other.

### Reproducible helper builds

`tools/build_pq_helper.py --out PATH` builds the helper with
`-trimpath -buildvcs=false` and `CGO_ENABLED=0` (plus
`GOFLAGS=-mod=mod`, `GOPROXY=off`, `GOTOOLCHAIN=local`), so the
same source and Go version produce a byte-identical binary,
and writes `PATH.manifest.json` (`hum-pq-helper-manifest/1`):
helper SHA-256 and size, Go version, helper source SHA-256,
build flags and environment. `--verify PATH` checks a shipped
helper against its manifest and against the source this tree
embeds. The manifest is the supply-chain record; the runtime
self-test is the gate. Building or verifying never downloads
and never publishes.

## 2. Session-hello algorithm negotiation

The algorithm offer rides in the session hello, as
`hum_algorithms.attach_to_handshake` has bound it since v1.5.
v2.3 wires it end to end over the HTTP transport and into the
compiled Go and Rust clients:

- **Hello** (initiator → responder, `POST /hum/alg-hello`):
  `{"type": "hum-session-hello", "v": 1, "from": name,
  "algorithms": <hum-alg-offer>, "require_pq": bool}`.
  Optionally identity-signed: `identity_record` +
  `identity_sig` over the canonical hello (the
  session-handshake rule). A `require_identity` machine
  refuses an unsigned hello; a signed hello whose signature
  does not verify is refused with
  `bad_confirmation_signature`.
- **Reply** (responder → initiator):
  `{"type": "hum-session-reply", "v": 1, "from": name,
  "to": initiator, "algorithms": <responder offer>,
  "selected": {purpose: id}, "transcript_hash": hex,
  "confirmation": <hum-alg-confirmation>|null}`. The
  confirmation is present when the responder has a machine
  identity and signs the negotiation transcript
  (SPEC-v1.5 §5).
- **Selection** is the deterministic SPEC-v1.5 rule: per
  purpose, the strongest id both offers carry that meets the
  local policy floor (default: Ed25519-or-better signatures,
  X25519-or-better key establishment; `require_pq` raises both
  floors to the hybrid PQ ids). Failures keep their stable
  codes: `below_policy_floor`, `no_common_algorithm`,
  `pq_unavailable`, plus every offer-validation code.
- **Verification before trust.** The initiator recomputes the
  selection from both offers under its own floor, recomputes
  the transcript hash over both offers and the selection, and
  verifies the signed confirmation when present. A selection
  weaker than the offers support is refused as
  `downgrade_stripped`; any other divergence is
  `transcript_mismatch`; a bad confirmation signature is
  `bad_confirmation_signature`. The Python client is
  `hum.negotiate_algorithms_remote`; the compiled clients do
  the same verification in-binary (`--alg-negotiate`,
  `--alg-require-pq`), including Ed25519 confirmation
  verification against the identity record (a confirmation
  whose backend cannot be verified in-binary is refused, not
  waved through).

### Honest limits

- The compiled clients offer only the classical ids they
  actually implement (Ed25519/HMAC identity, X25519, SHA-256,
  HMAC-SHA-256, HKDF-SHA-256, the AES-256-CTR+HMAC composites,
  TLS 1.2+): never offer what you cannot do. PQ ids are
  therefore not negotiated by the compiled binaries yet, and
  `--alg-require-pq` against them refuses with
  `below_policy_floor` rather than settling. Python machines
  negotiate the full registry, hybrid PQ included, where a PQ
  backend is present.
- Negotiation is verified at hello time; binding the
  transcript into session key derivation
  (`hum_algorithms.negotiation_context`) remains the
  session-v2 step, and the compiled binaries still have no
  session endpoint of their own — envelope signing/sealing is
  their transport, negotiation now gates it.
- A reply without a confirmation (responder has no identity)
  is verified for selection and transcript only, and the
  compiled clients report `confirmation_verified: false`
  rather than implying authentication that did not happen.
  First-contact identity remains TOFU unless the peer record
  is pinned out of band, exactly as for session hellos.
