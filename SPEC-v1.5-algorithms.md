# .hum v1.5 — Algorithm Agility Registry + Post-Quantum Readiness

Status: shipped in 1.5.0 (`hum_algorithms.py`). Additive only:
envelope, sealed-payload, session, bundle, Rosetta, and capability
wire formats are unchanged. A peer that predates v1.5 behaves
exactly as before; a v1.5 peer additionally negotiates algorithms
explicitly and refuses downgrades by name.

Constitutional spine unchanged: manifests are data, registered
tools only, owner-approved writes, fail-closed, audited, defensive
only, identity outside self. **No hand-rolled cryptography, ever.**
Every primitive named here comes from a real library; where no
library in the supported toolchain set provides a primitive, the id
is reserved and the dependency is recorded, not faked.

## 1. Why

Until v1.4 every algorithm .hum used was implicit in module code: a
string constant in `hum_crypto`, an OpenSSL flag in `hum_identity`,
a cipher name in generated Go/Rust. A harness meant to outlive its
cryptography needs the opposite:

- stable explicit ids, so "which algorithm produced this artifact"
  is data, not archaeology;
- a registry stating each id's purpose, status, and where it is
  implemented, so retiring a broken primitive is a status change,
  not a rewrite;
- negotiation with a local policy floor, so two peers pick the
  strongest thing both can do — and a relay that strips the strong
  options is detected, not obeyed;
- hybrid classical+post-quantum slots defined now, so recorded
  traffic is protected against harvest-now-decrypt-later without
  betting solely on young PQ primitives.

## 2. The registry

`hum_algorithms.REGISTRY` maps id → entry: `purpose` (one of
`hash`, `mac`, `signature`, `kem`, `kdf`, `aead-or-composite`,
`transport`), `status` (`current`, `legacy-verify-only`,
`deprecated`, `reserved-future`), `strength` (rank **within** the
purpose class only; a policy input, not a cross-class security
claim), `implemented` (a real library primitive backs the id in a
conforming deployment), `where`, `notes`, `aliases`, `components`
(for hybrids/composites), exact wire `sizes`, and `pq`.

Rules:

- **Ids are stable.** Once shipped, an id never changes meaning; a
  changed construction gets a new id. Existing wire ids
  (`x25519-hkdf-sha256-aes256ctr-hmacsha256`,
  `x25519-session-hkdf-sha256-aes256ctr-hmacsha256`) are registry
  ids verbatim.
- **Completeness is enforced by test.** A grep-style test scans
  every shipped `hum*.py` for algorithm-looking string tokens and
  fails if any does not resolve in the registry (id or alias). The
  registry cannot silently drift behind the code.
- **Negotiable ≠ verifiable.** Only `current` + `implemented` ids
  may be negotiated for new artifacts. `legacy-verify-only` ids
  still verify old artifacts (`verify_allowed`) but are never
  selected. `deprecated`/`reserved-future`/unknown ids do neither.
  Rotating away from an algorithm therefore never orphans old
  artifacts until policy explicitly deprecates it.

### 2.1 Registry contents (1.5.0)

| id | purpose | status | implemented via |
|---|---|---|---|
| `sha-256` | hash | current | `hashlib`; Go `crypto/sha256`; Rust `sha2` |
| `hmac-sha-256` | mac | current | `hmac`+`hashlib`; Go `crypto/hmac`; Rust `hmac` |
| `hmac-sha-256-identity` | signature | current (weakest; floor should exclude) | `hum_identity` backend `hmac` |
| `ed25519` | signature | current | OpenSSL CLI; Go `crypto/ed25519`; Rust `ed25519-dalek` |
| `ml-dsa-65` | signature | current, PQ | Go stdlib `crypto/mldsa` (FIPS 204), optional backend §6 |
| `ed25519+ml-dsa-65` | signature | current, PQ hybrid | both components must verify (§5.2) |
| `slh-dsa-sha2-128s` | signature | current, PQ | OpenSSL >= 3.5 CLI (FIPS 205), optional backend §6.2 |
| `ed25519+slh-dsa-sha2-128s` | signature | current, PQ hybrid | both components must verify (§5.2) |
| `x25519` | kem | current | OpenSSL CLI; Go `crypto/ecdh`; Rust `x25519-dalek` |
| `ml-kem-768` | kem | current, PQ | Go stdlib `crypto/mlkem` (FIPS 203), optional backend §6 |
| `ml-kem-1024` | kem | current, PQ | same |
| `x25519+ml-kem-768` | kem | current, PQ hybrid | HKDF combiner (§5.1) |
| `x25519+ml-kem-1024` | kem | current, PQ hybrid | same |
| `hkdf-sha-256` | kdf | current | RFC 5869 over stdlib HMAC (`hum_crypto`) |
| `aes-256-ctr+hmac-sha-256` | aead-or-composite | current | OpenSSL `enc`; Go `crypto/aes`; Rust `aes`+`ctr`; encrypt-then-MAC |
| `x25519-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | current | sealed payload v1 (`hum_crypto.SEALED_ALG`) |
| `x25519-session-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | current | session v1 (`hum_session.SESSION_ALG`) |
| `x25519+ml-kem-768-hkdf-sha256-aes256ctr-hmacsha256` | aead-or-composite | **reserved-future** | slot defined §5.3; wire integration not shipped |
| `tls-1.2+` | transport | current | Python `ssl` floor; Go `crypto/tls`; Rust `rustls` |

Aliases (`sha256`, `ed25519-openssl`, `x25519-openssl`, `hmac`,
`hkdf-sha256`, …) resolve to canonical ids; offers are normalised
to canonical form before hashing.

## 3. Negotiation

An **offer** is data:

```json
{"type": "hum-alg-offer", "v": 1, "from": "alice",
 "nonce": "<hex>",
 "algorithms": {"signature": ["ed25519+ml-dsa-65", "ed25519"],
                "kem": ["x25519+ml-kem-768", "x25519"]}}
```

`local_offer(name)` builds this machine's offer from the registry:
every negotiable id per purpose, strongest first, PQ ids only when
the backend is actually available (§6) — never offer what you
cannot do.

`negotiate(initiator_offer, responder_offer, policy)`:

1. Both offers are validated. Unknown id → `unknown_algorithm`;
   id under the wrong purpose → `algorithm_purpose_mismatch`;
   reserved/deprecated/legacy id offered → `algorithm_not_negotiable`;
   structural problems (extra fields, duplicates, >32 ids per
   purpose, oversize name/nonce) → `malformed_offer`. All fail
   closed; nothing is guessed or skipped.
2. Per purpose, the strongest id present in **both** offers is the
   candidate. Required purposes (default `signature`, `kem`) must
   negotiate; optional purposes negotiate when both sides offered
   them.
3. The candidate must meet the local **policy floor**
   (`Policy(floors={purpose: id-or-min-strength})`). A common
   algorithm that exists but sits below the floor is
   `below_policy_floor`; disjoint offers are
   `no_common_algorithm`. The two are never conflated: the first is
   the downgrade-shaped failure, the second is plain
   incompatibility.
4. A PQ candidate on a machine with no PQ backend is
   `pq_unavailable`, not a promise.

Shipped policies: `DEFAULT_POLICY` (signature ≥ `ed25519` — which
excludes the HMAC identity fallback — kem ≥ `x25519`) and
`PQ_POLICY` (signature ≥ `ed25519+ml-dsa-65`, kem ≥
`x25519+ml-kem-768`). Owners raise floors deliberately; nothing
lowers them silently.

Selection is deterministic: both sides running `negotiate` over the
same two offers get the same selection and the same transcript
hash.

## 4. Transcript binding and the downgrade model

Threat: a relay/MITM between two hybrid-capable peers strips the
PQ ids from an offer in flight, hoping both sides settle for
classical-only (which a future quantum adversary breaks). Floors
alone stop this only for peers whose floor already demands hybrid.
Transcript binding stops it for everyone:

- The **transcript hash** is SHA-256 over the canonical JSON of
  `{type, v, initiator_offer, responder_offer, selected}` — both
  offers exactly as seen by the computing side, plus the outcome.
- Each side sends a **confirmation**: the transcript hash and
  selection, signed with its machine identity
  (`make_confirmation`), in the same shape as session-hello
  identity binding (signature over canonical form of every field
  except the signature itself).
- The peer recomputes the negotiation from the offer **it sent**
  and the offer **it received**, and checks the confirmation
  against that (`verify_confirmation`). If the relay stripped an
  offer, the two transcripts disagree. When the peer's selection
  is weaker than the authentic offers support, the refusal is
  named `downgrade_stripped`; any other divergence is
  `transcript_mismatch`; a bad signature is
  `bad_confirmation_signature`. Verification raises on failure —
  it never returns a boolean a caller can forget to check.

**Session integration point.** `attach_to_handshake(hello, offer)`
adds an `algorithms` field to a session hello/reply; signing the
result with `hum_session.sign_session_handshake` covers the offer
under `identity_sig` exactly like the ephemeral key (tested:
tampering with the offer after signing breaks verification). The
session wire format is unchanged — pre-v1.5 receivers ignore the
extra field; v1.5 receivers negotiate from it and refuse
below-floor selections before key derivation. For key-derivation
binding, `negotiation_context(result)` returns bytes to mix into
the HKDF salt/info of a future session v2
(`salt = SHA256(existing_salt || negotiation_context)`); the hybrid
combiner already takes the transcript hash this way. Full
session-establishment integration (negotiation inside
`SessionEndpoint`/`Machine`) is deliberately **not** in 1.5: the
standalone protocol + tested adapter ship first, so the wire change
lands as its own reviewed step. That is the documented next step,
not a silent gap.

## 5. Hybrid design

### 5.1 Hybrid key establishment

`x25519+ml-kem-768` (and `-1024`): each side contributes a
classical X25519 shared secret and an ML-KEM shared secret; the
session secret is

```
HKDF-SHA256(ikm  = len32(classical) || len32(pq),
            salt = transcript_hash (or fixed domain salt),
            info = "hum-hybrid-kem-v1 " || alg_id, 32 bytes)
```

using the existing `hum_crypto` HKDF — no new combiner is
invented. Length-prefixing makes the split unambiguous; the
transcript salt binds keys to what was negotiated. Either secret
alone is insufficient: knowing one component and guessing the other
yields an unrelated output (asserted at the combiner level in
tests, and end-to-end with real X25519 + ML-KEM). The construction
is secure if either component holds, which is the point: classical
strength today, PQ strength against recorded traffic, no sole bet
on either.

Wire slot (fixed now, `hybrid_kem_share` /
`validate_hybrid_kem_share`):

```json
{"alg": "x25519+ml-kem-768",
 "classical": {"alg": "x25519", "public_key": "<b64, 32 B>"},
 "pq": {"alg": "ml-kem-768",
        "encapsulation_key": "<b64, 1184 B>"}}   // or "ciphertext": 1088 B
```

Component sizes are pinned by the registry and validated on
receipt; any deviation fails closed (`malformed_share`).

### 5.2 Hybrid signatures

`ed25519+ml-dsa-65`: bundle
`{"alg", "components": [{"alg": "ed25519", "sig"}, {"alg":
"ml-dsa-65", "sig"}]}` in registry component order. **Both**
components must verify; missing, extra, reordered, or invalid
components fail closed. Secure if either component holds.

### 5.3 Reserved composite

`x25519+ml-kem-768-hkdf-sha256-aes256ctr-hmacsha256` reserves the
sealed/session composite id for hybrid-KEM sealing. The KEM,
combiner, and wire slots are implemented and tested; the
sealed/session formats do not carry the id yet, so it is
`reserved-future` and must not be offered for
`aead-or-composite` until they do.

## 6. Post-quantum status, honestly, per algorithm

Verified in the build workspace, 2026-12-14: system OpenSSL is
3.0.13 (ML-KEM/ML-DSA landed in OpenSSL 3.5 — **no PQ there**);
Python 3.12 stdlib has no PQ primitives; the Rust crate cache
contains no PQ crates; the Go toolchain (1.27.5) stdlib **does**
contain `crypto/mlkem` (FIPS 203) and `crypto/mldsa` (FIPS 204),
and both were exercised end-to-end before anything was claimed.

### 6.1 Implemented: ML-KEM-768/1024, ML-DSA-65 (optional backend)

`hum_algorithms` embeds a small Go helper speaking JSON on
stdin/stdout (secrets on stdin, never argv — the same trust shape
as the OpenSSL CLI path), compiles it once per process into a
private `mkdtemp` directory (never a shared temp cache a hostile
binary could pre-plant), and probes it. `pq_status()` reports
availability plus the exact dependency when unavailable;
`pq_available()` gates offering and selection. Nothing is
downloaded; the Python core stays stdlib-only with zero runtime
dependencies. Where no suitable Go toolchain exists, PQ ids are
simply not offered and every PQ entry point fails closed with
`pq_unavailable` — classical operation is unaffected.

Sizes (registry-pinned, test-asserted): ML-KEM-768 encapsulation
key 1184 B, ciphertext 1088 B, shared secret 32 B, seed 64 B;
ML-KEM-1024 ek/ct 1568 B; ML-DSA-65 public key 1952 B, signature
3309 B, seed 32 B. ML-KEM decapsulation with a wrong seed or
tampered ciphertext yields an unrelated secret (implicit
rejection), never an error oracle.

### 6.2 Implemented: SLH-DSA-SHA2-128s (optional backend)

`slh-dsa-sha2-128s` is `current`/`implemented` behind an optional
OpenSSL >= 3.5 CLI backend (FIPS 205; Go stdlib has ML-KEM/ML-DSA
but no SLH-DSA package, and OpenSSL 3.0 has no PQ at all).
Availability is detected by capability (`openssl list
-signature-algorithms` must name `SLH-DSA-SHA2-128s`), independent
of the Go ML-KEM/ML-DSA backend: either may be present without
the other, and negotiation offers/selects each PQ id only where
its own backend works (`pq_unavailable` otherwise, fail-closed).
Key encodings are RFC 9909 (OID 2.16.840.1.101.3.4.3.20,
parameters absent; PKCS#8 privateKey holds the raw 64-byte
secret key, SPKI wraps the raw 32-byte public key); signatures
are the raw 7,856-byte FIPS 205 form, pure mode, empty context.
Hybrid `ed25519+slh-dsa-sha2-128s` (strength 290, below the
category-3 ML-DSA hybrid at 300) requires both components to
verify. Signing is slow and signatures are large -- that is the
recorded cost of a hash-only security assumption.

## 7. Key rotation / revocation drill

Exercised end-to-end in tests with existing machinery
(`hum_identity` rotation/revocation + `TrustRegistry` +
`hum_capability`), adding nothing new:

1. Root identity issues a capability token; PDP allows.
2. Root rotates (`make_rotation`, countersigned by the new key);
   peer `accept_rotation` re-pins the successor and revokes the
   old fingerprint locally.
3. Old signatures still verify cryptographically against the old
   record (verify-only at the primitive layer — history is not
   rewritten), but the trust registry refuses the revoked key for
   any new reliance (`identity_revoked`), including re-pinning it.
4. **Capability chains issued under the old root are denied** once
   the trusted root moves and the old fingerprint is revoked:
   rotation does not transfer delegation authority. Authority
   flows again only from tokens re-issued under the new root.
   This is the documented rule; owners rotating a root must plan
   re-issuance.
5. Explicit self-revocation (`make_revocation`) lands the same way.

## 8. Migration path when a primitive breaks

1. Mark the id `legacy-verify-only` in the registry (one-line
   change + changelog): negotiation stops selecting it immediately
   on every updated peer; old artifacts still verify.
2. Raise policy floors to the successor id; peers that cannot meet
   the floor fail with `below_policy_floor`, by name, rather than
   silently continuing on the broken primitive.
3. Rotate identity/encryption keys to the successor (drill §7);
   re-issue capability chains under the new root.
4. After the grace period, mark the id `deprecated`:
   `verify_allowed` turns false and old artifacts are refused.
5. The id is never reused or redefined. New construction, new id.

For a quantum break of X25519/Ed25519 specifically: hybrid ids are
already `current`, so migration is steps 2–3 only — raise floors to
`PQ_POLICY`, rotate — with no format change and no flag day, as
long as peers negotiated hybrid before the break (which is why
offering hybrid early matters: recorded classical-only traffic
cannot be retro-protected).

## 9. Conformance and benchmarks

Conformance: 10 new `algorithms` vectors (classical selection,
strongest-common, below-floor, no-common, unknown id, reserved id,
hybrid combiner golden values with/without transcript, registry
status lookups). Deterministic and backend-independent — no PQ
primitive is invoked, so vectors pass identically with or without a
backend; hybrid *selection* under a PQ floor is unit-tested where
a backend exists and skips with the recorded reason where not.
Suite: 106/106. The Rosetta embedded spec essentials gained the
algorithm-agility paragraph and error codes, so the three
deterministic archive SHA-256 vectors were regenerated (noted in
the changelog); the Rosetta format itself is unchanged.

Benchmark `benchmarks/algorithms_overhead.py`, build machine
2026-12-14: negotiation ~42,000 ops/s classical offers, ~16,300
ops/s full local offers (0.061 ms); offer validation ~83,900
ops/s; hybrid combiner ~112,900 ops/s. PQ operations through the
Go helper subprocess: ML-KEM-768 keygen/encaps/decaps ~304/257/304
ops/s (~3.3–3.9 ms/op), ML-KEM-1024 encaps/decaps ~286/267,
ML-DSA-65 keygen/sign/verify ~245/188/246. Those PQ numbers are
dominated by process spawn + JSON + base64, not the primitives —
the honest headline is that PQ here is correct and available, and
its current cost is the subprocess boundary, exactly like the
OpenSSL CLI path for Ed25519.

## 10. Honest limits

- **PQ is an optional backend, not core.** It needs a Go toolchain
  with `crypto/mlkem` + `crypto/mldsa` on the machine. Without
  one, .hum is classical-only and says so (`pq_status()`); it never
  fakes a primitive. The helper is compiled per process (~seconds
  cold, cached by the Go build cache after).
- **Subprocess boundary.** PQ secrets cross a pipe to the helper
  (stdin, never argv, private temp dir). A compromised host breaks
  this the same way it breaks the OpenSSL CLI path; .hum does not
  defend against host compromise.
- **Session integration is adapter-level in 1.5** (§4): offers bind
  into signed hellos and transcripts confirm, but
  `SessionEndpoint`/`Machine` do not yet negotiate internally, and
  session keys do not yet mix the negotiation context. Until that
  lands, hybrid KEM protects what callers build with it, not the
  v0.8 session format.
- **Strength ranks are policy, not proof.** Within-class ordering
  (hybrid > PQ > classical > HMAC-identity) encodes current
  judgement; it is not a bits-of-security claim across classes.
- **First contact is still TOFU.** Transcript binding detects
  stripping between peers who can verify each other's identity
  signatures; it does not create identity trust from nothing.
- **TLS agility is the stack's.** `tls-1.2+` records .hum's floor;
  cipher-suite/group negotiation inside TLS (including any hybrid
  PQ group) belongs to Python `ssl`/Go `crypto/tls`/`rustls`.
- **Large PQ material.** ML-KEM/ML-DSA keys and signatures are
  1–3 KB vs 32–64 B classical; offers stay small (ids only), but
  hybrid shares/signatures on the wire are correspondingly bigger,
  and padding buckets were not re-tuned for them in 1.5.
