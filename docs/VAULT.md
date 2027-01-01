# hum-vault — recursive + simplex encryption, governed by .hum

Recursive and simplex encryption governed by .hum itself.
Extend .hum, never a parallel replacement.

## Honest crypto first
No invented cipher. "Safe forever" is not a claim any honest system
makes: primitives age, keys get lost, endpoints get compromised. What
we CAN build: vetted primitives only, defense in depth, threshold
recovery so no single loss/compromise is fatal, and governance that
fails closed. That is the strongest true version of "forever."

Primitives (all vetted, none invented here):
- X25519 key agreement + HKDF-SHA256 + AES-256-CTR + HMAC-SHA256
  encrypt-then-MAC — this is .hum's existing `hum_crypto.seal_payload`,
  reused as-is. (age/XChaCha20-Poly1305 is the preferred bulk layer
  when an age/rage binary or vetted lib is present; same envelope
  shape, swap the inner seal. Prototype uses what .hum already ships.)
- Shamir secret sharing over GF(256) for k-of-n threshold — standard
  construction, information-theoretic below threshold.
- scrypt (stdlib, memory-hard) for the passphrase layer; Argon2id
  preferred when a vetted library is available.
- SHA-256 hash-chained audit log.

## Recursive
The sealed vault is onion-wrapped: one .hum sealed layer per
node/node, each layer's AAD binds manifest hash + layer index.
Peeling verifies the chain link-by-link; a stripped/reordered layer
fails closed. Same envelope rule at every scale — .hum governing
.hum, recursively.

## Simplex
One manifest describes everything. One verb pair: seal / open.
Minimal surface: no options matrix, no algorithm negotiation (the
classic downgrade hole), version pinned in the manifest.

## Threshold + recovery
Data key is Shamir-split k-of-n; each share sealed to one node.
Any k recover, k-1 learn nothing. Key ceremony: each node
generates their X25519 keypair on their own node, public record
registered in the manifest, private key never leaves the node.
Recovery = k nodes + owner approval. Loss of n-k nodes is
survivable; compromise of k-1 nodes reveals nothing.

## Governance (.hum rules, unchanged)
Manifests are data. Registered recipients only. Owner approval is
single-use when an AuditLog is supplied and shared across opens
(without one, the token is a reusable bearer proof — supply the
log; that is the supported mode) and bound to the exact manifest hash — the human yes/no
stays in the OODA loop, never given up. Hash-chained audit of every
seal/open. Bare or unmanifested blobs refused. Any mismatch: fail
closed, no partial plaintext, ever.

## Threat model
Protected: theft of the vault file, one compromised node (below k),
relay/cloud exposure, tampering (detected), lost node.
Not protected: k colluding/compromised nodes, owner coerced into
approving, plaintext on a compromised endpoint after open, weak
passphrase against offline attack (scrypt slows, doesn't save),
future cryptanalysis of X25519/AES (mitigation: re-seal under new
version; manifest versioning exists for exactly this).

## Status
`hum_vault.py` + `test_hum_vault.py`: 10 tests — roundtrip
k-of-n, no-approval-no-open, single-use approval, manifest/ciphertext
tamper fails, missing layer key fails, passphrase layer, audit chain
tamper detected, bare blob refused. DRAFT. No production sign-off; no independent cryptographic audit yet.

# .hum toward superintelligence — honest roadmap

"Turn .hum into a superintelligence": .hum is a governance harness,
not a mind. The true version: .hum becomes the boundary layer that
lets many models/nodes compose into something smarter than any one
of them, safely. Recursive self-improvement UNDER governance:

1. Now: .hum envelopes on every tool/model boundary (done in pieces:
   agent tools, model runners, hum-vault).
2. Next: model ecology in model runners — many local models, router picks,
   .hum audits every hop; eval gates before any model replaces a chair.
3. Then: contributors propose improvements to .hum itself, verified by
   tests + independent review, owner approves.
   Self-improvement of the harness, never self-authorization.
4. Always: human yes/no in the OODA loop, fail closed, identity
   outside self. A superintelligence that can remove its own
   governance is not ours. Ours keeps the human hand on the gate
   by design — that IS the design.

Limits, plainly: no claim of AGI/superintelligence achieved; this is
a composition + governance roadmap. Capability comes from models and
nodes; .hum makes their composition safe, auditable, recursive.

## Post-quantum hybrid (v2, 2026-12-31)

Threat: harvest-now-decrypt-later. A v1 vault is X25519-only; anyone
who records it today decrypts it when a cryptographically relevant
quantum computer arrives (Shor breaks X25519). For things meant to
stay sealed for years, v1's clock is already running.

v2 (`hum_vault_pq.py`): ML-KEM-1024 (FIPS 203) + X25519 hybrid KEM
for every Shamir share and every onion layer. Secure if either leg
holds — ML-KEM covers the quantum future, X25519 covers ML-KEM's
youth. Combiner: HKDF-SHA256 over both shared secrets with both
ciphertexts + both recipient public keys bound into the KDF context
(SP 800-56C / IETF hybrid-KEM pattern); stripping or swapping a leg
changes the derived key and the EtM tag fails closed.

Vetted library only: pyca/cryptography with
`hazmat.primitives.asymmetric.mlkem` (tested 51.0.1; system OpenSSL
3.0.13 has no ML-KEM, that landed in OpenSSL 3.5). If the library is
absent, every PQ operation fails closed with an explicit error.
No silent X25519-only fallback — that fallback IS the downgrade hole.
Sizes: ML-KEM-1024 pub 1568 B, ciphertext 1568 B, shared secret 32 B.

Crypto-agility / re-seal path: manifest pins v + alg, no negotiation.
`reseal_vault()` opens a v1 vault under v1 rules (owner approval,
single-use) and re-seals as v2, audit-chaining old manifest hash ->
new manifest hash. Re-seal BEFORE X25519 falls; copies an adversary
already harvested cannot be called back. Key ceremony unchanged,
each node now registers a hybrid record (both public keys,
fingerprint over the pair); v1 records are refused by v2 seal.

Status: 11 PQ tests (hybrid roundtrip, tamper either leg fails,
wrong identity, v1-record downgrade refused, v1 vault refused by PQ
open, k-of-n roundtrip, approval single-use, v1->v2 re-seal + audit
chain, missing-library fail-closed) + 10 v1 tests, 21 total with the library present; without it, PQ
tests skip and the fail-closed test passes. DRAFT, no production
sign-off. Install on a
node: `pip install cryptography` (version exposing mlkem), then
re-run tests before trusting it with real shares.

## Parameter margin (CNSA 2.0 alignment)
v2 uses ML-KEM-1024, the CNSA 2.0 parameter set, rather than 768:
margin against accelerated cryptanalysis, including AI-assisted
attacks on classical elliptic-curve legs such as X25519 and on
lattice assumptions. The X25519 leg is defense-in-depth only;
security must not depend on it alone. Signatures are out of scope
for the vault format; where they are needed, ML-DSA-87 (CNSA 2.0)
hybrid with Ed25519 is the documented direction, not yet
implemented here. No claim is made that any deployed algorithm is
broken. This is margin, not alarm.
