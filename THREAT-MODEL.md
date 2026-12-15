# .hum threat model

The full threat model for .hum 2.0 (spec frozen at 1.8). This
document is consistent with [SECURITY.md](SECURITY.md) — which
remains the reporting policy and protection summary — and with
SPEC-v1.8 §18 (known discrepancies and limits). Where this document
states a residual risk, §18 or SECURITY.md already records the
underlying limit; nothing here contradicts them, and anything that
looks like a contradiction should be reported as a documentation
bug. Mitigations name the mechanism in the tree that implements
them; a mitigation without a mechanism is not claimed.

## Assets

1. **Owner authority** — the right to decide which tools run and
   which writes execute on a machine. The constitutional spine
   (SPEC-v1.8 §1) exists to protect this first.
2. **Tool effects** — the real-world consequences of registered
   callables: files written, messages sent, money moved, doors
   opened. A write executed without approval is the worst outcome.
3. **Machine identity** — private keys, pairwise secrets, trust
   pins, revocation state. Compromise lets an adversary speak as
   the machine.
4. **Payload confidentiality** — sealed/session argument and result
   contents; metadata (tool, origin, recipient, timing, sizes) is
   a lesser asset, explicitly not fully protected.
5. **Audit history** — the hash-chained ledger; its integrity is
   how after-the-fact tampering is detected.
6. **Availability** — bounded CPU/memory/queue consumption per
   envelope, bundle, and connection.
7. **Long-term readability** — Rosetta archives and conformance
   vectors must remain decodable and verifiable across decades,
   substrate changes, and the absence of their authors.
8. **Release integrity** — sdist/wheel bytes, the SBOM, and the
   signed release manifest.

## Trust boundaries

- **Owner ↔ harness:** trusted. The owner registers code and sets
  approval policy; .hum is not a sandbox for untrusted code the
  owner chose to register (SECURITY.md).
- **Peer ↔ harness:** untrusted. Every envelope, manifest, gossip
  record, and bundle is hostile input until validated, however it
  arrived. Transport never grants authority (SPEC-v1.8 §6.4).
- **Relay ↔ endpoints:** untrusted for content, trusted only to
  carry. Origin signatures survive forwarding; sealed metadata is
  visible to relays by design (§9.1).
- **Tool arguments ↔ tool:** hostile until strict validation,
  sentinel, capability gate, and approval have all passed, in
  that order (§10 gate order).
- **Stored state ↔ process:** corrupt trust, store, tracker, or
  ledger state refuses fail-closed; it is never silently reset or
  regenerated (§1 rule 4).
- **Time:** wall clock is an untrusted hint. Bundle lifetime and
  capability expiry run on logical clocks; `wall_hint` is never
  consulted for authority (§10, §17). The one wall-clock input is
  the signed-envelope replay window, which fails closed when
  clocks disagree beyond it (`stale_envelope`).

## Adversaries

### Rogue agent (a peer/model trying to exceed its authority)

Wants: execute unregistered tools, widen delegated authority,
bypass approval, exfiltrate through argument verbiage, or talk
the harness into running something the owner never approved.

Mitigations: manifests are data and only registered tools run
(`unknown_tool`); strict argument validation with structured codes
(SPEC-v1.8 §6, SECURITY.md); sentinel quarantine of hostile
argument verbiage inside the owner's own harness, ledgered, real
tool never runs; capability tokens attenuate only, checked
deny-by-default before approval, and never override it
(`hum_capability`, §10); owner-approved writes fail closed with no
approver, on approver exception/timeout, and when the audit ledger
cannot be written (`approval_required`, `approval_error`,
`audit_unavailable`); kill switch `HUM_KILL_SWITCH=1` refuses all
wrapped calls immediately.

Residual: sentinel pattern matching can be evaded by paraphrase
and can false-positive (SECURITY.md) — it is a tripwire, not a
proof. Approval quality is the owner's policy; .hum guarantees
the approver is asked with exact bound arguments, not that the
approver decides well. Severity: **medium**, inherent to any
approval system.

### MITM relay (network adversary / malicious forwarder)

Wants: tamper, replay, reorder, strip strong algorithms, swap
routing fields under ciphertext, forge custody, loop bundles.

Mitigations: envelope HMAC (`sig`/`sig_bin`) and origin signatures
surviving forwarding, hop signatures binding routing state
(`hop_signature_error`); replay window + nonce guard
(`replay_detected`, `stale_envelope`); sealed AAD binds routing
fields (§9.1); algorithm negotiation transcript is identity-signed
so stripping is detected (`downgrade_stripped`); bundle immutable
core is content-addressed (`bundle_id`), custody acks from the
wire must be signed by the custodian (`custody_ack_untrusted`);
hop budget and path loop detection (`hop_limit`, `loop_detected`);
TLS transport with verified clients and optional mutual TLS
(docs/SECURITY-IDENTITY.md).

Residual: unsigned envelopes are unauthenticated by design
(§18 item 6) — loopback/trusted-network only. Sealed metadata
(tool, origin, recipient, timing, item count) is visible to
relays; padding hides exact size only to bucket granularity.
Hash-only bundles are tamper-evident, not authentic, unless core
signing is used. Severity: **high if unsigned operation is exposed
to an untrusted network** (operator error the docs warn against),
**low** when signing/identity/sealing are configured.

### Hostile peer (malformed-input / resource adversary)

Wants: crash, hang, unbounded allocation, parser confusion,
duplicate execution, silent corruption under failure.

Mitigations: explicit bounds everywhere with hostile-input tests
(§16; SPEC-v1.7-hardening.md §2) — envelope/manifest/binary/bundle/
archive caps, depth/node limits, declared lengths checked before
allocation; strict canonical decoders refuse non-canonical
spellings (§7.2); seeded mutational fuzzing over nine parser
surfaces with checked-in corpus (`hum_fuzz.py`, `fuzz_corpus/`);
deterministic chaos suite proving exactly-once-or-explicit-failure
under duplication, corruption, reordering, peer death, disk
failure, corrupt security state, clock jumps, and floods
(`test_hum_v17_chaos.py`); duplicate-write dedupe and signed
custody acks; atomic persistence; HTTP body caps, duplicate
`Content-Length` refusal, handler concurrency cap with explicit
503 (`too_many_connections`); rate limiting and circuit breaking
(`hum_identity` TokenBucket/RateLimiter/CircuitBreaker).

Residual: bounds blunt but do not eliminate denial of service by a
peer allowed to call expensive read tools (SECURITY.md); fuzzing
is mutational and seeded, not coverage-guided, so parser coverage
is strong but not exhaustive. Severity: **medium** for
availability; no known path to silent corruption.

### Compromised tool (registered code gone bad, or confused deputy)

Wants: use the harness's authority beyond its registration —
SSRF into loopback/LAN/cloud metadata, argument injection into
shells, secret leakage through results or logs.

Mitigations: shell templates execute as argv with parameters as
single entries, never through a shell; JavaScript runs only from
owner-registered source with arguments crossing as JSON;
`web_fetch` SSRF guard refuses private/loopback/link-local/
metadata addresses, credentialed URLs, and re-validates redirects
hop by hop (`private_address`, `url_credentials`); secrets are
passed by environment-variable name (`--secret-env`), never on a
command line, and kept out of manifests, ledgers, and envelopes;
log lines are injection-safe single-line encodings
(`hum_observability.encode_log_line`, v2.0); audit entries record
approver failures by exception type only, never raw.

Residual: .hum wraps code the owner registered; a malicious or
vulnerable registered tool runs with the owner's privileges. The
SSRF guard has a documented DNS-rebinding TOCTOU limit
(SECURITY.md): resolution and connection are separate steps.
Sandboxing tool execution beyond the registration contract is an
operator responsibility (process/container isolation). Severity:
**high** for a genuinely compromised tool — by design, registration
is an act of trust — **low** for argument-driven injection, which
is structurally prevented.

### Supply-chain adversary (build/release/distribution)

Wants: trojaned artifacts, swapped dependencies, forged provenance,
private keys in the tree.

Mitigations: zero runtime dependencies (stdlib-only core), stated
explicitly in the SBOM; reproducible sdist/wheel builds with
pinned `SOURCE_DATE_EPOCH` and deterministic container
normalization, proven byte-identical by test
(`tools/build_release.py`); SPDX SBOM generated from actual
metadata and tree with per-file hashes, drift-checked
(`tools/make_sbom.py`, `sbom.spdx.json`); release manifest binding
artifact hashes, SBOM hash, versions, and test/conformance counts,
signed with the identity machinery, real keys outside the tree
enforced fail-closed, no private-key material in the tree tested;
preflight clean-tree audit (personal paths, forbidden names,
private keys) (`tools/preflight.py`); build tooling fails closed
offline instead of downloading.

Residual: reproducibility is scoped to the recorded toolchain
versions; a signature proves provenance only if the fingerprint
reached the verifier out of band; the SBOM is an inventory, not a
vulnerability scan; a signing dry-run authenticates nothing
(SECURITY.md, docs/RELEASING.md). Publishing itself is a manual
owner decision — no automation in the tree can publish. Severity:
**medium**, mostly procedural.

### Future cryptanalysis, including quantum

Wants: break recorded traffic or forge identities with future
capability — harvest-now-decrypt-later, classical algorithm decay.

Mitigations: algorithm agility registry with stable ids, purpose
classes, status lifecycle (`current` → `legacy-verify-only` →
`deprecated` → `reserved-future`), policy floors, and
downgrade-resistant identity-signed negotiation (§17;
SPEC-v1.5-algorithms.md); real ML-KEM/ML-DSA via Go stdlib where
available, hybrid classical+PQ key establishment (HKDF combiner)
and hybrid signatures requiring both components; where no PQ
backend exists, PQ ids are reserved-only and refused
(`pq_unavailable`), never faked; forward-secret sessions protect
past traffic against later static-key compromise (§9.2); key
rotation/revocation records let identities move before a break.

Residual: recorded classical-only traffic cannot be
retro-protected — negotiate hybrid before a quantum break, not
after (SECURITY.md). SLH-DSA is reserved, unimplemented. HMAC
identity is symmetric and weaker than Ed25519 (§18 item 7). PQ
operations cross a subprocess pipe (Go helper / OpenSSL CLI), so
throughput and side-channel posture are those of the helper.
First contact is still TOFU: a MITM present at first handshake
can pin itself. Severity: **medium** long-term, **high** for
harvest-now-decrypt-later against classical-only sealed traffic
with decades-long secrecy needs.

### Bit-rot and time (the archive adversary)

Wants: silent corruption of archives, ledgers, and vectors;
formats becoming unreadable when their authors, languages, or
infrastructure are gone.

Mitigations: Rosetta archives are self-describing (bootstrap
primer in ASCII and decimal-byte encodings, embedded spec
essentials with the complete generated error registry, worked
examples, mirrored critical sections, XOR parity repairing one
damaged payload block, duplicated trailer; truncation refuses);
deterministic creation pinned by conformance hashes; ledger hash
chain makes after-the-fact tampering detectable
(`ledger_tampered`); conformance vectors are plain JSON with
clearly fake key material; canonical binary form is specified to
the byte and implemented identically in Python, Go, TypeScript,
and Rust; no expiring dependencies and no network needed to
verify anything in the tree.

Residual: hashes detect rot, they do not authenticate — a
deliberately forged archive with recomputed hashes verifies as
intact; authenticity needs an out-of-band fingerprint/signature.
One parity block repairs one damaged block; worse damage is
detected, not repaired. Rosetta essentials are a summary, not the
full spec (§18 item 11); the parts that must match are generated
or test-checked. Fixed archive overhead (~56 KB) makes Rosetta
wrong for tiny payloads. Severity: **low** for detection,
**medium** for authenticity over very long horizons.

## Residual risks, ranked

| # | Risk | Severity | Where recorded |
|---|------|----------|----------------|
| 1 | Unsigned envelopes exposed beyond loopback/trusted networks are unauthenticated | High (operator error) | §18.6, SECURITY.md |
| 2 | Compromised/malicious registered tool runs with owner privileges; no sandbox | High (by design) | SECURITY.md |
| 3 | Harvest-now-decrypt-later vs classical-only sealed traffic | High (long secrecy) | SECURITY.md, §18.8 |
| 4 | TOFU first-contact pinning can be MITM'd | Medium | §8, SECURITY.md |
| 5 | Sentinel evasion by paraphrase; approval-policy quality | Medium | SECURITY.md |
| 6 | DoS via expensive read tools; mutational (not coverage-guided) fuzz | Medium | SECURITY.md |
| 7 | Release provenance depends on out-of-band fingerprint; SBOM is not a vuln scan | Medium | SECURITY.md, RELEASING.md |
| 8 | HMAC identity symmetric/weaker; PQ needs Go backend; SLH-DSA reserved | Medium | §18.7, §18.8 |
| 9 | Sealed metadata visible to relays; padding bucket granularity only | Low–medium | §9.1 |
| 10 | DNS-rebinding TOCTOU in `web_fetch` SSRF guard | Low–medium | SECURITY.md |
| 11 | Rosetta hashes ≠ authenticity; one-block parity repair limit | Low–medium | §17, §18.11 |
| 12 | Canonical JSON float spelling is host-dependent; binary pins floats | Low | §18.9 |
| 13 | Replies to 0.1 senders are 0.2 (0.1-only peer refuses) | Low | §18.1 |
| 14 | Session/algorithm negotiation inside compiled binaries is adapter-level | Low | §18.10 |
| 15 | Capability tracker locality / revocation freshness across processes | Low–medium | SPEC-v1.4 |

## Non-goals

Explicitly out of scope — .hum does not attempt these, and a
deployment needing them must layer them outside:

- Sandboxing untrusted code the owner registered, or protecting a
  machine whose owner approves malicious writes.
- Making unsigned operation safe on untrusted networks.
- Hiding sealed metadata (tool, origin, recipient, timing, count)
  from relays; traffic-analysis resistance generally.
- Intercepting, hijacking, or masking third-party traffic
  (defensive only, §1 rule 6).
- A global identity directory or PKI; trust is pinned pairwise and
  gossiped revocations, TOFU at first contact.
- Retro-protecting already-recorded classical traffic.
- Guaranteeing availability against a peer authorized to call
  expensive tools, or against network-level flooding below the
  harness.
- Authenticating archives by hash alone, or repairing arbitrary
  archive damage.
- Hand-rolled or novel cryptography of any kind.
- Publishing, spending, or deploying anything autonomously;
  release is an owner decision (docs/RELEASING.md).

## Keeping this document current

Update this file in the same change that alters a mechanism,
bound, or limit it names — the same rule SECURITY.md already
imposes on itself. A new adversary capability, a retired
algorithm, or a changed residual severity is a threat-model change
even when no code changes.
