# Security Policy

Hum is a harness for machine-to-machine conversation. Its security
posture is the constitutional spine in SPEC-v0.2.md section 1:
manifests are data, never code; only registered tools run; writes
require owner approval; every call is audited; fail closed; defensive
only. This document states the threat model, the protections v0.2
provides, their known limits, and how to report a problem.

## Reporting a vulnerability

Please report security issues privately to the maintainer,
Zachary Scott Nelson (O.G. Interwebs), before disclosing them
publicly. Include the version (`hum version`), a minimal reproduction,
and the impact you observed. Do not include live secrets, tokens, or
private keys in a report. You can expect an acknowledgment and a fix
or a documented mitigation before any public write-up. There is no bug
bounty; credit is given in the changelog unless you prefer otherwise.

Supported versions: the latest release (currently 3.7.x). Older
versions receive fixes only when the issue also affects the latest
release.

## Threat model

Hum assumes:

- **Peers are not trusted by default.** A remote machine may send
  malformed envelopes, call tools it should not, or try to talk a
  harness into running something its owner never approved.
- **Tool arguments are hostile input.** Whether they arrive from a
  peer envelope, a manifest-driven pipeline, or a model, argument
  values are treated as untrusted until validated.
- **The owner's machine and in-process registered code are
  trusted.** A Python callable registered with `register()` runs
  with the harness's privileges; registering one is an act of
  trust. Subprocess tools (shell, JavaScript, sandboxed Python,
  argv commands) can run under the OS-level sandbox in
  `hum_sandbox.py` -- rlimits, no-new-privs, Landlock filesystem
  confinement, seccomp denylist on Linux; a deny-by-default
  Seatbelt profile via `sandbox-exec` on macOS; Job Object
  resource limits on Windows -- with `required` mode failing
  closed before execution when a mechanism is unavailable and
  a mechanism x platform capability matrix reporting exactly
  what each host enforces. The macOS/Windows invocation paths
  are capability-detected with unit-tested pure parts but were
  not exercised on macOS/Windows for 2.4. See docs/SANDBOX.md
  and SPEC-v2.4-sandbox-conformance.md.
- **The network is not trusted.** Plain HTTP remains available for
  loopback; v0.6 adds TLS transport (`serve_machine_tls`, verified
  clients, optional mutual TLS) and per-machine identity signatures
  (Ed25519 via OpenSSL when available, HMAC fallback) with TOFU
  pinning and replay protection. See docs/SECURITY-IDENTITY.md.

Out of scope: protecting a machine whose owner registers malicious
tools, approves malicious writes, or exposes an unsigned machine to an
untrusted network and expects it to be safe anyway.

## Protections in v0.2

### Manifests are data, only registered tools run

Parsing a manifest never evaluates code. Envelopes and gossiped
definitions can only name tools the receiving owner already
registered; anything else is refused with `unknown_tool`. Shell
templates execute as argv with parameters substituted as single argv
entries — never through a shell — so argument injection is
structurally impossible. JavaScript runs only from source the owner
explicitly registered, with arguments crossing as JSON.

### Approval and audit

Tools whose effect is `write` carry the `approval` layer: the owner's
approver must affirm each call, with the exact bound arguments, or the
call is refused (`approval_required`) and the denial is ledgered.
Every registration, call, denial, quarantine, and error is recorded
in the ledger (in memory, plus an optional append-only JSON-lines
file). `HUM_KILL_SWITCH=1` refuses all wrapped calls immediately.

The reference `Machine` fails closed: if the owner supplies no
approver, write tools are refused (`approval_required`). Supply an
approver that reflects your actual policy to enable writes.

### Sentinel quarantine

Argument verbiage matching hostile intent (bypass approval, disable
audit, exfiltrate, reveal secrets, destroy) is sinkholed inside the
owner's own harness: the real tool never runs, the attempt is
ledgered, and the caller gets a declared safe response held for owner
review. This is a defensive tripwire, not a proof: pattern matching
can be evaded by paraphrase and can false-positive on legitimate text.
It complements approval and validation; it does not replace them.
Hum never intercepts, hijacks, or masks third-party traffic.

### Strict argument validation

v0.2 validates every call against the declared parameters before
execution: unknown arguments, missing required arguments, and values
that cannot satisfy their declared type are refused with structured
error codes (`unknown_arg`, `missing_arg`, `duplicate_arg`,
`too_many_args`, `type_error`). A boolean is never accepted as an integer.
Only lossless coercions (for example a numeric string for an integer
parameter) are performed; nothing is silently mangled. See
SPEC-v0.2.md section 6.

### Envelope signing (optional)

Machines that share a secret sign envelopes with HMAC-SHA256 over the
canonical JSON encoding (SPEC-v0.2.md section 11.4). A receiver
configured with a secret (or `require_signature=True`) refuses
unsigned or badly signed envelopes with `signature_error`, compared
in constant time. Signing authenticates the sender as a
holder of the shared secret and detects tampering in transit. It does
**not** encrypt the envelope, and a shared secret does not identify
which holder sent a message. For confidentiality or per-peer
identity, run the transport behind TLS (for example a reverse proxy
or a private overlay network) in addition to signing.

Keep secrets out of manifests, ledgers, envelopes, and source control.
Pass them via configuration, or name the environment variable that
holds one with the CLI's `--secret-env` flag — the secret itself
never appears on a command line. Rotate a secret if a machine is
compromised: rotation is simply configuring the new secret on every
peer.

### SSRF guard in web_fetch

`web_fetch` accepts only `http`/`https` URLs, is timed, and caps the
response size. In v0.2 it also resolves the target host before
connecting and refuses (`private_address`) any address that is private,
loopback, link-local, multicast, reserved, or unspecified — so a peer
or a prompt cannot use a Hum machine as a confused deputy against
loopback services, LAN hosts, or cloud metadata endpoints
(`169.254.0.0/16`). URLs with embedded credentials are refused
(`url_credentials`), and redirects are re-validated hop by hop. Reaching a deliberately
local target requires the explicit `allow_private=True` opt-in at the
call site; there is no global switch.

Known limit: resolution and connection are separate steps, so a
hostile DNS server could in principle rebind between the check and
the connect (TOCTOU). The guard stops the straightforward attacks —
literal private addresses, hostnames resolving privately, redirect
chains into private space. If you need rebinding-proof fetching,
fetch through an egress proxy that enforces address policy at connect
time, and do not register `web_fetch` on machines that also hold
sensitive loopback services unless that risk is acceptable.

### Resource limits

Since v1.7 every externally influenced allocation, loop, and
recursion is bounded with documented constants and fail-closed
error codes (SPEC-v1.7-hardening.md section 2 has the full table
with a proving test per bound): envelope depth/nodes/total size
and field lengths, manifest/grammar/codegen tool counts,
peer/session/trust-pin/rate-bucket registries, queues, stores,
sealed/session payloads, capability chains, algorithm offers,
binary notation, archives, HTTP handler concurrency (64, then
explicit 503), remote reply sizes, and CLI inputs. Declared
lengths are checked against caps and actual remaining bytes
before allocating or decoding. Seeded mutational and coverage-guided fuzzers
(`hum_fuzz.py`, corpus in `fuzz_corpus/`, docs/FUZZING.md)
campaign nine parser surfaces in the test suite and CI short
mode, with a wall-clock soak runner and corpus minimization
for longer runs, and a deterministic chaos suite
proves exactly-once-or-explicit-failure under duplicated/
corrupted/reordered messages, peer death, disk failure, corrupt
security state, clock jumps, and floods. These limits blunt, but
do not eliminate, denial-of-service by a peer that is allowed to
call expensive read tools — approval policy and network
placement remain the owner's controls.

### Exactly-once and audit under failure (v1.7)

Signed envelopes are replay-checked; a duplicated unsigned write
envelope carrying nonce+ts is deduped within the replay window
(unsigned reads keep legacy replay; unsigned remains
unauthenticated — dedupe stops accidental duplication, not a
nonce-minting attacker). Bundles deliver once; custody acks from
the wire must be signed by the custodian. A write whose audit
ledger cannot be written refuses before execution
(`audit_unavailable`); approver refusal, exception, or timeout
refuses the write. Persistence is atomic, and corrupt trust,
store, or tracker state refuses rather than silently resetting.
Logical clocks govern bundle lifetime and capability expiry;
wall-clock hints never grant authority.

### Spec freeze and version negotiation (v1.8)

SPEC-v1.8.md is the frozen consolidated protocol specification.
Handshakes advertise supported versions per format; a peer
advertising only unknown envelope versions is refused at
handshake time (`version_not_negotiable`) before any trust state
changes, and protected (sealed/session/signed) envelopes refuse
to downgrade to the legacy 0.1 form a peer would silently
misread. Unknown-field rules are explicit per artifact
(SPEC-v1.8.md section 13): envelopes ignore unknown fields
(signatures/AAD still cover them); bundles, capability tokens,
algorithm offers, and Rosetta manifests reject them. Migration
translators (`hum_migrate`) never carry a signature across a
version translation and report every lossy step. The error-code
registry (`hum_errors`) is complete by test: every emitted code
is registered with meaning, retryability, and layer.

## Release integrity (v1.9)

Release artifacts are reproducible and inventoried before any
publish decision: `tools/build_release.py` builds sdist + wheel
byte-identically under a pinned `SOURCE_DATE_EPOCH` (container
normalization documented in docs/RELEASING.md), `sbom.spdx.json`
(SPDX 2.3, generated by `tools/make_sbom.py`) lists every
inventoried file with hashes and states runtime dependencies
explicitly (none), and the release manifest binding artifact
hashes, SBOM hash, versions, and test/conformance counts is
signed with the identity machinery above (Ed25519 via OpenSSL
when available). Limits, honestly: reproducibility is scoped to
the toolchain versions recorded in the manifest; a signature
proves provenance only if the signing fingerprint reached you
out of band; the SBOM is an inventory, not a vulnerability
scan; and a signing dry-run with a throwaway key authenticates
nothing. Private release keys never live in the tree — the
tooling refuses an identity directory inside it, and the test
suite asserts no private-key material is present.

## Threat model and operations (v2.0)

THREAT-MODEL.md is the full threat model (assets, seven adversary
classes, trust boundaries, mitigations mapped to mechanisms,
ranked residual risks, explicit non-goals), consistent with this
document and SPEC-v1.8 section 18. RUNBOOK.md is the operations
companion (deploy, pin, rotate/revoke drill, incident response,
decommission). Observability in 2.0/2.5 (`hum_observability.py`) is additive
and changes no wire format: versioned `hum-audit/1` event
schema, tracing-context adapter (envelope field covered by
signatures when attached before signing; bundle sidecar, since
bundles reject unknown fields), `hum-health/1` probe shape
(authenticated-by-design; no unauthenticated health endpoint),
log-injection-safe encoding, and the v2.5 OTLP/JSON exporter
(bounded queue, drop-counted, never blocks tool calls; file by
default, HTTP only to an explicit owner endpoint SSRF-guarded
like web.fetch, redirects refused, endpoint re-validated per
flush; DNS-rebinding TOCTOU residual as web.fetch). Trace ids
are correlation only and grant no authority. Session-v2 (v2.5)
binds negotiated session keys to the algorithm-negotiation
transcript with downgrade refusal; unnegotiated sessions are
unchanged and labelled `session-v1-unnegotiated`. Supported
version is 3.7.x; the wire is unchanged from 1.9 and the
consolidated spec is frozen at 3.0 (SPEC-v3.0.md, superseding
SPEC-v1.8.md as the current spec; wire formats unchanged).

## Harness orchestration (v3.2)

`hum_harness.py` coordinates registered agents and registered
tools only: no autonomous external action, task/signal/vote
records are data and are never executed, and execution runs only
through the owner's executor under the owner's spine. Every
harness write (register/revoke agent, add/delegate task,
post/merge signals, cast/import vote, execute a write task)
requires owner approval and fails closed without it. Delegation
attenuates capability tokens, budgets, and expiry -- a child can
never widen any dimension. Agent names pin to identity
fingerprints; results and votes verify against the pin, and
equivocating voters are detected, excluded, and kept as evidence.
Budgets are abstract accounting units; the harness adds no token,
sale, mainnet, or value promise, and INFRAS remains design plus
testnet prototype only. Full profile: SPEC-v3.2-harness.md.

## Recursive self-improvement (v3.3)

`hum_evolve.py` improves the harness inside the spine: proposals
for manifest/policy/prompt/tool-registration components are data,
never code; they are probed in a sandbox against a scored suite
before approval is requested; apply and rollback are `.san`
writes requiring owner approval, fail-closed, with hash-chained
version history and byte-identical rollback. Evolution never
bypasses approval, never mints or widens a capability (proposer
tokens are attenuated, budget/expiry enforced via harness
delegation), and cannot redefine the reserved `evolve.*` surface.
A policy component that says approval is off is inert text:
nothing reads policy content to grant anything. Full profile:
SPEC-v3.3-evolve.md.

## Deployment + disaster recovery (v3.4)

`hum_deploy.py` renders deployment templates and validates their
shape (non-root, no build-time network beyond the base image, no
personal paths, no baked secrets); rendering deploys nothing.
`hum backup` archives machine state signed and hash-chained with
private identity files **excluded by design** and named in the
archive — a backup is never a key-exfiltration format, and there
is no identity escrow. Restore is an owner-approved write that
verifies before writing a byte; tampered archives refuse
(`backup_tampered`), non-empty targets refuse without explicit
force, and audit-ledger continuity is re-verified. Archives are
integrity-protected, not encrypted. Downgrade that would
silently drop features refuses (`downgrade_unsafe`). Full
profile: SPEC-v3.4-deploy.md; guide: docs/DEPLOY.md.

## Deployment guidance

- **Loopback by default.** `serve_machine` and `hum serve` bind
  `127.0.0.1` unless told otherwise. Binding a routable interface is
  a deliberate act; pair it with a signing secret and an approver.
- **Sign when peers cross a trust boundary.** Unsigned envelopes are
  for loopback and fully trusted networks only.
- **Approve writes deliberately.** Supply a real approver, or don't
  register write tools on a network-facing machine.
- **Least privilege.** Register the narrowest tools that do the job;
  a read-only machine cannot be talked into writing.
- **Watch the ledger.** Denials and quarantines are recorded precisely
  so the owner can review them. The White Encyclopedia hash chain
  makes after-the-fact tampering with recorded history detectable.
- **Kill switch.** `HUM_KILL_SWITCH=1` stops all wrapped calls
  without unregistering anything — the fastest way to freeze a
  machine you no longer trust.

## What Hum does not do

- Canonical binary encoding (v1.6, `hum_binary.py`) is a second
  canonical form, not a replacement: existing JSON-canonical
  signatures and ids are unchanged, and binary-form hashes/
  signatures carry a domain prefix so they cannot cross over.
  Its limits: integers bounded to signed 128-bit, finite floats
  only, no compression, no streaming decoder (16 MiB cap), and
  wire integration is adapter-level until a format revision
  names the encoding on the wire. The strict decoder refuses
  non-canonical/hostile input under explicit caps. See
  SPEC-v1.6-binary.md sections 7, 9, 10, and 14.

- Algorithm agility (v1.5, `hum_algorithms.py`) makes every
  algorithm explicit and negotiable with a local policy floor and
  identity-signed transcript confirmation, so stripping strong
  options in flight is detected (`downgrade_stripped`). Its limits:
  ML-KEM/ML-DSA are an optional backend (v2.3 discovery chain:
  `$HUM_PQ_HELPER`, an adjacent/bundled prebuilt helper, then
  build-on-demand with a Go toolchain carrying `crypto/mlkem` +
  `crypto/mldsa`; every candidate is self-test-verified before
  use, and with none working .hum is classical-only and reports
  `pq_unavailable`; SLH-DSA likewise needs OpenSSL >= 3.5,
  detected independently); PQ operations cross a
  subprocess pipe like the OpenSSL CLI path; session-hello
  negotiation is wired end to end in 2.3 (`POST /hum/alg-hello`,
  selection/transcript/confirmation verified by the Python
  client and in-binary by the compiled Go/Rust clients); since
  2.8 the Go binary also offers and performs the hybrid PQ ids
  in-binary (`crypto/mlkem` + `crypto/mldsa`, `--pq-exchange`
  against `POST /hum/pq-exchange`), while the Rust binary offers
  classical ids only (no ML-KEM/ML-DSA backend in its offline
  crate set) and refuses PQ operations `pq_unavailable`.
  Session keys mix the negotiation transcript since 2.5
  (session-v2), and since 2.8 both compiled binaries derive
  those keys in-binary (`--session-derive`, byte-identical to
  Python, unnegotiated derivation labelled session-v1). ML-DSA
  exchange keys are ephemeral per exchange; first contact is
  still TOFU. Recorded classical-only traffic cannot be
  retro-protected — negotiate hybrid before a quantum break, not
  after. See SPEC-v1.5-algorithms.md sections 6 and 10.

- Capability tokens (v1.4, `hum_capability.py`) narrow authority
  under delegation and are checked by a policy decision point
  before owner approval; they never replace that approval. Their
  limits are part of the design, not footnotes: use-count and
  proof-nonce replay protection are only as strong as the
  `UseTracker` the decision point shares (unshared or unpersisted
  trackers cannot see each other's consumption); revocation is only
  as current as the list handed to the decision point (capability
  revocation gossip is not provided); HMAC-backend tokens verify
  only where the issuer's secret was shared out of band, and anyone
  holding it can mint as that issuer; tokens are signed, not
  encrypted, so scope/caveats/subject/audience are readable by any
  holder; expiry trusts the caller-supplied logical tick; and
  envelopes carry no capability field yet — chains are presented to
  local code, wired by the owner like the approver. See
  SPEC-v1.4-capability.md sections 9 and 11.

- Delay-tolerant bundles (v1.2, `hum_bundle.py`) change the trust
  picture only by adding relays that hold envelopes for a long
  time. Bundle ids are SHA-256 over the canonical core, so relays
  cannot alter payload, routing, priority, or lifetime budgets
  undetected; they can reset hop/age counters within the original
  budget and can read bundle metadata (source, destination,
  priority, size) — seal the envelope inside for content
  confidentiality, and sign the bundle (`require_signature`) or the
  envelope for authenticity, since hash-only bundles can be minted
  by anyone. Custody is responsibility transfer, not delivery
  proof. Corrupt store entries are quarantined, never delivered.
  See SPEC-v1.2-bundle.md sections 7 and 9.

- Rosetta archives (v1.3, `hum_rosetta.py`) are integrity-checked
  but not authenticated: SHA-256 hashes and parity detect and
  repair bit rot, yet anyone can mint a fresh valid archive, and
  entries are plaintext. Treat archive provenance as the owner's
  responsibility and seal sensitive payloads before archiving.
  Extraction returns bytes only; it never executes entries or
  writes files, and entry names are validated against traversal.
  See SPEC-v1.3-rosetta.md section 9.

- It does not sandbox in-process registered code. A registered
  Python callable runs with the process's full privileges; use
  `register_sandboxed_python` / `register_sandboxed_command` or
  `Hum(sandbox=...)` for subprocess isolation (docs/SANDBOX.md).
  The seccomp layer is a denylist, not an allowlist;
  Landlock/seccomp are Linux-only, Seatbelt macOS-only, Job
  Objects Windows-only (resource limits only, no filesystem/
  network confinement, brief post-spawn assignment window).
- E2E sealing hides args, results, and (v0.8) streamed .chan
  items/errors from relays, but not metadata (tool, origin,
  recipient, timing, item count). Padding buckets hide exact size
  only up to bucket granularity and cost bandwidth. v0.7
  ephemeral-static sealing does not protect past payloads against
  later compromise of the destination's static key; v0.8
  forward-secret sessions do, for sessions whose keys were wiped.
  Since v1.0, session hellos/replies are signed by the sender's
  pinned identity and verified before key derivation, so a relay
  cannot MITM establishment against a pinned peer; first contact
  is still TOFU, machines with no identity/pin establish
  unauthenticated, and a compromised live endpoint exposes its
  live sessions. Revocation
  gossip is eventually consistent. See docs/E2E.md and
  SPEC-v0.8.md.
- Compiled Go/Rust binaries (v1.1) sign (`--secret-env`),
  identity-sign (`--identity-key`), seal (`--seal-to`), and pin TLS
  trust (`--tls-cafile`); secrets come from the environment or key
  files, never argv, and there is no skip-verify flag. Limits: reply
  `origin_sig` is not verified client-side (HMAC `sig` and sealed
  authenticity are); Rust/rustls rejects a CA:TRUE self-signed cert
  presented as a leaf, so Rust pinning needs a CA + CA:FALSE leaf
  (Go accepts a pinned self-signed cert); Rust rejects integer args
  outside i64/u64 when signing/sealing rather than emitting an
  unverifiable signature; binary sealing sends no padding buckets.
- It does not defend against an owner who approves a harmful write,
  or against compromise of the host itself.
- The sentinel does not inspect or interfere with any traffic outside
  the owner's own harness, ever.
