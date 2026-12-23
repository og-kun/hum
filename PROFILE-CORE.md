# hum-core: the minimal-core profile

The smallest conforming .hum a tiny, embedded, or future machine
can implement and still honestly call itself a .hum peer. A
hum-core peer speaks the frozen SPEC-v3.0 wire formats
(unchanged from SPEC-v1.8; consolidated in v3.0), honors the
constitutional spine, and interoperates with full peers for the
operations it supports. Everything outside the profile is an
extension it must refuse cleanly — never ignore, never guess.

Profile id: `hum-core/1`. Spec: 3.0 (frozen, consolidated;
wire formats unchanged from 1.8). Conformance subset:
`conformance/profile-core.json`, selecting **110 of the 173**
vectors in `conformance/vectors.json` (the vectors file is
unchanged; the profile is an additive manifest of vector names).
Reference check:

```sh
python3 tools/check_profile.py          # 110/110 on the reference
python3 tools/check_profile.py --json
```

The checker fails closed: a manifest naming a missing or duplicate
vector fails instead of silently shrinking the subset. A second
implementation proves hum-core conformance by running the same 110
selected vectors against its own validators, plus the behavioral
rules below that vectors cannot express (spine, refusal of
extensions, bounds).

## What core includes

### Registers and effects

- Parse and round-trip manifests declaring all four registers
  (`.san`, `.kun`, `.chan`, `.hum`) — `manifest/registers` is a
  core vector, and a core peer must not choke on a full peer's
  manifest.
- Execute `read` and `write` effects in the `.san` and `.kun`
  registers. Write execution requires owner approval, exactly as
  in full .hum; there is no core exemption from the spine.
- `.chan` streaming and `.hum` composition execution are
  extensions. A core peer refuses to execute them with a
  registered error code; it still validates the envelope shape
  (including register/cell bounds) before refusing.

### Envelope subset

- Emit `"hum": "0.2"`; accept `"0.2"` and legacy `"0.1"`; refuse
  anything else (`bad_version`). Replies are 0.2 (SPEC-v3.0 §5).
- Required validation: whole-envelope bounds first, then version,
  field shape, signature/identity/replay policy, tool lookup —
  the SPEC-v3.0 §5 validation order, so error codes match full peers.
- Defaults `args` `{}`, `register` `.kun`, `base` 9; lattice
  `cell` validated 0..80 when present (core peers may omit `cell`
  when sending; the 81-cell numbering is core: `lattice/0` …
  `lattice/3`).
- Unknown envelope fields are must-ignore (SPEC-v3.0 §17) and still covered
  by signatures; unknown registers/effects/versions fail closed.
- Argument validation with lossless coercion only; boolean is
  never an integer (`validation/0` … `validation/7`).
- Relay fields (`hops`/`max_hops`/`path`) validated when present;
  a core peer that does not relay must still refuse
  `hops > max_hops` and path loops rather than execute.

### Canonical encodings — binary is mandatory

- **Canonical binary (SPEC-v3.0 §6) is mandatory in core.** It is the
  pinned-float, byte-exact form with no host-encoder variance,
  which is precisely what a tiny or future machine needs; all 61
  `binary/*` vectors are core, including strict-decoder refusals
  (overlong varints, unsorted/duplicate keys, invalid UTF-8,
  reserved tags, non-canonical floats).
- Canonical JSON (SPEC-v3.0 §6) is required for envelope `sig`
  compatibility with full peers, restricted to the safe
  interoperable subset (integers and short decimals) when signing.
  A core peer may prefer `sig_bin` (binary-form HMAC with domain
  separation) and must verify both.

### Signing and identity — required, not optional

- HMAC-SHA256 envelope signing (`sig` and/or `sig_bin`),
  constant-time comparison, `require_signature` behavior: a core
  peer crossing a trust boundary refuses unsigned or badly signed
  envelopes (`signature_error`). Unsigned operation is loopback/
  trusted-network only, as in full .hum.
- Identity records, fingerprint computation, TOFU pinning,
  `identity_changed` refusal, revocation shape/checking, and
  replay protection (timestamp window + nonce guard) are core:
  all `identity/*` (11) and `revocation/*` (10) vectors.
  Ed25519 identity is required only where the substrate provides
  it from a real library; HMAC identity is the documented weaker
  fallback and must be labelled as such. No hand-rolled crypto,
  in core or anywhere.
- Algorithm-offer refusal is core: a core peer negotiates
  classical ids only and refuses unknown, reserved, and
  below-floor offers (`algorithms/classical-select`,
  `algorithms/below-floor`, `algorithms/no-common`,
  `algorithms/unknown-id`, `algorithms/reserved-id`,
  `algorithms/v17-alg-id-too-long`). It must never silently accept
  an algorithm it does not implement.

### Bounds (core ceilings)

Core peers enforce the SPEC-v3.0 §17 bounds; a tiny machine may
enforce *tighter* local caps (refusing earlier with the same error
codes) but never looser ones for externally influenced input.
Headline ceilings: envelope ≤ 1,000,000 chars, depth ≤ 64, nodes
≤ 100,000; names/tools/nonces ≤ 256 chars; signatures/keys ≤ 8,192
chars; manifest ≤ 1,000,000 chars and ≤ 4,096 tools; binary ≤ 16
MiB, depth ≤ 64. Declared lengths are checked before allocation.

### Spine (non-negotiable, profile-independent)

Manifests are data; registered tools only; owner-approved writes;
fail closed; audited; defensive only; identity outside self; kill
switch. A core peer that cannot audit must refuse writes
(`audit_unavailable`), not skip the ledger.

## What core excludes (extensions)

| Extension | Vectors excluded | Core behavior |
|---|---|---|
| Sealed payloads (SPEC-v3.0 §8) | `sealed/*` (10) | Refuse envelopes carrying `sealed`; never execute their (empty) plaintext args |
| Forward-secret sessions (SPEC-v3.0 §8) | `session/*` (24) | Refuse `session_sealed`; do not advertise `session-v1` |
| Bundle/DTN carriage (SPEC-v3.0 §11) | `bundle/*` (8) | Directly reachable peers only; refuse bundle artifacts |
| Rosetta archival (SPEC-v3.0 §16) | `rosetta/*` (8) | No archive creation/reading required |
| Capability tokens (SPEC-v3.0 §9) | `capability/*` (8) | Authority is owner approval + signing; refuse token-gated requests it cannot verify |
| Hybrid/PQ algorithms | `algorithms/hybrid-*`, registry ids (5) | Classical only; refuse reserved/PQ offers, never fake them |
| `.chan` streaming, `.hum` composition | — (behavioral) | Parse/validate, refuse execution |

Refusal is the point: an extension a core peer silently ignored
would be misinterpretation, the exact failure the version rules
exist to prevent (SPEC-v3.0 §22). Full peers learn core-ness from the
handshake capability/version advertisement and must not send
protected envelopes a core peer would have to refuse — or must
accept the refusal as correct behavior.

## Conformance subset, by section

| Section | Core | Full |
|---|---|---|
| manifest | 3 | 3 |
| envelope | 7 | 7 |
| lattice | 4 | 4 |
| validation | 8 | 8 |
| identity | 11 | 11 |
| revocation | 10 | 10 |
| binary | 61 | 61 |
| algorithms | 6 | 11 |
| sealed | 0 | 10 |
| session | 0 | 24 |
| bundle | 0 | 8 |
| rosetta | 0 | 8 |
| capability | 0 | 8 |
| **total** | **110** | **173** |

The binary section dominates the count because byte-exactness is
where independent implementations actually diverge; a core peer
that passes all 61 binary vectors plus the envelope/identity/
revocation shapes has proven the hard part. What the subset does
not prove — approval, audit, sentinel, bounds under hostile
input — is behavioral and must be tested against SPEC-v3.0 §2,
§5, and §17 directly; the reference test suite
(`test_hum_v17_bounds.py`, `test_hum_v17_chaos.py`) is the worked
example.

## Claiming hum-core

Say: "hum-core/1 (SPEC 3.0), 110/110 profile vectors" — with the
vector count measured, not asserted. Do not claim full .hum
conformance (SPEC-v3.0 §23: all 173 vectors) for a core peer, and do not
claim core for a peer that executes writes without approval,
accepts unsigned envelopes across a trust boundary, or ignores
extension payloads instead of refusing them.

## Minimal-core measurement (3.0.0)

Measured from the tree at 3.0.0 (SPEC-v3.0 §23 has the full
table and guidance). The canonical binary codec — the one
component every core peer must implement byte-exactly, all 61
binary vectors — measures, per reference implementation:
Rust 459 lines (434 non-blank, 16,368 bytes), TypeScript 465
(437, 15,574), Go 528 (500, 13,225), Python 827 (737, 34,707),
C++ 955 (895, 33,219), C 1,434 (1,381, 52,196). Vector counts:
110 core of 173 full; binary alone is 61 of the 110. Budget
roughly 450-550 lines for the codec in a Rust/TypeScript/Go core;
canonical JSON, manifest parsing, and envelope validation are
each smaller. No compiled-size or speed claim is made from line
counts. A core peer needs no crypto beyond HMAC-SHA256 plus,
where the substrate provides it from a real library, Ed25519,
and may enforce tighter caps than SPEC-v3.0 §17 with the same
error codes.
