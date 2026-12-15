# .hum Capability Tokens + Policy Decision Point Specification v1.4

Status: v1.4.0. This document specifies attenuable capability tokens
(`hum_capability.py`), the policy decision point that authorises
requests against a delegation chain, and the additive harness gate
in `hum.py`. It is additive: envelope, bundle, and Rosetta formats
are unchanged, and a harness with no capability gate configured
behaves exactly as before.

The one-sentence design: **authority only ever narrows as it is
delegated.** A subject may hand a child token to another subject,
but the child provably cannot exceed the parent in any dimension —
scope, effects, registers, caveats, expiry, use budget, or
remaining delegation depth — and a policy decision point re-checks
every dimension on every presentation, so a rogue delegator who
signs a widened child anyway is caught at verification time.

Constitutional spine, restated for this layer: tokens are data,
never code; only registered tools run; **owner-approved writes
remain mandatory — a capability is an additional gate and never
overrides owner approval**; fail closed; every decision audited;
defensive only; identity held outside the self (tokens name
identities, they never contain private key material).

## 1. Token format

A token is a JSON object with exactly these fields (unknown or
missing fields fail closed). Canonical form is strict canonical
JSON — sorted keys, no insignificant whitespace, UTF-8, finite
numbers only, string keys only, surrogates rejected — the same
rules the envelope layer signs with. Lists are in canonical order
(scope lexicographic; effects/registers in vocabulary order;
caveats by `(kind, arg)`), so the signed form is unique.

| Field | Meaning |
| --- | --- |
| `hum_capability` | Format version, `"1"`. Unknown versions deny (`bad_token_version`). |
| `token_id` | 32–64 lowercase hex. Random at mint (`secrets.token_hex(16)`) unless the caller supplies one for determinism. |
| `issuer` | Identity record `{name, backend, fingerprint, public_key}` of the signer. |
| `subject` | Identity record of the holder: who may present the token and who may delegate it. |
| `audience` | `{name, fingerprint}` of the one machine where the token is valid. The fingerprint is mandatory; a name alone is re-targetable. |
| `scope` | 1–64 scope patterns (section 2). |
| `effects` | Non-empty subset of `read`, `write`, `channel` — `ToolDef.effect`'s vocabulary. |
| `registers` | Non-empty subset of `.san`, `.kun`, `.chan`, `.hum`. |
| `caveats` | Closed caveat vocabulary (section 4). `expires_logical` and `max_depth` are always present. |
| `parent` | `null` for a root token, else `{token_id, hash}` where `hash` is the parent token hash (below). |
| `wall_hint` | `null` or a non-negative number. Carried for humans; **never read for a decision**. |
| `sig` | Issuer signature over `b"hum-capability-v1\0"` + canonical JSON of every field except `sig`. |

Signatures reuse `hum_identity.MachineIdentity`: Ed25519 via
OpenSSL when available (anyone with the public key verifies), HMAC-
SHA256 otherwise (pairwise: verifying needs the issuer's secret,
shared out of band — the same documented weakness as HMAC origin
signatures). No primitive is implemented in `hum_capability.py`.

The **token hash** is SHA-256 over `b"hum-capability-token-v1\0"` +
canonical JSON of the whole token *including* its signature, so a
child's `parent.hash` binds the exact parent bytes presented.

Resource caps: token ≤ 64 KiB canonical, scope ≤ 64 patterns,
caveats ≤ 64, chain ≤ 17 tokens (root + 16 delegations), names
≤ 128 chars. Hostile input cannot allocate unboundedly.

## 2. Scope patterns

Tool names are dot-joined ASCII segments (`fetch_signal`,
`sensors.temperature.read`), segment charset `[A-Za-z0-9_-]`.
Scope patterns are exactly three forms — never a regex, never
evaluated:

- `*` — every tool. Only a root issuer can create this in practice;
  attenuation can narrow it, never create it.
- `name` — exactly that tool.
- `prefix.*` — namespace: the tool name must start with `prefix.`
  and have a non-empty remainder; nested namespaces are included
  (`sensors.*` matches `sensors.a.b`, not `sensors`, not
  `sensorsx.y`).

Matching is byte-exact with **no Unicode normalisation**: tool
names and patterns are ASCII-only by validation, so homoglyph,
fullwidth-dot, and zero-width lookalikes are invalid names, never
aliases of a real tool.

Subset relation (`pattern_covers`): `*` covers everything; a
namespace pattern covers exact names and sub-namespaces under its
prefix; an exact pattern covers only itself. A child scope is
valid iff every child pattern is covered by some parent pattern.

## 3. Delegation and attenuation rules

`issue(...)` mints a root token. `delegate(parent, delegator,
subject, ...)` mints a child: the delegator must be the parent
token's subject (exact identity record match), the audience always
inherits (there is no parameter to change it — a token cannot be
re-targeted by construction), and every narrowing argument left
unset inherits the parent's value except `max_depth`, which steps
down by one. `delegate` verifies the parent signature when
verification is possible (Ed25519 always; HMAC when the parent
issuer's secret is supplied) and refuses a definitively bad parent
signature; an unverifiable HMAC parent still delegates, because the
decision point re-verifies the whole chain and denies there —
delegation-time checks are about narrowing and run regardless.

Attenuation is checked at delegation time (`delegate` raises) and
again at verification time (`verify_chain` / `authorize` deny), per
dimension:

| Dimension | Child must satisfy | Widening code |
| --- | --- | --- |
| Audience | identical to parent | `audience_changed` |
| Scope | every pattern covered by a parent pattern | `widening_scope` |
| Effects | subset of parent | `widening_effect` |
| Registers | subset of parent | `widening_register` |
| `expires_logical` | ≤ parent | `widening_expiry` |
| `not_before_logical` | ≥ parent (absent = 0) | `widening_not_before` |
| `max_depth` | ≤ parent − 1 | `widening_depth` |
| `max_uses` | if parent has one: present and ≤ parent | `widening_uses` |
| `request_hash` | if parent has one: identical | `widening_caveat` |
| Arg caveats | every parent caveat retained, same kind, tightened or equal | `widening_caveat` |

Arg-caveat tightening: `arg_max` value decreases, `arg_min`
increases, `arg_prefix` extends the parent prefix, `arg_enum`
becomes a subset (type-strict equality, section 4), `arg_max_len`
decreases. Cross-kind implication is deliberately not recognised —
an enum that happens to imply a bound does not count as retaining
the bound; delegation must keep the parent's caveat kinds. This
fails closed and keeps the implication check auditable.

Delegating a token whose `max_depth` is 0 raises
`depth_exhausted`. The subject may change at each hop — that is
what delegation is — but the child's issuer must be the parent's
subject, the parent hash must link exactly, token ids must be
unique in the chain, and the root must have no parent and be issued
by a trusted root (section 6). Reordered, truncated, or spliced
chains deny `broken_chain` / `duplicate_token`.

Because attenuation guarantees the leaf is the tightest token in
the chain, request checks (expiry, scope, effects, registers,
caveats) are evaluated against the leaf only. Use budgets are the
exception: they are enforced against every token in the chain
(section 7).

## 4. Caveat vocabulary (closed)

Unknown caveat kinds deny (`unknown_caveat`); a newer vocabulary
needs a newer capability version. Singleton kinds appear at most
once; arg kinds at most once per `(kind, arg)`. Arg names match
`[A-Za-z_][A-Za-z0-9_]*`.

| Kind | Shape | Semantics at authorisation |
| --- | --- | --- |
| `expires_logical` | `{kind, value:int}` (required) | Last logical tick at which the token is valid, inclusive. `logical_now > value` denies `expired`. |
| `not_before_logical` | `{kind, value:int}` | First valid logical tick. Earlier denies `not_yet_valid`. |
| `max_depth` | `{kind, value:int 0..16}` (required) | Remaining delegations the subject may make. |
| `max_uses` | `{kind, value:int ≥1}` | Use budget, enforced by the tracker for every chain token carrying one. |
| `request_hash` | `{kind, value:hex64}` | Binds the token to one exact request (section 5). Mismatch denies `caveat_violation`. |
| `arg_max` / `arg_min` | `{kind, arg, value:number}` | Numeric bound, inclusive. The arg must be present and a finite number; `bool` is not a number, strings never coerce. |
| `arg_prefix` | `{kind, arg, value:string}` | String arg must start with the prefix, codepoint-exact, no normalisation. |
| `arg_enum` | `{kind, arg, value:[scalars]}` | Arg must equal one listed scalar, type-strict: `true ≠ 1`, `"1" ≠ 1`; int/float compare by value (JSON has one number type); NaN equals nothing. |
| `arg_max_len` | `{kind, arg, value:int}` | String/array/object arg length bound. |

A caveat constraining an absent argument denies
(`caveat_violation`): bind optional arguments to their defaults
before the capability check — the harness `_bind` already does.
Logical ticks are caller-supplied integers (`logical_now`); expiry
never reads wall time, so skewed or jumping wall clocks cannot
extend or shorten a token. `wall_hint` is the only wall-clock field
and it is never consulted.

## 5. Requests, request hash, proof of possession

A request is `{tool, effect, register, args, audience, presenter?,
proof?}`. Args must be a JSON object within caps (≤ 64 KiB canonical,
depth ≤ 32, ≤ 4096 nodes, finite numbers, bounded ints);
anything else denies `bad_request`. NaN/inf args deny before any
caveat comparison.

The **request hash** is SHA-256 over
`b"hum-capability-request-v1\0"` + canonical
`{audience, tool, effect, register, args}` — what is being asked,
not who/when.

**Proof of possession** (required by default) binds the presenter
to the leaf subject's key: the subject signs
`b"hum-capability-pop-v1\0"` + canonical `{type, v, token_id,
token_hash, audience, request_hash, nonce, logical_now}`. A stolen
token without the subject key cannot produce a proof; a captured
proof cannot be re-targeted to another request, audience, token,
or tick; and its nonce is single-use at the tracker
(`replay_detected`). With `require_pop=False` the token is a bearer
token — weaker, and the caller's explicit choice. The presenter,
when named in the request, must be the leaf subject
(`subject_mismatch`) regardless of proof settings.

This is the confused-deputy defence in full: audience binding stops
a token minted for machine A being presented to machine B; scope /
effect / register binding stops it being spent on another tool;
subject + proof stops another machine spending it; request-hash
caveats and proof request-binding stop argument substitution.

## 6. Policy decision point and decision table

`authorize(chain, request, context)` returns a `Decision`
(`allow`, `code`, `reason`, `audit`, `consumed`) and **never
raises on hostile input** — every failure is a deny with a code.
`PolicyDecisionPoint` is the stateful wrapper (trusted roots, peer
secrets, revocations, trust registry, tracker). Context requires
`logical_now` and `trusted_roots`; there is no default trust and
no wall-clock fallback (`missing_logical_clock`, `untrusted_root`).

Checks run in this order; the first failure decides the code.
Consumption (uses + proof nonce) happens last, atomically, and
only on allow — a denied request spends nothing.

| # | Check | Deny codes |
| --- | --- | --- |
| 1 | Chain structure, versions, fields, caveats | `malformed_chain`, `chain_too_long`, `malformed_token`, `bad_token_version`, `malformed_caveat`, `unknown_caveat`, `bad_identity_record`, `bad_audience`, `token_too_large` |
| 2 | Linkage: root has no parent, parent hashes, issuer = parent subject, unique ids | `broken_chain`, `duplicate_token` |
| 3 | Every signature verifies | `bad_signature` |
| 4 | Root issuer is a trusted root (fingerprint, and name when given) | `untrusted_root` |
| 5 | Attenuation, every hop, every dimension | `widening_*`, `audience_changed` |
| 6 | Revocation (section 7) | `revoked`, `identity_revoked` |
| 7 | Logical clock present; request shape | `missing_logical_clock`, `bad_request` |
| 8 | Audience equals token audience; presenter is leaf subject | `audience_mismatch`, `subject_mismatch` |
| 9 | Logical validity window (leaf) | `not_yet_valid`, `expired` |
| 10 | Scope / effect / register (leaf) | `scope_denied`, `effect_denied`, `register_denied` |
| 11 | Caveats against exact args + request hash | `caveat_violation` |
| 12 | Proof of possession | `proof_required`, `proof_invalid` |
| 13 | Use budget + nonce consumption (atomic) | `tracker_required`, `uses_exhausted`, `replay_detected`, `tracker_full` |

Allow is code `allowed`. `consume=False` is a dry run: it checks
budgets/nonces without recording, so by itself it cannot prevent
replay or double-spend — the real presentation must consume.

Every decision carries an audit record in the harness ledger shape
`{t, kind: "capability_decision", name: tool, detail: {...}}`.
Detail records decision, code, tool, effect, register, audience,
subject, root issuer fingerprint, chain token ids, leaf token id,
request hash, logical tick, and whether consumption happened.
Arguments appear only as the request hash, never raw — the audit
log is not a place to leak argument values or invite log injection.
`t` is the ledger wall timestamp, as with every harness entry; it
is not a decision input.

## 7. Uses, replay, revocation

`UseTracker` is the decision point's atomic ledger: one lock,
check-all-then-record-all. Uses count against **every** chain token
carrying `max_uses`, so a parent budget bounds the total spent
through all its delegations as seen by that tracker. Proof nonces
are keyed by (subject fingerprint, audience fingerprint, nonce).
A full tracker refuses new entries (`tracker_full`) rather than
evicting, because eviction would re-enable replay.
`to_dict`/`from_dict` let the owner persist it.

If consumption is required to enforce anything (a `max_uses`
anywhere in the chain, or a proof nonce) and no tracker is
supplied, the decision denies `tracker_required` rather than
pretending enforcement happened.

Revocation composes three sources:

- `CapabilityRevocations.revoke_token_id` /
  `revoke_fingerprint` — the owner's local list, unconditional.
- Signed token revocations (`make_token_revocation`) — effective
  only when the signer is the token's issuer or a trusted root at
  that decision point, so a bystander cannot revoke other
  machines' tokens. Unverifiable records store nothing.
- The existing `hum_identity.TrustRegistry` — pass it as
  `trust_registry` and any chain issuer/subject whose identity is
  revoked denies `identity_revoked`, composing with the v0.7
  identity revocation records and their gossip.

## 8. Harness integration

`Hum(capability_gate=gate)` is the additive hook (default `None`:
pre-1.4 behaviour exactly). The gate is a callable
`(tool, bound_args) -> Decision | bool | dict`, checked on every
call path (`wrap`, `acall`, `astream`) after binding and sentinel
quarantine, **before approval**. Order consequences, deliberately:

- A capability allow never replaces owner approval: write tools
  still require the approver after the gate allows. A capability
  can only add a refusal.
- The gate consumes (uses/nonce) when it allows; if the owner then
  denies the write, the use is spent. That is fail-closed and
  anti-probing — a single-use token cannot be retried against the
  approver until it says yes — but owners minting single-use write
  capabilities should know approval denial burns them.
- Sentinel quarantine runs first and spends nothing.
- Read-cache hits are served only after the gate (and approval)
  pass, so a cached result still spends a use. Owners who cache
  should size `max_uses` accordingly.
- A gate that raises, or returns anything that is not an explicit
  allow, denies (`capability_gate_error` / the decision's code)
  and is ledgered; denials count in `metrics()["capability_denied"]`
  and `errors_by_code`.

`hum_capability.CapabilityGate` (via `pdp.gate(chain, audience,
subject_identity=..., logical_now=...)`) is the tested adapter: it
builds the request from the exact bound arguments and signs a fresh
proof when it holds the subject identity. Without the subject
identity and with proof required, every call denies
`proof_required` — the receiving machine cannot forge the holder's
proof, which is the point; wire the gate where the presented proof
can be supplied, or hold the identity on the calling side.
`logical_now` is an int or a callable returning the owner's logical
tick. `examples/capability_flow.py` runs the whole story.

Deliberately not integrated: envelopes carry no capability field in
v1.4. Adding one touches envelope validation, sealed-payload AAD,
and relay semantics, and deserves its own design; today the owner
wires the gate per machine/session in local code, exactly as they
wire the approver. Session capability negotiation strings
(`session-v1` etc.) are a different, older meaning of the word and
are unchanged.

## 9. Threat notes

- **Rogue delegator.** Signs widened children with a real key,
  bypassing `delegate`. Caught at step 5, every dimension, because
  attenuation is a property of the presented bytes, not of the
  minting API.
- **Stolen token.** Useless without the subject key (proof), on
  another machine (audience), for another tool (scope), after the
  logical deadline, or beyond the use budget.
- **Replay.** Captured proofs are single-nonce, request-bound,
  tick-bound. Captured chains re-presented with fresh proofs spend
  use budget each time and stop at `max_uses`.
- **Confused deputy.** The executing machine checks audience =
  itself, presenter = subject, and the exact bound arguments
  against caveats before its own approver is even consulted.
- **Argument smuggling.** Type confusion (`true` for `1`, `"1"` for
  `1`, NaN/inf, huge ints, deep nesting) denies; nothing coerces.
- **Scope smuggling.** ASCII-only names, exact matching, no regex:
  lookalike tool names are invalid, not equivalent.
- **Revocation forgery.** Signed revocations only count from the
  token's issuer or a trusted root; identity revocations keep
  their v0.7 trust rules.
- **Tracker exhaustion.** Bounded entries, fail-closed when full;
  an attacker who can burn tracker entries can deny service to
  that decision point but cannot gain authority. Size it and
  persist it like any other security state.

## 10. Measured performance

`benchmarks/capability_overhead.py`, build machine, 2026-12-14:
full verify+authorize (dry-run consumption), chain of 1 / 3 / 5
tokens.

- HMAC backend: ~4,382 / ~1,637 / ~1,103 decisions/s
  (0.228 / 0.611 / 0.907 ms per decision) — roughly 0.19 ms per
  additional hop, in-process.
- Ed25519 backend: ~84 / ~42 / ~27 decisions/s
  (11.9 / 23.6 / 36.8 ms per decision) — dominated by one OpenSSL
  CLI subprocess per signature verified (chain signatures + proof),
  hum_identity's documented path, not by capability logic.

## 11. Honest limits

- **Tracker locality.** Use-count and nonce replay protection are
  only as strong as the tracker the decision point shares. A
  tracker not shared across processes, or not persisted across
  restarts, cannot remember consumption it never saw; two decision
  points with separate trackers each enforce the full budget.
  Sharing/persisting safely is the owner's store to provide
  (`to_dict`/`from_dict` are the seam).
- **Revocation freshness.** A decision point enforces only the
  revocations it has been given. Capability revocation
  distribution/gossip is not provided; identity revocation gossip
  remains eventually consistent. A stale list means stale
  decisions until refreshed.
- **HMAC backend is pairwise.** HMAC-issued tokens verify only
  where the issuer's secret was shared out of band; anyone holding
  that secret can mint as that issuer. Ed25519 identities do not
  have this limit. `bad_signature` is also the code when an HMAC
  secret simply was not supplied — the decision point cannot
  distinguish "forged" from "unverifiable here", and denies either
  way rather than pretending.
- **Logical time is the caller's.** The decision point trusts the
  supplied `logical_now` to be the owner's logical clock (Lamport /
  vector / monotonic counter, e.g. from `hum_bundle`). A caller who
  feeds wall time, or a tick that runs backwards, gets exactly the
  expiry semantics they asked for. Proof tick-binding means a
  proof minted for one tick does not verify at another; presenters
  and decision points must agree on the current tick.
- **No confidentiality.** Tokens are signed, not encrypted: scope,
  caveats, subject, and audience are readable by any holder or
  relay. Seal the envelope carrying them if that metadata matters.
- **No envelope binding yet.** Chains are presented to local code,
  not carried in envelopes (section 8). A relay cannot strip or
  alter a chain it carries as data without breaking signatures,
  but transport of chains is the owner's wiring today.
- **Attenuation is same-kind.** Cross-kind caveat implication is
  not recognised (section 3); some mathematically-safe delegations
  are refused. That is the fail-closed side of the trade.
- **Approval denial spends uses** (section 8), and cache hits
  spend uses. Both are documented ordering choices, not oversights.
- **Root trust is configured, not discovered.** Trusted roots are
  pinned by the owner (fingerprint, optionally name), consistent
  with TOFU identity pinning elsewhere in .hum. A compromised root
  key mints arbitrary authority until revoked and the revocation
  reaches decision points.
