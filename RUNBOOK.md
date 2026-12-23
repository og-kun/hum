# .hum operations runbook

Operating a .hum machine with no tribal knowledge: install and
verify, deploy, pin peers, rotate and revoke keys, issue and
revoke capabilities, run bundles, archive and recover, back up,
respond to incidents, upgrade, and decommission.

Commands below were executed against the 2.0.0 tree while writing
this document unless marked **untested**. Paths like `<state-dir>`
are yours to choose; keep state and keys outside any source tree.
Publishing is never part of operations: release preparation ends
at "ready to publish" (docs/RELEASING.md) and publishing is the
owner's explicit decision.

## 1. Install and verify

From a checkout, no install is needed (Python ≥ 3.9, standard
library only, no runtime dependencies):

```sh
python3 -m hum version          # hum 2.0.0 (envelope 0.2)
python3 -m hum conformance      # conformance: 173/173 passed
python3 tools/check_profile.py  # profile hum-core/1: 110/110
python3 -m hum doctor --json    # version/manifest/grammar checks
```

Install from a checkout (or from a verified wheel, below):

```sh
pip install .
hum version
hum conformance
```

Verify a release artifact set before installing it:

```sh
python3 tools/preflight.py            # fast checks, no network
python3 tools/preflight.py --full     # + reproducible-build proof
                                      #   and signing dry-run
python3 tools/make_sbom.py --check    # SBOM drift check
python3 tools/build_release.py verify dist-release/release-manifest.json
```

What this proves, honestly: preflight checks version consistency,
runtime-deps-none, SBOM sync, clean tree (no private keys,
personal paths, forbidden names), MANIFEST.in coverage, benchmark
baselines, the publish gate, offline build tooling, and
conformance. `--full` builds sdist+wheel twice and compares
SHA-256 (byte-identical under the pinned epoch and recorded
toolchain), then signs/verifies/tamper-checks a release manifest
with a throwaway key. A dry-run signature authenticates nothing;
a real signature proves provenance only if the signing fingerprint
reached you out of band. The SBOM (`sbom.spdx.json`, SPDX 2.3) is
an inventory with per-file hashes, not a vulnerability scan.
Details: docs/RELEASING.md.

Optional backends, detected at runtime, never required: OpenSSL
(Ed25519/X25519 identity and sealing, SLH-DSA if >= 3.5; without
it identity falls back to weaker HMAC and says so) and a Go
toolchain with `crypto/mlkem` + `crypto/mldsa` (post-quantum;
without its backend a PQ id is reserved-only in practice and
refused `pq_unavailable`).

## 2. Deploy a machine

Loopback by default; binding a routable interface is a deliberate
act. The reference CLI machine serves `web_fetch` (SSRF-guarded):

```sh
# loopback, unsigned (trusted-local only)
python3 -m hum serve --name machine-a --port 8909

# signing required: secret named by env var, never on the command line
HUM_SECRET='<shared secret>' python3 -m hum serve \
    --name machine-a --port 8909 --secret-env HUM_SECRET
```

For your own tools, embed the harness: register callables, supply
an approver that reflects your actual policy (no approver means
write tools refuse `approval_required` — that is the safe
default), set a ledger path so every call is audit-logged to the
hash-chained JSONL file, and serve. See `examples/demo.py`,
`examples/two_machines.py`, `examples/approval_flow.py` (all
runnable from the repository root).

Deployment rules (SECURITY.md): sign when peers cross a trust
boundary; register the narrowest tools that do the job (a
read-only machine cannot be talked into writing); pair a routable
bind with a signing secret and an approver; put TLS in front for
confidentiality on untrusted networks (docs/SECURITY-IDENTITY.md).

Health/readiness: `hum_observability.health_probe(metrics,
version=…, audit_failed=…, kill_switch=…, exporter=…)` returns
the `hum-health/1` shape (`ready` / `degraded` when audit writes
have failed or the exporter has dropped/errored / `not_ready`
when the kill switch is engaged) with summarized metrics only.
Serve it behind your own auth if you need a probe endpoint; the
reference HTTP transport deliberately has no unauthenticated
health route. OTLP export (v2.5): attach
`OtlpFileExporter(path)` (default, no network) or
`OtlpHttpExporter(endpoint)` (explicit owner endpoint,
SSRF-guarded; `allow_private=True` only for a collector you run)
via `Hum/Machine(observability_exporter=...)`, call `flush()`
on your own cadence, and watch `exporter.health()` —
`dropped`/`export_errors` above zero mean observability loss
(counted, never silent; tool calls are never blocked by it). `python3 -m hum doctor --url
<peer>` is the operator-side check (version, manifest, grammar,
handshake).

## 3. Pin peers

First handshake pins the peer's identity fingerprint (TOFU); a
changed fingerprint for a known name refuses `identity_changed`.
So: exchange fingerprints out of band before first contact when
the peer matters, and compare.

```sh
python3 -m hum handshake http://127.0.0.1:8909   # name, tools, identity, versions
python3 -m hum doctor --url http://127.0.0.1:8909 --json
python3 -m hum call http://127.0.0.1:8909 web_fetch \
    --args '{"url": "https://example.com/"}' --secret-env HUM_SECRET
```

An unsigned call to a signing-required machine refuses with
`signature_error` (verified). Revocations gossip with handshakes
and are ingested before pinning, so a revoked identity is refused,
never pinned. A peer advertising only unknown envelope versions
refuses at handshake (`version_not_negotiable`) before any trust
state changes.

## 4. Identity: show, rotate, revoke (drill procedure)

State lives in a directory you choose. **Always pass the same
`--name`** — the stored identity is bound to its name, and a
mismatched name refuses rather than silently generating a new
identity (verified; this is fail-closed working as intended).

```sh
python3 -m hum identity --state-dir <state-dir> --name machine-a show --json
python3 -m hum identity --state-dir <state-dir> --name machine-a rotate --json
python3 -m hum identity --state-dir <state-dir> --name machine-a revoke \
    --reason '<reason>' --json
```

- `show` prints the identity and encryption public records
  (name, backend, fingerprint, public key) and known revocations.
  Record the fingerprint out of band; that record is what peers
  pin.
- `rotate` mints a new identity key and emits a rotation record
  signed by the old key and countersigned by the new; peers verify
  before re-pinning. Distribute the rotation record to every peer
  that pinned you, then confirm each peer's next handshake shows
  the new fingerprint. The name must not change.
- `revoke` emits a signed self-revocation. Distribute it everywhere
  the fingerprint was published/pinned; revocation only protects
  peers who receive it. After revoking, treat the old key as dead:
  generate a fresh identity (new state dir or rotate first, then
  revoke the old) and re-pin out of band.

**Rotation drill (do this before you need it):** on a scratch
state dir, `show` → note fingerprint → `rotate` → `show` → confirm
the fingerprint changed and a rotation record was emitted →
`revoke --reason drill` → confirm a revocation record. Verified
end-to-end while writing this runbook. Then repeat the drill with
a second machine pinning the first, and confirm the peer accepts
the rotation and refuses the revoked identity.

Shared-secret rotation is simpler: configure the new secret on
every peer (`--secret-env`); there is no overlap window in the
reference CLI, so schedule it.

## 5. Capabilities: issue, attenuate, revoke

Capability tokens are library-level (`hum_capability`); the
runnable story is `examples/capability_flow.py`. Shape of the
operations (executed):

```python
import hum_capability as cap
root = cap.issue(owner, holder, audience, scope=["sensors.*"],
                 effects=["read"], expires_logical=100,
                 max_depth=2, max_uses=10,
                 caveats=[{"kind": "arg_max", "arg": "limit",
                           "value": 10}])
child = cap.delegate(root, holder, next_holder,
                     scope=["sensors.temperature"],
                     expires_logical=80)   # narrowing only
revocation = cap.make_token_revocation(owner, root["token_id"],
                                       "reason")
```

Rules operators must internalize: delegation only narrows (widening
refuses `widening_*`); audience never re-targets; expiry is logical
time — you supply the tick, wall time is never consulted; the
policy decision point is deny-by-default and audits every decision;
a capability never overrides owner approval for writes. Revocation
takes effect only at decision points that receive it (issuer or
trusted-root signed), so distribute revocation records to every
audience machine and refresh them like key material. Use-count
tracking (`UseTracker`) must be persisted/shared if decisions must
survive restarts or span processes; in-memory trackers forget on
restart. **Untested here:** multi-process tracker sharing (the API
accepts a shared tracker; this runbook did not exercise two
processes).

## 6. Bundle / DTN operations

Bundles are library-level (`hum_bundle.BundleStore`), for
store-carry-forward across latency and partitions. Executed shape:

```python
import hum_bundle as bun
store = bun.BundleStore("node-a", path="<state-dir>/bundles.json")
bundle = bun.make_bundle("node-a", "node-b", envelope_dict,
                         created=store.stamp(), custody=True)
store.put(bundle)                 # {'status': 'stored', ...}
store.sync_with(peer_store)       # anti-entropy: missing only
```

Operations notes: persistence is atomic (temp file, fsync,
replace); a wholly corrupt state file fails closed
(`store_corrupt`) instead of silently dropping custody; corrupt
individual entries are quarantined, counted, and never delivered.
Stores are bounded (`max_bundles`, `max_bytes`, per-source quota)
with explicit eviction — custody bundles are never evicted; if
nothing is evictable the incoming bundle refuses (`store_full`)
and the sender retains it. Lifetime is hop/age budget on logical
clocks, not wall time. Hash-only bundles are tamper-evident, not
authentic; sign the core (`identity=` / `bun.sign_bundle`) when
authenticity matters, and require signatures
(`require_signature=True`) on stores that must not accept
anonymous bundles. Fragmentation (`bun.fragment_bundle` /
`bun.reassemble`) is for tiny links; reassembly never delivers
partial payloads. **Untested here:** a live multi-hop relay over a
real transport — the tree's bundle layer is transport-agnostic and
its tests simulate delay/partitions; binding it to your carriage
is your adapter.

## 7. Archive to Rosetta, verify, recover

```python
import hum_rosetta as ros
archive = ros.create_archive({"manifest.hum": manifest_bytes,
                              "note.txt": note_bytes})
report = ros.verify_archive(archive)   # ok / intact / recovered / issues
entries = ros.extract_entries(archive) # verified {name: bytes}
```

Creation is deterministic (no clock read; identical inputs give a
byte-identical archive), so archive hashes are meaningful pins.
`verify_archive` never raises: `ok` means readable (repairs
applied and listed), `intact` means no damage detected.
`extract_entries` raises on unrecoverable damage and never returns
wrong bytes. One damaged payload block is repaired by XOR parity;
worse damage is detected, not repaired. Hashes detect rot, not
forgery — record the archive SHA-256 (and the creating machine's
fingerprint, if you sign the hash) out of band for authenticity.
Archive what a stranger needs to rebuild you: manifest, identity
public records, this runbook, the spec, conformance vectors.
Fixed overhead is ~56 KB; do not archive tiny payloads one at a
time.

## 8. Backup and restore state

Since 3.4 the state half is a command (SPEC-v3.4-deploy.md,
docs/DEPLOY.md):

```sh
hum backup  --state-dir <state-dir> --out machine.hum-backup.json
hum restore --backup machine.hum-backup.json \
            --state-dir <state-dir> --yes
```

The archive is signed and hash-chained over `state.json`,
`manifest.hum`, `ledger.jsonl`, `encyclopedia.jsonl` — and
**excludes private identity files by design**, naming them in
the archive. Restore verifies before writing a byte (tampered
archives refuse `backup_tampered`), requires your explicit
`--yes`, refuses a non-empty target without `--force`, and
re-verifies audit-ledger continuity. Restoring without
re-supplying `identity.json`/`encryption.json` from your own
vault yields the same state under a new identity; peers re-pin
out of band. The archive is integrity-protected, not encrypted:
encrypt it at rest with your own tooling if you need
confidentiality.

Back up, per machine: the identity state directory (identity +
encryption keys, trust pins, revocations, manifest), the audit
ledger file, bundle store files, capability revocation records
and use-tracker state, and your approver/policy configuration.
Keys are the crown jewels: encrypt backups, keep them out of any
source tree (release tooling refuses identity dirs inside the
tree), and never commit private-key material (preflight and the
test suite scan for it).

Restore is deliberately boring: put the state directory back,
then verify before serving traffic —

```sh
python3 -m hum identity --state-dir <state-dir> --name machine-a show --json
python3 -m hum doctor --json
python3 -m hum conformance
```

Corrupt identity state refuses (`identity_corrupt`) and is never
silently regenerated; corrupt ledger hash chains refuse
(`ledger_tampered`); corrupt bundle stores refuse
(`store_corrupt`). A refusal on restore means the backup is bad or
tampered — restore an older backup; do not delete state to "fix"
it, that destroys pins and custody silently. **Untested here:**
restore from an encrypted backup (your backup tooling's job; .hum
only requires the files back, byte for byte).

## 9. Incident response

**Freeze first.** `HUM_KILL_SWITCH=1` refuses all wrapped calls
immediately without unregistering anything — the fastest way to
stop a machine you no longer trust. Then work the specific case.

- **Compromised key.** Revoke (`identity … revoke`), distribute
  the revocation everywhere the fingerprint was pinned/published,
  rotate to a fresh identity, re-pin out of band, and review the
  audit ledger for calls you did not make. Old artifacts keep
  verifying against the old key, which is why the revocation has
  to travel. For a compromised shared secret: rotate the secret on
  every peer; assume envelopes signed with it are forgeable until
  then.
- **Rogue peer.** Kill-switch if it is executing things now;
  otherwise remove its pin, add its fingerprint to local
  revocations, tighten rate limits, and check the ledger for
  quarantines/denials (they are recorded precisely for this).
  Capability tokens it holds: revoke by token id at every audience
  decision point. Its bundles: custody obligations to third
  parties still stand — deliver or explicitly refuse, do not
  silently drop.
- **Corrupt store / ledger / identity.** Do not delete and restart
  empty: fail-closed refusals (`store_corrupt`, `ledger_tampered`,
  `identity_corrupt`) are the system protecting you. Quarantine
  the corrupt files for forensics, restore from backup (§8), and
  verify fingerprints against out-of-band records before serving.
- **Audit ledger unwritable.** Writes refuse before execution
  (`audit_unavailable`) by design. Fix the disk/path; do not
  disable auditing to get writes flowing.
- **Suspected vulnerability in .hum itself.** Report privately to
  the maintainer with version (`hum version`), a minimal
  reproduction, and impact; no live secrets in the report
  (SECURITY.md).

After any incident: write down what happened, which fingerprints/
token ids were revoked, and what peers were notified. The ledger
plus that note is your evidence trail.

## 10. Upgrade and migration

Package version, spec version, and envelope version are separate
(SPEC-v1.8 §12.1). 2.0.0 is docs/profile/observability on the
frozen 1.8 spec: **wire formats are unchanged from 1.9**, so 1.9
and 2.0 peers interoperate without translation. In general:

1. Read the CHANGELOG entry; it states wire compatibility
   explicitly. A behavior change ships as a new spec version with
   a migration note; the frozen spec is never edited in place.
2. Verify the new artifacts (§1), run conformance and the profile
   check, then upgrade one machine and handshake it against a
   not-yet-upgraded peer (`hum doctor --url …`).
3. Historical artifacts translate with `hum_migrate`
   (`migrate_envelope`, `migrate_reply`, `migrate_manifest_text`,
   `migrate_handshake`, `migrate_bundle`): pure functions returning
   artifact + report, every lossy step listed, signatures never
   carried across, untranslatable input refused
   (`migration_failed`).
4. Deprecation: a format version is read while listed in the
   version map; removing one requires a major package version, a
   changelog migration note, and the translator surviving at least
   one further major version (§12.3). Algorithm ids retire through
   the registry status lifecycle; raise your policy floor before
   an algorithm is deprecated, not after.

## 11. Decommission

1. Stop accepting new work; let custody bundles deliver or hand
   custody to a named successor explicitly.
2. Revoke the machine identity and distribute the revocation;
   revoke outstanding capability tokens it issued.
3. Archive to Rosetta (§7): manifest, public records, ledger,
   this runbook, spec, vectors. Verify the archive and record its
   hash out of band.
4. Notify peers to drop the pin after the revocation lands.
5. Destroy private keys and shared secrets (secure-erase the state
   directory and backups that contain them), or seal them in the
   archive process your organization uses for retired keys.
   **Untested here:** secure erasure is filesystem/hardware
   dependent; .hum has no key-destruction command and does not
   pretend otherwise.
6. Remove the machine from directories/gossip seeds so new peers
   do not pin a dead identity.

A decommissioned machine that later reappears with the same
fingerprint is, by definition, either restored from backup or an
impostor with the key — treat it as an incident (§9), not a
homecoming.

## 12. Chaos drills (v3.4)

`hum drills` runs four drills against the real code paths and
prints measured outcomes as JSON (`hum-chaos-drill/1`). Run them
after any host, disk, or packaging change. Measured on the 3.4.0
build machine (all four passed; re-measure on yours — these
numbers describe that host, not yours):

- **kill_mid_write** — a torn temp file (10 bytes of a 38-byte
  state file) beside the complete file: readers observed
  old-complete, then new-complete after the atomic replace.
  *Operator meaning:* a killed write never produces torn state;
  if you ever see a `.hum-tmp-*` file after a crash, the state
  file beside it is whole. Delete the temp, investigate the
  crash, do not hand-repair state.
- **disk_full_audit** — audit ledger unwritable: the write tool
  refused `audit_unavailable` before execution; measured tool
  executions 0. *Operator meaning:* writes never run unaudited.
  Fix the disk/path; never disable auditing to get writes
  flowing (§9).
- **clock_jump** — backup-freshness decisions identical under
  simulated wall offsets of -10 years, 0, +10 years; expiry is a
  logical-tick decision and the wall clock is never consulted.
  *Operator meaning:* NTP jumps and timezone travel do not grant
  or revoke authority; if a peer claims clock-based refusal,
  that is their policy, not .hum's.
- **partition_heal** — diverged branches merged disjoint entries
  (`ledger.jsonl`, `manifest.hum`, `state.json`) by hash-chain
  union with no conflicts; the same file diverged on both sides
  was named (`state.json`), never silently overwritten.
  *Operator meaning:* on heal, expect named conflicts to resolve
  by hand with both hashes in front of you; a silent
  last-writer-wins would be a bug — report it.

A drill failure is a stop-and-investigate: do not deploy, do not
restore over live state, and do not downgrade past it
(`downgrade_unsafe` exists precisely to refuse that move).
