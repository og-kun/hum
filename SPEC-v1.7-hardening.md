# .hum v1.7 — Fuzz corpus, chaos suite, resource-bound hardening

Status: shipped in 1.7.0. Additive in intent: wire formats are
unchanged and previously valid conformance vectors still pass
(173/173, including 6 new hardening vectors). A small number of
deliberate security tightenings refuse inputs that were previously
accepted only by accident; they are listed in section 6.

A rogue-agent harness must survive hostile peers, broken networks,
dying disks, and lying clocks — fail-closed, never silent
corruption, never unbounded resource use. v1.7 is that audit made
executable: every externally influenced allocation, loop, and
recursion across all modules was inventoried, missing or
inconsistent bounds were added as documented constants with
fail-closed error codes, a seeded mutational fuzzer campaigns every
parser surface, and a deterministic chaos suite simulates the
hostile environment end to end.

## 1. Shared limits (`hum_limits.py`)

One dependency-free, stdlib-only module holds the cross-cutting
constants and three primitives used everywhere else:

- `check_json(...)` — iterative bounded JSON walker. Counts every
  visit (cycles and DAG expansion hit the node/depth cap instead
  of expanding exponentially in a later `json.dumps`), bounds
  depth, nodes, total string/key chars, single string/key length,
  and integer bit length; rejects non-finite floats, non-string
  keys, and non-JSON types. Raises `LimitsError` with a stable
  `code` (`too_large`, `too_deep`, `bad_envelope`).
- `read_capped(path, max_bytes)` — stats the file before reading,
  reads in bounded chunks (a huge cap never becomes a huge
  allocation for a tiny file), and refuses oversize before
  allocation. `OSError` propagates for callers to map.
- `atomic_write_bytes(path, data)` — temp file in the same
  directory, fsync, `os.replace`, best-effort directory fsync. A
  crash or disk-full leaves the old complete file or the new
  complete file, never a torn one.

## 2. Bounds table

Bound, value, enforcement location, proving test. "Existing"
bounds predate v1.7 and were verified; "new" bounds were added or
tightened in v1.7. Tests are in `test_hum_v17_bounds.py`,
`test_hum_v17_chaos.py`, and `test_hum_v17_fuzz.py` unless named
otherwise.

| Bound | Value | Enforced in | Proving test |
|---|---|---|---|
| Envelope total string/key chars (new) | 1,000,000 | `hum.validate_envelope` via `check_json` | chaos `test_validate_envelope_bounds` |
| Envelope nesting depth (new) | 64 (`too_deep`) | `hum.validate_envelope`, `hum._canonical` | chaos `test_deeply_nested_args_refused_not_recursion` |
| Envelope JSON nodes (new) | 100,000 | `hum.validate_envelope` | fuzz envelope surface |
| Sender/tool/nonce chars (new) | 256 each | `hum.validate_envelope` | bounds `test_envelope_sender_and_identity_bounds`; conformance `envelope/v17-sender-too-long` |
| Signature/public-key chars (new) | 8,192 | envelope, session, bundle, capability validators | fuzz surfaces |
| Fingerprint form (tightened) | 64 lowercase hex | `hum_identity._valid_fingerprint` | chaos `test_corrupt_trust_state_refused_on_load` |
| Envelope identity integer (new) | ≤128 bits | `hum.validate_envelope` | bounds `test_envelope_sender_and_identity_bounds` |
| Envelope ts (tightened) | finite, \|ts\| ≤ 10^15 | `hum.validate_envelope` | chaos `test_corrupted_envelope_never_executes` |
| Canonical JSON form (new) | 16 MiB, depth 64, nodes 1M, int ≤4096 bits | `hum._canonical`, `hum_identity._canonical`, `hum_rosetta.canonical_json`, `hum_capability.canonical_bytes` (1M chars/100k nodes) | bounds `test_capability_canonical_bound`, `test_rosetta_bounds` |
| Manifest chars / line / tools / params (tools+params new) | 1,000,000 / 4,096 / 4,096 / 128 | `hum.parse_manifest` | bounds `test_manifest_tool_count_bound` |
| Registered tools per harness (new) | 4,096 | `Hum.register`, `register_channel` | bounds `test_grammar_and_codegen_tool_bounds` (grammar/codegen share cap) |
| Grammar input / problems (problems new) | 1,000,000 chars / 1,000 | `hum_grammar.validate_gbnf`, `generate_gbnf` | bounds `test_grammar_and_codegen_tool_bounds` |
| Codegen tools / type / source (new) | 4,096 / 512 chars / 1,000,000 chars | `hum_codegen._check_codegen_bounds`, CLI reads | bounds `test_grammar_and_codegen_tool_bounds` |
| Batch calls (new) | 1,024, malformed items isolated (`bad_calls`) | `Hum.call_many`, `acall_many`, `RemoteClient.call_many` | chaos `test_reordered_and_duplicated_batch_isolated` |
| Peers per machine (new) | 1,024 (`too_many_peers`) | `Machine.register_peer` | bounds `test_peer_and_session_registry_bounds` |
| Sessions + pending per machine (new) | 1,024 (`too_many_sessions`), established never displaced | `Machine.start/accept_session_hello` | chaos `test_session_flood_cap_established_never_displaced` |
| Known gossiped definitions (new) | 16,384 | `Machine.register_peer`, gossip | bounds table audit; peer test |
| Result cache entries (new) | 1,024 with eviction | `Hum._cache_put` | code audit |
| History limit / recursion budget (new) | ≤1,000,000 / ≤10,000, negative refused | `Hum.__init__` | bounds `test_harness_config_bounds` |
| Stream items / queue size (new) | 100,000 / 1..4,096 | `Hum.astream`, `stream_remote` | chaos stream tests |
| Audit ledger file / entries (new) | 256 MiB / 1,000,000, line ≤4M chars | `Hum` ledger load | chaos disk tests |
| Machine state file (new) | 16 MiB, bounded lists, strict trust state | `Machine.load_state` | chaos `test_corrupt_trust_state_refused_on_load` |
| Identity observations (new) | 10,000 (ring) | `ExternalIdentity.observe`, state load | code audit |
| Encyclopedia entries / field (new) | 100,000 / 100,000 chars, write-before-memory append, atomic save | `WhiteEncyclopedia` | existing persistence tests |
| VM program / steps / register int (new) | 100,000 / 10,000,000 / ≤4096 bits, register+memory range-checked | `HumVM.run`, `assemble` (1M chars) | bounds `test_vm_bounds` |
| Pheromone field cells (new) | size²·channels ≤1,000,000, ledger ≤100,000 rotating | `PheromoneField` | bounds `test_field_nd_based_bounds` |
| ND dimensions (new) | ≤1,024 | `nd_address`, `nd_project`, `BaseStack` | bounds `test_field_nd_based_bounds` |
| Flow events (new) | 100,000, typed/finite | `fingerprint_flows` | code audit |
| BasedValue digits / value bits (new) | 4,096 digits / 16,384 bits | `BasedValue.parse`, arithmetic | bounds `test_field_nd_based_bounds` |
| Call timeout (new) | finite, ≤3,600 s | `Hum.acall`/`astream` | code audit |
| Trust pins / revocations (new) | 4,096 each | `TrustRegistry` | bounds `test_rate_bucket_and_trust_pin_bounds` |
| Replay nonces / window (new) | ≤1,000,000 / ≤86,400 s, nonce ≤256 chars | `ReplayGuard` | chaos duplicate tests |
| Rate buckets / circuit peers (new) | 4,096 each; new peer refused when full | `RateLimiter`, `CircuitBreaker` | bounds + chaos flood test |
| OpenSSL key-file cache (new) | 1,024 files with eviction | `hum_identity` | code audit |
| Sealed plaintext/ciphertext/padding (tightened) | 16 MiB each; padding positive bucket/multiple of 4,096; base64 length checked before decode | `hum_crypto.validate_sealed` | bounds `test_sealed_padding_bound`; conformance `sealed/v17-negative-padding-multiple` |
| AAD (new) | 1,000,000 bytes | `hum_crypto`, `hum_session` | fuzz sealed surface |
| Session id / capabilities (new) | 128 chars / 32 × 64 chars | `hum_session` hello validation, conformance checker | conformance `session/v17-session-id-too-long` |
| Session seq / epoch / padding (tightened) | seq 1..2^63−1, epoch ≤2^31−1, padding ≤16 MiB — structured refusal, never `OverflowError` | `SessionEndpoint.open` | bounds `test_session_seq_padding_bounds_no_overflow`; conformance `session/v17-seq-overflow`, `v17-padding-overflow` |
| Session messages / age config (new) | ≤10,000,000 / ≤31,536,000 s, NaN refused | `SessionEndpoint.__init__` | chaos clock test |
| Identity/encryption key files (new) | 1,000,000 bytes, strict base64, atomic save, corrupt = `identity_corrupt`, never silently regenerated | `hum_identity`, `hum_crypto` | existing identity tests |
| Bundle payload / bundle / hops / age (existing) | 1,000,000 / 1,100,000 / 10,000 / 10^12 | `hum_bundle.validate_bundle` | existing bundle tests |
| Bundle fragments (existing + encoded-length pre-check new) | 100,000 fragments, 1,000,000 bytes each, base64 length before decode | `hum_bundle` fragment validation | chaos fragment test |
| Bundle wall_hint (tightened) | finite, ≤10^15, never consulted | `hum_bundle.validate_bundle` | chaos clock test |
| Bundle store file / quarantine (new) | 256 MiB / 10,000; strict seen/delivered (64-hex, unique); duplicate ids refused; total bytes enforced on load | `BundleStore._load` | chaos `test_corrupt_store_security_state_refused` |
| Bundle tick steps (tightened) | O(1) arithmetic, steps ≤10^12 | `BundleStore.tick` | bounds `test_bundle_tick_and_seen_bounds` |
| Capability chain/depth/scope/caveats/token (existing) | 17 / 16 / 64 / 64 / 65,536 bytes | `hum_capability` | existing capability tests |
| Capability canonical form (new) | 100,000 nodes / 1,000,000 chars | `hum_capability.canonical_bytes` | bounds `test_capability_canonical_bound` |
| Capability tracker (tightened) | exact shape, id ≤128 chars, nonce parts ≤8×256, duplicates refused | `UseTracker.from_dict` | chaos `test_corrupt_capability_tracker_refused` |
| Capability revocations (new) | 100,000, exact fields, reason ≤256, sig ≤8,192 | `CapabilityRevocations` | existing capability tests |
| Algorithm offer (tightened) | alg id ≤128 chars, purposes ≤ registry purposes, policy floor ≤10,000, confirmation ≤16 fields, PQ message ≤1,000,000 bytes, base64 length before decode | `hum_algorithms` | bounds `test_algorithm_offer_bound`; conformance `algorithms/v17-alg-id-too-long` |
| Binary encoding (existing + notation new) | 16 MiB / depth 64 / 1M nodes+items / 1 MiB key / signed 128-bit ints; notation string/list/dict/key caps, `$int` ≤40 digits, `$bytes` hex length before decode | `hum_binary` | bounds `test_binary_notation_bounds`; chaos declared-length test |
| Rosetta archive (existing + canonical/xor new) | 64 MiB / 4,096 entries / 16 MiB entry / 32 MiB payload; `xor_parity` block 1..16 MiB; entry iterator counted while reading | `hum_rosetta` | bounds `test_rosetta_bounds`; chaos corrupt-archive test |
| HTTP transport (new) | 64 concurrent handlers (503 `too_many_connections`), 30 s socket timeout, duplicate `Content-Length` refused, body ≤1,000,000, reply ≤16 MiB, malformed/deep JSON = structured 400 | `serve_machine` | existing transport tests |
| Remote client/stream/handshake (new) | read cap+1 with truncation detection, reply JSON bounds, stream buffer/chunk/header/item caps, URL ≤8,192 chars, client pool ≤1,024 | `RemoteClient`, `stream_remote`, `remote_handshake` | existing remote tests |
| `web_fetch` (tightened) | URL ≤8,192 chars, max_bytes ≤16 MiB, ≤64 resolved addresses | `hum.web_fetch` | existing SSRF tests |
| Source inspection (new) | source ≤1,000,000 chars, tools ≤4,096, AST depth ≤1,000 | `inspect_python`, `analyze_rhythm`, `from_javascript`, `from_shell` | existing inspect tests |
| CLI inputs (new) | capped file/stdin reads, `--args` ≤1,000,000 chars + JSON bounds | `hum.main`, grammar/codegen/compile CLIs | existing CLI tests |
| Conformance vectors file (new) | ≤16 MiB, ≤100,000 vectors | `hum_conformance.run_conformance` | conformance run |

Declared-length rule: wherever a length/count is declared before
the bytes arrive (binary list/dict counts, fragment/sealed/PQ
base64, HTTP `Content-Length`, stream chunks, file sizes), the
declared value is checked against the cap and the actual remaining
bytes before allocating or decoding.

## 3. Fuzz harness (`hum_fuzz.py`)

Stdlib-only, seeded, deterministic, defensive. It never executes
tools and never touches the network; iterations and input size are
capped (`MAX_FUZZ_ITERATIONS`, `MAX_FUZZ_INPUT_BYTES`).

Surfaces (9): envelope, manifest, session hello, sealed, bundle,
Rosetta archive, capability token, binary encoding, algorithm
offer. Each has a checked-in seed corpus under
`fuzz_corpus/<surface>/` (valid seeds, including signed/integrity
seeds made with clearly labelled test-only secrets) and a
deterministic built-in seed builder as fallback.

Mutators: truncation, byte flips, span deletion, span duplication
(replay/repeated fields), interesting-token splicing (huge
integers, `1e999`, deep nesting openers, NUL/0xFF), digit-run
inflation (declared length ≫ actual), span swap (reorder), junk
append, span zeroing, whole-input duplication. 1–3 mutations per
case, chosen by the seeded RNG.

Invariants asserted per case:

1. No unhandled exception type — refusal is a structured error
   carrying a stable `code`, or the parser's documented
   `ValueError` family. `RecursionError`, `OverflowError`,
   `TypeError`, `KeyError`, `MemoryError` are failures.
2. No hang — bounded iterations and input size; every parser cap
   above bounds the work per case.
3. No success on corrupted integrity fields — a present envelope
   signature must verify against the seed secret; a capability
   token must verify against the seed issuer; a Rosetta archive
   must return exactly the seed entry bytes or refuse; a binary
   value must re-encode byte-identically (canonical form only);
   bundle content-address validation runs inside
   `validate_bundle`.
4. Resource caps hold — mutated inputs never exceed the input cap,
   and the bounds in section 2 refuse oversize structure.

Test-suite campaign: **2,000 iterations per surface × 9 surfaces =
18,000 cases**, seed 1700, in `test_hum_v17_fuzz.py` (about 5 s
including the chaos suite). Longer manual campaign:

```sh
python3 -m hum_fuzz --seed 1700 --iterations 50000
python3 -m hum_fuzz --surface envelope --seed 1 --iterations 200000
```

A failure prints surface, seed, iteration, and the exact mutated
input in base64, so it reproduces deterministically.

## 4. Chaos suite (`test_hum_v17_chaos.py`)

Deterministic, no real network, no sleeping. Scenarios:

- **Duplicated/corrupted/reordered envelopes**: duplicate unsigned
  write executes once (`replay_detected` on the copy), duplicate
  unsigned read keeps legacy replay, duplicate signed write
  executes once, corrupted/deeply-nested envelopes never execute,
  malformed batch items are isolated without stopping valid calls.
- **Bundles**: duplicate delivery is `duplicate` with no payload,
  tampered bundle refused, reordered fragments reassemble, dropped
  fragment is an explicit error, forged unsigned custody ack does
  not release custody.
- **Peer death**: mid-custody (persistent store revives and
  forwards), mid-session (closed peer refuses, re-establishment
  is clean, counting write runs once), mid-stream (producer death
  yields an explicit `error` event after delivered items).
- **Disk failures**: audit ledger unwritable ⇒ write refuses
  before execution (`audit_unavailable`); disk-full bundle persist
  rolls back in-memory state and retry delivers exactly once;
  corrupt bundle-store security lists, capability tracker, and
  trust-pin state refuse (`store_corrupt` / structured /
  `state_corrupt`) and never silently reset; corrupt Rosetta
  archives repair within redundancy or refuse, never wrong bytes.
- **Clock chaos**: bundle logical age expires despite a wall hint
  of 10^15; capability expiry follows the logical tick under wall
  clock 0 and 10^12 alike; session replay still refuses after the
  wall clock jumps backward, and a forward jump forces rekey.
- **Resource exhaustion**: envelope flood from one peer is
  rate-limited while a legitimate peer is still served; bundle
  per-source quota holds under flood and a legitimate bundle is
  admitted; session registry never displaces established sessions;
  giant declared lengths and deeply nested payloads refuse within
  bounds.
- **Approval under chaos**: approver refusal, exception, and
  timeout each leave the counting write at zero.

## 5. Bugs found and fixed in v1.7

Found by probing/fuzz/chaos design and fixed with regression
tests (see CHANGELOG 1.7.0 for the full list). Headlines:

- Duplicate unsigned envelope re-executed a write tool.
- Approver exception propagated unstructured (write did not run,
  but the error was not a stable code).
- Audit ledger chain head advanced before the write; a failed
  ledger write broke the next entry's `prev` link, and a
  completion-audit failure masked a successful write, inviting a
  double-executing retry.
- Forged unsigned custody ack could release a custody-held bundle.
- Bundle persistence failure mutated in-memory state before
  `_persist`; delivered/custody state could claim success the disk
  never recorded.
- `Machine.load_state` silently skipped trust-pin failures,
  resetting TOFU so a changed identity could re-pin.
- Session sealed `seq`/`padding` of 2^70 raised raw
  `OverflowError` before MAC verification.
- Sealed padding validation accepted negative multiples of 4096
  and zero (operator-precedence flaw).
- Deeply nested envelope args passed validation, then canonical
  encoding raised raw `RecursionError`.
- `PheromoneField(size=100000, channels=100000)` attempted an
  enormous allocation; `nd_project` to 10^7 dims allocated the
  tuple; `xor_parity` with block 10^9 allocated ~1 GB.
- Outcome-lattice pipeline enumeration was quadratic and ran on
  every definition registration.
- `read_capped` with a huge cap requested `max_bytes + 1` at once
  (found by the chaos suite: `MemoryError` on a tiny file).

## 6. Deliberate tightenings (compatibility notes)

These refuse inputs earlier versions accepted by accident. Each is
fail-closed and documented here rather than silent:

- **Unsigned external custody acks are refused**
  (`custody_ack_untrusted`). Wire acks must be signed by the
  custodian; the in-process `forward_to` path is unaffected.
- **Unsigned write envelopes with nonce+ts are deduped** within
  the replay window. Callers intentionally resending the identical
  unsigned write must mint a fresh nonce. Unsigned reads are
  unchanged. Note unsigned dedupe prevents accidental duplication
  only — an attacker can mint a fresh nonce, so signed, session,
  and capability paths remain the authority-bearing exactly-once
  mechanisms.
- **Strict persistence loading**: old or hand-edited state/store/
  tracker files with missing fields, non-hex seen ids, extra
  fields, or malformed trust pins now refuse instead of partially
  loading. Security state never silently resets.
- **Encryption records must carry a bounded `name`** and identity
  verification requires a 64-hex fingerprint.
- **Audit preflight** opens the ledger before each wrapped call
  when a ledger path is configured; an unwritable ledger refuses
  the call before execution. Completion audit is best-effort and
  sets `Hum._audit_failed` — owners should monitor it.
- **Registry caps** (peers, sessions, trust pins, rate buckets)
  refuse new entries when full rather than evicting established
  state; a flood can therefore deny *new* peers while established
  peers keep working. Prune stale entries to admit more.

## 7. Benchmark

`benchmarks/hardening_overhead.py`, same machine, representative
envelope/bundle, measured 2026-12-14:

| Path | v1.6.0 before | v1.7.0 after |
|---|---|---|
| `validate_envelope` (20,000 iters) | 329,460 ops/s, 3.0 µs/op | ~130,000 ops/s, ~7.7 µs/op |
| `validate_bundle` (5,000 iters) | 13,184 ops/s, 75.8 µs/op | ~15,400 ops/s, ~64.9 µs/op |
| `hum._canonical` (20,000 iters) | 66,954 ops/s, 14.9 µs/op | ~89,000 ops/s, ~11.2 µs/op |

Envelope validation pays ~4.7 µs for the whole-envelope bounded
walk — the price of refusing deep/huge structure before signature
canonicalisation touches it. Bundle validation and canonical
encoding show no regression (within noise / faster).

## 8. Honest limits

- **Medium**: caps are per-process, per-machine defaults chosen
  for a single-owner harness. A legitimate federation larger than
  1,024 peers / 4,096 trust pins / 16,384 known definitions must
  prune or run multiple machines; there is no owner override knob
  yet.
- **Medium**: completion-audit failure after execution is
  best-effort (`_audit_failed` flag) by design — masking a
  successful write would invite double execution — so a disk that
  dies mid-call can leave an audit gap the owner must notice.
- **Low**: persistent `BundleStore` mutations snapshot state for
  rollback (deep copy) on top of the existing whole-state rewrite;
  very large persistent stores pay that copy per mutation.
- **Low**: the fuzzer is mutational, not coverage-guided; it finds
  parser-robustness bugs, not logic bugs in valid-input handling.
  The chaos suite simulates disk/clock/network failure at the API
  boundary, not OS-level faults (partial sector writes, clock
  steps mid-syscall).
- **Low**: HTTP handler cap (64) with explicit 503 is a blunt
  flood control; a determined connection flood can still starve
  new legitimate connections while established work completes.
- Unsigned envelopes remain unauthenticated by design; v1.7
  dedupe does not change that (section 6).
