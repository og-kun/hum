# .hum v2.9 — Efficiency + deeper verification

Status: normative for the v2.9.0 surfaces below. The constitutional
spine is unchanged: manifests are data, registered tools only,
owner-approved writes, audited, fail-closed, defensive only,
identity outside self. Wire formats, registry ids/strengths, and
the error-code registry are unchanged (no new codes). Rosetta
`HUM_VERSION` is 2.9.0; archive hashes in conformance vectors are
regenerated for the version string (format unchanged).

Honest limits first:

- Timed benchmark numbers are this-machine, this-date medians.
  They are advisory, carry noise of a few percent, and are never
  a conformance requirement. Exact metrics (sizes, token counts,
  vectors) must not move without a format change.
- The optimisations below are behaviour-identical by
  construction and by test: same bytes out, same refusals with
  the same codes, same cap-enforcement points. They are not a
  licence to skip validation on any path.
- Property/state-machine tests are seeded and bounded. They
  deepen confidence in the invariants they name; they are not a
  proof, and they do not cover hostile timing, disk failure
  mid-write (the chaos suite's job), or multi-process sharing.
- INFRAS remains design plus a workspace testnet prototype:
  no token launch, no sale, no mainnet, no value promise. The
  conservation property test exercises the testnet ledger only.

## 1. Benchmark methodology

`benchmarks/profile_hotpaths.py` measures the hot paths a release
should watch beyond the gated `benchmarks/run_all.py` metrics:
manifest parse (20 tools), canonical JSON, envelope validate,
canonical binary encode/decode, bundle validate, bundle routing
selection (`next_forward` over a 100-bundle store), capability
chain verification (2-token HMAC chain), in-memory audit append
(`Hum._record` ring), and audit entry hashing.

Method: same machine, same process, one warm-up call, then a
fixed repetition count per round timed with `perf_counter`,
5 rounds, reported value is the median round. No network, no
disk (the ledger-fsync audit path is disk-dominated by design
and is not an optimisation target). Machine context (system,
release, architecture, Python, CPU count) is recorded with the
numbers; numbers without that context are not quotable.

The regression gate remains `benchmarks/run_all.py --check`
against `benchmarks/baselines.json`: exact metrics near-zero
tolerance, timed metrics 25% tolerance, advisory by default,
`--strict` to fail. Baselines are re-recorded per release.

## 2. Optimisations (behaviour-identical)

Profile-guided (cProfile) bottlenecks at 2.8.0 were, in order:
per-call regex compilation lookups in manifest parse/effect
inference, fresh `json.JSONEncoder` construction per canonical
encode, per-chunk `emit()` calls and temporary `bytes` objects
in the binary encoder, per-varint function calls in the binary
decoder, and a `copy.deepcopy` of caveats on every capability
token validation. Changes:

- **Manifest parse / render / effect inference** (`hum.py`):
  parameter/type/tool-name and camel-split/word patterns are
  precompiled once; match groups are read once. Same matches,
  same refusals.
- **Canonical JSON** (`hum._canonical`,
  `hum_capability.canonical_bytes`): one shared, stateless
  `json.JSONEncoder` instance replaces per-call `json.dumps`
  encoder construction; `_canonical` skips the body copy when
  there is no `sig` to strip (neither `check_json` nor the
  encoder mutates input). Output bytes identical, including
  surrogate/NaN/infinity refusals.
- **Audit entry hash** (`Hum._entry_hash`): shared encoder with
  the same `sort_keys`/`default=str` semantics; hash values
  unchanged, so existing ledgers still verify.
- **Canonical binary codec** (`hum_binary.py`): the encoder
  appends directly to its output buffer with in-place varint
  emission and type-identity dispatch (subclasses still take
  the `isinstance` path); the size cap is checked after each
  value/header/key exactly where the old per-chunk check ran.
  The decoder gains a one-byte-varint fast path with the same
  limit check, and avoids copying `bytes` input. Encoded bytes,
  strict-decoder refusals, and error codes are unchanged;
  conformance binary vectors are byte-for-byte identical.
- **Capability validation** (`hum_capability.py`):
  `validate_token` normalises caveats without deepcopying them
  (caveats are only read there and the sorted result is a fresh
  list, so neither token list order nor caveat dicts are
  mutated). Minting paths keep deepcopy isolation.
- **Bundle routing** (`BundleStore.next_forward`): selection is
  `min()` with the identical key (priority, creation lamport,
  bundle_id tiebreak) instead of a full sort — same bundle
  chosen, O(n) instead of O(n log n). The returned copy is
  still a deepcopy.
- **`check_json`** (`hum_limits.py`): cached lengths and local
  bindings only; traversal order, error precedence, and codes
  unchanged.

Equivalence is pinned by `test_hum_v29.py` (randomised
canonical/binary/manifest equivalence against reference
derivations, refusal codes, audit-hash reference, routing
selection reference) plus the full existing suite, conformance
173/173, and the multi-language runner.

Measured on the build machine (Linux x86_64, Python 3.12.3,
4 CPUs; median of 5 rounds; before = 2.8.0 tree, after =
2.9.0 tree, same session):

| path | before ops/s | after ops/s | delta |
| --- | ---: | ---: | ---: |
| manifest parse (20 tools) | 3,722 | 4,809 | +29% |
| canonical JSON | 88,830 | 112,726 | +27% |
| envelope validate | 129,524 | 131,038 | +1% |
| binary encode | 37,916 | 71,000 | +87% |
| binary decode | 36,053 | 48,609 | +35% |
| bundle validate | 15,163 | 16,631 | +10% |
| bundle next_forward (100) | 15,405 | 15,474 | ~0% |
| capability verify (chain of 2) | 3,684 | 4,474 | +21% |
| audit record (in-memory) | 652,732 | 651,683 | ~0% |
| audit entry hash | 139,699 | 170,364 | +22% |

Envelope validate, routing selection, and in-memory audit
append were already dominated by work that must not be skipped
(bounded JSON walk, deepcopy isolation, ring append); their
flat numbers are reported as measured, not rounded up.

## 3. Property / state-machine verification

`test_hum_v29.py`, all seeded (`random.Random` with fixed
seeds) and bounded to seconds:

- **Capability attenuation never widens.** Randomised narrowing
  delegations across scope, effects, registers, expiry, use
  budget, and every arg-caveat kind (max/min/prefix/max-len/
  enum) must pass `check_attenuation` and `verify_chain`;
  randomised widening attempts in each dimension (later expiry,
  larger use budget, loosened/dropped caveats, superset
  effects/registers) must be refused.
- **Bundle custody state machine.** Randomised
  create/forward/sync/duplicate/partition sequences across
  three stores assert after every step: no bundle is delivered
  twice, and every created custody bundle is either delivered
  or still held somewhere (no loss). A final drain delivers
  every created bundle exactly once. Deliveries made internally
  by `sync_with` are reconciled from the destination's
  delivered set.
- **INFRAS ledger conservation.** Randomised
  appropriation/allocation/disbursement sequences on two
  partitioned ledgers, merged both ways with idempotent
  re-import, assert: convergence (same entries, same Merkle
  root), integrity verification, exact flow totals, and
  `flow_overspend` flagged exactly when merged disbursements
  exceed the allocation — never silently, never spuriously.
  Head-joining merge entries do not change totals.

## 4. Long-soak chaos

The soak runner (`hum_fuzz.run_soak`, CLI `--soak`) round-robins
coverage-guided campaigns across all nine surfaces under a
wall-clock budget (cap: 7 days), advancing the seed each round
and saving discovered corpus inputs after every round when
`--corpus-out` is set, so a long soak checkpoints corpus growth
continuously. A fuzz failure writes a crash artifact
(`crash-<surface>-<seed>-<iteration>.json`, input in base64)
to `--crash-dir` (default: `--corpus-out`) and propagates.

Long-soak operation (owner-run, defensive, own parsers only):

```sh
python3 -m hum_fuzz --soak --seconds 28800 --seed 2900 \
    --corpus-out /tmp/hum-soak-corpus \
    --crash-dir /tmp/hum-soak-crashes   # 8h soak
```

Resume/retain: review saved corpus inputs, copy the ones worth
keeping into `fuzz_corpus/<surface>/` (binary surfaces are
`.b64` text), and re-run; seeds load from the checked-in corpus
first. A crash artifact reproduces deterministically from its
surface/seed/iteration/input.

The test suite runs a bounded in-suite soak (2s budget, all
surfaces, corpus saved to a temp dir, corpus verified UTF-8
text, no crash artifact on success) plus a crash-artifact test
with an injected failure. For this release a 30s soak
(seed 2900, 26,472 executions, no failures) discovered new
line edges on every surface. Checked-in seeds must themselves
parse, so retention was restricted to accepted inputs: a
greedy subset of 7 small UTF-8 inputs was retained into
`fuzz_corpus/`, raising seed-corpus edge coverage where
accepted discoveries existed (envelope 130 -> 132, manifest
56 -> 62, sealed 31 -> 32, binary 186 -> 198). Surfaces whose
discoveries were all refused inputs, or accepted only at
archive scale (rosetta), gained no retained seed this round --
reported as measured, not padded.
