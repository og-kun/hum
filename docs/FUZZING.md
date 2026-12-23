# Fuzzing .hum parsers

`hum_fuzz.py` is a defensive, stdlib-only fuzz harness shipped for
owners to run against their own .hum parsers. It never executes
tools, never touches the network, and bounds every campaign
(iterations, input size, pool size, and wall-clock budget are all
capped). Nine surfaces are campaigned: envelope, manifest,
session hello, sealed, bundle, Rosetta, capability, binary, and
algorithm offer.

Every engine asserts the same invariants: a parser either accepts
or refuses with a structured error (a stable `code`, or the
documented `ValueError` family); any other exception type is a
fuzz failure. Integrity fields never validate after corruption,
the binary decoder accepts canonical form only, and resource caps
hold. A failure reports surface, seed, iteration, and the exact
input in base64, so it reproduces deterministically.

## Engines

### Seeded mutational (v1.7)

Deterministic mutation of the checked-in corpus in
`fuzz_corpus/<surface>/` (falling back to built-in seeds):

```sh
python3 -m hum_fuzz --seed 1700 --iterations 50000
python3 -m hum_fuzz --surface envelope --seed 1 --iterations 200000
```

The test suite runs 18,000 seeded cases
(`test_hum_v17_fuzz.py`).

### Coverage-guided

Line-edge coverage — `(file, previous line) -> (file, line)`
transitions inside the `hum*.py` parser modules, measured with
`sys.settrace` (no third-party coverage package) — feeds an
AFL-style corpus pool. Any input that discovers previously unseen
edges is retained as a mutation parent and scheduled by energy
(novelty and small size reward, decay per selection). Parents are
mutated and occasionally spliced (crossover) with another pool
entry. A warm-up execution keeps lazy-import lines out of the
edge set, so edges are parser behavior, not import behavior.

```sh
python3 -m hum_fuzz --guided --short            # CI mode, ~2s
python3 -m hum_fuzz --guided --iterations 20000 --json
python3 -m hum_fuzz --guided --surface binary \
    --iterations 100000 --corpus-out /tmp/hum-corpus
```

Iteration-bounded guided runs are deterministic for a given
seed. `--short` is 200 iterations per surface and runs in CI on
every push. `--corpus-out DIR` saves the retained pool under
`DIR/<surface>/` (deduped by content hash, bounded).

### Soak

Round-robin guided campaigns across all surfaces under a
wall-clock budget; the seed advances each round. Discovered
corpus inputs are saved when `--corpus-out` is set, and a fuzz
failure writes a `crash-<surface>-<seed>-<iteration>.json`
artifact (with the input in base64) before propagating.

```sh
python3 -m hum_fuzz --soak --short             # 5s smoke
python3 -m hum_fuzz --soak --seconds 3600 \
    --corpus-out /tmp/hum-soak-corpus           # 1h soak
python3 -m hum_fuzz --soak --seconds 28800 --seed 2900 \
    --corpus-out /tmp/hum-soak-corpus \
    --crash-dir /tmp/hum-soak-crashes           # 8h long soak
```

Long soak (v2.9, SPEC-v2.9-efficiency-verification.md): the
budget cap is 7 days; discovered corpus inputs are saved after
every round, so growth is checkpointed continuously, and a fuzz
failure writes `crash-<surface>-<seed>-<iteration>.json` (input
in base64) to `--crash-dir` (default `--corpus-out`) before
propagating. To retain growth, review the saved inputs and copy
the ones worth keeping into `fuzz_corpus/<surface>/` (binary
surfaces are `.b64` text); the next run seeds from the
checked-in corpus first. The test suite runs a bounded 2s soak
plus a crash-artifact test (`test_hum_v29.py`).

Soak runs follow the same seed sequence as guided runs but stop
where the clock says, so execution counts vary by machine; the
invariants do not. One guarantee does not vary: every surface
executes at least `SOAK_MIN_ITERATIONS_PER_SURFACE` (10) guided
iterations plus its seeds, even when earlier surfaces consume
the whole budget under load -- a surface still below that floor
runs exactly its remaining floor past the deadline (bounded by
`MAX_SOAK_MIN_ITERATIONS_PER_SURFACE`), so a short soak never
reports a surface with zero executions. Crash artifacts and
propagation work the same in that floor phase.

### Corpus minimization

Greedy set cover over line edges keeps the smallest subset of a
corpus whose combined coverage equals the whole, then
delta-debugging shrink reduces each kept input while preserving
its outcome class and full edge set (inputs over 16 KiB are kept
unshrunk). Coverage after minimization is therefore at least the
original's.

```sh
python3 -m hum_fuzz --minimize
python3 -m hum_fuzz --minimize --corpus-out /tmp/hum-min-corpus
```

## Corpus encoding (v2.3): text-complete

Binary-surface seeds (`binary`, `rosetta`) are stored as
`.b64` text files — base64 of the exact seed bytes, wrapped at
76 columns — so the checked-in corpus, and the publish tree,
is 100% UTF-8 text. `hum_fuzz.corpus_seeds` decodes `.b64`
back to the identical bytes (hash-pinned to the pre-v2.3
binary seeds in `test_hum_v23.py`); a malformed `.b64` file
fails closed with `ValueError`. Raw `.bin` files from older
corpora still load verbatim. `--corpus-out` saves binary
surfaces as `.b64` too, so a saved corpus is text and loads
back byte-identical.

## Honest limits

- Coverage is line-edge granularity inside the Python parser
  modules only; it does not see into OpenSSL/Go subprocess
  backends, and branch outcomes on a single line are one edge.
- `sys.settrace` slows execution roughly an order of magnitude;
  guided throughput is for depth, the seeded engine is for volume.
- The pool is in-memory and per-run; persistence is the saved
  corpus directory, which can be fed back by copying inputs into
  `fuzz_corpus/<surface>/` after review.
