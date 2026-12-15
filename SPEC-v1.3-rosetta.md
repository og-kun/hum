# .hum Rosetta Archival Format Specification v1.3

Status: v1.3.0. This document specifies the self-describing archival
format in `hum_rosetta.py` (format version `hum_rosetta` `"1"`): a
single bytes artifact that embeds everything a future machine with
zero context needs to decode it — "the half of humanity that never
left," still working after humans are gone. Conformance: the
`rosetta` section of `conformance/vectors.json`, run by
`hum conformance`. The archive itself embeds a bootstrap primer and
the .hum specification essentials, so this document is the
maintainer-facing companion, not a prerequisite for decoding.

## 1. Principles

- **Self-describing in layers, most primitive first.** Banner
  (tally marks), bootstrap primer, specification essentials, worked
  examples, manifest, payload, mirrors, primer again in a second
  encoding, trailer. A decoder needs arithmetic and pattern
  matching; each layer teaches the next.
- **Fail closed.** Damage that redundancy cannot repair raises a
  structured `RosettaError`. Wrong bytes are never returned
  silently; every repair is reported (`recovered` / `issues`).
- **Payloads are data.** Entries (manifests, envelopes, bundles,
  identity records, audit logs, arbitrary bytes) are returned as
  bytes. This layer never executes, imports, approves, or writes
  them to files; entry names are validated against path traversal.
- **No hand-rolled cryptography.** Integrity is SHA-256 from
  `hashlib`. The error-correcting code is repetition plus XOR
  parity — not cryptography — and is fully specified in the primer
  so it can be re-derived.
- **No compression, deliberately.** A compressor is one more exact
  algorithm a future decoder must re-derive, and compressed data
  turns one flipped byte into a long run of wrong output. Raw bytes
  localise damage to its 4096-byte block. The cost is size (§8).
- **Deterministic, clock-free.** Same entries and caller-supplied
  hint/note give a byte-identical archive. No clock is read; the
  only time field is an optional caller-supplied `creation_hint`
  string that nothing interprets.
- **Standalone.** `hum_rosetta.py` imports only the standard
  library, not even `hum`, so it can be lifted out and read alone.
  Its canonical JSON is byte-identical to `hum._canonical` for the
  values used here (tested).

## 2. Archive layout

```
banner (ASCII, tally marks + reading instructions)
primer-ascii      copy 0   bootstrap primer, ASCII text
spec-essentials   copy 0   .hum specification essentials
examples          copy 0   worked examples, canonical JSON
manifest          copy 0   canonical JSON manifest (§4)
entry:<name>      copy 0   one section per payload entry, name-sorted
parity            copy 0   XOR parity block (§5)
spec-essentials   copy 1   mirror
examples          copy 1   mirror
manifest          copy 1   mirror
parity            copy 1   mirror
primer-numeric    copy 0   primer as 3-digit decimal byte values
trailer x2                 duplicated end line (§3)
```

Mirrors are separated from primaries so localised damage hits at
most one copy. The primer's two encodings are each other's mirror,
at opposite ends of the archive, instead of mirroring both.

## 3. Framing

A section is exactly:

```
@@HUM-ROSETTA-SECTION 1 name=NAME copy=C length=L sha256=H
<exactly L bytes of body>
@@END-SECTION NAME C
```

`NAME` uses letters, digits, and `. _ / : -` (no spaces); `C` is 0
or 1; `L` is the decimal body length; `H` is the SHA-256 hex of the
body only. One newline follows the body, then the footer line.
Bodies may contain any bytes, including header-like text: parsers
skip a structurally intact body by length, never by pattern
matching inside it. A record whose framing is damaged is noted and
scanning resumes at the next magic, so a destroyed header costs at
most that copy.

The trailer line, written twice at the very end:

```
@@HUM-ROSETTA-END 1 length=T sha256=H sections=S
```

`T` is the byte count before the first trailer line, `H` its
SHA-256 (whole-archive hash), `S` the section count. No trailer at
the end — truncation or trailing garbage — always fails closed
(`truncated_archive`). Loss of one duplicate trailer, or a
whole-hash/length mismatch, is detected and reported; section
hashes then arbitrate recovery, and strict mode
(`read_archive(..., recover=False)`) refuses on any issue.

## 4. Primer, specification, examples, manifest

**Primer** (~7.8 KB ASCII): counting from tally marks, decimal
positional notation, bits/bytes/hex, the ASCII table, UTF-8
summary, the numeric encoding, framing grammar, SHA-256 in full
(padding, message schedule, round functions, all 64 K constants and
initial H, empty/`abc` check values), the JSON data model and
canonical form, mirror/parity repair rules, a numbered decode
procedure, and the resource limits. It is stored twice: as ASCII
at the head and as fixed-width 3-digit decimal byte values
(`072085077` = `HUM`) at the tail. The reader cross-checks the two
encodings and can rebuild either from the other, verifying against
the manifest hash.

**Specification essentials** (~8.6 KB ASCII, mirrored): the
constitutional spine, registers/effects/lattice, manifest grammar,
envelope format and validation, canonical encoding and signing,
identity/sealing/session summary, the full error-code registry,
the bundle format summary, the capability model, and versioning —
enough to implement a conforming peer's data formats and safety
spine. It is a faithful condensation, not the full prose specs.

**Examples** (canonical JSON, mirrored): golden vectors — SHA-256
of known inputs, canonical JSON inputs/outputs with hashes, a
manifest with expected tool names/registers/effects, an error
reply, an XOR parity example, a framing header/footer example, and
the primer-numeric example. A stranger implementation self-tests
against these before trusting its decoder.

**Manifest** (canonical JSON, mirrored) fields, exactly:
`hum_rosetta` (`"1"`), `hum_version`, `migration_note`,
`creation_hint` (string or null), `block_size` (4096),
`payload_size`, `payload_sha256`, `parity_sha256`, `block_sha256`
(one hash per padded payload block), `critical_sha256`
(primer-ascii, primer-numeric, spec-essentials, examples), and
`entries` (name-sorted `{name, kind, size, sha256}`; kind one of
manifest, envelope, bundle, identity, audit, data). Unknown
versions, unknown/missing fields, unsorted or duplicate entries,
and size/hash inconsistencies fail closed. Both intact manifest
copies must agree byte for byte, else `ambiguous_archive`. The
manifest arbitrates every other section: a copy is accepted only
if its hash matches both its header and the manifest.

## 5. Integrity and error correction

Hashes: per-section (header), per-entry, per-payload-block,
whole-payload, critical sections (in the manifest), and
whole-archive (trailer) — all SHA-256.

Redundancy, in order of use:

1. **Mirrors** (repetition code): spec, examples, manifest, and
   parity each appear twice, separated. Hash arbitrates which copy
   is good.
2. **Primer dual encoding**: ASCII and numeric rebuild each other.
3. **XOR parity**: entry bodies joined in manifest order form the
   payload, cut into 4096-byte blocks (last zero-padded). The
   parity body is one 4096-byte block, byte *j* the XOR of byte *j*
   of every block. Verified blocks are harvested even from a
   damaged entry body; if exactly one block is bad or missing it is
   reconstructed as parity XOR all good blocks and re-verified
   against its manifest hash.

Recovery contract: one damaged critical copy, one damaged primer
encoding, one damaged payload block, one lost duplicate trailer,
and combinations that still leave a good source for every needed
piece are repaired and reported. Damage beyond that — both
manifest copies, both primer encodings, two payload blocks, a
payload block plus both parity copies, truncation — raises
`unrecoverable_archive` / `truncated_archive`. Seeded random
single-byte mutations and truncations are tested to never return
wrong data.

## 6. API

```python
from hum_rosetta import create_archive, read_archive, \
    extract_entries, verify_archive

archive = create_archive([
    {"name": "manifest.hum", "kind": "manifest", "data": text},
    {"name": "audit/log.jsonl", "kind": "audit", "data": raw},
], creation_hint=None)          # bytes, deterministic
result = read_archive(archive)  # .entries .entry_kinds .manifest
                                # .primer .spec .examples
                                # .recovered .issues .intact
entries = extract_entries(archive)          # {name: bytes}
report = verify_archive(archive)            # non-raising dict
strict = read_archive(archive, recover=False)  # any damage raises
```

`create_archive` also accepts a mapping `name -> bytes/str` or
`(name, data)` pairs. Error codes: `rosetta_error`, `bad_archive`,
`bad_rosetta_version`, `truncated_archive`, `corrupt_archive`,
`unrecoverable_archive`, `ambiguous_archive`, `archive_too_large`,
`bad_entry`, `bad_manifest_section`, `primer_mismatch`.

## 7. Resource bounds

Archive ≤ 64 MiB, entries ≤ 4096, entry ≤ 16 MiB, payload ≤ 32 MiB,
section body ≤ 16 MiB, manifest ≤ 4 MiB, names ≤ 256 chars (no
`..` component, no leading `/`, no `//`), section headers ≤ 8192
occurrences, header line ≤ 512 bytes. Hostile archives — random
bytes, huge declared lengths, magic floods, deeply nested JSON —
raise structured errors without unbounded allocation (tested). No
compression means no decompression-bomb surface at all.

## 8. Measured numbers (this machine, 2026-12-14)

`benchmarks/rosetta_overhead.py`, single-entry archives:

| payload | archive | overhead | create | verify/read |
|---|---|---|---|---|
| 0 B | 56,394 B | fixed cost | ~4,900 ops/s | ~1,800 ops/s |
| 1 KiB | 65,765 B | 64.22× | ~3,500 ops/s | ~2,100 ops/s |
| 64 KiB | 132,294 B | 2.02× | ~1,400 ops/s | ~1,000 ops/s |
| 1 MiB | 1,147,508 B | 1.09× | ~86 ops/s | ~70 ops/s |

The fixed ~56 KB is the primer in two encodings, the spec and
examples mirrored, and parity. That is the honest price of
self-description: a Rosetta archive is for preserving artifacts
that must outlive their context, not for per-message transport
(envelopes and bundles already do that). Overhead falls below 2×
once the payload passes ~64 KiB and approaches 1.09× at 1 MiB.
Conformance: 8 new `rosetta` vectors (deterministic archive hashes
pinned, primer-numeric, parity, truncation, repair); suite 88/88.
Tests: `test_hum_v13_rosetta.py` (30 tests).

## 9. Honest limits

- **Hashes detect rot, they do not authenticate.** Anyone can mint
  a fresh valid archive with different entries. Authenticity needs
  a signature over the manifest (machine identity exists for this);
  v1.3 deliberately does not add one, so an archive's provenance is
  the owner's responsibility, exactly as with hash-only bundles.
- **The stranger proof has a stated scope.** The test-suite stranger
  decoder is an independent implementation of the primer's framing,
  manifest, and parity rules, and a second test rebuilds SHA-256
  from the constants printed in the primer. That proves the format
  is mechanically self-describing. It does not prove a mind with no
  English, no arithmetic, or no pattern matching could bootstrap:
  the numeric primer removes the character-encoding assumption,
  not the language or arithmetic ones. The tally-mark banner is a
  gesture at that deeper bootstrap, not a solution to it.
- **One parity block repairs one block.** Two damaged payload
  blocks, or damage spanning a block boundary in two places, is
  beyond redundancy and fails closed. Stronger codes
  (Reed–Solomon) would repair more at the cost of a longer primer
  derivation; repetition + XOR was chosen for re-derivability.
  Owners who need more should store multiple archives.
- **Localised-damage assumption.** Mirrors protect against damage
  that hits one region. Corruption spread evenly across the whole
  artifact (e.g. every Nth byte) defeats all copies and fails
  closed — detected, never silently wrong.
- **The embedded spec is essentials, not everything.** Transport
  details, session state machines, and codegen are summarised or
  omitted; a stranger can implement conforming data formats and
  the safety spine from the archive, and would need the full specs
  (themselves archivable as entries) for byte-exact behaviour in
  every corner.
- **Size.** ~56 KB fixed overhead is real. Small artifacts are
  better preserved by archiving many of them together.
- **No confidentiality.** Entries are plaintext. Seal before
  archiving if the payload needs secrecy; sealed envelopes and
  bundles archive as opaque entries unchanged.

## 10. Migration

Format `"1"` is frozen: primer, framing, and hashes in a format-1
archive never change meaning. The manifest carries a
`migration_note` field stating this. A future format 2 must keep a
format-1 reader; unknown versions fail closed rather than being
guessed at.
