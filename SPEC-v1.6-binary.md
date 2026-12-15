# .hum Canonical Binary Encoding — Specification v1 (package v1.6.0)

Status: shipped in 1.6.0 (`hum_binary.py`; Go/TypeScript/Rust
reference implementations in `sdk/go/humbinary.go`,
`sdk/typescript/hum-binary.ts`, `sdk/rust/hum_binary.rs`).
Additive only: envelope, sealed, session, bundle, Rosetta,
capability, and algorithm wire formats are unchanged, and a peer
that predates v1.6 behaves exactly as before. Golden vectors:
the `binary` section of `conformance/vectors.json` (61 vectors),
run by `python3 -m hum conformance` and by the cross-language
tests in `test_hum_v16_binary.py`.

This document is complete: a stranger can implement a conforming
encoder/decoder from it alone and reproduce every golden vector
byte-for-byte.

## 1. Why a second canonical form

Until v1.5 the only canonical byte form in .hum was canonical
JSON text. It is correct for signing, but:

- it is verbose on constrained or interplanetary links (quotes,
  colons, decimal digits, escaped strings);
- it cannot carry raw bytes without base64 inflation (+33%);
- its float spelling is the host language's decimal formatting
  (Python `repr` in the reference), which other languages do not
  reproduce exactly — a latent cross-language signing hazard;
- integers beyond 2^53 lose exactness in JSON consumers that
  parse numbers as binary64.

The canonical binary form fixes all four: compact, raw bytes as
a first-class type, floats pinned to their bit pattern, integers
exact in every substrate. Canonical JSON remains the form for
existing signatures and ids; §9 keeps the two domains disjoint.

## 2. Data model

A value is exactly one of:

| type    | meaning                                             |
|---------|-----------------------------------------------------|
| null    | the absence of a value                              |
| bool    | false / true (never an integer)                     |
| int     | signed integer, **−2^127 .. 2^127−1** (§4)          |
| float   | finite IEEE 754 binary64 (§5)                       |
| string  | Unicode text, UTF-8 on the wire, unnormalised (§6)  |
| bytes   | raw byte string (never a string)                    |
| list    | ordered sequence of values                          |
| dict    | string keys → values, one entry per key             |

Nothing else is a value. Tuples, sets, objects, dates, decimals,
and language-specific types are refused at encode time, never
coerced. A boolean is never an integer; `1` and `1.0` are
different values with different encodings; `b"a"` and `"a"` are
different values with different encodings.

## 3. Encoding

Every value is one tag byte followed by a tag-specific body.
There are no optional fields, no padding, and no alternate
spellings: **one value, one byte string.**

| tag    | type   | body                                                        |
|--------|--------|-------------------------------------------------------------|
| `0x00` | null   | *(empty)*                                                   |
| `0x01` | false  | *(empty)*                                                   |
| `0x02` | true   | *(empty)*                                                   |
| `0x03` | int    | zigzag varint (§3.1, §4)                                    |
| `0x04` | float  | 8 bytes, IEEE 754 binary64, big-endian (§5)                 |
| `0x05` | string | uvarint byte-length, then UTF-8 bytes (§6)                  |
| `0x06` | bytes  | uvarint length, then raw bytes                              |
| `0x07` | list   | uvarint item-count, then each item (tag + body)             |
| `0x08` | dict   | uvarint entry-count, then entries (§3.2)                    |
| `0x09`–`0xFF` | — | **reserved**: encoders never emit, decoders refuse      |

The encoding is self-delimiting: a decoder reading one value
consumes exactly its bytes. A top-level encoding is exactly one
value; trailing bytes are an error (§7).

### 3.1 Varints

All lengths, counts, and the integer body use **unsigned LEB128**:
7 bits per byte, least-significant group first, high bit set on
every byte except the last. Encodings must be **minimal**: the
most-significant group is never zero unless the value is zero
itself (spelled as the single byte `0x00`). A varint is at most
19 bytes (19×7 = 133 ≥ 128); a 20th byte, a non-minimal spelling
(e.g. `80 00` for 0), or a value over the limit for its context
(§7 caps) is refused.

Examples: `0 → 00`, `63 → 3f`, `64 → 40`, `127 → 7f`,
`128 → 80 01`, `300 → ac 02`, `16384 → 80 80 01`.

### 3.2 Dict entries

Entries are sorted by **ascending UTF-8 key bytes** (bytewise
lexicographic; the empty key sorts first). Each entry is:
uvarint key byte-length, key UTF-8 bytes (no tag), then the
value (tag + body). Duplicate keys cannot be spelled: keys are
strictly increasing, and a decoder refuses any entry whose key
is ≤ its predecessor.

Note the sort is by UTF-8 bytes, not by code point or locale:
`"Z"` (0x5A) < `"a"` (0x61) < `"é"` (0xC3 0xA9). For valid UTF-8
this coincides with code-point order, but implementations must
compare bytes, because that is what is on the wire.

### 3.3 Worked examples

```
null                 00
true                 02
0                    03 00
-1                   03 01
1                    03 02
64                   03 80 01
1.0                  04 3f f0 00 00 00 00 00 00
"hum"                05 03 68 75 6d
b"\x00\xff"          06 02 00 ff
[1, "a", null]       07 03 03 02 05 01 61 00
{"b":1,"a":[true,null]}
                     08 02 01 61 07 02 02 00 01 62 03 02
```

The golden vectors carry 43 encode cases (every tag, integer and
float boundaries, Unicode edges, an envelope-shaped dict), one
framed case, one domain-hash case, and 16 rejection cases.

## 4. Integers: signed 128-bit, zigzag

The integer body is the **zigzag** mapping encoded as a uvarint:
`n ≥ 0 → 2n`, `n < 0 → −2n−1` (so 0,−1,1,−2,2 → 0,1,2,3,4).
Small magnitudes stay one byte.

**Range: −2^127 .. 2^127−1 inclusive.** The zigzag form then
fits in unsigned 128 bits (max 2^128−1, for −2^127), at most
19 varint bytes with the last byte ≤ `0x03`.

Why bounded, and why 128: arbitrary precision was rejected
deliberately. A bound every substrate holds *exactly* — Python
`int` (checked), Go `math/big` or manual 128-bit, TypeScript
`BigInt`, Rust `i128`, C `__int128`, future/embedded machines —
beats a range only some machines can represent, where a value
one peer signs another peer cannot even parse. 128 bits covers
counters, nanosecond timestamps, 64-bit ids, and 128-bit ids
with room to spare. Encoders refuse out-of-range integers
(`binary_int_range`); decoders refuse zigzag values above
2^128−1. Magnitudes beyond the range travel as `bytes`/`string`
at the application layer, or under a future reserved tag claimed
by a later version of this spec — never by silent extension.

## 5. Floats: pinned IEEE 754 binary64

The float body is the exact 8-byte big-endian IEEE 754 binary64
bit pattern. Rules:

- **NaN and ±infinity are refused** on encode and on decode
  (exponent field all-ones). They have no canonical payload (NaN
  has 2^53−2 spellings) and no place in a signed envelope;
  canonical JSON already refuses non-finite numbers.
- **−0.0 normalises to +0.0** on encode; the −0.0 bit pattern
  (`80 00 00 00 00 00 00 00`) is refused on decode as
  non-canonical. Zero has one spelling.
- Every other finite pattern — subnormals included, down to
  5×10^−324 (`00 00 00 00 00 00 00 01`) — round-trips
  bit-exactly. No decimal conversion occurs anywhere, so no
  language's float formatting can drift the bytes.
- A float is never an integer: `1.0` (`04 3ff0…`) and `1`
  (`03 02`) differ, and decoders return distinct types.
  TypeScript spellers must use `bigint` for integers and
  `number` for floats; that distinction is the point.

## 6. Strings: UTF-8, unnormalised

String bodies and dict keys are UTF-8 bytes. **No Unicode
normalisation is applied in either direction**: `é` (U+00E9) and
`e` + combining acute (U+0065 U+0301) are different strings with
different encodings, astral-plane characters and a leading
U+FEFF are preserved byte-for-byte, and control characters ride
raw (no escaping exists to get wrong). Normalisation would make
distinct strings collide under one signature, so it is refused
as a concept, not merely omitted.

Decoders must validate UTF-8 **strictly**: overlong forms
(e.g. `c0 80`), encoded surrogates (CESU-8, e.g. `ed a0 80`),
code points above U+10FFFF, and truncated sequences are refused
(`binary_bad_utf8`). Encoders refuse strings containing lone
surrogates, which have no UTF-8 spelling. (Implementation trap,
caught by the golden vectors: JavaScript `TextDecoder` strips a
leading U+FEFF by default — `ignoreBOM: true` is required;
`TextEncoder` silently replaces lone surrogates with U+FFFD —
they must be checked before encoding.)

## 7. Caps and the strict decoder

Caps are part of the format. A conforming encoder never emits,
and a conforming decoder always refuses, anything beyond:

| cap                     | limit        |
|-------------------------|--------------|
| total encoded size      | 16,777,216 B (16 MiB) |
| container nesting depth | 64           |
| total values (nodes)    | 1,000,000    |
| items/entries per container | 1,000,000 |
| one dict key            | 1,048,576 B  |
| one string/bytes        | bounded by total size |

Callers may *lower* size/depth/node caps per call, never raise
them. Depth counts nested containers: 64 nested lists are legal,
65 are refused, on encode and decode alike (which also makes
cyclic structures fail closed instead of hanging).

A conforming decoder refuses, with a structured error and no
partial result:

- empty input, or input ending mid-value (`binary_truncated`);
- trailing bytes after the top-level value (`binary_trailing`);
- reserved/unknown tags (`binary_bad_tag`);
- non-minimal or overlong varints, duplicate or unsorted dict
  keys, the −0.0 pattern (`binary_noncanonical`);
- NaN/infinity float patterns (`binary_float`);
- invalid UTF-8 in strings/keys (`binary_bad_utf8`);
- any cap exceeded (`binary_too_large`, `binary_too_deep`).

Resource safety is normative, not advisory: every length/count
is checked against its cap **and against the bytes actually
remaining** before allocating or recursing (a list count larger
than the remaining bytes, or a dict count larger than half of
them, is truncated by construction, since every item is ≥1 byte
and every entry ≥2). Hostile input therefore cannot force
unbounded allocation, deep recursion, or a hang. The fuzz
property the reference is tested against: *any* byte string
either fails with a structured error or decodes to a value whose
re-encoding is byte-identical to the input.

Error codes (stable strings; branch on code, not prose):
`bad_binary`, `binary_type`, `binary_int_range`, `binary_float`,
`binary_bad_utf8`, `binary_bad_tag`, `binary_noncanonical`,
`binary_truncated`, `binary_trailing`, `binary_too_large`,
`binary_too_deep`, `bad_binary_frame`. All four reference
implementations return these same codes.

## 8. Framing (optional carriage)

For links that need message boundaries, a value may be framed:

```
"HUMB"  0x01  uvarint(payload-length)  payload
 4 B     1 B                            canonical encoding
```

Magic `48 55 4d 42`, version byte `0x01`, minimal-uvarint
length exactly equal to the remaining bytes. Framing is
carriage, not part of the canonical form: hashes and signatures
never cover it, and a framed and unframed spelling of one value
are the same value. Unknown frame versions are refused
(`bad_binary_frame`); a future version claims a new version
byte, never a reinterpretation of `0x01`.

## 9. Domain separation: hashing and signing

Every hash or signature over the binary canonical form covers

```
".hum/binary-canonical/v1" || 0x00 || encode(value)
```

(ASCII prefix, one NUL byte, then the encoding.) Canonical JSON
carries no prefix, so the two signing domains are disjoint by
construction: a signature made over one form cannot verify over
the other, even for the same value and key. This is tested by
transplanting signatures between domains in both directions.

Reference helpers (Python; equivalents in each SDK):
`signing_bytes(value)`, `hash_value(value)` (SHA-256 hex of the
signing bytes), `sign_value_hmac` / `verify_value_hmac`
(HMAC-SHA256, constant-time compare). Only standard-library
`hashlib`/`hmac` — no hand-rolled cryptography, as everywhere
in .hum. Identity (Ed25519) signing over `signing_bytes` composes
the same way when a caller needs it.

## 10. Integration with envelopes and bundles (additive)

Existing wire formats are untouched. What v1.6 ships:

- **Adapters**: `envelope_to_binary` / `binary_to_envelope` and
  `bundle_to_binary` / `binary_to_bundle` (optionally framed).
  Decoding refuses a non-object top level; the decoded dict then
  goes through the usual envelope/bundle validation — binary
  carriage changes no validation rule. A binary-carried envelope
  may hold `bytes` values JSON cannot; receivers validate as
  usual and refuse what their policy refuses.
- **`sig_bin`**: an envelope may carry an HMAC over the
  domain-separated binary form of every field except `sig_bin`
  itself (`sign_envelope_binary` / `verify_envelope_binary`),
  parallel to `sig` over canonical JSON. The two cannot be
  substituted for each other (§9).
- **`bundle_core_hash_binary`**: domain-separated SHA-256 of a
  bundle's immutable core in binary form — a different id from
  the JSON-canonical `bundle_id`, never interchangeable.

Deliberately **not** done: no `payload_encoding` field in bundle
format "1" and no binary mode in the envelope transport. Bundle
format "1" validators refuse unknown fields, so naming the
encoding on the wire is a future format revision's job; the
documented integration point is a `payload_encoding:
"hum-binary-v1"` field in that revision, with this spec as the
encoding it names. Shipping the module, vectors, and tested
adapters first means that revision is a field addition, not a
new encoding design.

## 11. JSON notation (vectors and JSON carriage)

Golden vectors spell values in JSON. Plain JSON covers null,
bool, safe-range int (|n| ≤ 2^53−1), string, list, dict; values
JSON cannot spell exactly use tagged single-key objects:

| notation                    | value                        |
|-----------------------------|------------------------------|
| `{"$int": "-123…"}`         | integer, decimal string      |
| `{"$float_bits": "3ff0…"}`  | float, 16 hex digits of bits |
| `{"$bytes": "00ff"}`        | bytes, hex                   |
| `{"$dict": [[k, v], …]}`    | dict that would collide with a tag |

Plain JSON floats are refused in notation (spell `$float_bits`,
so no decimal rounding creeps in), as are plain ints outside
the safe range. Notation is **not** a wire format and is never
signed; it exists so vectors and JSON tooling can name every
value losslessly (`to_json_notation` / `from_json_notation`).

## 12. Implementations and conformance

| language   | file                              | int spelling | dict spelling |
|------------|-----------------------------------|--------------|---------------|
| Python     | `hum_binary.py`                   | `int` (checked) | `dict`     |
| Go         | `sdk/go/humbinary.go`             | `*big.Int`   | `map[string]any` |
| TypeScript | `sdk/typescript/hum-binary.ts`    | `bigint` (float: `number`) | `Map` (encode also accepts plain object) |
| Rust       | `sdk/rust/hum_binary.rs`          | `i128`       | `Vec<(String, Value)>` |

All four are standard-library only, return the §7 error codes,
and are run against all 61 golden vectors in the test suite
(encode byte-equality, decode→encode byte-identity, rejection
codes, framed form, domain hash where the stdlib has SHA-256).
Tests skip with a stated reason only when a toolchain is absent.

A new implementation conforms iff it reproduces every `encode`
vector's hex, rejects every `reject` vector with the named code,
and satisfies the §7 fuzz property.

## 13. Measured size and throughput

`benchmarks/binary_overhead.py`, build machine, 2026-12-14.
Sizes are exact; throughput is the Python reference in-process
(canonical-JSON decode is `json.loads`, the closest existing
equivalent — there is no strict canonical-JSON decoder):

| payload            | binary | canonical JSON | smaller |
|--------------------|--------|----------------|---------|
| envelope           | 158 B  | 205 B          | 22.9%   |
| bundle             | 510 B  | 634 B          | 19.6%   |
| 1 KiB bytes blob   | 1,062 B | 1,414 B (base64) | 24.9% |
| 100-row table      | 3,613 B | 5,102 B       | 29.2%   |

Throughput, honestly: the Python binary encoder/decoder runs
~33,600 / ~32,000 ops/s on the envelope and ~1,100 / ~1,000
ops/s on the 100-row table, versus ~80,300 / ~212,800 and
~4,100 / ~16,800 for canonical JSON — the C `json` module is
faster than this pure-Python reference, decode especially. The
binary form's win in v1.6 is size, exactness (floats, big ints,
raw bytes), and cross-language byte identity, not Python speed.
Compiled implementations (Go/Rust) are not benchmarked here;
claiming their numbers without measuring them would break the
honest-limits rule.

## 14. Honest limits

- **No compression.** Repeated keys/strings are spelled every
  time; a dictionary/compression layer is future work, and would
  be carriage (§8-style), never part of the canonical form —
  compression choices must not change signed bytes.
- **No streaming decoder.** Values decode whole, under the caps.
  A 16 MiB cap is the streaming story for now: fragment above
  this layer (bundles already do).
- **128-bit integer bound** (§4) and **finite floats only** (§5)
  are refusals some applications will feel; both are deliberate
  and fail closed with named codes rather than degrading.
- **Wire integration is adapter-level** (§10): no transport or
  bundle-format field names the binary form yet.
- **Python throughput** trails C `json` (§13); the reference
  optimises for strictness and clarity, not speed.
- Reserved tags and the frame version byte are the extension
  points; anything claiming them needs a new version of this
  spec and new golden vectors.
