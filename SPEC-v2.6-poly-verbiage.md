# .hum v2.6 — poly-verbiage expansion (C++, PHP, HTML)

Status: additive release specification for package 2.6.0. The
frozen protocol specification remains SPEC-v1.8; no wire format,
envelope, register, or error-code change is introduced here.
This document specifies the three new codegen surfaces and their
honest verification levels. The constitutional spine is
unchanged: manifests are data, only registered tools run, writes
require owner approval, every call is audited, everything fails
closed, defensive only, identity outside self. No cryptography
is implemented in any new surface.

## 1. Common pipeline

All three targets consume the codegen IR (`hum_ir`, `hum-ir/1`)
exactly like the TypeScript/Rust/Go/C targets: manifest text →
`parse_manifest` → `build_ir` → emitter. No emitter re-parses
manifest text or type strings. Bounds and duplicate rejection
are enforced once in `build_ir`; identifier-conversion
collisions are emitter errors, never silent shadowing; wire tool
names, parameter names, and registers are emitted exactly as
declared; `channel` is derived once in the IR; generation is
deterministic (same IR, byte-identical output, no timestamps),
so checked-in examples are drift-checked by regeneration.

CLI: `python3 -m hum_codegen MANIFEST.hum --lang
{cpp,php,html,html-fragment} [--client Name] [-o OUT]`.

## 2. C++ target (`generate_cpp`, `cpp_type`)

Header-only C++17 skeleton client, standard library only,
mirroring the C target's semantics:

- The client class (in a snake_case namespace derived from the
  client name) is constructed with transport `std::function`s:
  `CallFn(tool, register_name, args_json, result_json) -> int`
  and `StreamFn(tool, register_name, args_json, item_fn) -> int`,
  where `ItemFn(item_json) -> int` is invoked once per streamed
  channel item. No networking is emitted.
- One nested typed args struct and one method per tool; channel
  tools are `stream_*` methods. Methods return `0` on success,
  the transport's nonzero status unchanged, or a negative
  generated status (`kErrBuffer = -2`, `kErrInvalid = -3`).
  A missing transport or item callback is `kErrInvalid`.
- Type mapping: `string` → `std::string`, `integer` →
  `std::int64_t`, `number` → `double`, `boolean` → `bool`,
  `array<T>`/`T[]` → `std::vector<T>` recursively, optional →
  `std::optional<T>` (`nullopt` means absent). Object, union,
  null/void, and unknown/domain types map to the generated
  `JsonText` struct (an optional JSON-text string; `nullopt`
  serialises as `null`; present text must be valid JSON, as in
  the C target) with a doc note naming the mapped type.
- Args serialise to JSON in the generated header with full
  string escaping (quote, backslash, control characters as
  `\b\f\n\r\t` or `\u00XX`; UTF-8 bytes pass through), bounded
  by `kMaxArgsBytes` (1 MiB). Serialisation fails closed —
  negative status, nothing sent — on cap overflow and on
  non-finite doubles. Results return as JSON text in a caller
  string (C++17 has no standard JSON value type).

### 2.1 C++ canonical binary codec (`sdk/cpp/hum_binary.hpp`)

A header-only C++17 implementation of the canonical binary
encoding v1 (SPEC-v1.6-binary.md), standard library only:

- `hum_binary::Value` covers the full data model; integers span
  the format's signed 128-bit range in portable C++17 (magnitude
  as four 32-bit limbs, no `__int128`), constructed from
  `int64_t` or exact decimal text (`integer_decimal`, range
  refused with `binary_too_large`, never clamped) and spelled
  back exactly (`int_decimal`).
- `encode` / `decode` / `encode_framed` / `decode_framed` /
  `signing_bytes` mirror the Rust SDK. The decoder is strict —
  overlong/non-minimal varints, duplicate or unsorted dict keys,
  trailing bytes, invalid UTF-8 (overlong forms, surrogates,
  above U+10FFFF), reserved tags, NaN/infinity/`-0.0` patterns,
  and over-cap inputs are refused with `BinaryError` codes
  identical to the Python reference. The encoder refuses
  non-finite floats, invalid UTF-8 strings/keys, duplicate dict
  keys, and over-cap values; `-0.0` normalises to `+0.0`.
  Caps match the other SDKs (16 MiB encoded, depth 64, 1M
  nodes/items, 1 MiB keys).
- `signing_bytes` returns the domain-separated bytes only; no
  hash or signature primitive is implemented.

Verification: compile-verified with g++
`-std=c++17 -Wall -Wextra -Werror` plus a runtime smoke test
(wire name/register exact, args JSON escaped, channel items
delivered, non-finite fails closed), and the binary codec
executes all 61 conformance binary vectors byte-for-byte in the
standalone runner (signing bytes pinned for the hash vector,
since the C++ standard library has no SHA-256 — the digest
itself is pinned by the Python/Go/TypeScript runs).

## 3. PHP target (`generate_php`, `php_type`)

PHP 8 skeleton client, no dependencies,
`declare(strict_types=1)`:

- One final typed args class per tool (promoted properties) and
  a final client class constructed with transport callables:
  `callable(string $tool, string $register, string $argsJson):
  string` and the stream form taking an additional item
  callable. Channel tools are `stream*` methods; the item
  callable is wrapped so a non-string item or a missing
  transport throws instead of being coerced.
- Type mapping: `string` → `string`, `integer` → `int`,
  `number` → `float`, `boolean` → `bool`, arrays and objects →
  `array` (element/value shape in the `@param` doc type, e.g.
  `list<list<float>>`, `array<string, mixed>`), optional →
  nullable (`null` means absent; `mixed` stays `mixed`).
  Unions and unknown/domain types degrade to `mixed` with a doc
  note, encoded as-is — PHP has a native JSON-able value model,
  so no JSON-text catch-all is needed. Object fields are cast
  to `object` when encoding so an empty object stays `{}`.
- Args serialise with `json_encode` (`JSON_UNESCAPED_SLASHES |
  JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR`) under a 1 MiB
  cap. Serialisation fails closed — exception, nothing sent —
  on non-finite numbers, invalid UTF-8, recursion, and cap
  overflow. Results return as JSON text; a non-string transport
  result throws.
- PHP class/method names are case-insensitive, so collisions
  are checked case-insensitively in addition to the exact-match
  IR discipline.

**Verification level: golden-output only.** The 2.6.0 build host
has no PHP interpreter and none was installed for this release,
so the generated PHP has not been executed or syntax-checked by
a PHP engine. Verified instead: deterministic generation,
golden hashes (sample/compound/empty), wire exactness, and the
fail-closed structure of the output. The conformance runner
lists `php` unavailable-with-reason. This is a named residual,
not an execution claim.

## 4. HTML surface (`generate_html`, `generate_html_components`)

A declarative manifest-rendering / web-component layer, fully
specified in `docs/HTML.md`:

- The fragment is `<hum-machine>` wrapping one `<hum-tool>` per
  tool (wire name, register, effect, return type as attributes;
  `data-channel="true"` for channel tools; doc as escaped text)
  wrapping one `<hum-param>` per parameter (wire name, declared
  type, boolean `required`, JSON `data-default` when declared).
  It contains no script and reads correctly unstyled.
- The page is a static, self-contained documentation rendering
  of the fragment with a fixed style block and the static
  element-definition script (`generate_html_script`): fixed
  text, no manifest interpolation, no `innerHTML`/`eval`/network,
  progressive enhancement only.
- Every manifest string is escaped for its attribute or text
  context; manifest data never enters a script, style, URL, or
  event-handler context. Hostile names/docs/defaults/titles
  cannot inject markup or script (negative-tested).
- The surface calls no tools and grants no authority; it is not
  an approval UI. The conformance runner lists `html`
  unavailable-with-reason (no codec or runtime to execute).

## 5. Conformance accounting

`tools/conformance_runner.py` now accounts for eight
implementations: `python` (all 173 vectors), `go` /
`typescript` / `rust` / `cpp` (the 61 binary vectors each,
byte-equality plus exact reject codes; every other section
skipped-with-reason), and `c` / `php` / `html`
(unavailable-with-reason, all vectors skipped). Skips are
listed with reasons and never counted as pass; `--strict`
fails on any skip. A missing toolchain is likewise
skipped-with-reason, never a silent pass.
