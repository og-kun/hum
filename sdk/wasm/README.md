# .hum WASM binary codec

The canonical binary codec (format 1, SPEC-v3.0 section 6) for
WebAssembly hosts — browsers, edge workers, embedded runtimes —
so a machine with no Python/Go/Rust process can still produce and
check byte-identical .hum encodings.

## Status at 3.1.0: ready to build, target not installed offline

Measured on the 3.1.0 build machine (2026-12-16), precisely:

- Rust toolchain present (rustc/cargo 1.100.1, workspace
  toolchain), Node present (v24) for verification.
- **Missing: the `wasm32-unknown-unknown` std component.** Only
  `x86_64-unknown-linux-gnu` is installed
  (`rustup target list --installed`); compiling even a `no_std`
  probe for wasm32 fails `can't find crate for core`. No
  wasm-bindgen/js-sys/web-sys crates are in the offline cargo
  cache, and no wasm-pack/wasm-bindgen CLI is installed.
- Nothing was installed to close that gap: installs are the
  owner's call, and this release makes no WASM execution claim.

What ships instead, ready the moment the target exists:

- `Cargo.toml` — dependency-free crate (`cdylib` + `rlib`),
  release profile tuned for size, target/ABI metadata.
- `.cargo/config.toml` — `cargo hum-wasm` alias carrying the
  wasm32 target (native `cargo test` stays host-targeted).
- `src/lib.rs` — the codec (`sdk/rust/hum_binary.rs` included by
  path, unmodified) behind a raw C ABI over linear memory, plus
  a strict JSON-notation bridge. **The same source is compiled
  and unit-tested natively** (`rustc --test src/lib.rs` in the
  test suite): notation parsing/refusals, serializer round-trip,
  and the ABI buffer protocol are proven on the host target.
  Only the wasm32 codegen step is unexercised.
- `build.sh` — offline build; if the target is absent it names
  the one missing piece and exits nonzero. It installs nothing.
- `verify.mjs` — Node verifier: runs all 61 binary conformance
  vectors through the built `.wasm` (encode/framed byte equality,
  signing-bytes SHA-256, reject codes, decode/re-encode fixed
  point) and exits nonzero on any miss.

To build and verify (one online step, owner-run):

```sh
rustup target add wasm32-unknown-unknown   # one-time
sdk/wasm/build.sh                          # offline
node sdk/wasm/verify.mjs                   # 61/61 expected
```

No other pieces are needed: no crates, no wasm-bindgen, no
wasm-pack. That is deliberate — the ABI is raw C, so the offline
crate set never has to grow for WASM.

## ABI

Values cross as JSON notation text (the `hum_binary`
`to_json_notation` spelling: plain JSON plus `$int`,
`$float_bits`, `$bytes`, `$dict` tags; plain floats refused).

| Export | Meaning |
|---|---|
| `hum_wasm_abi_version() -> u32` | ABI version, currently 1 |
| `hum_wasm_alloc(len) -> ptr` | host input buffer (null if out of bounds) |
| `hum_wasm_dealloc(ptr, len)` | free an input buffer |
| `hum_wasm_encode(ptr, len, mode) -> result` | notation text → binary; mode 0 canonical, 1 framed, 2 signing bytes |
| `hum_wasm_decode(ptr, len, mode) -> result` | binary → notation text; mode 0 plain, 1 framed |
| `hum_wasm_free_result(result)` | free a result buffer, exactly once |

A result buffer is `[u32 total_len][u32 status][payload]`,
little-endian. Status 0: payload is the output. Status 1:
payload is UTF-8 JSON `{"code": ..., "error": ...}` carrying the
same structured code every .hum surface emits. Inputs are capped
at the codec's 16 MiB bound; malformed notation, duplicate keys,
and non-canonical binary are refused, never repaired.

`verify.mjs` is the reference host-side caller; copy its `call`
helper.
