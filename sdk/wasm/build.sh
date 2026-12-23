#!/bin/sh
# Build the .hum WASM binary codec (v3.1). Offline: this script
# never installs anything. If the wasm32 target std component is
# absent it says exactly what is missing and exits nonzero --
# installing it is a one-time, owner-run, online step:
#   rustup target add wasm32-unknown-unknown
# After that, this build and verify.mjs run fully offline.
set -eu
cd "$(dirname "$0")"

TARGET=wasm32-unknown-unknown
export CARGO_NET_OFFLINE=true

if ! command -v cargo >/dev/null 2>&1; then
    echo "missing: cargo (Rust toolchain) not on PATH" >&2
    exit 1
fi
if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "$TARGET"; then
        echo "missing: rust target $TARGET (std component not installed)" >&2
        echo "install once, online, as the owner:" >&2
        echo "  rustup target add $TARGET" >&2
        echo "no other pieces are needed: no crates, no wasm-bindgen," >&2
        echo "no wasm-pack -- the ABI is raw C over linear memory." >&2
        exit 1
    fi
fi

cargo build --release --offline --target "$TARGET"
ARTIFACT="target/$TARGET/release/hum_wasm.wasm"
cp "$ARTIFACT" hum_wasm.wasm
echo "built: sdk/wasm/hum_wasm.wasm ($(wc -c < hum_wasm.wasm) bytes)"
echo "verify: node sdk/wasm/verify.mjs   (61/61 binary vectors)"
