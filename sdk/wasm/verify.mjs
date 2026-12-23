// Verify the .hum WASM binary codec against the 61 binary
// conformance vectors (v3.1). Run after ./build.sh:
//   node sdk/wasm/verify.mjs [path/to/hum_wasm.wasm]
// Exits nonzero unless every vector passes byte-for-byte
// (encode/framed/signing-bytes hash) or refuses with the exact
// structured code (reject vectors). No dependencies.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const wasmPath = process.argv[2] || join(here, "hum_wasm.wasm");
const vectorsPath = join(here, "..", "..", "conformance",
                         "vectors.json");

const bytes = readFileSync(wasmPath);
const { instance } = await WebAssembly.instantiate(bytes, {});
const ex = instance.exports;
if (ex.hum_wasm_abi_version() !== 1) {
  throw new Error("unexpected hum_wasm ABI version");
}

function call(fn, input, mode) {
  const ptr = ex.hum_wasm_alloc(Math.max(input.length, 1));
  if (!ptr && input.length > 0) throw new Error("alloc failed");
  new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
  const result = fn(ptr, input.length, mode);
  ex.hum_wasm_dealloc(ptr, Math.max(input.length, 1));
  // Re-read memory: the call may have grown it.
  const view = new DataView(ex.memory.buffer);
  const total = view.getUint32(result, true);
  const status = view.getUint32(result + 4, true);
  const payload = new Uint8Array(
    ex.memory.buffer, result + 8, total - 8).slice();
  ex.hum_wasm_free_result(result);
  return { status, payload };
}

const encode = (notation, mode) => call(
  ex.hum_wasm_encode, new TextEncoder().encode(notation), mode);
const decode = (data, mode) => call(ex.hum_wasm_decode, data, mode);
const hex = (buf) => Buffer.from(buf).toString("hex");
const unhex = (text) => Buffer.from(text, "hex");

const doc = JSON.parse(readFileSync(vectorsPath, "utf8"));
const vectors = doc.binary;
let passed = 0;
const failures = [];
for (const vector of vectors) {
  try {
    if (vector.kind === "reject") {
      const { status, payload } = decode(unhex(vector.hex), 0);
      const detail = JSON.parse(new TextDecoder().decode(payload));
      if (status !== 1 || detail.code !== vector.error_code) {
        throw new Error(
          `expected refusal ${vector.error_code}, got ` +
          `status=${status} ${JSON.stringify(detail)}`);
      }
    } else {
      const mode = vector.kind === "framed" ? 1
        : vector.kind === "hash" ? 2 : 0;
      const notation = JSON.stringify(vector.value);
      const { status, payload } = encode(notation, mode);
      if (status !== 0) {
        throw new Error("encode refused: " +
          new TextDecoder().decode(payload));
      }
      if (vector.kind === "hash") {
        const digest = createHash("sha256")
          .update(payload).digest("hex");
        if (digest !== vector.sha256) {
          throw new Error(`signing-bytes hash ${digest} != ` +
                          vector.sha256);
        }
      } else if (hex(payload) !== vector.hex) {
        throw new Error(`bytes ${hex(payload)} != ${vector.hex}`);
      }
      // Decode back and re-encode: canonical form is a fixed point.
      if (vector.kind !== "hash") {
        const back = decode(payload, vector.kind === "framed"
          ? 1 : 0);
        if (back.status !== 0) {
          throw new Error("decode refused its own encoding");
        }
        const again = encode(new TextDecoder().decode(back.payload),
                             mode);
        if (again.status !== 0 || hex(again.payload) !==
            hex(payload)) {
          throw new Error("decode/re-encode is not a fixed point");
        }
      }
    }
    passed += 1;
  } catch (error) {
    failures.push(`${vector.id}: ${error.message}`);
  }
}
console.log(`wasm binary vectors: ${passed}/${vectors.length}`);
for (const failure of failures) console.log(`FAIL ${failure}`);
process.exit(failures.length === 0 && passed === vectors.length
  ? 0 : 1);
