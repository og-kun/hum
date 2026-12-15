/**
 * Hum canonical binary encoding v1 — TypeScript reference
 * implementation (SPEC-v1.6-binary.md). Dependency-free; bytes are
 * identical to the Python reference (hum_binary.py) for every
 * value, pinned by conformance/vectors.json.
 *
 * Value model (TypeScript spelling):
 *
 *   null                    null
 *   boolean                 false / true
 *   bigint                  integer, signed 128-bit range enforced
 *   number                  IEEE 754 binary64 float, finite only,
 *                           -0 normalised to +0. A number is ALWAYS
 *                           a float here, even 1 — use 1n for the
 *                           integer. That distinction is the point:
 *                           JSON numbers cannot spell it.
 *   string                  UTF-8, unnormalised; lone surrogates
 *                           refused (TextEncoder would silently
 *                           replace them, so they are checked first)
 *   Uint8Array              bytes (distinct from string)
 *   HumBinaryValue[]        list
 *   Map<string, value>      dict (decode returns a Map, so a
 *                           "__proto__" key is inert data); encode
 *                           also accepts a plain object
 *
 * The decoder is strict: overlong varints, duplicate/unsorted
 * keys, trailing bytes, invalid UTF-8, reserved tags,
 * NaN/infinity/-0 float patterns, and over-cap inputs throw
 * HumBinaryError with a stable `code` matching the Python codes.
 */

export type HumBinaryValue =
  | null
  | boolean
  | bigint
  | number
  | string
  | Uint8Array
  | HumBinaryValue[]
  | Map<string, HumBinaryValue>
  | { [key: string]: HumBinaryValue };

export const HUM_BINARY_MAX_ENCODED_BYTES = 16_777_216;
export const HUM_BINARY_MAX_DEPTH = 64;
export const HUM_BINARY_MAX_NODES = 1_000_000;
export const HUM_BINARY_MAX_ITEMS = 1_000_000;
export const HUM_BINARY_MAX_KEY_BYTES = 1_048_576;

export const HUM_BINARY_DOMAIN_PREFIX: Uint8Array = new TextEncoder()
  .encode(".hum/binary-canonical/v1\0");

const INT_MIN = -(2n ** 127n);
const INT_MAX = 2n ** 127n - 1n;
const ZIGZAG_MAX = 2n ** 128n - 1n;

export class HumBinaryError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "HumBinaryError";
    this.code = code;
  }
}

function fail(code: string, message: string): never {
  throw new HumBinaryError(code, message);
}

function checkNoLoneSurrogates(text: string, what: string): void {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        fail("binary_bad_utf8", `${what} contains a lone surrogate`);
      }
      i++;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      fail("binary_bad_utf8", `${what} contains a lone surrogate`);
    }
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

class Encoder {
  private chunks: Uint8Array[] = [];
  private size = 0;
  private nodes = 0;
  private readonly utf8 = new TextEncoder();

  private emit(chunk: Uint8Array): void {
    this.chunks.push(chunk);
    this.size += chunk.length;
    if (this.size > HUM_BINARY_MAX_ENCODED_BYTES) {
      fail("binary_too_large", "encoded form exceeds size cap");
    }
  }

  private emitUvarint(value: bigint): void {
    const bytes: number[] = [];
    let v = value;
    for (;;) {
      const byte = Number(v & 0x7fn);
      v >>= 7n;
      if (v === 0n) {
        bytes.push(byte);
        break;
      }
      bytes.push(byte | 0x80);
    }
    this.emit(new Uint8Array(bytes));
  }

  encode(value: HumBinaryValue, depth: number): void {
    this.nodes++;
    if (this.nodes > HUM_BINARY_MAX_NODES) {
      fail("binary_too_large", "value exceeds node cap");
    }
    if (value === null) {
      this.emit(new Uint8Array([0x00]));
    } else if (value === true) {
      this.emit(new Uint8Array([0x02]));
    } else if (value === false) {
      this.emit(new Uint8Array([0x01]));
    } else if (typeof value === "bigint") {
      if (value < INT_MIN || value > INT_MAX) {
        fail("binary_int_range",
          "integer outside signed 128-bit range");
      }
      const zigzag = value >= 0n ? value << 1n : (-value << 1n) - 1n;
      this.emit(new Uint8Array([0x03]));
      this.emitUvarint(zigzag);
    } else if (typeof value === "number") {
      if (Number.isNaN(value) || !Number.isFinite(value)) {
        fail("binary_float",
          "NaN and infinities have no canonical binary form");
      }
      const normalised = value === 0 ? 0 : value; // -0 -> +0
      const chunk = new Uint8Array(9);
      chunk[0] = 0x04;
      new DataView(chunk.buffer).setFloat64(1, normalised, false);
      this.emit(chunk);
    } else if (typeof value === "string") {
      checkNoLoneSurrogates(value, "string");
      const raw = this.utf8.encode(value);
      this.emit(new Uint8Array([0x05]));
      this.emitUvarint(BigInt(raw.length));
      this.emit(raw);
    } else if (value instanceof Uint8Array) {
      this.emit(new Uint8Array([0x06]));
      this.emitUvarint(BigInt(value.length));
      this.emit(value);
    } else if (Array.isArray(value)) {
      if (depth >= HUM_BINARY_MAX_DEPTH) {
        fail("binary_too_deep", "nesting exceeds depth cap");
      }
      if (value.length > HUM_BINARY_MAX_ITEMS) {
        fail("binary_too_large", "list exceeds item cap");
      }
      this.emit(new Uint8Array([0x07]));
      this.emitUvarint(BigInt(value.length));
      for (const item of value) this.encode(item, depth + 1);
    } else if (value instanceof Map ||
               (typeof value === "object" && value !== null)) {
      if (depth >= HUM_BINARY_MAX_DEPTH) {
        fail("binary_too_deep", "nesting exceeds depth cap");
      }
      const rawEntries: Array<[Uint8Array, HumBinaryValue]> = [];
      const pairs: Array<[string, HumBinaryValue]> =
        value instanceof Map
          ? [...value.entries()]
          : Object.entries(value);
      if (pairs.length > HUM_BINARY_MAX_ITEMS) {
        fail("binary_too_large", "dict exceeds item cap");
      }
      for (const [key, item] of pairs) {
        if (typeof key !== "string") {
          fail("binary_type", "dict keys must be strings");
        }
        checkNoLoneSurrogates(key, "dict key");
        const rawKey = this.utf8.encode(key);
        if (rawKey.length > HUM_BINARY_MAX_KEY_BYTES) {
          fail("binary_too_large", "dict key exceeds size cap");
        }
        rawEntries.push([rawKey, item]);
      }
      rawEntries.sort((a, b) => compareBytes(a[0], b[0]));
      for (let i = 1; i < rawEntries.length; i++) {
        if (compareBytes(rawEntries[i][0], rawEntries[i - 1][0]) === 0) {
          fail("binary_noncanonical", "duplicate dict key");
        }
      }
      this.emit(new Uint8Array([0x08]));
      this.emitUvarint(BigInt(rawEntries.length));
      for (const [rawKey, item] of rawEntries) {
        this.emitUvarint(BigInt(rawKey.length));
        this.emit(rawKey);
        this.encode(item, depth + 1);
      }
    } else {
      fail("binary_type",
        `value outside the .hum binary data model: ${typeof value}`);
    }
  }

  finish(): Uint8Array {
    const out = new Uint8Array(this.size);
    let offset = 0;
    for (const chunk of this.chunks) {
      out.set(chunk, offset);
      offset += chunk.length;
    }
    return out;
  }
}

/** Encode a value to its canonical binary form. */
export function encodeBinary(value: HumBinaryValue): Uint8Array {
  const encoder = new Encoder();
  encoder.encode(value, 0);
  return encoder.finish();
}

class Decoder {
  private pos = 0;
  private nodes = 0;
  // ignoreBOM: a leading U+FEFF is data, not a byte-order mark;
  // the default TextDecoder would silently strip it and break
  // byte identity with the other implementations.
  private readonly utf8 = new TextDecoder(
    "utf-8", { fatal: true, ignoreBOM: true });

  private readonly data: Uint8Array;

  constructor(data: Uint8Array) {
    this.data = data;
  }

  private get remaining(): number {
    return this.data.length - this.pos;
  }

  private readUvarint(limit: bigint, what: string): bigint {
    const start = this.pos;
    let value = 0n;
    for (let i = 0; i < 19; i++) {
      if (this.pos >= this.data.length) {
        fail("binary_truncated", `truncated ${what}`);
      }
      const byte = this.data[this.pos++];
      value |= BigInt(byte & 0x7f) << BigInt(7 * i);
      if (!(byte & 0x80)) {
        let minimal = 1;
        for (let v = value; v >= 0x80n; v >>= 7n) minimal++;
        if (this.pos - start !== minimal) {
          fail("binary_noncanonical", `non-minimal varint for ${what}`);
        }
        if (value > limit) {
          fail("binary_too_large", `${what} exceeds its cap`);
        }
        return value;
      }
    }
    return fail("binary_noncanonical", `varint for ${what} is overlong`);
  }

  private readCount(limit: number, what: string): number {
    return Number(this.readUvarint(BigInt(limit), what));
  }

  private readBytes(length: number, what: string): Uint8Array {
    if (length > this.remaining) {
      fail("binary_truncated", `truncated ${what}`);
    }
    const raw = this.data.subarray(this.pos, this.pos + length);
    this.pos += length;
    return raw;
  }

  private readString(
    length: number, what: string,
  ): [string, Uint8Array] {
    const raw = this.readBytes(length, what);
    try {
      return [this.utf8.decode(raw), raw];
    } catch {
      return fail("binary_bad_utf8", `${what} is not valid UTF-8`);
    }
  }

  decode(depth: number): HumBinaryValue {
    this.nodes++;
    if (this.nodes > HUM_BINARY_MAX_NODES) {
      fail("binary_too_large", "value exceeds node cap");
    }
    if (this.pos >= this.data.length) {
      fail("binary_truncated", "truncated value");
    }
    const tag = this.data[this.pos++];
    switch (tag) {
      case 0x00: return null;
      case 0x01: return false;
      case 0x02: return true;
      case 0x03: {
        const zigzag = this.readUvarint(ZIGZAG_MAX, "integer");
        return zigzag & 1n ? -((zigzag + 1n) >> 1n) : zigzag >> 1n;
      }
      case 0x04: {
        const raw = this.readBytes(8, "float");
        const view = new DataView(
          raw.buffer, raw.byteOffset, raw.byteLength);
        const bits = view.getBigUint64(0, false);
        if (((bits >> 52n) & 0x7ffn) === 0x7ffn) {
          fail("binary_float", "NaN/infinity float pattern refused");
        }
        if (bits === 0x8000000000000000n) {
          fail("binary_noncanonical",
            "-0.0 is not canonical; +0.0 is the only zero");
        }
        return view.getFloat64(0, false);
      }
      case 0x05: {
        const length = this.readCount(
          HUM_BINARY_MAX_ENCODED_BYTES, "string length");
        return this.readString(length, "string")[0];
      }
      case 0x06: {
        const length = this.readCount(
          HUM_BINARY_MAX_ENCODED_BYTES, "bytes length");
        return new Uint8Array(this.readBytes(length, "bytes"));
      }
      case 0x07: {
        if (depth >= HUM_BINARY_MAX_DEPTH) {
          fail("binary_too_deep", "nesting exceeds depth cap");
        }
        const count = this.readCount(HUM_BINARY_MAX_ITEMS, "list count");
        if (count > this.remaining) {
          fail("binary_truncated", "truncated list");
        }
        const out: HumBinaryValue[] = [];
        for (let i = 0; i < count; i++) out.push(this.decode(depth + 1));
        return out;
      }
      case 0x08: {
        if (depth >= HUM_BINARY_MAX_DEPTH) {
          fail("binary_too_deep", "nesting exceeds depth cap");
        }
        const count = this.readCount(HUM_BINARY_MAX_ITEMS, "dict count");
        if (count > 0 && count > Math.floor(this.remaining / 2)) {
          fail("binary_truncated", "truncated dict");
        }
        const out = new Map<string, HumBinaryValue>();
        let previous: Uint8Array | null = null;
        for (let i = 0; i < count; i++) {
          const keyLength = this.readCount(
            HUM_BINARY_MAX_KEY_BYTES, "key length");
          const [key, rawKey] = this.readString(keyLength, "dict key");
          if (previous !== null && compareBytes(rawKey, previous) <= 0) {
            fail("binary_noncanonical",
              "dict keys must be strictly increasing by UTF-8 bytes");
          }
          previous = rawKey;
          out.set(key, this.decode(depth + 1));
        }
        return out;
      }
      default:
        return fail("binary_bad_tag",
          `unknown/reserved tag 0x${tag.toString(16).padStart(2, "0")}`);
    }
  }

  get consumed(): number {
    return this.pos;
  }
}

/** Strictly decode canonical binary data. Dicts decode to Map. */
export function decodeBinary(data: Uint8Array): HumBinaryValue {
  if (data.length > HUM_BINARY_MAX_ENCODED_BYTES) {
    fail("binary_too_large", "encoded form exceeds size cap");
  }
  if (data.length === 0) {
    fail("binary_truncated", "empty input is not a value");
  }
  const decoder = new Decoder(data);
  const value = decoder.decode(0);
  if (decoder.consumed !== data.length) {
    fail("binary_trailing", "trailing bytes after top-level value");
  }
  return value;
}

/** Wrap a value in HUMB transport framing. */
export function encodeBinaryFramed(value: HumBinaryValue): Uint8Array {
  const payload = encodeBinary(value);
  const header: number[] = [0x48, 0x55, 0x4d, 0x42, 0x01]; // HUMB, v1
  let length = payload.length;
  for (;;) {
    const byte = length & 0x7f;
    length >>= 7;
    if (length === 0) {
      header.push(byte);
      break;
    }
    header.push(byte | 0x80);
  }
  const out = new Uint8Array(header.length + payload.length);
  out.set(header, 0);
  out.set(payload, header.length);
  return out;
}

/** Strictly decode HUMB-framed data. */
export function decodeBinaryFramed(data: Uint8Array): HumBinaryValue {
  const magic = [0x48, 0x55, 0x4d, 0x42];
  if (data.length < 6 || magic.some((b, i) => data[i] !== b)) {
    fail("bad_binary_frame", "missing HUMB frame magic");
  }
  if (data[4] !== 0x01) {
    fail("bad_binary_frame", `unknown frame version ${data[4]}`);
  }
  let pos = 5;
  let length = 0n;
  let terminated = false;
  for (let i = 0; i < 19 && pos < data.length; i++) {
    const byte = data[pos++];
    length |= BigInt(byte & 0x7f) << BigInt(7 * i);
    if (!(byte & 0x80)) {
      terminated = true;
      let minimal = 1;
      for (let v = length; v >= 0x80n; v >>= 7n) minimal++;
      if (pos - 5 !== minimal) {
        fail("bad_binary_frame", "non-minimal frame length");
      }
      break;
    }
  }
  if (!terminated || length !== BigInt(data.length - pos)) {
    fail("bad_binary_frame",
      "frame length does not match remaining bytes");
  }
  return decodeBinary(data.subarray(pos));
}

/**
 * The exact bytes a hash/signature over the binary canonical form
 * covers: domain prefix + encodeBinary(value). Disjoint from the
 * canonical-JSON signing domain by construction.
 */
export function binarySigningBytes(value: HumBinaryValue): Uint8Array {
  const encoded = encodeBinary(value);
  const out = new Uint8Array(
    HUM_BINARY_DOMAIN_PREFIX.length + encoded.length);
  out.set(HUM_BINARY_DOMAIN_PREFIX, 0);
  out.set(encoded, HUM_BINARY_DOMAIN_PREFIX.length);
  return out;
}
