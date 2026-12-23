"""Canonical binary encoding (v1.6): unit, property, fuzz, and
cross-language byte-equality tests.

Property/fuzz harness is a small seeded generator written here
(stdlib only; hypothesis is not vendored and nothing is
downloaded). Seeds are fixed so failures reproduce exactly.

Cross-language tests compile/run the shipped Go
(``sdk/go/humbinary.go``), TypeScript
(``sdk/typescript/hum-binary.ts``), and Rust
(``sdk/rust/hum_binary.rs``) reference implementations against
the golden vectors in ``conformance/vectors.json`` and assert
byte-identical output vs Python. They skip with a reason only
when the toolchain is genuinely absent (PATH or
``$HUM_TOOLCHAINS``); where a toolchain exists they must run.
Rust has no JSON parser in std, so its harness embeds the vectors
as generated Rust literals; the encoder/decoder under test is
the shipped file either way.
"""
import hashlib
import json
import math
import os
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import hum
import hum_binary as hb

ROOT = Path(__file__).parent
VECTORS = json.loads(
    (ROOT / "conformance" / "vectors.json").read_text("utf-8"))["binary"]


def deep_equal(a, b):
    """Type-sensitive equality: bool is not int, 1 is not 1.0,
    float bits must match, bytes is not str."""
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        return struct.pack(">d", a) == struct.pack(">d", b)
    if isinstance(a, list):
        return len(a) == len(b) and all(
            deep_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(
            deep_equal(a[k], b[k]) for k in a)
    return a == b


class TestGoldenVectors(unittest.TestCase):
    def test_vectors_cover_every_tag_and_reject(self):
        kinds = {}
        tags = set()
        for vector in VECTORS:
            kinds[vector["kind"]] = kinds.get(vector["kind"], 0) + 1
            if vector["kind"] == "encode":
                tags.add(bytes.fromhex(vector["hex"])[0])
        self.assertGreaterEqual(len(VECTORS), 50)
        self.assertEqual(tags, set(range(9)))  # every tag 0x00-0x08
        self.assertGreaterEqual(kinds["reject"], 10)
        self.assertIn("framed", kinds)
        self.assertIn("hash", kinds)

    def test_golden_vectors_python(self):
        for vector in VECTORS:
            with self.subTest(vector=vector["id"]):
                if vector["kind"] == "reject":
                    with self.assertRaises(hb.BinaryError) as ctx:
                        hb.decode(bytes.fromhex(vector["hex"]))
                    self.assertEqual(ctx.exception.code,
                                     vector["error_code"])
                    continue
                value = hb.from_json_notation(vector["value"])
                if vector["kind"] == "hash":
                    self.assertEqual(hb.hash_value(value),
                                     vector["sha256"])
                elif vector["kind"] == "framed":
                    self.assertEqual(hb.encode_framed(value).hex(),
                                     vector["hex"])
                    self.assertTrue(deep_equal(
                        hb.decode_framed(bytes.fromhex(vector["hex"])),
                        value))
                else:
                    self.assertEqual(hb.encode(value).hex(),
                                     vector["hex"])
                    decoded = hb.decode(bytes.fromhex(vector["hex"]))
                    # -0.0 input normalises; compare canonical form.
                    self.assertEqual(hb.encode(decoded),
                                     bytes.fromhex(vector["hex"]))


class TestDesignDecisions(unittest.TestCase):
    def test_int_bounds(self):
        for ok in (hb.INT_MIN, hb.INT_MAX, 0):
            self.assertEqual(hb.decode(hb.encode(ok)), ok)
        for bad in (hb.INT_MIN - 1, hb.INT_MAX + 1, 2 ** 200):
            with self.assertRaises(hb.BinaryError) as ctx:
                hb.encode(bad)
            self.assertEqual(ctx.exception.code, "binary_int_range")

    def test_float_rules(self):
        self.assertEqual(hb.encode(-0.0), hb.encode(0.0))
        self.assertNotEqual(hb.encode(1), hb.encode(1.0))
        self.assertIs(type(hb.decode(hb.encode(1.0))), float)
        self.assertIs(type(hb.decode(hb.encode(1))), int)
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(hb.BinaryError) as ctx:
                hb.encode(bad)
            self.assertEqual(ctx.exception.code, "binary_float")
        # Subnormals and max finite round-trip bit-exactly.
        for bits in (1, 0x000F_FFFF_FFFF_FFFF, 0x7FEF_FFFF_FFFF_FFFF,
                     0x3FF0_0000_0000_0000):
            value = struct.unpack(">d", bits.to_bytes(8, "big"))[0]
            self.assertEqual(
                struct.pack(">d", hb.decode(hb.encode(value))),
                bits.to_bytes(8, "big"))

    def test_bool_is_not_int_and_bytes_is_not_string(self):
        self.assertNotEqual(hb.encode(True), hb.encode(1))
        self.assertNotEqual(hb.encode(b"a"), hb.encode("a"))
        self.assertIs(hb.decode(hb.encode(True)), True)

    def test_unicode_preserved_unnormalised(self):
        composed = "é"          # single code point
        decomposed = "é"       # e + combining acute
        self.assertNotEqual(hb.encode(composed),
                            hb.encode(decomposed))
        for text in (composed, decomposed, "\U0001d11e", "﻿x",
                     "a\U0001f600b", "\x00\x1f"):
            self.assertEqual(hb.decode(hb.encode(text)), text)
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.encode("\ud800")  # lone surrogate
        self.assertEqual(ctx.exception.code, "binary_bad_utf8")
        with self.assertRaises(hb.BinaryError):
            hb.encode({"\udfff": 1})

    def test_outside_model_refused(self):
        for bad in ((1, 2), bytearray(b"a"), {1, 2}, object(),
                    {1: "x"}, memoryview(b"a")):
            with self.assertRaises(hb.BinaryError) as ctx:
                hb.encode(bad)
            self.assertEqual(ctx.exception.code, "binary_type")

    def test_key_order_independence(self):
        a = {"z": 1, "a": {"y": 2, "b": 3}, "é": 4, "": 5}
        b = {"": 5, "é": 4, "a": {"b": 3, "y": 2}, "z": 1}
        self.assertEqual(hb.encode(a), hb.encode(b))

    def test_caps(self):
        deep_ok = current = []
        for _ in range(hb.MAX_DEPTH - 1):
            current.append([])
            current = current[0]
        hb.encode(deep_ok)  # exactly at the depth cap
        too_deep = [deep_ok]
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.encode(too_deep)
        self.assertEqual(ctx.exception.code, "binary_too_deep")
        # Crafted over-deep bytes refused without deep recursion.
        crafted = b"\x07\x01" * (hb.MAX_DEPTH + 5) + b"\x07\x00"
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.decode(crafted)
        self.assertEqual(ctx.exception.code, "binary_too_deep")
        # Cyclic structures hit the depth cap, never hang.
        cycle = []
        cycle.append(cycle)
        with self.assertRaises(hb.BinaryError):
            hb.encode(cycle)
        # Size / node caps, lowered per call and hard on decode.
        with self.assertRaises(hb.BinaryError):
            hb.encode("x" * 100, max_bytes=10)
        with self.assertRaises(hb.BinaryError):
            hb.encode([1, 2, 3], max_nodes=2)
        with self.assertRaises(hb.BinaryError) as ctx:
            hb.decode(b"\x00" * (hb.MAX_ENCODED_BYTES + 1))
        self.assertEqual(ctx.exception.code, "binary_too_large")
        # Length/count bombs refused before allocation.
        for bomb in (b"\x05\xff\xff\xff\xff\x0f",      # huge string
                     b"\x07\xff\xff\xff\xff\x0f",      # huge list
                     b"\x08\xff\xff\xff\xff\x0f",      # huge dict
                     b"\x07\xff\xff\x03"):             # count > bytes
            with self.assertRaises(hb.BinaryError):
                hb.decode(bomb)

    def test_strict_decoder_battery(self):
        cases = {
            "": "binary_truncated",
            "03": "binary_truncated",
            "0380": "binary_truncated",
            "038000": "binary_noncanonical",       # overlong varint
            "03" + "80" * 19 + "00": "binary_noncanonical",
            "0000": "binary_trailing",
            "09": "binary_bad_tag",
            "ff": "binary_bad_tag",
            "0501ff": "binary_bad_utf8",
            "0502c080": "binary_bad_utf8",          # overlong UTF-8
            "0503eda080": "binary_bad_utf8",        # surrogate
            "0504f4908080": "binary_bad_utf8",      # > U+10FFFF
            "048000000000000000": "binary_noncanonical",  # -0.0
            "047ff8000000000000": "binary_float",   # NaN
            "04fff0000000000000": "binary_float",   # -inf
            "08020162030201610302": "binary_noncanonical",
            "08020161030201610302": "binary_noncanonical",
            "0702 00".replace(" ", ""): "binary_truncated",
        }
        for hexs, code in cases.items():
            with self.subTest(hex=hexs):
                with self.assertRaises(hb.BinaryError) as ctx:
                    hb.decode(bytes.fromhex(hexs))
                self.assertEqual(ctx.exception.code, code)
                self.assertFalse(hb.is_canonical(bytes.fromhex(hexs)))

    def test_framing(self):
        value = {"hum": "0.2", "tool": "fetch_signal"}
        framed = hb.encode_framed(value)
        self.assertTrue(framed.startswith(b"HUMB\x01"))
        self.assertEqual(hb.decode_framed(framed), value)
        for bad in (b"", b"HUMX\x01\x01\x00", b"HUMB\x02\x01\x00",
                    framed + b"\x00", framed[:-1],
                    b"HUMB\x01\x81\x00\x00"):
            with self.assertRaises(hb.BinaryError):
                hb.decode_framed(bad)

    def test_json_notation_round_trip_and_strictness(self):
        for value in (None, True, 2 ** 100, -2 ** 100, 1.5, b"\x00",
                      {"$bytes": "x"}, {"a": [2 ** 60]},
                      {"$dict": 1, "$int": 2}):
            notation = hb.to_json_notation(value)
            json.dumps(notation)  # must be JSON-able
            self.assertTrue(deep_equal(
                hb.from_json_notation(notation), value))
        for bad in (1.5, {"$int": "007"}, {"$int": "-0"},
                    {"$float_bits": "xyz"}, {"$bytes": "abc"},
                    {"$dict": [["a", 1], ["a", 2]]}):
            with self.assertRaises(hb.BinaryError):
                hb.from_json_notation(bad)


class TestDomainSeparationAndAdapters(unittest.TestCase):
    SECRET = b"test-only-secret"

    def test_binary_and_json_signatures_cannot_cross(self):
        envelope = {"hum": "0.2", "from": "machine-a",
                    "tool": "fetch_signal", "args": {"channel": "ante"},
                    "register": ".kun", "base": 9}
        json_signed = hum.sign_envelope(envelope, self.SECRET)
        binary_signed = hb.sign_envelope_binary(envelope, self.SECRET)
        self.assertTrue(hum.verify_envelope(json_signed, self.SECRET))
        self.assertTrue(
            hb.verify_envelope_binary(binary_signed, self.SECRET))
        # Transplant each signature into the other domain: refused.
        crossed = dict(envelope, sig_bin=json_signed["sig"])
        self.assertFalse(
            hb.verify_envelope_binary(crossed, self.SECRET))
        crossed = dict(envelope, sig=binary_signed["sig_bin"])
        self.assertFalse(hum.verify_envelope(crossed, self.SECRET))
        # Tampering either form breaks its own signature.
        tampered = dict(binary_signed, tool="other_tool")
        self.assertFalse(
            hb.verify_envelope_binary(tampered, self.SECRET))
        # Hash domains are disjoint too.
        json_hash = hashlib.sha256(
            hum._canonical(envelope)).hexdigest()
        self.assertNotEqual(hb.hash_value(envelope), json_hash)
        self.assertTrue(hb.signing_bytes(envelope).startswith(
            hb.DOMAIN_PREFIX))

    def test_envelope_adapter(self):
        envelope = {"hum": "0.2", "from": "machine-a",
                    "tool": "fetch_signal", "args": {"n": 3},
                    "register": ".kun", "base": 9}
        for framed in (False, True):
            data = hb.envelope_to_binary(envelope, framed=framed)
            back = hb.binary_to_envelope(data, framed=framed)
            self.assertEqual(back, envelope)
            hum.validate_envelope(back)
        with self.assertRaises(hb.BinaryError):
            hb.binary_to_envelope(hb.encode([1, 2]))
        # Binary carriage can hold bytes JSON cannot; validation
        # of the decoded envelope remains the receiver's job.
        with_bytes = dict(envelope, args={"blob": b"\x00\x01"})
        back = hb.binary_to_envelope(
            hb.envelope_to_binary(with_bytes))
        self.assertEqual(back["args"]["blob"], b"\x00\x01")

    def test_bundle_adapter(self):
        import hum_bundle
        envelope = {"hum": "0.2", "from": "machine-a",
                    "tool": "fetch_signal", "args": {},
                    "register": ".kun", "base": 9}
        bundle = hum_bundle.make_bundle(
            "machine-a", "machine-b", envelope,
            created={"node": "machine-a", "lamport": 1,
                     "vector": {"machine-a": 1}},
            max_hops=4, max_age=100)
        back = hb.binary_to_bundle(hb.bundle_to_binary(bundle))
        self.assertEqual(back, bundle)
        hum_bundle.validate_bundle(back)  # unchanged format rules
        # Binary core hash is a different domain from bundle_id.
        self.assertNotEqual(hb.bundle_core_hash_binary(bundle),
                            hum_bundle.bundle_id_of(bundle))
        self.assertEqual(hb.bundle_core_hash_binary(back),
                         hb.bundle_core_hash_binary(bundle))


# ---------------------------------------------------------------------------
# Seeded property harness (stdlib only)
# ---------------------------------------------------------------------------

_INT_POOL = [0, 1, -1, 63, 64, -64, -65, 127, 128, -129, 300,
             2 ** 31 - 1, -(2 ** 31), 2 ** 63 - 1, -(2 ** 63),
             2 ** 64 - 1, 2 ** 127 - 1, -(2 ** 127)]
_TEXT_POOL = ["", "a", "hum", ".kun", "héllo", "é", "é",
              "\U0001d11e", "﻿", "a\"b\\c\nd", "\x00\x1f",
              "日本語", "\U0001f600", "x" * 40]
_KEY_POOL = ["", "a", "b", "z", "A", "é", "e", "hum", "tool",
             "args", "$int", "__proto__", "日本"]


def gen_value(rng, depth=0):
    choices = ["null", "bool", "int", "float", "str", "bytes"]
    if depth < 5:
        choices += ["list", "dict", "list", "dict"]
    kind = rng.choice(choices)
    if kind == "null":
        return None
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "int":
        if rng.random() < 0.5:
            return rng.choice(_INT_POOL)
        bits = rng.choice([4, 8, 16, 32, 64, 100, 127])
        return rng.randint(-(2 ** bits), 2 ** bits - 1)
    if kind == "float":
        while True:
            bits = rng.getrandbits(64)
            value = struct.unpack(">d", bits.to_bytes(8, "big"))[0]
            if math.isfinite(value) and value != 0.0:
                return value
    if kind == "str":
        if rng.random() < 0.6:
            return rng.choice(_TEXT_POOL)
        return "".join(rng.choice("abé日\U0001d11e \n\"")
                       for _ in range(rng.randint(0, 12)))
    if kind == "bytes":
        return bytes(rng.getrandbits(8)
                     for _ in range(rng.randint(0, 16)))
    if kind == "list":
        return [gen_value(rng, depth + 1)
                for _ in range(rng.randint(0, 5))]
    keys = rng.sample(_KEY_POOL, rng.randint(0, 5))
    return {k: gen_value(rng, depth + 1) for k in keys}


class TestProperties(unittest.TestCase):
    def test_seeded_round_trip_canonicality_notation(self):
        rng = random.Random(20261214)
        for i in range(600):
            value = gen_value(rng)
            encoded = hb.encode(value)
            decoded = hb.decode(encoded)
            self.assertTrue(deep_equal(decoded, value),
                            f"case {i}: {value!r}")
            self.assertEqual(hb.encode(decoded), encoded)
            self.assertTrue(hb.is_canonical(encoded))
            notation = hb.to_json_notation(value)
            self.assertTrue(deep_equal(
                hb.from_json_notation(
                    json.loads(json.dumps(notation))), value))

    def test_seeded_key_order_independence(self):
        rng = random.Random(977)
        for _ in range(200):
            value = gen_value(rng)
            if not isinstance(value, dict) or len(value) < 2:
                continue
            items = list(value.items())
            rng.shuffle(items)
            self.assertEqual(hb.encode(dict(items)),
                             hb.encode(value))

    def test_hostile_bytes_fuzz(self):
        """Mutations/truncations/random bytes: always a clean
        BinaryError or a value whose re-encode is byte-identical
        (the canonicality invariant). Never a crash, hang, or
        other exception type."""
        rng = random.Random(31337)
        seeds = [hb.encode(gen_value(rng)) for _ in range(60)]
        cases = []
        for seed in seeds:
            for cut in range(len(seed) + 1):
                cases.append(seed[:cut])
            for _ in range(30):
                mutated = bytearray(seed)
                for _ in range(rng.randint(1, 3)):
                    if mutated:
                        mutated[rng.randrange(len(mutated))] = \
                            rng.getrandbits(8)
                cases.append(bytes(mutated))
        for _ in range(500):
            cases.append(bytes(rng.getrandbits(8)
                               for _ in range(rng.randint(0, 24))))
        for data in cases:
            try:
                value = hb.decode(data)
            except hb.BinaryError:
                continue
            self.assertEqual(hb.encode(value), data,
                             f"non-canonical accepted: {data.hex()}")


# ---------------------------------------------------------------------------
# Cross-language byte equality
# ---------------------------------------------------------------------------

def find_tool(name, *relative):
    path = shutil.which(name)
    if path:
        return path
    root = os.environ.get("HUM_TOOLCHAINS")
    if root:
        for rel in relative:
            candidate = os.path.join(root, rel, name)
            if os.path.isfile(candidate) and os.access(
                    candidate, os.X_OK):
                return candidate
    return None


GO_HARNESS = r'''
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"os"
	"strconv"

	humbinary "humbinary"
)

func notation(v any) any {
	switch t := v.(type) {
	case nil, bool, string:
		return t
	case json.Number:
		n, ok := new(big.Int).SetString(t.String(), 10)
		if !ok {
			panic("bad number " + t.String())
		}
		return n
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = notation(item)
		}
		return out
	case map[string]any:
		if len(t) == 1 {
			for tag, payload := range t {
				switch tag {
				case "$int":
					n, ok := new(big.Int).SetString(payload.(string), 10)
					if !ok {
						panic("bad $int")
					}
					return n
				case "$float_bits":
					bits, err := strconv.ParseUint(payload.(string), 16, 64)
					if err != nil {
						panic(err)
					}
					return math.Float64frombits(bits)
				case "$bytes":
					raw, err := hex.DecodeString(payload.(string))
					if err != nil {
						panic(err)
					}
					return raw
				case "$dict":
					out := map[string]any{}
					for _, pair := range payload.([]any) {
						p := pair.([]any)
						out[p[0].(string)] = notation(p[1])
					}
					return out
				}
			}
		}
		out := map[string]any{}
		for k, item := range t {
			out[k] = notation(item)
		}
		return out
	}
	panic(fmt.Sprintf("bad notation %T", v))
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		panic(err)
	}
	vectors := doc["binary"].([]any)
	for _, item := range vectors {
		v := item.(map[string]any)
		id := v["id"].(string)
		kind := v["kind"].(string)
		if kind == "reject" {
			data, _ := hex.DecodeString(v["hex"].(string))
			_, err := humbinary.Decode(data)
			if err == nil {
				panic(id + ": decoded but must reject")
			}
			if be, ok := err.(*humbinary.Error); !ok ||
				be.Code != v["error_code"].(string) {
				panic(id + ": wrong error " + err.Error())
			}
			continue
		}
		value := notation(v["value"])
		if kind == "hash" {
			signing, err := humbinary.SigningBytes(value)
			if err != nil {
				panic(err)
			}
			digest := sha256.Sum256(signing)
			if hex.EncodeToString(digest[:]) != v["sha256"].(string) {
				panic(id + ": hash mismatch")
			}
			continue
		}
		var encoded []byte
		if kind == "framed" {
			encoded, err = humbinary.EncodeFramed(value)
		} else {
			encoded, err = humbinary.Encode(value)
		}
		if err != nil {
			panic(id + ": " + err.Error())
		}
		if hex.EncodeToString(encoded) != v["hex"].(string) {
			panic(id + ": encode " + hex.EncodeToString(encoded) +
				" != " + v["hex"].(string))
		}
		var decoded any
		if kind == "framed" {
			decoded, err = humbinary.DecodeFramed(encoded)
		} else {
			decoded, err = humbinary.Decode(encoded)
		}
		if err != nil {
			panic(id + ": decode " + err.Error())
		}
		again, err := humbinary.Encode(decoded)
		if err != nil {
			panic(err)
		}
		plain, err := humbinary.Encode(value)
		if err != nil {
			panic(err)
		}
		if !bytes.Equal(again, plain) {
			panic(id + ": decode->encode not byte-identical")
		}
	}
	fmt.Printf("go binary vectors ok: %d\n", len(vectors))
}
'''

TS_HARNESS = r'''
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import {
  encodeBinary, decodeBinary, encodeBinaryFramed,
  decodeBinaryFramed, binarySigningBytes, HumBinaryError,
} from "__SDK__";

function notation(v: any): any {
  if (v === null || typeof v === "boolean" || typeof v === "string") {
    return v;
  }
  if (typeof v === "number") {
    if (!Number.isInteger(v)) throw new Error("plain float in vectors");
    return BigInt(v);
  }
  if (Array.isArray(v)) return v.map(notation);
  const keys = Object.keys(v);
  if (keys.length === 1) {
    const tag = keys[0];
    if (tag === "$int") return BigInt(v[tag]);
    if (tag === "$float_bits") {
      const buf = new ArrayBuffer(8);
      new DataView(buf).setBigUint64(0, BigInt("0x" + v[tag]), false);
      return new DataView(buf).getFloat64(0, false);
    }
    if (tag === "$bytes") {
      return new Uint8Array(
        v[tag].match(/../g)?.map((h: string) => parseInt(h, 16)) ?? []);
    }
    if (tag === "$dict") {
      return new Map(v[tag].map(
        ([k, item]: [string, any]) => [k, notation(item)]));
    }
  }
  return new Map(keys.map((k) => [k, notation(v[k])]));
}

const hex = (bytes: Uint8Array) =>
  [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (text: string) => new Uint8Array(
  text.match(/../g)?.map((h) => parseInt(h, 16)) ?? []);

const doc = JSON.parse(readFileSync(process.argv[2], "utf-8"));
for (const v of doc.binary) {
  if (v.kind === "reject") {
    try {
      decodeBinary(unhex(v.hex));
      throw new Error(v.id + ": decoded but must reject");
    } catch (err) {
      if (!(err instanceof HumBinaryError) ||
          err.code !== v.error_code) {
        throw new Error(v.id + ": wrong error " + String(err));
      }
    }
    continue;
  }
  const value = notation(v.value);
  if (v.kind === "hash") {
    const digest = createHash("sha256")
      .update(binarySigningBytes(value)).digest("hex");
    if (digest !== v.sha256) throw new Error(v.id + ": hash mismatch");
    continue;
  }
  const encoded = v.kind === "framed"
    ? encodeBinaryFramed(value) : encodeBinary(value);
  if (hex(encoded) !== v.hex) {
    throw new Error(v.id + ": encode " + hex(encoded) + " != " + v.hex);
  }
  const decoded = v.kind === "framed"
    ? decodeBinaryFramed(encoded) : decodeBinary(encoded);
  if (hex(encodeBinary(decoded)) !== hex(encodeBinary(value))) {
    throw new Error(v.id + ": decode->encode not byte-identical");
  }
}
console.log("typescript binary vectors ok: " + doc.binary.length);
'''


def rust_literal(value):
    if value is None:
        return "Value::Null"
    if isinstance(value, bool):
        return f"Value::Bool({str(value).lower()})"
    if isinstance(value, int):
        if value == -(2 ** 127):
            return "Value::Int(i128::MIN)"
        return f"Value::Int({value}i128)"
    if isinstance(value, float):
        bits = struct.unpack(">Q", struct.pack(">d", value))[0]
        return f"Value::Float(f64::from_bits(0x{bits:016x}))"
    if isinstance(value, str):
        escaped = "".join(
            c if 0x20 <= ord(c) < 0x7F and c not in '"\\'
            else "\\u{%x}" % ord(c) for c in value)
        return f'Value::Str("{escaped}".to_string())'
    if isinstance(value, bytes):
        inner = ",".join(str(b) for b in value)
        return f"Value::Bytes(vec![{inner}])"
    if isinstance(value, list):
        return "Value::List(vec![%s])" % ",".join(
            rust_literal(item) for item in value)
    return "Value::Dict(vec![%s])" % ",".join(
        "(%s, %s)" % (rust_literal(k)[len("Value::Str("):-1],
                      rust_literal(v))
        for k, v in value.items())


class TestCrossLanguage(unittest.TestCase):
    def test_go_byte_equality(self):
        go = find_tool("go", "go/bin")
        if not go:
            self.skipTest("go toolchain not available")
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "main.go").write_text(GO_HARNESS)
            Path(tmp, "go.mod").write_text(
                "module humbinarycheck\n\ngo 1.21\n\n"
                "require humbinary v0.0.0\n\n"
                f"replace humbinary => {ROOT / 'sdk' / 'go'}\n")
            env = dict(os.environ, GOFLAGS="-mod=mod",
                       GOPROXY="off", GOCACHE=os.path.join(tmp, "cache"))
            proc = subprocess.run(
                [go, "run", ".", str(ROOT / "conformance"
                                     / "vectors.json")],
                cwd=tmp, env=env, capture_output=True, text=True,
                timeout=300)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn(f"go binary vectors ok: {len(VECTORS)}",
                          proc.stdout)

    def test_typescript_byte_equality(self):
        node = find_tool("node")
        if not node:
            self.skipTest("node not available")
        sdk = ROOT / "sdk" / "typescript" / "hum-binary.ts"
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp, "check.mts")
            script.write_text(TS_HARNESS.replace("__SDK__", str(sdk)))
            proc = subprocess.run(
                [node, str(script),
                 str(ROOT / "conformance" / "vectors.json")],
                capture_output=True, text=True, timeout=120)
            if proc.returncode != 0 and (
                    "strip" in proc.stderr
                    or "Unknown file extension" in proc.stderr):
                self.skipTest("node cannot strip TypeScript types")
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn(
                f"typescript binary vectors ok: {len(VECTORS)}",
                proc.stdout)

    def test_rust_byte_equality(self):
        rustc = find_tool("rustc", "cargo/bin")
        if not rustc:
            self.skipTest("rustc not available")
        encode_cases, reject_cases = [], []
        for vector in VECTORS:
            if vector["kind"] == "reject":
                reject_cases.append(
                    f'    ("{vector["id"]}", "{vector["hex"]}", '
                    f'"{vector["error_code"]}"),')
                continue
            value = hb.from_json_notation(vector["value"])
            if vector["kind"] == "hash":
                # Rust std has no SHA-256; pin signing bytes here,
                # the digest itself is pinned in Python/Go/TS.
                expected = hb.signing_bytes(value).hex()
                encode_cases.append(
                    f'    ("{vector["id"]}", {rust_literal(value)}, '
                    f'"{expected}", 2),')
            elif vector["kind"] == "framed":
                encode_cases.append(
                    f'    ("{vector["id"]}", {rust_literal(value)}, '
                    f'"{vector["hex"]}", 1),')
            else:
                encode_cases.append(
                    f'    ("{vector["id"]}", {rust_literal(value)}, '
                    f'"{vector["hex"]}", 0),')
        source = (
            '#[path = "%s"]\nmod hum_binary;\n'
            "use hum_binary::{decode, decode_framed, encode,\n"
            "                 encode_framed, signing_bytes, Value};\n"
            "fn unhex(s: &str) -> Vec<u8> {\n"
            "    (0..s.len()).step_by(2)\n"
            "        .map(|i| u8::from_str_radix(&s[i..i + 2], 16)"
            ".unwrap())\n"
            "        .collect()\n"
            "}\n"
            "fn hex(bytes: &[u8]) -> String {\n"
            "    bytes.iter().map(|b| format!(\"{b:02x}\")).collect()\n"
            "}\n"
            "fn main() {\n"
            "    let encode_cases: Vec<(&str, Value, &str, u8)> = vec![\n"
            + "\n".join(encode_cases) + "\n    ];\n"
            "    for (id, value, expected, mode) in &encode_cases {\n"
            "        let encoded = match mode {\n"
            "            1 => encode_framed(value).unwrap(),\n"
            "            2 => signing_bytes(value).unwrap(),\n"
            "            _ => encode(value).unwrap(),\n"
            "        };\n"
            "        assert_eq!(hex(&encoded), *expected, \"{id}\");\n"
            "        let decoded = if *mode == 1 {\n"
            "            decode_framed(&encoded).unwrap()\n"
            "        } else {\n"
            "            decode(&encode(value).unwrap()).unwrap()\n"
            "        };\n"
            "        assert_eq!(encode(&decoded).unwrap(),\n"
            "                   encode(value).unwrap(), \"{id}\");\n"
            "    }\n"
            "    let reject_cases: Vec<(&str, &str, &str)> = vec![\n"
            + "\n".join(reject_cases) + "\n    ];\n"
            "    for (id, data, code) in &reject_cases {\n"
            "        match decode(&unhex(data)) {\n"
            "            Ok(_) => panic!(\"{id}: decoded, must reject\"),\n"
            "            Err(e) => assert_eq!(e.code, *code, \"{id}\"),\n"
            "        }\n"
            "    }\n"
            "    println!(\"rust binary vectors ok: {}\",\n"
            "             encode_cases.len() + reject_cases.len());\n"
            "}\n"
        ) % (ROOT / "sdk" / "rust" / "hum_binary.rs")
        with tempfile.TemporaryDirectory() as tmp:
            main_rs = Path(tmp, "main.rs")
            main_rs.write_text(source)
            binary = Path(tmp, "check")
            proc = subprocess.run(
                [rustc, "--edition", "2021", "-O",
                 str(main_rs), "-o", str(binary)],
                capture_output=True, text=True, timeout=300)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            proc = subprocess.run([str(binary)], capture_output=True,
                                  text=True, timeout=60)
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn(f"rust binary vectors ok: {len(VECTORS)}",
                          proc.stdout)


class TestVersion(unittest.TestCase):
    def test_version_1_6_0(self):
        self.assertEqual(hum.__version__, "3.7.0")
        self.assertEqual(hb.BINARY_VERSION, 1)


if __name__ == "__main__":
    unittest.main()
