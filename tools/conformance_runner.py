"""Standalone multi-language conformance runner (v2.4, checklist
section 8 residual).

One command runs ``conformance/vectors.json`` against the Python
reference and every other implementation in the tree that can
actually execute a vector class:

- ``python`` -- the reference; executes every section via
  ``hum_conformance``.
- ``go`` / ``typescript`` / ``rust`` / ``cpp`` / ``c`` -- the
  binary-format SDKs in ``sdk/``; execute the ``binary`` section
  (61 vectors) with byte-equality against the pinned hex /
  signing bytes / digest and exact error codes on the reject
  vectors.  Every other section is reported skipped-with-reason,
  never counted as pass.  (Rust/C++/C pin signing bytes rather
  than the SHA-256 digest: none of those standard libraries has
  SHA-256, and no crypto is hand-rolled here.  The C codec is
  the header-only C11 ``sdk/c/hum_binary.h``, compiled with
  gcc/cc/clang when one is present and skipped-with-reason
  when none is.)
- ``ruby`` -- the binary-format SDK in ``sdk/ruby/``; executes
  the ``binary`` section when a Ruby interpreter is present and
  is unavailable-with-reason when none is (the Ruby surfaces are
  then golden/structure verified only).
- ``php`` / ``solidity`` / ``move`` / ``vyper`` / ``cairo`` /
  ``cosmwasm`` /
  ``html`` -- reported unavailable-with-reason: the tree has no
  PHP, Solidity, Move, Vyper, Cairo, or CosmWasm binary-format
  implementation (their codegen targets generate a harness
  client skeleton or a spine-adapter contract/module skeleton,
  not binary codecs; verification is golden/structure only,
  with no PHP interpreter, solc, Move, Vyper, Cairo, or
  CosmWasm toolchain/deps assumed), and the HTML surface is declarative
  rendering with no executable runtime, so their vectors are
  skipped, not silently dropped.

An implementation whose toolchain is missing is likewise
skipped-with-reason.  Exit code is 0 only when at least one
vector ran and nothing that ran failed; ``--strict`` also fails
on any skip/unavailable implementation.

Usage:
    python3 tools/conformance_runner.py [--json] [--only go,rust]
        [--vectors PATH] [--timeout SECONDS] [--strict]
        [--toolchains DIR]   # dir with go/bin, cargo/bin

Toolchains are found on PATH, then under ``$HUM_TOOLCHAINS``
(or ``--toolchains``) as ``go/bin/go`` / ``cargo/bin/rustc``.
Each external implementation runs in a temp directory with a
bounded timeout; a compile failure or timeout fails that
implementation's covered vectors with the reason, it does not
abort the other implementations.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

_TREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _TREE not in sys.path:
    sys.path.insert(0, _TREE)

DEFAULT_VECTORS = os.path.join(_TREE, "conformance", "vectors.json")
_METADATA_KEYS = {"hum_conformance", "description"}


def _sections(doc):
    return [k for k, v in doc.items()
            if k not in _METADATA_KEYS and isinstance(v, list)]


def _vector_name(section, index, vector):
    if isinstance(vector, dict) and vector.get("id"):
        return f"{section}/{vector['id']}"
    return f"{section}/{index}"


def find_tool(name, toolchains=None, *relative):
    path = shutil.which(name)
    if path:
        return path
    root = toolchains or os.environ.get("HUM_TOOLCHAINS")
    if root:
        for rel in relative:
            candidate = os.path.join(root, rel, name)
            if os.path.isfile(candidate) and os.access(
                    candidate, os.X_OK):
                return candidate
    return None


# -- implementation protocol ----------------------------------------------
# An implementation is any object with:
#   name: str
#   availability() -> (bool, reason)
#   covered_sections(doc) -> {section: None if executed else
#                             skip-reason str}
#   run(doc, vectors_path, timeout) -> [{name, ok, detail}]
#       one entry per vector in covered sections

class CallableImplementation:
    """Adapter for embedding/testing: wrap a callable
    ``fn(doc, vectors_path, timeout) -> results``."""

    def __init__(self, name, covered, fn, available=True,
                 reason=""):
        self.name = name
        self._covered = dict(covered)
        self._fn = fn
        self._available = available
        self._reason = reason

    def availability(self):
        return self._available, self._reason

    def covered_sections(self, doc):
        return {s: self._covered.get(
            s, f"{self.name} does not execute the {s} section")
            for s in _sections(doc)}

    def run(self, doc, vectors_path, timeout):
        return self._fn(doc, vectors_path, timeout)


class PythonImplementation:
    name = "python"

    def availability(self):
        return True, "reference implementation (in-process)"

    def covered_sections(self, doc):
        return {s: None for s in _sections(doc)}

    def run(self, doc, vectors_path, timeout):
        import hum_conformance
        report = hum_conformance.run_conformance(vectors_path)
        return report["results"]


class _BinarySdkImplementation:
    """Base for the sdk/ binary-format implementations: they
    execute exactly the ``binary`` section."""

    name = "?"
    sdk_relpath = "?"

    def __init__(self, toolchains=None):
        self.toolchains = toolchains

    def covered_sections(self, doc):
        return {
            s: (None if s == "binary" else
                f"{self.name} implementation is the binary-format "
                f"SDK ({self.sdk_relpath}); it does not implement "
                f"the {s} surface")
            for s in _sections(doc)}

    def _fail_all(self, doc, detail):
        return [{"name": _vector_name("binary", i, v),
                 "ok": False, "detail": detail}
                for i, v in enumerate(doc.get("binary", []))]

    def _parse_lines(self, doc, stdout, stderr, returncode):
        seen = {}
        for line in stdout.splitlines():
            parts = line.split(" ", 2)
            if len(parts) >= 2 and parts[0] in ("PASS", "FAIL"):
                seen[parts[1]] = (
                    parts[0] == "PASS",
                    parts[2] if len(parts) > 2 else "ok")
        results = []
        for i, v in enumerate(doc.get("binary", [])):
            name = _vector_name("binary", i, v)
            if name in seen:
                ok, detail = seen[name]
                results.append({"name": name, "ok": ok,
                                "detail": detail})
            else:
                tail = (stderr or stdout).strip().splitlines()
                results.append({
                    "name": name, "ok": False,
                    "detail": "harness produced no result for "
                              "this vector (exit "
                              f"{returncode}): "
                              + (tail[-1][:200] if tail else "")})
        return results

    def _run_cmd(self, doc, cmd, timeout, cwd=None, env=None):
        try:
            proc = subprocess.run(
                cmd, cwd=cwd, env=env, capture_output=True,
                text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return self._fail_all(
                doc, f"{self.name} harness timed out after "
                     f"{timeout}s")
        except OSError as e:
            return self._fail_all(
                doc, f"{self.name} harness could not run: {e}")
        return self._parse_lines(doc, proc.stdout, proc.stderr,
                                 proc.returncode)


_GO_HARNESS = r'''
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

func check(v map[string]any) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	kind := v["kind"].(string)
	if kind == "reject" {
		data, _ := hex.DecodeString(v["hex"].(string))
		_, err := humbinary.Decode(data)
		if err == nil {
			return fmt.Errorf("decoded but must reject")
		}
		if be, ok := err.(*humbinary.Error); !ok ||
			be.Code != v["error_code"].(string) {
			return fmt.Errorf("wrong error %v", err)
		}
		return nil
	}
	value := notation(v["value"])
	if kind == "hash" {
		signing, err := humbinary.SigningBytes(value)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(signing)
		if hex.EncodeToString(digest[:]) != v["sha256"].(string) {
			return fmt.Errorf("hash mismatch")
		}
		return nil
	}
	var encoded []byte
	if kind == "framed" {
		encoded, err = humbinary.EncodeFramed(value)
	} else {
		encoded, err = humbinary.Encode(value)
	}
	if err != nil {
		return err
	}
	if hex.EncodeToString(encoded) != v["hex"].(string) {
		return fmt.Errorf("encode %s != %s",
			hex.EncodeToString(encoded), v["hex"].(string))
	}
	var decoded any
	if kind == "framed" {
		decoded, err = humbinary.DecodeFramed(encoded)
	} else {
		decoded, err = humbinary.Decode(encoded)
	}
	if err != nil {
		return err
	}
	again, err := humbinary.Encode(decoded)
	if err != nil {
		return err
	}
	plain, err := humbinary.Encode(value)
	if err != nil {
		return err
	}
	if !bytes.Equal(again, plain) {
		return fmt.Errorf("decode->encode not byte-identical")
	}
	return nil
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
	for _, item := range doc["binary"].([]any) {
		v := item.(map[string]any)
		id := v["id"].(string)
		if err := check(v); err != nil {
			fmt.Printf("FAIL binary/%s %v\n", id, err)
		} else {
			fmt.Printf("PASS binary/%s byte-equal\n", id)
		}
	}
}
'''


class GoImplementation(_BinarySdkImplementation):
    name = "go"
    sdk_relpath = "sdk/go/humbinary.go"

    def availability(self):
        go = find_tool("go", self.toolchains, "go/bin")
        if go:
            return True, f"go toolchain at {go}"
        return False, ("go toolchain not found on PATH or under "
                       "$HUM_TOOLCHAINS/go/bin")

    def run(self, doc, vectors_path, timeout):
        go = find_tool("go", self.toolchains, "go/bin")
        with tempfile.TemporaryDirectory(
                prefix="hum-conformance-go-") as tmp:
            with open(os.path.join(tmp, "main.go"), "w") as f:
                f.write(_GO_HARNESS)
            with open(os.path.join(tmp, "go.mod"), "w") as f:
                f.write("module humbinarycheck\n\ngo 1.21\n\n"
                        "require humbinary v0.0.0\n\n"
                        "replace humbinary => "
                        + os.path.join(_TREE, "sdk", "go") + "\n")
            # Stable (not per-run) build cache: a cold Go cache
            # costs ~18s, warm ~1s.  Still under the temp dir,
            # never in the tree.
            cache = os.path.join(tempfile.gettempdir(),
                                 "hum-conformance-gocache")
            env = dict(os.environ, GOFLAGS="-mod=mod",
                       GOPROXY="off", GOCACHE=cache)
            return self._run_cmd(
                doc, [go, "run", ".", os.path.abspath(vectors_path)],
                timeout, cwd=tmp, env=env)


_TS_HARNESS = r'''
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

function check(v: any): void {
  if (v.kind === "reject") {
    try {
      decodeBinary(unhex(v.hex));
    } catch (err) {
      if (err instanceof HumBinaryError && err.code === v.error_code) {
        return;
      }
      throw new Error("wrong error " + String(err));
    }
    throw new Error("decoded but must reject");
  }
  const value = notation(v.value);
  if (v.kind === "hash") {
    const digest = createHash("sha256")
      .update(binarySigningBytes(value)).digest("hex");
    if (digest !== v.sha256) throw new Error("hash mismatch");
    return;
  }
  const encoded = v.kind === "framed"
    ? encodeBinaryFramed(value) : encodeBinary(value);
  if (hex(encoded) !== v.hex) {
    throw new Error("encode " + hex(encoded) + " != " + v.hex);
  }
  const decoded = v.kind === "framed"
    ? decodeBinaryFramed(encoded) : decodeBinary(encoded);
  if (hex(encodeBinary(decoded)) !== hex(encodeBinary(value))) {
    throw new Error("decode->encode not byte-identical");
  }
}

const doc = JSON.parse(readFileSync(process.argv[2], "utf-8"));
for (const v of doc.binary) {
  try {
    check(v);
    console.log("PASS binary/" + v.id + " byte-equal");
  } catch (err) {
    console.log("FAIL binary/" + v.id + " " + String(err));
  }
}
'''


class TypeScriptImplementation(_BinarySdkImplementation):
    name = "typescript"
    sdk_relpath = "sdk/typescript/hum-binary.ts"

    def availability(self):
        node = find_tool("node", self.toolchains)
        if node:
            return True, f"node at {node} (type-stripping required)"
        return False, "node not found on PATH"

    def run(self, doc, vectors_path, timeout):
        node = find_tool("node", self.toolchains)
        sdk = os.path.join(_TREE, "sdk", "typescript",
                           "hum-binary.ts")
        with tempfile.TemporaryDirectory(
                prefix="hum-conformance-ts-") as tmp:
            script = os.path.join(tmp, "check.mts")
            with open(script, "w") as f:
                f.write(_TS_HARNESS.replace("__SDK__", sdk))
            results = self._run_cmd(
                doc, [node, script, os.path.abspath(vectors_path)],
                timeout)
            # A node too old to strip types fails every vector
            # with a loader error; report that as unavailable
            # (skipped-with-reason), not as 61 conformance fails.
            if results and all(not r["ok"] for r in results) and any(
                    "strip" in r["detail"]
                    or "Unknown file extension" in r["detail"]
                    for r in results):
                raise _Unavailable(
                    "node cannot strip TypeScript types")
            return results


class _Unavailable(Exception):
    """Raised by run() when the implementation turns out to be
    unavailable after all; its vectors become skipped."""


def _rust_literal(value):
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
            _rust_literal(item) for item in value)
    return "Value::Dict(vec![%s])" % ",".join(
        "(%s, %s)" % (_rust_literal(k)[len("Value::Str("):-1],
                      _rust_literal(v))
        for k, v in value.items())


class RustImplementation(_BinarySdkImplementation):
    name = "rust"
    sdk_relpath = "sdk/rust/hum_binary.rs"

    def availability(self):
        rustc = find_tool("rustc", self.toolchains, "cargo/bin")
        if rustc:
            return True, f"rustc at {rustc}"
        return False, ("rustc not found on PATH or under "
                       "$HUM_TOOLCHAINS/cargo/bin")

    def run(self, doc, vectors_path, timeout):
        import hum_binary as hb
        rustc = find_tool("rustc", self.toolchains, "cargo/bin")
        encode_cases, reject_cases = [], []
        for vector in doc.get("binary", []):
            if vector["kind"] == "reject":
                reject_cases.append(
                    f'    ("{vector["id"]}", "{vector["hex"]}", '
                    f'"{vector["error_code"]}"),')
                continue
            value = hb.from_json_notation(vector["value"])
            if vector["kind"] == "hash":
                # Rust std has no SHA-256; pin the signing bytes
                # (byte-equality), the digest itself is pinned by
                # the python/go/typescript runs.
                expected = hb.signing_bytes(value).hex()
                encode_cases.append(
                    f'    ("{vector["id"]}", '
                    f'{_rust_literal(value)}, "{expected}", 2),')
            elif vector["kind"] == "framed":
                encode_cases.append(
                    f'    ("{vector["id"]}", '
                    f'{_rust_literal(value)}, '
                    f'"{vector["hex"]}", 1),')
            else:
                encode_cases.append(
                    f'    ("{vector["id"]}", '
                    f'{_rust_literal(value)}, '
                    f'"{vector["hex"]}", 0),')
        sdk = os.path.join(_TREE, "sdk", "rust", "hum_binary.rs")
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
            "    let encode_cases: Vec<(&str, Value, &str, u8)> "
            "= vec![\n"
            + "\n".join(encode_cases) + "\n    ];\n"
            "    for (id, value, expected, mode) in &encode_cases {\n"
            "        let result = std::panic::catch_unwind(|| {\n"
            "            let encoded = match mode {\n"
            "                1 => encode_framed(value).unwrap(),\n"
            "                2 => signing_bytes(value).unwrap(),\n"
            "                _ => encode(value).unwrap(),\n"
            "            };\n"
            "            assert_eq!(hex(&encoded), *expected);\n"
            "            let decoded = if *mode == 1 {\n"
            "                decode_framed(&encoded).unwrap()\n"
            "            } else {\n"
            "                decode(&encode(value).unwrap())"
            ".unwrap()\n"
            "            };\n"
            "            assert_eq!(encode(&decoded).unwrap(),\n"
            "                       encode(value).unwrap());\n"
            "        });\n"
            "        match result {\n"
            "            Ok(()) => println!(\"PASS binary/{id} "
            "byte-equal\"),\n"
            "            Err(_) => println!(\"FAIL binary/{id} "
            "mismatch or panic\"),\n"
            "        }\n"
            "    }\n"
            "    let reject_cases: Vec<(&str, &str, &str)> = vec![\n"
            + "\n".join(reject_cases) + "\n    ];\n"
            "    for (id, data, code) in &reject_cases {\n"
            "        match decode(&unhex(data)) {\n"
            "            Ok(_) => println!(\"FAIL binary/{id} "
            "decoded, must reject\"),\n"
            "            Err(e) if e.code == *code =>\n"
            "                println!(\"PASS binary/{id} "
            "byte-equal\"),\n"
            "            Err(e) => println!(\"FAIL binary/{id} "
            "wrong error {}\", e.code),\n"
            "        }\n"
            "    }\n"
            "}\n"
        ) % sdk
        with tempfile.TemporaryDirectory(
                prefix="hum-conformance-rust-") as tmp:
            main_rs = os.path.join(tmp, "main.rs")
            with open(main_rs, "w") as f:
                f.write(source)
            binary = os.path.join(tmp, "check")
            try:
                proc = subprocess.run(
                    [rustc, "--edition", "2021", "-O", main_rs,
                     "-o", binary],
                    capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return self._fail_all(
                    doc, f"rustc timed out after {timeout}s")
            if proc.returncode != 0:
                tail = proc.stderr.strip().splitlines()
                return self._fail_all(
                    doc, "rust harness did not compile: "
                    + (tail[-1][:200] if tail else ""))
            return self._run_cmd(doc, [binary], timeout)


def _cpp_string_literal(value):
    out = ['"']
    for byte in value.encode("utf-8"):
        ch = chr(byte)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= byte < 0x7F:
            out.append(ch)
        else:
            out.append("\\%03o" % byte)
    out.append('"')
    return "".join(out)


def _cpp_literal(value):
    if value is None:
        return "Value::null()"
    if isinstance(value, bool):
        return f"Value::boolean({str(value).lower()})"
    if isinstance(value, int):
        return f'Value::integer_decimal("{value}")'
    if isinstance(value, float):
        bits = struct.unpack(">Q", struct.pack(">d", value))[0]
        return f"float_from_bits(0x{bits:016x}ull)"
    if isinstance(value, str):
        return f"Value::string({_cpp_string_literal(value)})"
    if isinstance(value, bytes):
        inner = ",".join(str(b) for b in value)
        return f"Value::bytes({{{inner}}})"
    if isinstance(value, list):
        return "Value::list({%s})" % ",".join(
            _cpp_literal(item) for item in value)
    return "Value::dict({%s})" % ",".join(
        "{%s,%s}" % (_cpp_string_literal(k), _cpp_literal(v))
        for k, v in value.items())


def _find_cpp_compiler(toolchains=None):
    for name in ("g++", "c++", "clang++"):
        path = find_tool(name, toolchains)
        if path:
            return path
    return None


class CppImplementation(_BinarySdkImplementation):
    name = "cpp"
    sdk_relpath = "sdk/cpp/hum_binary.hpp"

    def availability(self):
        compiler = _find_cpp_compiler(self.toolchains)
        if compiler:
            return True, f"C++ compiler at {compiler}"
        return False, "no C++ compiler (g++/c++/clang++) on PATH"

    def run(self, doc, vectors_path, timeout):
        import hum_binary as hb
        compiler = _find_cpp_compiler(self.toolchains)
        encode_cases, reject_cases = [], []
        for vector in doc.get("binary", []):
            if vector["kind"] == "reject":
                reject_cases.append(
                    f'    {{"{vector["id"]}", "{vector["hex"]}", '
                    f'"{vector["error_code"]}"}},')
                continue
            value = hb.from_json_notation(vector["value"])
            if vector["kind"] == "hash":
                # C++ std has no SHA-256; pin the signing bytes
                # (byte-equality), the digest itself is pinned by
                # the python/go/typescript runs.
                expected = hb.signing_bytes(value).hex()
                mode = 2
            elif vector["kind"] == "framed":
                expected = vector["hex"]
                mode = 1
            else:
                expected = vector["hex"]
                mode = 0
            encode_cases.append(
                f'    {{"{vector["id"]}", {_cpp_literal(value)}, '
                f'"{expected}", {mode}}},')
        sdk = os.path.join(_TREE, "sdk", "cpp", "hum_binary.hpp")
        source = (
            '#include "%s"\n'
            "#include <cstdint>\n"
            "#include <cstring>\n"
            "#include <iostream>\n"
            "#include <string>\n"
            "#include <tuple>\n"
            "#include <vector>\n"
            "using hum_binary::BinaryError;\n"
            "using hum_binary::Value;\n"
            "static Value float_from_bits(std::uint64_t bits) {\n"
            "    double value = 0.0;\n"
            "    std::memcpy(&value, &bits, sizeof value);\n"
            "    return Value::floating(value);\n"
            "}\n"
            "static std::vector<std::uint8_t> unhex(\n"
            "        const std::string& text) {\n"
            "    std::vector<std::uint8_t> out;\n"
            "    for (std::size_t i = 0; i + 1 < text.size();"
            " i += 2) {\n"
            "        out.push_back(static_cast<std::uint8_t>(\n"
            "            std::stoi(text.substr(i, 2), nullptr, 16)));\n"
            "    }\n"
            "    return out;\n"
            "}\n"
            "static std::string hex(\n"
            "        const std::vector<std::uint8_t>& bytes) {\n"
            "    const char* digits = \"0123456789abcdef\";\n"
            "    std::string out;\n"
            "    for (std::uint8_t byte : bytes) {\n"
            "        out.push_back(digits[byte >> 4]);\n"
            "        out.push_back(digits[byte & 0x0f]);\n"
            "    }\n"
            "    return out;\n"
            "}\n"
            "int main() {\n"
            "    std::vector<std::tuple<const char*, Value,\n"
            "                           const char*, int>>\n"
            "        encode_cases = {\n"
            + "\n".join(encode_cases) + "\n    };\n"
            "    for (const auto& entry : encode_cases) {\n"
            "        const char* id = std::get<0>(entry);\n"
            "        const Value& value = std::get<1>(entry);\n"
            "        const char* expected = std::get<2>(entry);\n"
            "        int mode = std::get<3>(entry);\n"
            "        try {\n"
            "            std::vector<std::uint8_t> encoded =\n"
            "                mode == 1\n"
            "                    ? hum_binary::encode_framed(value)\n"
            "                    : mode == 2\n"
            "                          ? hum_binary::signing_bytes(\n"
            "                                value)\n"
            "                          : hum_binary::encode(value);\n"
            "            if (hex(encoded) != expected) {\n"
            "                std::cout << \"FAIL binary/\" << id\n"
            "                          << \" encode mismatch\\n\";\n"
            "                continue;\n"
            "            }\n"
            "            Value decoded =\n"
            "                mode == 1\n"
            "                    ? hum_binary::decode_framed(encoded)\n"
            "                    : hum_binary::decode(\n"
            "                          hum_binary::encode(value));\n"
            "            if (hum_binary::encode(decoded) !=\n"
            "                hum_binary::encode(value)) {\n"
            "                std::cout << \"FAIL binary/\" << id\n"
            "                          << \" round-trip mismatch\\n\";\n"
            "                continue;\n"
            "            }\n"
            "            std::cout << \"PASS binary/\" << id\n"
            "                      << \" byte-equal\\n\";\n"
            "        } catch (const BinaryError& error) {\n"
            "            std::cout << \"FAIL binary/\" << id << \" \"\n"
            "                      << error.code << \"\\n\";\n"
            "        }\n"
            "    }\n"
            "    std::vector<std::tuple<const char*, const char*,\n"
            "                           const char*>>\n"
            "        reject_cases = {\n"
            + "\n".join(reject_cases) + "\n    };\n"
            "    for (const auto& entry : reject_cases) {\n"
            "        const char* id = std::get<0>(entry);\n"
            "        try {\n"
            "            hum_binary::decode(unhex(std::get<1>(entry)));\n"
            "            std::cout << \"FAIL binary/\" << id\n"
            "                      << \" decoded, must reject\\n\";\n"
            "        } catch (const BinaryError& error) {\n"
            "            if (error.code == std::get<2>(entry)) {\n"
            "                std::cout << \"PASS binary/\" << id\n"
            "                          << \" byte-equal\\n\";\n"
            "            } else {\n"
            "                std::cout << \"FAIL binary/\" << id\n"
            "                          << \" wrong error \"\n"
            "                          << error.code << \"\\n\";\n"
            "            }\n"
            "        }\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
        ) % sdk
        with tempfile.TemporaryDirectory(
                prefix="hum-conformance-cpp-") as tmp:
            main_cpp = os.path.join(tmp, "main.cpp")
            with open(main_cpp, "w", encoding="utf-8") as f:
                f.write(source)
            binary = os.path.join(tmp, "check")
            try:
                proc = subprocess.run(
                    [compiler, "-std=c++17", "-O2", "-Wall",
                     "-Wextra", "-Werror", main_cpp, "-o", binary],
                    capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return self._fail_all(
                    doc, f"C++ compiler timed out after {timeout}s")
            if proc.returncode != 0:
                tail = proc.stderr.strip().splitlines()
                return self._fail_all(
                    doc, "C++ harness did not compile: "
                    + (tail[-1][:200] if tail else ""))
            return self._run_cmd(doc, [binary], timeout)


def _c_literal(value):
    if value is None:
        return "hum_binary_null()"
    if isinstance(value, bool):
        return f"hum_binary_boolean({str(value).lower()})"
    if isinstance(value, int):
        return f'integer_decimal_value("{value}")'
    if isinstance(value, float):
        bits = struct.unpack(">Q", struct.pack(">d", value))[0]
        return f"float_from_bits(0x{bits:016x}ull)"
    if isinstance(value, str):
        literal = _cpp_string_literal(value)
        return (f"hum_binary_string_len({literal}, "
                f"sizeof({literal}) - 1)")
    if isinstance(value, bytes):
        if not value:
            return "hum_binary_bytes(NULL, 0)"
        inner = ",".join(str(b) for b in value)
        return (f"hum_binary_bytes((const uint8_t[]){{{inner}}}, "
                f"{len(value)})")
    if isinstance(value, list):
        inner = ", ".join(_c_literal(item) for item in value)
        return f"list_of({len(value)}" + \
            (f", {inner}" if inner else "") + ")"
    inner = ", ".join(
        "entry_of(%s, sizeof(%s) - 1, %s)" % (
            _cpp_string_literal(k), _cpp_string_literal(k),
            _c_literal(v))
        for k, v in value.items())
    return f"dict_of({len(value)}" + \
        (f", {inner}" if inner else "") + ")"


def _find_c_compiler(toolchains=None):
    for name in ("gcc", "cc", "clang"):
        path = find_tool(name, toolchains)
        if path:
            return path
    return None


class CImplementation(_BinarySdkImplementation):
    name = "c"
    sdk_relpath = "sdk/c/hum_binary.h"

    def availability(self):
        compiler = _find_c_compiler(self.toolchains)
        if compiler:
            return True, f"C compiler at {compiler}"
        return False, "no C compiler (gcc/cc/clang) on PATH"

    def run(self, doc, vectors_path, timeout):
        import hum_binary as hb
        compiler = _find_c_compiler(self.toolchains)
        encode_assignments, reject_cases = [], []
        index = 0
        for vector in doc.get("binary", []):
            if vector["kind"] == "reject":
                reject_cases.append(
                    f'    {{"{vector["id"]}", "{vector["hex"]}", '
                    f'"{vector["error_code"]}"}},')
                continue
            value = hb.from_json_notation(vector["value"])
            if vector["kind"] == "hash":
                # C std has no SHA-256; pin the signing bytes
                # (byte-equality), the digest itself is pinned
                # by the python/go/typescript runs.
                expected = hb.signing_bytes(value).hex()
                mode = 2
            elif vector["kind"] == "framed":
                expected = vector["hex"]
                mode = 1
            else:
                expected = vector["hex"]
                mode = 0
            encode_assignments.append(
                f'    cases[{index}].id = "{vector["id"]}";\n'
                f'    cases[{index}].value = '
                f'{_c_literal(value)};\n'
                f'    cases[{index}].expected = "{expected}";\n'
                f'    cases[{index}].mode = {mode};')
            index += 1
        sdk = os.path.join(_TREE, "sdk", "c", "hum_binary.h")
        source = (
            '#include "%s"\n'
            "#include <stdarg.h>\n"
            "#include <stdint.h>\n"
            "#include <stdio.h>\n"
            "#include <stdlib.h>\n"
            "#include <string.h>\n"
            "static hum_binary_value float_from_bits("
            "uint64_t bits) {\n"
            "    double value = 0.0;\n"
            "    memcpy(&value, &bits, sizeof value);\n"
            "    return hum_binary_floating(value);\n"
            "}\n"
            "static hum_binary_value integer_decimal_value("
            "const char *text) {\n"
            "    hum_binary_value value;\n"
            "    hum_binary_error error;\n"
            "    if (!hum_binary_integer_decimal(text, &value, "
            "&error)) {\n"
            "        fprintf(stderr, \"bad int literal %%s: %%s\\n\","
            " text, error.code);\n"
            "        exit(2);\n"
            "    }\n"
            "    return value;\n"
            "}\n"
            "static hum_binary_value list_of(size_t count, ...) {\n"
            "    hum_binary_value *items = count != 0\n"
            "        ? (hum_binary_value *)malloc(\n"
            "              count * sizeof *items) : NULL;\n"
            "    va_list args;\n"
            "    va_start(args, count);\n"
            "    for (size_t i = 0; i < count; ++i) {\n"
            "        items[i] = va_arg(args, hum_binary_value);\n"
            "    }\n"
            "    va_end(args);\n"
            "    return hum_binary_list_take(items, count);\n"
            "}\n"
            "static hum_binary_entry entry_of(const char *key, "
            "size_t key_len, hum_binary_value value) {\n"
            "    return hum_binary_entry_make_len(key, key_len, "
            "value);\n"
            "}\n"
            "static hum_binary_value dict_of(size_t count, ...) {\n"
            "    hum_binary_entry *entries = count != 0\n"
            "        ? (hum_binary_entry *)malloc(\n"
            "              count * sizeof *entries) : NULL;\n"
            "    va_list args;\n"
            "    va_start(args, count);\n"
            "    for (size_t i = 0; i < count; ++i) {\n"
            "        entries[i] = va_arg(args, hum_binary_entry);\n"
            "    }\n"
            "    va_end(args);\n"
            "    return hum_binary_dict_take(entries, count);\n"
            "}\n"
            "static uint8_t *unhex(const char *text, "
            "size_t *out_len) {\n"
            "    size_t len = strlen(text) / 2;\n"
            "    uint8_t *out = (uint8_t *)malloc(len != 0 ? len "
            ": 1);\n"
            "    for (size_t i = 0; i < len; ++i) {\n"
            "        unsigned int byte = 0;\n"
            "        sscanf(text + 2 * i, \"%%2x\", &byte);\n"
            "        out[i] = (uint8_t)byte;\n"
            "    }\n"
            "    *out_len = len;\n"
            "    return out;\n"
            "}\n"
            "static int hex_equal(const uint8_t *bytes, "
            "size_t len, const char *expected) {\n"
            "    static const char digits[] = "
            "\"0123456789abcdef\";\n"
            "    if (strlen(expected) != len * 2) return 0;\n"
            "    for (size_t i = 0; i < len; ++i) {\n"
            "        if (expected[2 * i] != digits[bytes[i] >> 4] ||\n"
            "            expected[2 * i + 1] != "
            "digits[bytes[i] & 0x0f]) return 0;\n"
            "    }\n"
            "    return 1;\n"
            "}\n"
            "struct encode_case {\n"
            "    const char *id;\n"
            "    hum_binary_value value;\n"
            "    const char *expected;\n"
            "    int mode;\n"
            "};\n"
            "int main(void) {\n"
            f"    struct encode_case cases[{index}];\n"
            + "\n".join(encode_assignments) + "\n"
            "    for (size_t i = 0; i < sizeof cases / "
            "sizeof cases[0]; ++i) {\n"
            "        hum_binary_error error;\n"
            "        uint8_t *encoded = NULL;\n"
            "        size_t encoded_len = 0;\n"
            "        int ok = cases[i].mode == 1\n"
            "            ? hum_binary_encode_framed(\n"
            "                  &cases[i].value, &encoded, "
            "&encoded_len, &error)\n"
            "            : cases[i].mode == 2\n"
            "                  ? hum_binary_signing_bytes(\n"
            "                        &cases[i].value, &encoded, "
            "&encoded_len, &error)\n"
            "                  : hum_binary_encode(\n"
            "                        &cases[i].value, &encoded, "
            "&encoded_len, &error);\n"
            "        if (!ok || !hex_equal(encoded, encoded_len, "
            "cases[i].expected)) {\n"
            "            printf(\"FAIL binary/%%s encode mismatch "
            "%%s\\n\", cases[i].id,\n"
            "                   ok ? \"\" : error.code);\n"
            "            free(encoded);\n"
            "            hum_binary_value_free(&cases[i].value);\n"
            "            continue;\n"
            "        }\n"
            "        uint8_t *plain = NULL;\n"
            "        size_t plain_len = 0;\n"
            "        hum_binary_value decoded;\n"
            "        int round_ok = hum_binary_encode(\n"
            "            &cases[i].value, &plain, &plain_len, "
            "&error);\n"
            "        if (round_ok && cases[i].mode == 1) {\n"
            "            round_ok = hum_binary_decode_framed(\n"
            "                encoded, encoded_len, &decoded, "
            "&error);\n"
            "        } else if (round_ok) {\n"
            "            round_ok = hum_binary_decode(\n"
            "                plain, plain_len, &decoded, &error);\n"
            "        }\n"
            "        uint8_t *again = NULL;\n"
            "        size_t again_len = 0;\n"
            "        if (round_ok) {\n"
            "            round_ok = hum_binary_encode(\n"
            "                &decoded, &again, &again_len, &error) &&\n"
            "                again_len == plain_len &&\n"
            "                memcmp(again, plain, plain_len) == 0;\n"
            "            hum_binary_value_free(&decoded);\n"
            "        }\n"
            "        printf(\"%%s binary/%%s %%s\\n\",\n"
            "               round_ok ? \"PASS\" : \"FAIL\", "
            "cases[i].id,\n"
            "               round_ok ? \"byte-equal\"\n"
            "                        : \"round-trip mismatch\");\n"
            "        free(encoded);\n"
            "        free(plain);\n"
            "        free(again);\n"
            "        hum_binary_value_free(&cases[i].value);\n"
            "    }\n"
            "    static const struct {\n"
            "        const char *id;\n"
            "        const char *hex;\n"
            "        const char *code;\n"
            "    } reject_cases[] = {\n"
            + "\n".join(reject_cases) + "\n"
            "    };\n"
            "    for (size_t i = 0; i < sizeof reject_cases / "
            "sizeof reject_cases[0]; ++i) {\n"
            "        size_t len = 0;\n"
            "        uint8_t *data = unhex(reject_cases[i].hex, "
            "&len);\n"
            "        hum_binary_value value;\n"
            "        hum_binary_error error;\n"
            "        if (hum_binary_decode(data, len, &value, "
            "&error)) {\n"
            "            printf(\"FAIL binary/%%s decoded, must "
            "reject\\n\", reject_cases[i].id);\n"
            "            hum_binary_value_free(&value);\n"
            "        } else if (strcmp(error.code, "
            "reject_cases[i].code) == 0) {\n"
            "            printf(\"PASS binary/%%s byte-equal\\n\", "
            "reject_cases[i].id);\n"
            "        } else {\n"
            "            printf(\"FAIL binary/%%s wrong error %%s\\n\","
            " reject_cases[i].id, error.code);\n"
            "        }\n"
            "        free(data);\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
        ) % sdk
        with tempfile.TemporaryDirectory(
                prefix="hum-conformance-c-") as tmp:
            main_c = os.path.join(tmp, "main.c")
            with open(main_c, "w", encoding="utf-8") as f:
                f.write(source)
            binary = os.path.join(tmp, "check")
            try:
                proc = subprocess.run(
                    [compiler, "-std=c11", "-O2", "-Wall",
                     "-Wextra", "-Werror", main_c, "-o", binary,
                     "-lm"],
                    capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return self._fail_all(
                    doc, f"C compiler timed out after {timeout}s")
            if proc.returncode != 0:
                tail = proc.stderr.strip().splitlines()
                return self._fail_all(
                    doc, "C harness did not compile: "
                    + (tail[-1][:200] if tail else ""))
            return self._run_cmd(doc, [binary], timeout)


class _UnavailableImplementation:
    """A surface with no executable implementation to run vectors
    against: every vector is skipped-with-reason, never dropped
    and never counted as pass."""

    name = "?"
    reason = "?"

    def availability(self):
        return False, self.reason

    def covered_sections(self, doc):
        return {s: self.reason for s in _sections(doc)}

    def run(self, doc, vectors_path, timeout):  # pragma: no cover
        return []


_RUBY_HARNESS = r'''
require "json"
require "digest"
require "__SDK__"

def notation(value)
  case value
  when nil, true, false, String, Integer
    value
  when Array
    value.map { |item| notation(item) }
  when Hash
    if value.length == 1
      tag, payload = value.first
      case tag
      when "$int"
        return Integer(payload)
      when "$float_bits"
        return [payload].pack("H*").unpack1("G")
      when "$bytes"
        return [payload].pack("H*")
      when "$dict"
        return payload.to_h { |k, item| [k, notation(item)] }
      end
    end
    value.to_h { |k, item| [k, notation(item)] }
  else
    raise "bad notation #{value.class}"
  end
end

def unhex(text)
  [text].pack("H*")
end

def check(vector)
  kind = vector["kind"]
  if kind == "reject"
    begin
      HumBinary.decode(unhex(vector["hex"]))
    rescue HumBinary::Error => e
      return if e.code == vector["error_code"]

      raise "wrong error #{e.code}"
    end
    raise "decoded but must reject"
  end
  value = notation(vector["value"])
  if kind == "hash"
    digest = Digest::SHA256.hexdigest(
      HumBinary.signing_bytes(value))
    raise "hash mismatch" unless digest == vector["sha256"]

    return
  end
  encoded = kind == "framed" ? HumBinary.encode_framed(value)
                             : HumBinary.encode(value)
  unless encoded.unpack1("H*") == vector["hex"]
    raise "encode #{encoded.unpack1('H*')} != #{vector['hex']}"
  end
  decoded = kind == "framed" ? HumBinary.decode_framed(encoded)
                             : HumBinary.decode(encoded)
  unless HumBinary.encode(decoded) == HumBinary.encode(value)
    raise "decode->encode not byte-identical"
  end
end

doc = JSON.parse(File.read(ARGV[0]))
doc["binary"].each do |vector|
  begin
    check(vector)
    puts "PASS binary/#{vector['id']} byte-equal"
  rescue StandardError => e
    puts "FAIL binary/#{vector['id']} " \
         "#{e.message.gsub(/\s+/, ' ')}"
  end
end
'''


class RubyImplementation(_BinarySdkImplementation):
    """Ruby binary SDK (sdk/ruby/hum_binary.rb). Executes the
    binary section when a Ruby interpreter is present; when none
    is, it is unavailable-with-reason and the Ruby surfaces are
    golden/structure verified only -- never counted as pass."""

    name = "ruby"
    sdk_relpath = "sdk/ruby/hum_binary.rb"

    def availability(self):
        ruby = find_tool("ruby", self.toolchains)
        if ruby:
            return True, f"ruby interpreter at {ruby}"
        return False, (
            "no Ruby interpreter on PATH; sdk/ruby/hum_binary.rb "
            "and the generated Ruby client "
            "(hum_codegen.generate_ruby) are golden/structure "
            "verified only, with no execution claim")

    def run(self, doc, vectors_path, timeout):
        ruby = find_tool("ruby", self.toolchains)
        sdk = os.path.join(_TREE, "sdk", "ruby", "hum_binary.rb")
        with tempfile.TemporaryDirectory(
                prefix="hum-conformance-ruby-") as tmp:
            script = os.path.join(tmp, "check.rb")
            with open(script, "w", encoding="utf-8") as f:
                f.write(_RUBY_HARNESS.replace("__SDK__", sdk))
            return self._run_cmd(
                doc, [ruby, script,
                      os.path.abspath(vectors_path)], timeout)


class SolidityImplementation(_UnavailableImplementation):
    """Solidity spine-adapter skeleton: no executable binary
    codec and no deployed contract to run vectors against. When
    solc is absent that is named too; either way the target is
    golden/structure verified only, never counted as pass."""

    name = "solidity"

    def __init__(self, toolchains=None):
        self.toolchains = toolchains

    @property
    def reason(self):
        solc = find_tool("solc", self.toolchains)
        compiler = (f"solc at {solc}, but " if solc else
                    "no solc compiler on PATH and ")
        return (
            compiler + "no executable Solidity binary-format "
            "implementation in the tree; the codegen Solidity "
            "target (hum_codegen.generate_solidity) generates a "
            "spine-adapter contract skeleton, not a binary "
            "codec, and its verification is golden/structure "
            "only (no compile or deployment claim)")


class _ChainSkeletonImplementation(_UnavailableImplementation):
    """Spine-adapter skeleton target: no executable binary
    codec and no deployed contract/module to run vectors
    against. When the toolchain is absent that is named too;
    either way the target is golden/structure verified only,
    never counted as pass."""

    lang = "?"
    generator = "?"
    toolchain = "?"
    toolchain_label = "?"

    def __init__(self, toolchains=None):
        self.toolchains = toolchains

    @property
    def reason(self):
        found = find_tool(self.toolchain, self.toolchains)
        compiler = (f"{self.toolchain} at {found}, but "
                    if found else
                    f"no {self.toolchain_label} on PATH and ")
        return (
            compiler + f"no executable {self.lang} "
            "binary-format implementation in the tree; the "
            f"codegen {self.lang} target "
            f"(hum_codegen.{self.generator}) generates a "
            "spine-adapter skeleton, not a binary codec, and "
            "its verification is golden/structure only (no "
            "compile or deployment claim)")


class MoveImplementation(_ChainSkeletonImplementation):
    name = "move"
    lang = "Move"
    generator = "generate_move"
    toolchain = "aptos"
    toolchain_label = "Move toolchain (aptos/sui CLI)"


class VyperImplementation(_ChainSkeletonImplementation):
    name = "vyper"
    lang = "Vyper"
    generator = "generate_vyper"
    toolchain = "vyper"
    toolchain_label = "Vyper compiler"


class CairoImplementation(_ChainSkeletonImplementation):
    name = "cairo"
    lang = "Cairo"
    generator = "generate_cairo"
    toolchain = "scarb"
    toolchain_label = "Cairo toolchain (scarb)"


class CosmWasmImplementation(_ChainSkeletonImplementation):
    name = "cosmwasm"
    lang = "CosmWasm"
    generator = "generate_cosmwasm"
    toolchain = "cargo"
    toolchain_label = "CosmWasm toolchain/deps (cargo + cosmwasm-std)"


class PhpImplementation(_UnavailableImplementation):
    name = "php"
    reason = (
        "no PHP binary-format implementation in the tree; the "
        "codegen PHP target (hum_codegen.generate_php) generates "
        "a harness client skeleton, not a binary codec, and its "
        "verification is golden-output only (no PHP interpreter "
        "is assumed)")


class HtmlImplementation(_UnavailableImplementation):
    name = "html"
    reason = (
        "the HTML surface (hum_codegen.generate_html) is "
        "declarative manifest rendering, not an executable "
        "implementation; it has no binary codec or tool runtime "
        "to run vectors against")


def default_implementations(toolchains=None):
    return [PythonImplementation(),
            GoImplementation(toolchains),
            TypeScriptImplementation(toolchains),
            RustImplementation(toolchains),
            CppImplementation(toolchains),
            CImplementation(toolchains),
            RubyImplementation(toolchains),
            PhpImplementation(),
            SolidityImplementation(toolchains),
            MoveImplementation(toolchains),
            VyperImplementation(toolchains),
            CairoImplementation(toolchains),
            CosmWasmImplementation(toolchains),
            HtmlImplementation()]


# -- runner ----------------------------------------------------------------

def run_all(doc, vectors_path, implementations, timeout=180):
    """Run every implementation; return the full report dict.
    Skipped sections/vectors are listed with reasons and never
    counted as pass."""
    report_impls = {}
    totals = {"passed": 0, "failed": 0, "skipped": 0}
    for impl in implementations:
        covered = impl.covered_sections(doc)
        available, reason = impl.availability()
        sections = {}
        results = []
        if available:
            try:
                results = impl.run(doc, vectors_path, timeout)
            except _Unavailable as e:
                available, reason = False, str(e)
                results = []
            except Exception as e:  # fail this impl, not the run
                results = [{"name": _vector_name(s, i, v),
                            "ok": False,
                            "detail": f"runner error: "
                                      f"{type(e).__name__}: {e}"}
                           for s, skip in covered.items()
                           if skip is None
                           for i, v in enumerate(doc[s])]
        by_name = {r["name"]: r for r in results}
        passed = failed = skipped = 0
        for section, skip_reason in covered.items():
            vectors = doc[section]
            if not available or skip_reason is not None:
                why = skip_reason if available else reason
                sections[section] = {
                    "passed": 0, "failed": 0,
                    "skipped": len(vectors), "reason": why}
                skipped += len(vectors)
                continue
            s_pass = s_fail = 0
            for i, v in enumerate(vectors):
                name = _vector_name(section, i, v)
                result = by_name.get(name)
                if result is None:
                    result = {"name": name, "ok": False,
                              "detail": "implementation produced "
                                        "no result"}
                    results.append(result)
                if result["ok"]:
                    s_pass += 1
                else:
                    s_fail += 1
            sections[section] = {"passed": s_pass,
                                 "failed": s_fail, "skipped": 0,
                                 "reason": None}
            passed += s_pass
            failed += s_fail
        report_impls[impl.name] = {
            "available": available, "reason": reason,
            "passed": passed, "failed": failed,
            "skipped": skipped, "sections": sections,
            "results": results}
        totals["passed"] += passed
        totals["failed"] += failed
        totals["skipped"] += skipped
    return {"implementations": report_impls, "totals": totals,
            "ok": totals["failed"] == 0 and totals["passed"] > 0}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="conformance_runner",
        description="Run .hum conformance vectors against every "
                    "implementation in the tree.")
    parser.add_argument("--vectors", default=DEFAULT_VECTORS)
    parser.add_argument("--only", default=None,
                        help="comma list: python,go,typescript,"
                             "rust,cpp,c,ruby,php,solidity,move,vyper,cairo,cosmwasm,html")
    parser.add_argument("--timeout", type=float, default=180,
                        help="per-implementation timeout seconds")
    parser.add_argument("--toolchains", default=None,
                        help="dir containing go/bin and cargo/bin")
    parser.add_argument("--strict", action="store_true",
                        help="fail on any skipped vector or "
                             "unavailable implementation")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not 0 < args.timeout <= 3600:
        parser.error("--timeout out of bounds")
    with open(args.vectors, encoding="utf-8") as f:
        doc = json.load(f)
    impls = default_implementations(args.toolchains)
    if args.only:
        wanted = [s.strip() for s in args.only.split(",") if s.strip()]
        known = {i.name for i in impls}
        unknown = [w for w in wanted if w not in known]
        if unknown:
            parser.error(f"unknown implementation(s): {unknown}; "
                         f"known: {sorted(known)}")
        impls = [i for i in impls if i.name in wanted]
    report = run_all(doc, args.vectors, impls,
                     timeout=args.timeout)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for name, impl in report["implementations"].items():
            state = "available" if impl["available"] \
                else "UNAVAILABLE"
            print(f"{name}: {state} ({impl['reason']})")
            for section, s in impl["sections"].items():
                line = (f"  {section}: {s['passed']} passed, "
                        f"{s['failed']} failed, "
                        f"{s['skipped']} skipped")
                if s["reason"]:
                    line += f" -- {s['reason']}"
                print(line)
            for r in impl["results"]:
                if not r["ok"]:
                    print(f"  FAIL {r['name']}: {r['detail']}")
        t = report["totals"]
        print(f"conformance runner: {t['passed']} passed, "
              f"{t['failed']} failed, {t['skipped']} skipped "
              f"(skips are listed above, never counted as pass)")
    ok = report["ok"]
    if args.strict and report["totals"]["skipped"]:
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
