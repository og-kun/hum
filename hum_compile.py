"""hum compile: manifest -> generated client -> native binary.

Generates a typed Rust or Go client from a .hum manifest, wraps it in
a minimal project with a real HTTP transport, and invokes cargo/go
build. The resulting binary speaks real .hum envelopes to a peer
machine (e.g. one started with ``hum.serve_machine``):

    prog [--list]                       print compiled-in tool names
    prog --url URL --handshake          GET  URL/hum/handshake
    prog --url URL --call TOOL [--args '{"k": 1}']
         [--register .kun] [--name NAME]
                                        POST URL/hum, print reply JSON;
                                        exit nonzero on an error reply
                                        or a transport failure
    prog --url URL --stream TOOL [--args ...] [--register .chan]
                                        POST URL/hum/stream, print each
                                        NDJSON line as it arrives; exit
                                        nonzero on an error event
    prog --url URL --alg-negotiate [--alg-require-pq]
                                        POST URL/hum/alg-hello: session-
                                        hello algorithm negotiation,
                                        selection + transcript + signed
                                        confirmation verified in-binary;
                                        downgrade refused (v2.3). The Go
                                        binary offers the hybrid PQ ids
                                        it implements in-binary (v2.8);
                                        the Rust binary offers classical
                                        ids only (no ML-KEM/ML-DSA
                                        backend in its offline crate
                                        set), so --alg-require-pq
                                        refuses below_policy_floor there
    prog --url URL --pq-exchange        Go only (v2.8): negotiate with
                                        the PQ floor, then POST
                                        URL/hum/pq-exchange performing
                                        ML-KEM-768 + ML-DSA-65 hybrid
                                        share generation/verification
                                        in-binary (crypto/mlkem +
                                        crypto/mldsa); tamper/downgrade
                                        refused. Rust refuses
                                        pq_unavailable precisely
    prog --pq-selftest                  Go only (v2.8): the same hybrid
                                        generation/verification offline,
                                        incl. tamper negatives. Rust
                                        refuses pq_unavailable
    prog --session-derive < stdin.json  both binaries (v2.8): session
                                        key derivation byte-identical
                                        to Python SessionEndpoint,
                                        transcript-bound (session-v2)
                                        or labelled session-v1-
                                        unnegotiated; key fingerprints
                                        + optional seal/open out,
                                        secrets only via stdin

``--register`` defaults to the register declared for the tool in the
manifest (``.kun`` for --call / ``.chan`` for --stream when the tool
is not in the manifest). ``--name`` defaults to ``hum-compiled`` and
is the envelope ``from``/``path`` identity. Args are passed through
as JSON exactly as given, so CLI dispatch goes through the transport
directly (the generated typed client is constructed over the same
transport; its typed methods would coerce/drop JSON fields and hide
the full reply envelope the CLI must print).

Signing, sealing, and TLS (both binaries, same flags):

- ``--secret-env NAME``: HMAC-SHA256-sign every envelope exactly
  like ``hum.sign_envelope`` (canonical JSON byte-identical to
  Python's: sorted keys, ``ensure_ascii=False``, Python float
  repr, exact integers). The secret is read from environment
  variable NAME, never argv; unset/empty fails before any network
  traffic. Replies must then carry a valid ``sig`` -- an unsigned
  or badly signed reply is refused, never downgraded.
- ``--identity-key FILE``: origin-sign like ``hum.sign_origin``
  (``origin``/``origin_fingerprint``/``origin_backend``/
  ``origin_public_key``/``origin_sig`` over the relay-excluded
  canonical payload), so a ``require_identity`` machine accepts
  the binary and TOFU-pins it. FILE is a ``hum_identity``
  ``identity.json`` record (Ed25519 or HMAC backend), a PEM
  PKCS#8 Ed25519 private key, or a raw 32-byte Ed25519 seed
  (binary, 64 hex chars, or base64 text). The origin name is the
  record's name when the file carries one, else ``--name``.
- ``--seal-to FILE [--recipient-name NAME]
  [--encryption-key FILE]``: seal args to the recipient's X25519
  record, wire-compatible with ``hum_crypto.seal_payload``
  (ephemeral X25519, HKDF-SHA256, AES-256-CTR, encrypt-then-HMAC
  with the envelope AAD), so a Python machine with
  ``require_encryption`` opens it and relays see only ciphertext.
  FILE is an encryption public-record JSON (or a handshake JSON
  carrying ``encryption_record``), or a PEM X25519 public key
  plus ``--recipient-name``. The envelope carries an
  ``origin_encryption_record`` so the destination seals its reply
  back; the binary opens ``sealed_result``/``sealed_item`` and
  prints the plaintext result. ``--encryption-key`` supplies the
  receiving key (``encryption.json`` record, PEM PKCS#8 X25519
  key, or raw 32-byte seed); without it an ephemeral receiving
  key is generated per invocation. No padding buckets are added
  (the unpadded v1 wire form); padded replies are opened.
- ``--tls-cafile CA_PEM``: https with root trust pinned to the
  supplied CA bundle only. Without it, https uses the platform
  roots (Go) / webpki-roots (Rust). There is deliberately no
  skip-verify flag. One Rust/rustls limit: webpki rejects a
  CA:TRUE certificate presented as the server leaf
  (``CaUsedAsEndEntity``), which is what ``openssl req -x509``
  and ``hum_identity.generate_self_signed_cert`` mint -- pin a
  CA and serve a leaf it signed (CA:FALSE, serverAuth). The Go
  binary accepts such a self-signed cert as its own root.

Go transport: standard library only (``net/http``, ``crypto/ecdh``
X25519, ``crypto/ed25519``, ``crypto/aes``+CTR, ``crypto/mlkem``
ML-KEM-768 and ``crypto/mldsa`` ML-DSA-65 since v2.8; HKDF is
RFC 5869 over stdlib HMAC because ``golang.org/x/crypto`` is not
stdlib). Building the Go binary therefore needs a Go toolchain
whose standard library carries ``crypto/mlkem``/``crypto/mldsa``
(verified with Go 1.27.5); an older toolchain fails the build
rather than silently producing a classical-only binary.
Rust transport: ``serde``/``serde_json`` plus a std ``TcpStream``
HTTP/1.1 client with chunked-transfer decoding for streams,
``rustls`` (ring provider; + ``webpki-roots``, ``rustls-pemfile``)
for https, and
``ed25519-dalek`` / ``x25519-dalek`` / ``aes`` / ``ctr`` /
``cipher`` / ``hmac`` / ``sha2`` / ``base64`` / ``getrandom`` for
the envelope crypto. Those crates come from crates.io, so the
first Rust build on a machine needs network access (or a warm
cargo registry cache / vendored sources); Go builds offline.
One Rust limit: ``serde_json`` holds i64/u64/f64 numbers, so an
integer argument outside i64/u64 cannot canonicalize exactly --
when signing/sealing the Rust binary rejects such ``--args``
literals up front instead of emitting an unverifiable signature
(the Go binary handles arbitrary-precision integers).

Cross-compilation via ``target``:

- Go: one of ``linux/amd64``, ``linux/arm64``, ``darwin/arm64``,
  ``windows/amd64`` (GOOS/GOARCH, CGO_ENABLED=0). Anything else is
  rejected with HumError code ``bad_target``.
- Rust: a target triple such as ``x86_64-unknown-linux-gnu`` or
  ``aarch64-apple-darwin``. The triple must already be installed
  (checked with ``rustup target list --installed``); if it is not,
  HumError code ``target_unavailable`` is raised with the
  ``rustup target add`` hint instead of failing mid-build. A
  malformed triple is ``bad_target``.

Compilers are found on PATH, or under ``$HUM_TOOLCHAINS``
(``cargo/bin``, ``go/bin``). When HUM_TOOLCHAINS is set and
CARGO_HOME/RUSTUP_HOME are not, they default to
``$HUM_TOOLCHAINS/cargo`` and ``$HUM_TOOLCHAINS/rustup`` when those
directories exist, so a self-contained toolchain root just works.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time

from hum import HumError, parse_manifest
from hum_codegen import generate_go, generate_rust

GO_TARGETS = {
    "linux/amd64": ("linux", "amd64"),
    "linux/arm64": ("linux", "arm64"),
    "darwin/arm64": ("darwin", "arm64"),
    "windows/amd64": ("windows", "amd64"),
}

# Rust target triples: arch-vendor-os[-env], e.g.
# x86_64-unknown-linux-gnu, aarch64-apple-darwin,
# x86_64-pc-windows-msvc. Lowercase alnum/underscore segments only.
_RUST_TRIPLE = re.compile(r"[a-z0-9_]+(?:-[a-z0-9_]+){2,}\Z")


def _find(name):
    path = shutil.which(name)
    if path:
        return path
    root = os.environ.get("HUM_TOOLCHAINS")
    if root:
        for cand in (os.path.join(root, "cargo", "bin", name),
                     os.path.join(root, "go", "bin", name),
                     os.path.join(root, name)):
            if os.path.exists(cand):
                return cand
    return None


_GO_PQ_CACHE = {}


def go_toolchain_supports_pq(go=None):
    """True only if the Go toolchain's stdlib carries both
    crypto/mlkem (Go 1.24+) and crypto/mldsa (Go 1.27+), which
    the generated Go binary imports unconditionally. Presence of
    a `go` binary is not enough: an older toolchain (e.g. a CI
    runner's preinstalled Go) must be treated as unavailable for
    Go compilation, not as a build failure. Probed once per
    toolchain path; offline (GOPROXY=off, GOTOOLCHAIN=local)."""
    go = go or _find("go")
    if not go:
        return False
    if go not in _GO_PQ_CACHE:
        env = dict(os.environ)
        env.update(GOPROXY="off", GOTOOLCHAIN="local")
        try:
            proc = subprocess.run(
                [go, "list", "crypto/mlkem", "crypto/mldsa"],
                capture_output=True, text=True, timeout=60, env=env)
            _GO_PQ_CACHE[go] = proc.returncode == 0
        except (OSError, subprocess.SubprocessError):
            _GO_PQ_CACHE[go] = False
    return _GO_PQ_CACHE[go]


def _remove_tree(path, attempts=15):
    """Remove a build tree, retrying briefly.

    ``go build`` spawns an async cache trimmer that keeps writing
    into GOCACHE after the build process exits, so a single rmtree
    can lose the race and leave hundreds of MB behind.
    """
    for attempt in range(attempts):
        shutil.rmtree(path, ignore_errors=True)
        if not os.path.exists(path):
            return
        if attempt == attempts // 2:
            for root, dirs, files in os.walk(path):
                for name in dirs + files:
                    try:
                        os.chmod(os.path.join(root, name), 0o700)
                    except OSError:
                        pass
        time.sleep(0.2)


def _base_env():
    """Environment for compiler subprocesses.

    Derives CARGO_HOME/RUSTUP_HOME from HUM_TOOLCHAINS when unset
    (rustup proxies refuse to run without them) and puts the
    toolchain bins on PATH so cargo can find rustc and friends.
    """
    env = dict(os.environ)
    root = env.get("HUM_TOOLCHAINS")
    if root:
        for var, sub in (("CARGO_HOME", "cargo"),
                         ("RUSTUP_HOME", "rustup")):
            cand = os.path.join(root, sub)
            if var not in env and os.path.isdir(cand):
                env[var] = cand
        bins = [os.path.join(root, "cargo", "bin"),
                os.path.join(root, "go", "bin")]
        bins = [b for b in bins if os.path.isdir(b)]
        if bins:
            env["PATH"] = os.pathsep.join(
                bins + [env.get("PATH", "")])
    return env


def _validate_target(lang, target):
    """Validate target syntax/support for lang; return it unchanged.

    Raises HumError code ``bad_target`` for anything unsupported.
    Rust installed-ness is checked separately (needs rustup).
    """
    if target is None:
        return None
    if not isinstance(target, str) or not target.strip():
        raise HumError(f"bad compile target {target!r}",
                       code="bad_target",
                       hint="Go: linux/amd64, linux/arm64, "
                            "darwin/arm64, windows/amd64. "
                            "Rust: a target triple like "
                            "x86_64-unknown-linux-gnu.")
    target = target.strip()
    if len(target) > 128:
        raise HumError("compile target out of bounds",
                       code="bad_target")
    if lang == "go":
        if target not in GO_TARGETS:
            raise HumError(
                f"unsupported Go compile target {target!r}",
                code="bad_target",
                hint="supported targets: "
                     + ", ".join(sorted(GO_TARGETS)))
    else:
        if not _RUST_TRIPLE.match(target):
            raise HumError(
                f"bad Rust compile target {target!r}: expected a "
                f"target triple like x86_64-unknown-linux-gnu",
                code="bad_target",
                hint="Rust targets are triples (arch-vendor-os[-env]), "
                     "not GOOS/GOARCH pairs.")
    return target


def _rust_installed_targets(env):
    """Set of installed rustup target triples, or None if unknown."""
    rustup = _find("rustup")
    if not rustup:
        return None
    try:
        proc = subprocess.run(
            [rustup, "target", "list", "--installed"],
            env=env, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return {line.strip() for line in proc.stdout.splitlines()
            if line.strip()}


def _rust_host_triple(env):
    rustc = _find("rustc")
    if not rustc:
        return None
    try:
        proc = subprocess.run([rustc, "-vV"], env=env,
                              capture_output=True, text=True,
                              timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in proc.stdout.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    return None


def _check_rust_target(target, env):
    """Fail early (target_unavailable) if the triple isn't installed."""
    installed = _rust_installed_targets(env)
    if installed is not None:
        if target not in installed:
            raise HumError(
                f"Rust target {target!r} is not installed",
                code="target_unavailable",
                hint=f"install it with: rustup target add {target}")
        return
    # No rustup to ask: the host triple always builds; anything else
    # we cannot verify, so fail closed with the same hint.
    if target != _rust_host_triple(env):
        raise HumError(
            f"Rust target {target!r} availability cannot be verified "
            f"(rustup not found) and it is not the host triple",
            code="target_unavailable",
            hint=f"install rustup, then: rustup target add {target}")


# ---------------------------------------------------------------------------
# Generated binary sources. Tokens __CLIENT__, __TOOL_NAMES__,
# __TOOL_REGISTERS__ are substituted per manifest. Tool names/registers
# come from parse_manifest (word/dot/dash characters), so JSON string
# literals are valid Go and Rust literals for them.
# ---------------------------------------------------------------------------

_GO_MAIN = r'''package main

// Generated by hum_compile: typed client + real HTTP transport.
// Stdlib only; http and https URLs both work (--tls-cafile pins
// the root CA bundle). Envelopes can be HMAC-signed
// (--secret-env NAME, secret read from the environment, never
// argv), origin-signed with an Ed25519 identity (--identity-key),
// and sealed to a recipient's X25519 record (--seal-to), wire-
// compatible with the Python machine (hum.py sign_envelope /
// sign_origin, hum_crypto seal_payload). Sealed replies are
// opened with --encryption-key, or an ephemeral receiving key
// generated per invocation when sealing without one.

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	hc "humcompiled/humclient"
)

var toolNames = []string{__TOOL_NAMES__}

var toolRegisters = map[string]string{__TOOL_REGISTERS__}

var validRegisters = map[string]bool{
	".kun": true, ".san": true, ".chan": true, ".hum": true,
}

const maxReplyBytes = 10 << 20

// ---------------------------------------------------------------------------
// Canonical JSON, byte-identical to Python hum._canonical:
// json.dumps(body, sort_keys=True, separators=(",", ":"),
// ensure_ascii=False).encode("utf-8"). That means sorted keys, raw
// UTF-8 strings with only " \ and control characters escaped
// (\b \f \n \r \t, else \u00xx), integers exact (json.Number
// literals are preserved/normalized, never floated), and floats in
// Python repr() form (shortest round-trip, ".0" on integral
// values, scientific outside [1e-4, 1e16) with a signed at-least-
// two-digit exponent). The signature is over these bytes, and the
// wire body is these bytes too, so a Python peer re-canonicalizing
// the parsed envelope gets exactly what was signed.
// ---------------------------------------------------------------------------

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// pythonFloat formats f exactly like Python repr(float) /
// json.dumps(float).
func pythonFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite number %v is not "+
			"canonicalizable", f)
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0", nil
		}
		return "0.0", nil
	}
	// Shortest round-trip digits via scientific form: d.dddde±XX.
	s := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expText, _ := strings.Cut(s, "e")
	exp, err := strconv.Atoi(expText)
	if err != nil {
		return "", err
	}
	sign := ""
	if strings.HasPrefix(mant, "-") {
		sign, mant = "-", mant[1:]
	}
	digits := strings.Replace(mant, ".", "", 1)
	decpt := exp + 1 // decimal point sits after decpt digits
	if decpt <= -4 || decpt > 16 {
		out := sign + digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		expSign := "+"
		if exp < 0 {
			expSign = "-"
			exp = -exp
		}
		return fmt.Sprintf("%se%s%02d", out, expSign, exp), nil
	}
	switch {
	case decpt <= 0:
		return sign + "0." + strings.Repeat("0", -decpt) + digits, nil
	case decpt >= len(digits):
		return sign + digits +
			strings.Repeat("0", decpt-len(digits)) + ".0", nil
	default:
		return sign + digits[:decpt] + "." + digits[decpt:], nil
	}
}

func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch value := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if value {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeCanonicalString(buf, value)
	case int:
		buf.WriteString(strconv.Itoa(value))
	case int64:
		buf.WriteString(strconv.FormatInt(value, 10))
	case float64:
		text, err := pythonFloat(value)
		if err != nil {
			return err
		}
		buf.WriteString(text)
	case json.Number:
		text := string(value)
		if strings.ContainsAny(text, ".eE") {
			f, err := strconv.ParseFloat(text, 64)
			if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
				return fmt.Errorf(
					"number %s is not canonicalizable", text)
			}
			formatted, err := pythonFloat(f)
			if err != nil {
				return err
			}
			buf.WriteString(formatted)
		} else {
			// Integer literal: normalize like Python int ->
			// json.dumps (arbitrary precision, -0 becomes 0).
			neg := strings.HasPrefix(text, "-")
			digits := strings.TrimLeft(
				strings.TrimPrefix(text, "-"), "0")
			if digits == "" {
				buf.WriteString("0")
			} else if neg {
				buf.WriteString("-" + digits)
			} else {
				buf.WriteString(digits)
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(value))
		for k := range value {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonical(buf, value[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, item := range value {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		buf.WriteByte('[')
		for i, item := range value {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, item)
		}
		buf.WriteByte(']')
	default:
		// Typed-client structs and other Go values: go through
		// JSON once, then canonicalize the generic form (numbers
		// kept exact via UseNumber).
		raw, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("value not JSON data: %w", err)
		}
		generic, err := decodeJSONValue(raw)
		if err != nil {
			return err
		}
		return writeCanonical(buf, generic)
	}
	return nil
}

// decodeJSONValue parses JSON keeping numbers as json.Number so
// int/float distinction and big integers survive canonicalization
// exactly as Python json.loads would see them.
func decodeJSONValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data after JSON value")
	}
	return v, nil
}

func filtered(env map[string]any, exclude map[string]bool) map[string]any {
	out := make(map[string]any, len(env))
	for k, v := range env {
		if !exclude[k] {
			out[k] = v
		}
	}
	return out
}

// sealedAAD mirrors hum._sealed_aad: routing identity binding.
func sealedAAD(env map[string]any) ([]byte, error) {
	return canonicalJSON(map[string]any{
		"hum": env["hum"], "tool": env["tool"],
		"register": env["register"], "nonce": env["nonce"],
		"ts": env["ts"], "recipient": env["recipient"],
		"recipient_fingerprint": env["recipient_fingerprint"],
	})
}

// ---------------------------------------------------------------------------
// Keys: identity (Ed25519 or HMAC), recipient encryption record,
// own X25519 receiving key. Accepted files:
//   identity:    hum_identity identity.json record, PEM PKCS#8
//                Ed25519 private key, or a raw 32-byte seed
//                (binary, 64 hex chars, or base64 text)
//   seal-to:     encryption public record JSON (or a handshake
//                JSON carrying encryption_record), or PEM
//                SubjectPublicKeyInfo X25519 public key
//                (+ --recipient-name)
//   encryption:  hum_crypto encryption.json record, PEM PKCS#8
//                X25519 private key, or a raw 32-byte seed
//                (binary, 64 hex chars, or base64 text)
// Fingerprints are hum_identity.fingerprint_of over the canonical
// PEM (the form OpenSSL emits), so records exported by Python
// verify unchanged.
// ---------------------------------------------------------------------------

func fingerprintOf(backend string, publicPEM string) string {
	h := sha256.New()
	h.Write([]byte("hum-identity-v1\x00"))
	h.Write([]byte(backend))
	h.Write([]byte("\x00"))
	h.Write([]byte(publicPEM))
	return hex.EncodeToString(h.Sum(nil))
}

func publicKeyPEM(pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(
		&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func rawSeed(data []byte) ([]byte, bool) {
	text := strings.TrimSpace(string(data))
	if len(text) == 64 {
		if seed, err := hex.DecodeString(text); err == nil {
			return seed, true
		}
	}
	if seed, err := base64.StdEncoding.DecodeString(text); err == nil &&
		len(seed) == 32 && len(text) >= 40 {
		return seed, true
	}
	if len(data) == 32 {
		return data, true
	}
	return nil, false
}

// privateMaterial extracts (name, backend, fingerprint, publicKey,
// private bytes) from a hum_identity/hum_crypto JSON record, or
// reports ok=false when data is not such a record.
func privateMaterial(data []byte) (name, backend, fingerprint,
	publicKey string, private []byte, ok bool, err error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", "", "", "", nil, false, nil
	}
	var record map[string]any
	if err := json.Unmarshal(trimmed, &record); err != nil {
		return "", "", "", "", nil, false,
			fmt.Errorf("bad JSON key record: %w", err)
	}
	encoded, _ := record["private_material_b64"].(string)
	if encoded == "" {
		return "", "", "", "", nil, false, fmt.Errorf(
			"JSON key record has no private_material_b64 " +
				"(a public record cannot sign or open)")
	}
	private, err = base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", "", "", "", nil, false,
			fmt.Errorf("private_material_b64 is not base64")
	}
	name, _ = record["name"].(string)
	backend, _ = record["backend"].(string)
	fingerprint, _ = record["fingerprint"].(string)
	publicKey, _ = record["public_key"].(string)
	return name, backend, fingerprint, publicKey, private, true, nil
}

type identityKey struct {
	name        string // from the record; "" -> envelope --name
	backend     string // "ed25519-openssl" or "hmac"
	fingerprint string
	publicPEM   string // Ed25519 only
	edKey       ed25519.PrivateKey
	hmacSecret  []byte
}

func loadIdentity(path string) (*identityKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--identity-key: %w", err)
	}
	name, backend, fingerprint, _, private, isRecord, err :=
		privateMaterial(data)
	if err != nil {
		return nil, fmt.Errorf("--identity-key %s: %w", path, err)
	}
	if isRecord && backend == "hmac" {
		if len(private) < 16 {
			return nil, fmt.Errorf(
				"--identity-key %s: hmac identity secret too short",
				path)
		}
		fp := fingerprintOf("hmac", string(private))
		if fingerprint != "" && fingerprint != fp {
			return nil, fmt.Errorf(
				"--identity-key %s: fingerprint mismatch", path)
		}
		return &identityKey{name: name, backend: "hmac",
			fingerprint: fp, hmacSecret: private}, nil
	}
	if isRecord {
		data = private // PEM bytes, as Python stores them
	}
	var edKey ed25519.PrivateKey
	if block, _ := pem.Decode(data); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf(
				"--identity-key %s: bad PKCS#8 key: %w", path, err)
		}
		key, isEd := parsed.(ed25519.PrivateKey)
		if !isEd {
			return nil, fmt.Errorf("--identity-key %s: key is %T, "+
				"want Ed25519", path, parsed)
		}
		edKey = key
	} else if seed, ok := rawSeed(data); ok {
		edKey = ed25519.NewKeyFromSeed(seed)
	} else {
		return nil, fmt.Errorf("--identity-key %s: expected an "+
			"identity.json record, PEM PKCS#8 Ed25519 key, or a "+
			"raw 32-byte seed (binary/hex/base64)", path)
	}
	pubPEM, err := publicKeyPEM(edKey.Public())
	if err != nil {
		return nil, err
	}
	fp := fingerprintOf("ed25519-openssl", pubPEM)
	if isRecord && fingerprint != "" && fingerprint != fp {
		return nil, fmt.Errorf(
			"--identity-key %s: fingerprint mismatch", path)
	}
	return &identityKey{name: name, backend: "ed25519-openssl",
		fingerprint: fp, publicPEM: pubPEM, edKey: edKey}, nil
}

func (id *identityKey) sign(payload []byte) string {
	if id.backend == "hmac" {
		mac := hmac.New(sha256.New, id.hmacSecret)
		mac.Write(payload)
		return hex.EncodeToString(mac.Sum(nil))
	}
	return base64.StdEncoding.EncodeToString(
		ed25519.Sign(id.edKey, payload))
}

type recipientRecord struct {
	name        string
	fingerprint string
	publicPEM   string // canonical PEM
	publicKey   *ecdh.PublicKey
}

func parseX25519PublicPEM(text string) (*ecdh.PublicKey, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, fmt.Errorf("not a PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("bad public key: %w", err)
	}
	pub, isECDH := parsed.(*ecdh.PublicKey)
	if !isECDH || pub.Curve() != ecdh.X25519() {
		return nil, fmt.Errorf("public key is not X25519")
	}
	return pub, nil
}

func loadRecipient(path, nameOverride string) (*recipientRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--seal-to: %w", err)
	}
	name, fingerprint, publicKey := "", "", ""
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var record map[string]any
		if err := json.Unmarshal(trimmed, &record); err != nil {
			return nil, fmt.Errorf("--seal-to %s: bad JSON: %w",
				path, err)
		}
		if nested, ok := record["encryption_record"].(map[string]any); ok {
			record = nested // a handshake manifest
		}
		if backend, _ := record["backend"].(string); backend != "" &&
			backend != "x25519-openssl" {
			return nil, fmt.Errorf("--seal-to %s: backend %q, want "+
				"x25519-openssl", path, backend)
		}
		name, _ = record["name"].(string)
		fingerprint, _ = record["fingerprint"].(string)
		publicKey, _ = record["public_key"].(string)
		if publicKey == "" {
			return nil, fmt.Errorf("--seal-to %s: record has no "+
				"public_key", path)
		}
	} else {
		publicKey = string(data)
	}
	pub, err := parseX25519PublicPEM(publicKey)
	if err != nil {
		return nil, fmt.Errorf("--seal-to %s: %w", path, err)
	}
	// Normalize to the canonical PEM the recipient itself holds:
	// fingerprint and the HKDF salt are computed over that form,
	// so a record with odd PEM wrapping still seals openably, and
	// a fingerprint that only matched the odd wrapping is refused
	// instead of sealing to a fingerprint nobody holds.
	canonicalPEM, err := publicKeyPEM(pub)
	if err != nil {
		return nil, err
	}
	fp := fingerprintOf("x25519-openssl", canonicalPEM)
	if fingerprint != "" && fingerprint != fp {
		return nil, fmt.Errorf("--seal-to %s: public_key does not "+
			"match its fingerprint; re-export the recipient's "+
			"encryption record", path)
	}
	if nameOverride != "" {
		name = nameOverride
	}
	if name == "" {
		return nil, fmt.Errorf("--seal-to %s: recipient name unknown; "+
			"pass --recipient-name NAME (the destination machine "+
			"name)", path)
	}
	return &recipientRecord{name: name, fingerprint: fp,
		publicPEM: canonicalPEM, publicKey: pub}, nil
}

type encryptionKey struct {
	name        string
	fingerprint string
	publicPEM   string
	privateKey  *ecdh.PrivateKey
}

func newEncryptionKey(name string, priv *ecdh.PrivateKey) (*encryptionKey, error) {
	pubPEM, err := publicKeyPEM(priv.PublicKey())
	if err != nil {
		return nil, err
	}
	return &encryptionKey{name: name,
		fingerprint: fingerprintOf("x25519-openssl", pubPEM),
		publicPEM:   pubPEM, privateKey: priv}, nil
}

func loadEncryptionKey(path string) (*encryptionKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--encryption-key: %w", err)
	}
	name, _, fingerprint, _, private, isRecord, err :=
		privateMaterial(data)
	if err != nil {
		return nil, fmt.Errorf("--encryption-key %s: %w", path, err)
	}
	if isRecord {
		data = private
	}
	var priv *ecdh.PrivateKey
	if block, _ := pem.Decode(data); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf(
				"--encryption-key %s: bad PKCS#8 key: %w", path, err)
		}
		key, isECDH := parsed.(*ecdh.PrivateKey)
		if !isECDH || key.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf(
				"--encryption-key %s: key is not X25519", path)
		}
		priv = key
	} else if seed, ok := rawSeed(data); ok {
		key, err := ecdh.X25519().NewPrivateKey(seed)
		if err != nil {
			return nil, fmt.Errorf("--encryption-key %s: %w", path, err)
		}
		priv = key
	} else {
		return nil, fmt.Errorf("--encryption-key %s: expected an "+
			"encryption.json record, PEM PKCS#8 X25519 key, or a "+
			"raw 32-byte seed (binary/hex/base64)", path)
	}
	enc, err := newEncryptionKey(name, priv)
	if err != nil {
		return nil, err
	}
	if isRecord && fingerprint != "" && fingerprint != enc.fingerprint {
		return nil, fmt.Errorf(
			"--encryption-key %s: fingerprint mismatch", path)
	}
	return enc, nil
}

// ---------------------------------------------------------------------------
// Sealed payloads, wire-compatible with hum_crypto v1:
//   shared = X25519(ephemeral_private, recipient_public)
//   salt   = SHA256(ephemeral_public_pem || recipient_public_pem)
//   keys   = HKDF-SHA256(shared, salt, info="hum-e2e-v1", 64)
//   ct     = AES-256-CTR(enc_key, random IV, plaintext)
//   tag    = HMAC-SHA256(mac_key, AAD || IV || ct)
// HKDF is RFC 5869 over stdlib HMAC (golang.org/x/crypto/hkdf is
// not stdlib); no primitive is implemented here.
// ---------------------------------------------------------------------------

func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)
	var out, block []byte
	for counter := byte(1); len(out) < length; counter++ {
		expand := hmac.New(sha256.New, prk)
		expand.Write(block)
		expand.Write(info)
		expand.Write([]byte{counter})
		block = expand.Sum(nil)
		out = append(out, block...)
	}
	return out[:length]
}

func aes256CTR(key, iv, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCTR(block, iv).XORKeyStream(out, data)
	return out, nil
}

func sealPayload(recipient *recipientRecord, plaintext, aad []byte) (map[string]any, error) {
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephemeral.ECDH(recipient.publicKey)
	if err != nil {
		return nil, fmt.Errorf("key agreement failed: %w", err)
	}
	ephemeralPEM, err := publicKeyPEM(ephemeral.PublicKey())
	if err != nil {
		return nil, err
	}
	saltHash := sha256.New()
	saltHash.Write([]byte(ephemeralPEM))
	saltHash.Write([]byte(recipient.publicPEM))
	keys := hkdfSHA256(shared, saltHash.Sum(nil),
		[]byte("hum-e2e-v1"), 64)
	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ciphertext, err := aes256CTR(keys[:32], iv, plaintext)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, keys[32:])
	mac.Write(aad)
	mac.Write(iv)
	mac.Write(ciphertext)
	return map[string]any{
		"v": 1, "alg": "x25519-hkdf-sha256-aes256ctr-hmacsha256",
		"recipient":             recipient.name,
		"recipient_fingerprint": recipient.fingerprint,
		"ephemeral_public_key":  ephemeralPEM,
		"iv":                    base64.StdEncoding.EncodeToString(iv),
		"ciphertext":            base64.StdEncoding.EncodeToString(ciphertext),
		"tag":                   base64.StdEncoding.EncodeToString(mac.Sum(nil)),
	}, nil
}

func (enc *encryptionKey) openSealed(sealed map[string]any, aad []byte) ([]byte, error) {
	if fmt.Sprint(sealed["v"]) != "1" ||
		sealed["alg"] != "x25519-hkdf-sha256-aes256ctr-hmacsha256" {
		return nil, fmt.Errorf("sealed payload version/alg unknown")
	}
	if sealed["recipient_fingerprint"] != enc.fingerprint {
		return nil, fmt.Errorf(
			"sealed payload is addressed to a different recipient")
	}
	ephemeralPEM, _ := sealed["ephemeral_public_key"].(string)
	ephemeralPub, err := parseX25519PublicPEM(ephemeralPEM)
	if err != nil {
		return nil, fmt.Errorf("sealed payload ephemeral key: %w", err)
	}
	shared, err := enc.privateKey.ECDH(ephemeralPub)
	if err != nil {
		return nil, fmt.Errorf("key agreement failed: %w", err)
	}
	saltHash := sha256.New()
	saltHash.Write([]byte(ephemeralPEM))
	saltHash.Write([]byte(enc.publicPEM))
	keys := hkdfSHA256(shared, saltHash.Sum(nil),
		[]byte("hum-e2e-v1"), 64)
	decode := func(field string) ([]byte, error) {
		text, _ := sealed[field].(string)
		return base64.StdEncoding.DecodeString(text)
	}
	iv, err := decode("iv")
	if err != nil || len(iv) != 16 {
		return nil, fmt.Errorf("sealed payload iv invalid")
	}
	ciphertext, err := decode("ciphertext")
	if err != nil {
		return nil, fmt.Errorf("sealed payload ciphertext invalid")
	}
	tag, err := decode("tag")
	if err != nil || len(tag) != 32 {
		return nil, fmt.Errorf("sealed payload tag invalid")
	}
	mac := hmac.New(sha256.New, keys[32:])
	mac.Write(aad)
	mac.Write(iv)
	mac.Write(ciphertext)
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return nil, fmt.Errorf("sealed payload authentication " +
			"failed (tampered, wrong key, or AAD mismatch)")
	}
	plaintext, err := aes256CTR(keys[:32], iv, ciphertext)
	if err != nil {
		return nil, err
	}
	if padding, ok := sealed["padding"]; ok {
		bucket, err := strconv.Atoi(fmt.Sprint(padding))
		if err != nil || bucket <= 0 || len(plaintext) != bucket ||
			len(plaintext) < 4 {
			return nil, fmt.Errorf("padded payload size mismatch")
		}
		n := int(plaintext[0])<<24 | int(plaintext[1])<<16 |
			int(plaintext[2])<<8 | int(plaintext[3])
		if 4+n > len(plaintext) {
			return nil, fmt.Errorf("padded payload framing invalid")
		}
		for _, b := range plaintext[4+n:] {
			if b != 0 {
				return nil, fmt.Errorf(
					"padded payload framing invalid")
			}
		}
		plaintext = plaintext[4 : 4+n]
	}
	return plaintext, nil
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

// transport is a real .hum envelope sender over HTTP. It satisfies
// the generated client's Transport interface; Call returns the reply
// result value and keeps the full reply in lastReply, Stream prints
// each NDJSON line via onLine as it arrives and collects the items.
// With a secret configured, replies must carry a valid sig; with
// sealing configured, sealed_result/sealed_item replies are opened
// and printed with the plaintext result in place of the ciphertext.
type transport struct {
	baseURL   string
	name      string
	client    *http.Client
	secret    []byte
	identity  *identityKey
	sealTo    *recipientRecord
	encKey    *encryptionKey
	lastReply []byte
	// checkFailed: reply sig/sealed verification failed locally;
	// main prints the reason on stderr even though the reply
	// itself is printed on stdout for diagnosis.
	checkFailed bool
	onLine      func([]byte)
	printed     int
}

func newTransport(baseURL, name, tlsCAFile string,
	secret []byte, identity *identityKey,
	sealTo *recipientRecord, encKey *encryptionKey) (*transport, error) {
	httpTransport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if tlsCAFile != "" {
		pemBytes, err := os.ReadFile(tlsCAFile)
		if err != nil {
			return nil, fmt.Errorf("--tls-cafile: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf(
				"--tls-cafile %s: no certificates found", tlsCAFile)
		}
		// Pinning: only the supplied CA bundle is trusted.
		httpTransport.TLSClientConfig = &tls.Config{
			RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	if sealTo != nil && encKey == nil {
		// Ephemeral receiving key so the destination can seal its
		// reply back and this invocation can open it.
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		encKey, err = newEncryptionKey(name, priv)
		if err != nil {
			return nil, err
		}
	}
	return &transport{
		baseURL: strings.TrimRight(baseURL, "/"),
		name:    name,
		client:  &http.Client{Transport: httpTransport},
		secret:  secret, identity: identity,
		sealTo: sealTo, encKey: encKey,
	}, nil
}

func nonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
}

func (t *transport) envelope(tool, register string, args any) (map[string]any, error) {
	env := map[string]any{
		"hum": "0.2", "from": t.name, "tool": tool, "args": args,
		"register": register, "base": 9, "cell": 0, "hops": 0,
		"max_hops": 8, "path": []string{t.name},
		"ts":    float64(time.Now().UnixNano()) / 1e9,
		"nonce": nonce(),
	}
	if t.sealTo != nil {
		env["recipient"] = t.sealTo.name
		env["recipient_fingerprint"] = t.sealTo.fingerprint
		if t.encKey != nil {
			recordName := t.encKey.name
			if recordName == "" {
				recordName = t.name
			}
			env["origin_encryption_record"] = map[string]any{
				"name": recordName, "backend": "x25519-openssl",
				"fingerprint": t.encKey.fingerprint,
				"public_key":  t.encKey.publicPEM,
			}
		}
		plaintext, err := canonicalJSON(
			map[string]any{"args": args})
		if err != nil {
			return nil, err
		}
		aad, err := sealedAAD(env)
		if err != nil {
			return nil, err
		}
		sealed, err := sealPayload(t.sealTo, plaintext, aad)
		if err != nil {
			return nil, err
		}
		env["sealed"] = sealed
		env["args"] = map[string]any{}
	}
	if t.identity != nil {
		origin := t.identity.name
		if origin == "" {
			origin = t.name
		}
		env["origin"] = origin
		env["origin_fingerprint"] = t.identity.fingerprint
		env["origin_backend"] = t.identity.backend
		if t.identity.publicPEM != "" {
			env["origin_public_key"] = t.identity.publicPEM
		}
		payload, err := canonicalJSON(filtered(env, map[string]bool{
			"sig": true, "origin_sig": true, "hop_sigs": true,
			"hops": true, "path": true, "from": true,
		}))
		if err != nil {
			return nil, err
		}
		env["origin_sig"] = t.identity.sign(payload)
	}
	if len(t.secret) > 0 {
		body, err := canonicalJSON(
			filtered(env, map[string]bool{"sig": true}))
		if err != nil {
			return nil, err
		}
		mac := hmac.New(sha256.New, t.secret)
		mac.Write(body)
		env["sig"] = hex.EncodeToString(mac.Sum(nil))
	}
	return env, nil
}

func (t *transport) post(path string, payload any) (*http.Response, error) {
	body, err := canonicalJSON(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, t.baseURL+path,
		bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, application/x-ndjson")
	req.Header.Set("User-Agent", "hum-compiled")
	return t.client.Do(req)
}

func replyError(reply map[string]any) error {
	msg, ok := reply["error"]
	if !ok {
		return nil
	}
	if code, ok := reply["code"]; ok {
		return fmt.Errorf("%v (%v)", msg, code)
	}
	return fmt.Errorf("%v", msg)
}

// checkReply verifies the reply sig when a secret is configured
// (fail closed: an unsigned reply is refused, never downgraded)
// and opens a sealed_result/sealed_item addressed to our
// encryption key, returning the reply to print and process. The
// second result reports whether the reply was transformed.
func (t *transport) checkReply(reply map[string]any) (map[string]any, bool, error) {
	if len(t.secret) > 0 {
		sig, _ := reply["sig"].(string)
		if sig == "" {
			return reply, false, fmt.Errorf(
				"reply is unsigned but --secret-env is set; " +
					"refusing possible downgrade")
		}
		body, err := canonicalJSON(
			filtered(reply, map[string]bool{"sig": true}))
		if err != nil {
			return reply, false, err
		}
		mac := hmac.New(sha256.New, t.secret)
		mac.Write(body)
		expect := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(sig), []byte(expect)) {
			return reply, false, fmt.Errorf(
				"reply signature invalid")
		}
	}
	for _, field := range []string{"sealed_result", "sealed_item"} {
		sealed, ok := reply[field].(map[string]any)
		if !ok {
			continue
		}
		if t.encKey == nil {
			return reply, false, fmt.Errorf(
				"reply carries %s but no encryption key is "+
					"configured to open it", field)
		}
		aad, err := sealedAAD(reply)
		if err != nil {
			return reply, false, err
		}
		plaintext, err := t.encKey.openSealed(sealed, aad)
		if err != nil {
			return reply, false, fmt.Errorf(
				"sealed reply could not be opened: %w", err)
		}
		decoded, err := decodeJSONValue(plaintext)
		if err != nil {
			return reply, false, fmt.Errorf(
				"sealed reply payload is not JSON")
		}
		payload, ok := decoded.(map[string]any)
		if !ok {
			return reply, false, fmt.Errorf(
				"sealed reply payload is not an object")
		}
		opened := filtered(reply, map[string]bool{field: true})
		if field == "sealed_result" {
			opened["result"] = payload["result"]
		} else {
			for k, v := range payload {
				opened[k] = v
			}
		}
		return opened, true, nil
	}
	return reply, false, nil
}

// Call POSTs one envelope to /hum and returns the reply's result.
func (t *transport) Call(tool, register string, args any) (any, error) {
	env, err := t.envelope(tool, register, args)
	if err != nil {
		return nil, err
	}
	resp, err := t.post("/hum", env)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	t.lastReply = bytes.TrimSpace(body)
	decoded, err := decodeJSONValue(body)
	if err != nil {
		return nil, fmt.Errorf("bad reply (HTTP %d): %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}
	reply, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bad reply (HTTP %d): %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}
	reply, transformed, err := t.checkReply(reply)
	if err != nil {
		t.checkFailed = true
	}
	if transformed {
		if opened, cerr := canonicalJSON(reply); cerr == nil {
			t.lastReply = opened
		}
	}
	if err != nil {
		return nil, err
	}
	if err := replyError(reply); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode,
			strings.TrimSpace(string(body)))
	}
	return reply["result"], nil
}

// Stream POSTs one envelope to /hum/stream, emits each NDJSON line
// through onLine as received, and collects item results.
func (t *transport) Stream(tool, register string, args any) ([]any, error) {
	env, err := t.envelope(tool, register, args)
	if err != nil {
		return nil, err
	}
	resp, err := t.post("/hum/stream", env)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	var items []any
	var streamErr error
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			printLine := trimmed
			var event map[string]any
			if decoded, err := decodeJSONValue(trimmed); err != nil {
				if streamErr == nil {
					streamErr = fmt.Errorf("bad stream line: %s",
						trimmed)
				}
			} else if ev, ok := decoded.(map[string]any); ok {
				event = ev
				checked, transformed, err := t.checkReply(event)
				if err != nil {
					t.checkFailed = true
				}
				if err != nil && streamErr == nil {
					streamErr = err
				}
				event = checked
				if transformed {
					if opened, cerr := canonicalJSON(event); cerr == nil {
						printLine = opened
					}
				}
			} else if streamErr == nil {
				streamErr = fmt.Errorf("bad stream line: %s", trimmed)
			}
			if t.onLine != nil {
				t.onLine(printLine)
				t.printed++
			}
			if event != nil {
				if err := replyError(event); err != nil ||
					event["event"] == "error" {
					if streamErr == nil {
						if err != nil {
							streamErr = err
						} else {
							streamErr = fmt.Errorf(
								"stream error event")
						}
					}
				} else if event["event"] == "item" {
					items = append(items, event["result"])
				} else if _, ok := event["result"]; ok &&
					event["event"] == nil {
					items = append(items, event["result"])
				}
			}
		}
		if readErr != nil {
			if readErr != io.EOF && streamErr == nil {
				streamErr = fmt.Errorf("transport: %w", readErr)
			}
			break
		}
	}
	if streamErr != nil {
		return items, streamErr
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return items, fmt.Errorf("HTTP %d from /hum/stream",
			resp.StatusCode)
	}
	return items, nil
}

func (t *transport) handshake() ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet,
		t.baseURL+"/hum/handshake", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "hum-compiled")
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	body = bytes.TrimSpace(body)
	var reply map[string]any
	if err := json.Unmarshal(body, &reply); err != nil {
		return body, fmt.Errorf("bad handshake reply (HTTP %d): %s",
			resp.StatusCode, body)
	}
	if err := replyError(reply); err != nil {
		return body, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
	}
	return body, nil
}

// ---------------------------------------------------------------------------
// Session-hello algorithm negotiation (v2.3), verified in-binary.
//
// --alg-negotiate sends a hum-session-hello carrying this
// binary's algorithm offer (only ids this binary actually
// implements -- never offer what you cannot do; since v2.8 the
// Go binary implements ML-KEM-768 + ML-DSA-65 in-binary via
// crypto/mlkem + crypto/mldsa and offers the hybrid PQ ids,
// while ML-KEM-1024 and SLH-DSA are still not offered) to
// POST /hum/alg-hello, then
// verifies the reply locally before trusting it: the selection
// is recomputed deterministically from both offers under the
// local policy floor, the transcript hash is recomputed over
// both offers + selection, and a signed confirmation, when
// present, is Ed25519-verified against its identity record. A
// weaker-than-recomputed selection is refused as
// downgrade_stripped; a selection below the floor (raised to
// the hybrid PQ ids by --alg-require-pq) is below_policy_floor.
// The strength table mirrors hum_algorithms.REGISTRY (current,
// implemented ids); unknown ids in a peer offer fail closed.
// ---------------------------------------------------------------------------

var algStrength = map[string]map[string]int{
	"hash":              {"sha-256": 100},
	"mac":               {"hmac-sha-256": 100},
	"signature":         {"hmac-sha-256-identity": 10, "ed25519": 100, "slh-dsa-sha2-128s": 190, "ml-dsa-65": 200, "ed25519+slh-dsa-sha2-128s": 290, "ed25519+ml-dsa-65": 300},
	"kem":               {"x25519": 100, "ml-kem-768": 200, "ml-kem-1024": 210, "x25519+ml-kem-768": 300, "x25519+ml-kem-1024": 310},
	"kdf":               {"hkdf-sha-256": 100},
	"aead-or-composite": {"aes-256-ctr+hmac-sha-256": 100, "x25519-hkdf-sha256-aes256ctr-hmacsha256": 110, "x25519-session-hkdf-sha256-aes256ctr-hmacsha256": 120},
	"transport":         {"tls-1.2+": 100},
}

func algOffer(name string) map[string]any {
	return map[string]any{
		"type": "hum-alg-offer", "v": 1, "from": name,
		"nonce": nonce(),
		"algorithms": map[string]any{
			"hash":              []string{"sha-256"},
			"mac":               []string{"hmac-sha-256"},
			"signature":         []string{"ed25519+ml-dsa-65", "ml-dsa-65", "ed25519", "hmac-sha-256-identity"},
			"kem":               []string{"x25519+ml-kem-768", "ml-kem-768", "x25519"},
			"kdf":               []string{"hkdf-sha-256"},
			"aead-or-composite": []string{"x25519-session-hkdf-sha256-aes256ctr-hmacsha256", "x25519-hkdf-sha256-aes256ctr-hmacsha256", "aes-256-ctr+hmac-sha-256"},
			"transport":         []string{"tls-1.2+"},
		},
	}
}

// normalizeOffer validates a peer offer and returns it in the
// canonical form hum_algorithms.validate_offer produces (ids
// strongest first per purpose), or an error naming the refusal.
func normalizeOffer(offer any) (map[string]any, error) {
	obj, ok := offer.(map[string]any)
	if !ok || obj["type"] != "hum-alg-offer" {
		return nil, fmt.Errorf("malformed_offer: not a hum-alg-offer")
	}
	if v, ok := obj["v"].(json.Number); !ok || v.String() != "1" {
		return nil, fmt.Errorf("malformed_offer: offer version is not 1")
	}
	from, _ := obj["from"].(string)
	nonceText, _ := obj["nonce"].(string)
	algorithms, ok := obj["algorithms"].(map[string]any)
	if from == "" || nonceText == "" || !ok ||
		len(algorithms) == 0 || len(algorithms) > 7 {
		return nil, fmt.Errorf("malformed_offer: offer fields out of bounds")
	}
	normalised := map[string]any{}
	for purpose, raw := range algorithms {
		table, known := algStrength[purpose]
		if !known {
			return nil, fmt.Errorf("malformed_offer: unknown purpose %q", purpose)
		}
		ids, ok := raw.([]any)
		if !ok || len(ids) == 0 || len(ids) > 32 {
			return nil, fmt.Errorf("malformed_offer: offer[%s] out of bounds", purpose)
		}
		seen := map[string]bool{}
		names := []string{}
		for _, item := range ids {
			id, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("unknown_algorithm: non-string id in offer[%s]", purpose)
			}
			if _, known := table[id]; !known {
				return nil, fmt.Errorf("unknown_algorithm: %q is not a known %s algorithm", id, purpose)
			}
			if seen[id] {
				return nil, fmt.Errorf("malformed_offer: duplicate algorithm id %s", id)
			}
			seen[id] = true
			names = append(names, id)
		}
		sort.Slice(names, func(i, j int) bool {
			if table[names[i]] != table[names[j]] {
				return table[names[i]] > table[names[j]]
			}
			return names[i] < names[j]
		})
		normalised[purpose] = names
	}
	return map[string]any{
		"type": "hum-alg-offer", "v": 1, "from": from,
		"nonce": nonceText, "algorithms": normalised,
	}, nil
}

func offerIDs(offer map[string]any, purpose string) []string {
	algorithms := offer["algorithms"].(map[string]any)
	switch ids := algorithms[purpose].(type) {
	case []string:
		return ids
	case []any:
		out := []string{}
		for _, id := range ids {
			if s, ok := id.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// expectedSelection recomputes the deterministic selection from
// both offers under the local floor, mirroring
// hum_algorithms.negotiate.
func expectedSelection(initiator, responder map[string]any,
	requirePQ bool) (map[string]any, error) {
	floors := map[string]int{"signature": 100, "kem": 100}
	if requirePQ {
		floors = map[string]int{"signature": 300, "kem": 300}
	}
	purposes := map[string]bool{"signature": true, "kem": true}
	for _, offer := range []map[string]any{initiator, responder} {
		for purpose := range offer["algorithms"].(map[string]any) {
			purposes[purpose] = true
		}
	}
	selected := map[string]any{}
	for purpose := range purposes {
		peer := map[string]bool{}
		for _, id := range offerIDs(responder, purpose) {
			peer[id] = true
		}
		best, bestStrength := "", -1
		for _, id := range offerIDs(initiator, purpose) {
			if peer[id] && algStrength[purpose][id] > bestStrength {
				best, bestStrength = id, algStrength[purpose][id]
			}
		}
		required := purpose == "signature" || purpose == "kem"
		if best == "" {
			if required {
				return nil, fmt.Errorf("no_common_algorithm: no common %s algorithm", purpose)
			}
			continue
		}
		if bestStrength < floors[purpose] {
			return nil, fmt.Errorf("below_policy_floor: strongest common %s algorithm %s (strength %d) is below the local policy floor (%d); refusing to downgrade", purpose, best, bestStrength, floors[purpose])
		}
		selected[purpose] = best
	}
	return selected, nil
}

func algTranscriptHash(initiator, responder, selected map[string]any) (string, error) {
	body, err := canonicalJSON(map[string]any{
		"type": "hum-alg-transcript", "v": 1,
		"initiator_offer": initiator,
		"responder_offer": responder,
		"selected":        selected,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

type algResult struct {
	from                    any
	selected                map[string]any
	transcript              string
	confirmationVerified    bool
	confirmationFingerprint string
}

func (t *transport) algNegotiate(requirePQ bool) ([]byte, error) {
	result, err := t.algNegotiateResult(requirePQ)
	if err != nil {
		return nil, err
	}
	return canonicalJSON(map[string]any{
		"type": "hum-alg-negotiated", "from": result.from,
		"selected": result.selected,
		"transcript_hash": result.transcript,
		"confirmation_verified": result.confirmationVerified,
		"transcript_bound": true,
		"key_derivation": "session-v2-transcript-bound",
	})
}

func (t *transport) algNegotiateResult(requirePQ bool) (
	*algResult, error) {
	offer := algOffer(t.name)
	hello := map[string]any{
		"type": "hum-session-hello", "v": 1, "from": t.name,
		"algorithms": offer, "require_pq": requirePQ,
	}
	if t.identity != nil {
		origin := t.identity.name
		if origin == "" {
			origin = t.name
		}
		hello["identity_record"] = map[string]any{
			"name": origin, "backend": t.identity.backend,
			"fingerprint": t.identity.fingerprint,
			"public_key":  t.identity.publicPEM,
		}
		payload, err := canonicalJSON(hello)
		if err != nil {
			return nil, err
		}
		hello["identity_sig"] = t.identity.sign(payload)
	}
	resp, err := t.post("/hum/alg-hello", hello)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	decoded, err := decodeJSONValue(body)
	if err != nil {
		return nil, fmt.Errorf("bad algorithm reply (HTTP %d): %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}
	reply, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bad algorithm reply (HTTP %d)", resp.StatusCode)
	}
	if err := replyError(reply); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode,
			strings.TrimSpace(string(body)))
	}
	if reply["type"] != "hum-session-reply" || reply["to"] != t.name {
		return nil, fmt.Errorf("transcript_mismatch: reply is not a hum-session-reply addressed to us")
	}
	responder, err := normalizeOffer(reply["algorithms"])
	if err != nil {
		return nil, err
	}
	if responder["from"] != reply["from"] {
		return nil, fmt.Errorf("transcript_mismatch: responder offer sender does not match reply sender")
	}
	// Our offer as the peer's validate_offer normalises it: ids
	// are already strongest-first, v is the integer 1.
	initiator := map[string]any{
		"type": "hum-alg-offer", "v": 1, "from": t.name,
		"nonce": offer["nonce"], "algorithms": offer["algorithms"],
	}
	expected, err := expectedSelection(initiator, responder, requirePQ)
	if err != nil {
		return nil, err
	}
	selected, ok := reply["selected"].(map[string]any)
	if !ok || len(selected) != len(expected) {
		return nil, fmt.Errorf("downgrade_stripped: peer selection does not match the offers")
	}
	for purpose, want := range expected {
		got, _ := selected[purpose].(string)
		if got != want {
			if algStrength[purpose][got] < algStrength[purpose][want.(string)] {
				return nil, fmt.Errorf("downgrade_stripped: peer selected %s %q, weaker than the %q the offers support; refusing", purpose, got, want)
			}
			return nil, fmt.Errorf("transcript_mismatch: peer selected %s %q, expected %q", purpose, got, want)
		}
	}
	transcript, err := algTranscriptHash(initiator, responder, expected)
	if err != nil {
		return nil, err
	}
	if reply["transcript_hash"] != transcript {
		return nil, fmt.Errorf("transcript_mismatch: peer transcript hash does not match the offers and selection")
	}
	confirmationVerified := false
	confirmationFingerprint := ""
	if confirmation, present := reply["confirmation"].(map[string]any); present {
		fingerprint, err := verifyAlgConfirmation(confirmation,
			expected, transcript)
		if err != nil {
			return nil, err
		}
		confirmationVerified = true
		confirmationFingerprint = fingerprint
	}
	return &algResult{
		from: reply["from"], selected: expected,
		transcript: transcript,
		confirmationVerified: confirmationVerified,
		confirmationFingerprint: confirmationFingerprint,
	}, nil
}

// verifyAlgConfirmation returns the confirmation identity
// fingerprint on success (used to bind the PQ exchange reply
// to the negotiated identity).
func verifyAlgConfirmation(confirmation, expected map[string]any,
	transcript string) (string, error) {
	if confirmation["type"] != "hum-alg-confirmation" ||
		confirmation["transcript_hash"] != transcript {
		return "", fmt.Errorf("transcript_mismatch: confirmation does not cover our transcript")
	}
	selected, ok := confirmation["selected"].(map[string]any)
	if !ok || len(selected) != len(expected) {
		return "", fmt.Errorf("transcript_mismatch: confirmation selection differs")
	}
	for purpose, want := range expected {
		if selected[purpose] != want {
			return "", fmt.Errorf("downgrade_stripped: confirmation selected a different %s algorithm", purpose)
		}
	}
	record, ok := confirmation["identity_record"].(map[string]any)
	if !ok || record["name"] != confirmation["from"] {
		return "", fmt.Errorf("malformed_confirmation: identity record missing or mismatched")
	}
	if record["backend"] != "ed25519-openssl" {
		return "", fmt.Errorf("malformed_confirmation: confirmation backend %v cannot be verified in-binary", record["backend"])
	}
	publicPEM, _ := record["public_key"].(string)
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return "", fmt.Errorf("malformed_confirmation: identity public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("malformed_confirmation: identity public key unparsable")
	}
	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return "", fmt.Errorf("malformed_confirmation: identity key is not Ed25519")
	}
	if fp, _ := record["fingerprint"].(string); fp != "" &&
		fp != fingerprintOf("ed25519-openssl", publicPEM) {
		return "", fmt.Errorf("malformed_confirmation: identity fingerprint mismatch")
	}
	sigText, _ := confirmation["identity_sig"].(string)
	sig, err := base64.StdEncoding.DecodeString(sigText)
	if err != nil {
		return "", fmt.Errorf("bad_confirmation_signature: signature is not base64")
	}
	payload, err := canonicalJSON(filtered(confirmation,
		map[string]bool{"identity_sig": true}))
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(publicKey, payload, sig) {
		return "", fmt.Errorf("bad_confirmation_signature: confirmation signature does not verify")
	}
	fingerprint, _ := record["fingerprint"].(string)
	if fingerprint == "" {
		fingerprint = fingerprintOf("ed25519-openssl", publicPEM)
	}
	return fingerprint, nil
}

// ---------------------------------------------------------------------------
// Hybrid PQ exchange (v2.8), performed in-binary.
//
// --pq-exchange first negotiates with the PQ floor
// (ed25519+ml-dsa-65 + x25519+ml-kem-768; this binary offers
// exactly the PQ ids it implements via crypto/mlkem and
// crypto/mldsa -- ML-KEM-1024 and SLH-DSA are not offered), then
// POSTs a signed hum-pq-exchange to /hum/pq-exchange: a hybrid
// KEM share (X25519 public + ML-KEM-768 encapsulation key), our
// hybrid signature public material (Ed25519 record + ephemeral
// ML-DSA-65 public key), the negotiated selection and transcript
// hash, covered by an ed25519+ml-dsa-65 hybrid signature. The
// reply is verified locally before anything is trusted: exact
// selection (weaker is below_policy_floor), transcript match,
// hybrid signature (both components), ML-KEM decapsulation +
// X25519 agreement, hybrid combiner bound to the transcript,
// and the responder proof over the combined secret. The
// combined secret itself never crosses the wire and is never
// printed; the output reports verification facts only. The
// ML-DSA key is ephemeral per exchange (no ML-DSA identity
// store yet); the Ed25519 component is --identity-key when
// given, else an ephemeral key labelled identity_ephemeral.
// responder_authenticated is true only when the reply's
// Ed25519 fingerprint equals the signed negotiation
// confirmation's -- otherwise the responder is TOFU.
// --pq-selftest runs the same generation/verification offline,
// including tamper negatives that must fail.
// ---------------------------------------------------------------------------

const (
	pqKEMID       = "x25519+ml-kem-768"
	pqSignatureID = "ed25519+ml-dsa-65"

	mlkem768EncapsulationKeySize = 1184
	mlkem768CiphertextSize       = 1088
	mldsa65PublicKeySize         = 1952
	mldsa65SignatureSize         = 3309
)

func decodeCanonicalB64(text string, wantSize int) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) != wantSize ||
		base64.StdEncoding.EncodeToString(raw) != text {
		return nil, fmt.Errorf("not canonical base64 of %d bytes",
			wantSize)
	}
	return raw, nil
}

func hybridShare(classicalPublic, pqMaterial []byte,
	ciphertext bool) map[string]any {
	pqField := "encapsulation_key"
	if ciphertext {
		pqField = "ciphertext"
	}
	return map[string]any{
		"alg": pqKEMID,
		"classical": map[string]any{
			"alg": "x25519",
			"public_key": base64.StdEncoding.EncodeToString(
				classicalPublic),
		},
		"pq": map[string]any{
			"alg":   "ml-kem-768",
			pqField: base64.StdEncoding.EncodeToString(pqMaterial),
		},
	}
}

// parseHybridShare validates a hybrid KEM share exactly as
// hum_algorithms.validate_hybrid_kem_share does (exact fields,
// exact component ids, exact sizes, canonical base64) and
// requires the encapsulation-key or ciphertext form asked for.
func parseHybridShare(value any, wantCiphertext bool) (
	classicalPublic, pqMaterial []byte, err error) {
	share, ok := value.(map[string]any)
	if !ok || len(share) != 3 || share["alg"] != pqKEMID {
		return nil, nil, fmt.Errorf(
			"malformed_share: hybrid share shape or alg invalid")
	}
	classical, ok := share["classical"].(map[string]any)
	if !ok || len(classical) != 2 ||
		classical["alg"] != "x25519" {
		return nil, nil, fmt.Errorf(
			"malformed_share: classical share component invalid")
	}
	classicalText, _ := classical["public_key"].(string)
	classicalPublic, err = decodeCanonicalB64(classicalText, 32)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"malformed_share: x25519 public_key %v", err)
	}
	pq, ok := share["pq"].(map[string]any)
	if !ok || len(pq) != 2 || pq["alg"] != "ml-kem-768" {
		return nil, nil, fmt.Errorf(
			"malformed_share: pq share component invalid")
	}
	field, size := "encapsulation_key",
		mlkem768EncapsulationKeySize
	if wantCiphertext {
		field, size = "ciphertext", mlkem768CiphertextSize
	}
	pqText, _ := pq[field].(string)
	pqMaterial, err = decodeCanonicalB64(pqText, size)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"malformed_share: ml-kem-768 %s %v (wrong form or "+
				"size)", field, err)
	}
	return classicalPublic, pqMaterial, nil
}

func lengthPrefixedField(data []byte) []byte {
	out := make([]byte, 4, 4+len(data))
	out[0] = byte(len(data) >> 24)
	out[1] = byte(len(data) >> 16)
	out[2] = byte(len(data) >> 8)
	out[3] = byte(len(data))
	return append(out, data...)
}

// combineHybridSecrets mirrors
// hum_algorithms.combine_hybrid_secrets for x25519+ml-kem-768:
// HKDF-SHA256 over length-prefixed classical || PQ secrets,
// salt = transcript hash bytes, info names the algorithm.
func combineHybridSecrets(classical, pq []byte,
	transcript string) ([]byte, error) {
	for _, secret := range [][]byte{classical, pq} {
		if len(secret) != 32 {
			return nil, fmt.Errorf(
				"bad_hybrid_secret: component secret is not 32 bytes")
		}
		nonzero := false
		for _, b := range secret {
			if b != 0 {
				nonzero = true
			}
		}
		if !nonzero {
			return nil, fmt.Errorf(
				"bad_hybrid_secret: component secret is all zero")
		}
	}
	salt, err := hex.DecodeString(transcript)
	if err != nil || len(salt) != 32 ||
		hex.EncodeToString(salt) != transcript {
		return nil, fmt.Errorf(
			"transcript_mismatch: transcript_hash is not a " +
				"lowercase SHA-256 hex digest")
	}
	ikm := append(lengthPrefixedField(classical),
		lengthPrefixedField(pq)...)
	return hkdfSHA256(ikm, salt,
		[]byte("hum-hybrid-kem-v1 "+pqKEMID), 32), nil
}

func pqExchangeProof(combined []byte, transcript, initiator,
	responder, role string) (string, error) {
	transcriptBytes, err := hex.DecodeString(transcript)
	if err != nil || len(transcriptBytes) != 32 {
		return "", fmt.Errorf(
			"transcript_mismatch: transcript_hash malformed")
	}
	h := sha256.New()
	h.Write([]byte("hum-pq-exchange-v1\x00"))
	h.Write([]byte(role))
	h.Write([]byte("\x00"))
	h.Write(lengthPrefixedField([]byte(initiator)))
	h.Write(lengthPrefixedField([]byte(responder)))
	h.Write(transcriptBytes)
	h.Write(combined)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hybridSignBundle(payload []byte, edKey ed25519.PrivateKey,
	mldsaKey *mldsa.PrivateKey) (map[string]any, error) {
	pqSig, err := mldsaKey.Sign(nil, payload, nil)
	if err != nil {
		return nil, fmt.Errorf("pq_unavailable: ML-DSA-65 sign: %w",
			err)
	}
	return map[string]any{
		"alg": pqSignatureID,
		"components": []any{
			map[string]any{"alg": "ed25519",
				"sig": base64.StdEncoding.EncodeToString(
					ed25519.Sign(edKey, payload))},
			map[string]any{"alg": "ml-dsa-65",
				"sig": base64.StdEncoding.EncodeToString(pqSig)},
		},
	}, nil
}

// verifyHybridBundle requires BOTH components of an
// ed25519+ml-dsa-65 bundle, in registry order, exactly as
// hum_algorithms.hybrid_verify does.
func verifyHybridBundle(payload []byte, bundleValue any,
	record map[string]any, mldsaPublic []byte) error {
	bundle, ok := bundleValue.(map[string]any)
	if !ok || len(bundle) != 2 || bundle["alg"] != pqSignatureID {
		return fmt.Errorf(
			"bad_confirmation_signature: hybrid signature bundle " +
				"shape or alg invalid")
	}
	components, ok := bundle["components"].([]any)
	if !ok || len(components) != 2 {
		return fmt.Errorf(
			"bad_confirmation_signature: hybrid signature must " +
				"carry both components")
	}
	wantAlgs := []string{"ed25519", "ml-dsa-65"}
	wantSizes := []int{ed25519.SignatureSize, mldsa65SignatureSize}
	sigs := make([][]byte, 2)
	for i, raw := range components {
		component, ok := raw.(map[string]any)
		if !ok || len(component) != 2 ||
			component["alg"] != wantAlgs[i] {
			return fmt.Errorf(
				"bad_confirmation_signature: hybrid component %d "+
					"is not %s", i, wantAlgs[i])
		}
		text, _ := component["sig"].(string)
		sig, err := decodeCanonicalB64(text, wantSizes[i])
		if err != nil {
			return fmt.Errorf(
				"bad_confirmation_signature: %s sig %v",
				wantAlgs[i], err)
		}
		sigs[i] = sig
	}
	publicPEM, _ := record["public_key"].(string)
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return fmt.Errorf(
			"bad_confirmation_signature: Ed25519 record key is " +
				"not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf(
			"bad_confirmation_signature: Ed25519 record key " +
				"unparsable")
	}
	edPublic, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf(
			"bad_confirmation_signature: record key is not Ed25519")
	}
	if fp, _ := record["fingerprint"].(string); fp == "" ||
		fp != fingerprintOf("ed25519-openssl", publicPEM) {
		return fmt.Errorf(
			"bad_confirmation_signature: Ed25519 fingerprint " +
				"mismatch")
	}
	if !ed25519.Verify(edPublic, payload, sigs[0]) {
		return fmt.Errorf(
			"bad_confirmation_signature: Ed25519 component does " +
				"not verify")
	}
	pqPublic, err := mldsa.NewPublicKey(mldsa.MLDSA65(),
		mldsaPublic)
	if err != nil {
		return fmt.Errorf(
			"bad_confirmation_signature: ML-DSA-65 public key " +
				"invalid")
	}
	if err := mldsa.Verify(pqPublic, payload, sigs[1], nil); err != nil {
		return fmt.Errorf(
			"bad_confirmation_signature: ML-DSA-65 component " +
				"does not verify")
	}
	return nil
}

func checkPQSelected(selected map[string]any) error {
	for _, want := range []struct{ purpose, id string }{
		{"kem", pqKEMID}, {"signature", pqSignatureID}} {
		got, _ := selected[want.purpose].(string)
		if got == want.id {
			continue
		}
		if _, known := algStrength[want.purpose][got]; known {
			return fmt.Errorf(
				"below_policy_floor: pq exchange selected %s for "+
					"%s, below the hybrid floor %s; refusing to "+
					"downgrade", got, want.purpose, want.id)
		}
		return fmt.Errorf(
			"malformed_share: pq exchange selection for %s is "+
				"not %s", want.purpose, want.id)
	}
	return nil
}

func checkSignaturePublic(value any, expectedName string) (
	map[string]any, []byte, error) {
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != 2 {
		return nil, nil, fmt.Errorf(
			"malformed_share: signature_public shape invalid")
	}
	record, ok := obj["ed25519_record"].(map[string]any)
	if !ok || record["name"] != expectedName ||
		record["backend"] != "ed25519-openssl" {
		return nil, nil, fmt.Errorf(
			"bad_confirmation_signature: Ed25519 record missing " +
				"or mismatched")
	}
	text, _ := obj["ml_dsa_65_public_key"].(string)
	public, err := decodeCanonicalB64(text, mldsa65PublicKeySize)
	if err != nil {
		return nil, nil, fmt.Errorf(
			"bad_confirmation_signature: ML-DSA-65 public key %v",
			err)
	}
	return record, public, nil
}

func (t *transport) pqExchange() ([]byte, error) {
	negotiated, err := t.algNegotiateResult(true)
	if err != nil {
		return nil, err
	}
	responder, _ := negotiated.from.(string)
	if responder == "" || responder == t.name {
		return nil, fmt.Errorf(
			"malformed_share: pq exchange responder name invalid")
	}
	// Ed25519 component: the configured identity, or ephemeral.
	var edKey ed25519.PrivateKey
	var record map[string]any
	ephemeral := false
	if t.identity != nil {
		if t.identity.backend != "ed25519-openssl" {
			return nil, fmt.Errorf(
				"bad_backend: pq exchange hybrid signatures need " +
					"an Ed25519 identity component (configured " +
					"identity is hmac); use an Ed25519 " +
					"--identity-key or none for an ephemeral key")
		}
		if t.identity.name != "" && t.identity.name != t.name {
			return nil, fmt.Errorf(
				"bad_confirmation_signature: --identity-key name " +
					"does not match --name")
		}
		edKey = t.identity.edKey
		record = map[string]any{
			"name": t.name, "backend": "ed25519-openssl",
			"fingerprint": t.identity.fingerprint,
			"public_key":  t.identity.publicPEM,
		}
	} else {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		edKey = priv
		pubPEM, err := publicKeyPEM(pub)
		if err != nil {
			return nil, err
		}
		record = map[string]any{
			"name": t.name, "backend": "ed25519-openssl",
			"fingerprint": fingerprintOf("ed25519-openssl", pubPEM),
			"public_key":  pubPEM,
		}
		ephemeral = true
	}
	kemKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("pq_unavailable: ML-KEM-768: %w", err)
	}
	classicalKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("pq_unavailable: ML-DSA-65: %w", err)
	}
	request := map[string]any{
		"type": "hum-pq-exchange", "v": 1,
		"from": t.name, "to": responder,
		"transcript_hash": negotiated.transcript,
		"selected":        negotiated.selected,
		"kem_share": hybridShare(classicalKey.PublicKey().Bytes(),
			kemKey.EncapsulationKey().Bytes(), false),
		"signature_public": map[string]any{
			"ed25519_record": record,
			"ml_dsa_65_public_key": base64.StdEncoding.EncodeToString(
				mldsaKey.PublicKey().Bytes()),
		},
		"identity_ephemeral": ephemeral,
	}
	payload, err := canonicalJSON(request)
	if err != nil {
		return nil, err
	}
	bundle, err := hybridSignBundle(payload, edKey, mldsaKey)
	if err != nil {
		return nil, err
	}
	request["signature"] = bundle
	resp, err := t.post("/hum/pq-exchange", request)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	decoded, err := decodeJSONValue(body)
	if err != nil {
		return nil, fmt.Errorf("bad pq exchange reply (HTTP %d): %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}
	reply, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("bad pq exchange reply (HTTP %d)",
			resp.StatusCode)
	}
	if err := replyError(reply); err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode,
			strings.TrimSpace(string(body)))
	}
	// Verify the reply in-binary before trusting any of it.
	if len(reply) != 11 || reply["type"] != "hum-pq-exchange-reply" ||
		fmt.Sprint(reply["v"]) != "1" ||
		reply["from"] != responder || reply["to"] != t.name {
		return nil, fmt.Errorf(
			"malformed_share: reply is not a hum-pq-exchange-reply " +
				"addressed to us")
	}
	if reply["transcript_hash"] != negotiated.transcript {
		return nil, fmt.Errorf(
			"transcript_mismatch: pq exchange reply transcript " +
				"does not match the negotiation transcript")
	}
	selected, ok := reply["selected"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf(
			"malformed_share: pq exchange reply selection missing")
	}
	if err := checkPQSelected(selected); err != nil {
		return nil, err
	}
	responderEphemeral, ok := reply["identity_ephemeral"].(bool)
	if !ok {
		return nil, fmt.Errorf(
			"malformed_share: identity_ephemeral must be a boolean")
	}
	classicalPublic, ciphertext, err := parseHybridShare(
		reply["kem_share"], true)
	if err != nil {
		return nil, err
	}
	responderRecord, responderMLDSA, err := checkSignaturePublic(
		reply["signature_public"], responder)
	if err != nil {
		return nil, err
	}
	replyPayload, err := canonicalJSON(filtered(reply,
		map[string]bool{"signature": true}))
	if err != nil {
		return nil, err
	}
	if err := verifyHybridBundle(replyPayload, reply["signature"],
		responderRecord, responderMLDSA); err != nil {
		return nil, err
	}
	peerClassical, err := ecdh.X25519().NewPublicKey(classicalPublic)
	if err != nil {
		return nil, fmt.Errorf(
			"malformed_share: responder x25519 public invalid")
	}
	classicalSecret, err := classicalKey.ECDH(peerClassical)
	if err != nil {
		return nil, fmt.Errorf(
			"bad_hybrid_secret: X25519 agreement failed")
	}
	pqSecret, err := kemKey.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf(
			"bad_hybrid_secret: ML-KEM-768 decapsulation failed")
	}
	combined, err := combineHybridSecrets(classicalSecret,
		pqSecret, negotiated.transcript)
	if err != nil {
		return nil, err
	}
	expectedProof, err := pqExchangeProof(combined,
		negotiated.transcript, t.name, responder, "responder")
	if err != nil {
		return nil, err
	}
	proof, _ := reply["proof"].(string)
	if !hmac.Equal([]byte(proof), []byte(expectedProof)) {
		return nil, fmt.Errorf(
			"bad_hybrid_secret: pq exchange proof does not match " +
				"the combined hybrid secret (tampered share or " +
				"wrong keys)")
	}
	responderAuthenticated := negotiated.confirmationVerified &&
		negotiated.confirmationFingerprint != "" &&
		responderRecord["fingerprint"] ==
			negotiated.confirmationFingerprint
	return canonicalJSON(map[string]any{
		"type": "hum-pq-exchange-verified",
		"from": responder, "to": t.name,
		"selected":               negotiated.selected,
		"transcript_hash":        negotiated.transcript,
		"confirmation_verified":  negotiated.confirmationVerified,
		"proof_verified":         true,
		"hybrid_signature_verified": true,
		"identity_ephemeral":     ephemeral,
		"responder_identity_ephemeral": responderEphemeral,
		"responder_authenticated":      responderAuthenticated,
		"key_derivation":               "session-v2-transcript-bound",
	})
}

// pqSelftest exercises hybrid share generation/verification and
// hybrid signing entirely in-binary, including tamper negatives
// that must fail. It prints verification facts only, no secrets.
func pqSelftest(name string) ([]byte, error) {
	transcriptSum := sha256.Sum256(
		[]byte("hum-pq-selftest-transcript"))
	transcript := hex.EncodeToString(transcriptSum[:])
	// Initiator side: generate share material.
	kemKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("pq_unavailable: ML-KEM-768: %w", err)
	}
	initiatorClassical, err := ecdh.X25519().GenerateKey(
		rand.Reader)
	if err != nil {
		return nil, err
	}
	share := hybridShare(initiatorClassical.PublicKey().Bytes(),
		kemKey.EncapsulationKey().Bytes(), false)
	// Responder side: validate the share, encapsulate + agree.
	classicalPublic, encapsulationKey, err := parseHybridShare(
		share, false)
	if err != nil {
		return nil, err
	}
	encapsulation, err := mlkem.NewEncapsulationKey768(
		encapsulationKey)
	if err != nil {
		return nil, fmt.Errorf(
			"malformed_share: ML-KEM-768 encapsulation key invalid")
	}
	pqSecretResponder, ciphertext := encapsulation.Encapsulate()
	responderClassical, err := ecdh.X25519().GenerateKey(
		rand.Reader)
	if err != nil {
		return nil, err
	}
	peerClassical, err := ecdh.X25519().NewPublicKey(classicalPublic)
	if err != nil {
		return nil, err
	}
	classicalResponder, err := responderClassical.ECDH(
		peerClassical)
	if err != nil {
		return nil, err
	}
	combinedResponder, err := combineHybridSecrets(
		classicalResponder, pqSecretResponder, transcript)
	if err != nil {
		return nil, err
	}
	// Initiator side: decapsulate + agree, combine, proof check.
	replyShare := hybridShare(
		responderClassical.PublicKey().Bytes(), ciphertext, true)
	replyClassical, replyCiphertext, err := parseHybridShare(
		replyShare, true)
	if err != nil {
		return nil, err
	}
	peerReply, err := ecdh.X25519().NewPublicKey(replyClassical)
	if err != nil {
		return nil, err
	}
	classicalInitiator, err := initiatorClassical.ECDH(peerReply)
	if err != nil {
		return nil, err
	}
	pqSecretInitiator, err := kemKey.Decapsulate(replyCiphertext)
	if err != nil {
		return nil, err
	}
	combinedInitiator, err := combineHybridSecrets(
		classicalInitiator, pqSecretInitiator, transcript)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(combinedInitiator, combinedResponder) {
		return nil, fmt.Errorf(
			"bad_hybrid_secret: combined secrets diverge")
	}
	proof, err := pqExchangeProof(combinedResponder, transcript,
		name, "pq-selftest-peer", "responder")
	if err != nil {
		return nil, err
	}
	expectedProof, err := pqExchangeProof(combinedInitiator,
		transcript, name, "pq-selftest-peer", "responder")
	if err != nil || proof != expectedProof {
		return nil, fmt.Errorf(
			"bad_hybrid_secret: pq exchange proof mismatch")
	}
	// Tamper negative: a flipped ciphertext byte decapsulates
	// (implicit rejection) to a different secret, so the proof
	// must not verify.
	tampered := append([]byte(nil), replyCiphertext...)
	tampered[0] ^= 1
	tamperedPQ, err := kemKey.Decapsulate(tampered)
	if err != nil {
		return nil, err
	}
	tamperedCombined, err := combineHybridSecrets(
		classicalInitiator, tamperedPQ, transcript)
	if err != nil {
		return nil, err
	}
	tamperedProof, err := pqExchangeProof(tamperedCombined,
		transcript, name, "pq-selftest-peer", "responder")
	if err != nil || tamperedProof == proof {
		return nil, fmt.Errorf(
			"bad_hybrid_secret: tampered ciphertext proof verified")
	}
	// Hybrid signature: sign, verify, then stripped-component and
	// tampered-message negatives must fail.
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	edPEM, err := publicKeyPEM(edPub)
	if err != nil {
		return nil, err
	}
	record := map[string]any{
		"name": name, "backend": "ed25519-openssl",
		"fingerprint": fingerprintOf("ed25519-openssl", edPEM),
		"public_key":  edPEM,
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("pq_unavailable: ML-DSA-65: %w", err)
	}
	message := []byte("hum-pq-selftest")
	bundle, err := hybridSignBundle(message, edKey, mldsaKey)
	if err != nil {
		return nil, err
	}
	mldsaPublic := mldsaKey.PublicKey().Bytes()
	if err := verifyHybridBundle(message, bundle, record,
		mldsaPublic); err != nil {
		return nil, err
	}
	stripped := map[string]any{
		"alg": pqSignatureID,
		"components": []any{
			bundle["components"].([]any)[0],
		},
	}
	if err := verifyHybridBundle(message, stripped, record,
		mldsaPublic); err == nil {
		return nil, fmt.Errorf(
			"bad_confirmation_signature: stripped hybrid bundle " +
				"verified")
	}
	if err := verifyHybridBundle([]byte("hum-pq-selftest!"),
		bundle, record, mldsaPublic); err == nil {
		return nil, fmt.Errorf(
			"bad_confirmation_signature: tampered message verified")
	}
	// Downgrade negative: a classical selection is below floor.
	if err := checkPQSelected(map[string]any{
		"kem": "x25519", "signature": "ed25519"}); err == nil {
		return nil, fmt.Errorf(
			"below_policy_floor: classical selection accepted")
	}
	return canonicalJSON(map[string]any{
		"type": "hum-pq-selftest", "ok": true,
		"kem": pqKEMID, "signature": pqSignatureID,
		"ml_kem_768_encapsulation_key_bytes":
			mlkem768EncapsulationKeySize,
		"ml_kem_768_ciphertext_bytes": mlkem768CiphertextSize,
		"ml_dsa_65_public_key_bytes":  mldsa65PublicKeySize,
		"ml_dsa_65_signature_bytes":   mldsa65SignatureSize,
		"combined_secret_agreed":      true,
		"proof_verified":              true,
		"tampered_ciphertext_refused": true,
		"hybrid_signature_verified":   true,
		"stripped_component_refused":  true,
		"downgrade_refused":           true,
	})
}

// ---------------------------------------------------------------------------
// Session key derivation (v2.8), byte-identical to Python
// hum_session.SessionEndpoint._derive_keys / seal / open.
//
// --session-derive reads one JSON object from stdin (secrets
// never travel in argv):
//   session_id, epoch, role ("initiator"|"responder"),
//   private_seed_b64 (our 32-byte X25519 seed),
//   initiator_public_key / responder_public_key (PEM, exactly
//   as the endpoints hold them; our own must match the seed),
//   transcript_hash (hex, or null/absent for an unnegotiated
//   session-v1 derivation), expected_transcript_hash (optional:
//   the transcript we negotiated -- a stripped or different
//   binding is refused), peer_capabilities /
//   peer_transcript_hash (optional peer-hello facts, checked
//   with SessionEndpoint's downgrade rules),
//   seal_plaintext_b64 + seal_seq + aad_b64 + padding
//   (optional seal), open_sealed + aad_b64 (optional open).
// Output: directional key fingerprints (SHA-256 of each key,
// never the keys), the derivation label
// (session-v2-transcript-bound or session-v1-unnegotiated),
// and the sealed dict / opened plaintext when asked.
// ---------------------------------------------------------------------------

const sessionAlg = "x25519-session-hkdf-sha256-aes256ctr-hmacsha256"

func sessionJSONInt(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := number.Int64()
	if err != nil || number.String() !=
		strconv.FormatInt(parsed, 10) {
		return 0, false
	}
	return parsed, true
}

func sessionOptString(obj map[string]any, field string) (
	string, bool, error) {
	value, present := obj[field]
	if !present || value == nil {
		return "", false, nil
	}
	text, ok := value.(string)
	if !ok {
		return "", false, fmt.Errorf(
			"bad_session: %s must be a string or null", field)
	}
	return text, true, nil
}

func checkTranscriptHex(text string) error {
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 ||
		hex.EncodeToString(raw) != text {
		return fmt.Errorf(
			"transcript_mismatch: transcript_hash is not a " +
				"lowercase SHA-256 hex digest")
	}
	return nil
}

func sessionBE64(value int64) []byte {
	out := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		out[i] = byte(value)
		value >>= 8
	}
	return out
}

func sessionMacInput(sessionID string, epoch, seq int64,
	direction string, padding int64, aad, iv,
	ciphertext []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("hum-session-v1\x00")
	buf.Write(lengthPrefixedField([]byte(sessionID)))
	buf.Write(sessionBE64(epoch))
	buf.Write(sessionBE64(seq))
	buf.Write(lengthPrefixedField([]byte(direction)))
	buf.Write(sessionBE64(padding))
	buf.Write(lengthPrefixedField(aad))
	buf.Write(lengthPrefixedField(iv))
	buf.Write(ciphertext)
	return buf.Bytes()
}

func sessionPad(plaintext []byte, padding any) ([]byte, int64,
	error) {
	framed := append(lengthPrefixedField(nil), plaintext...)
	// lengthPrefixedField(nil) is four zero bytes; set the length.
	framed[0] = byte(len(plaintext) >> 24)
	framed[1] = byte(len(plaintext) >> 16)
	framed[2] = byte(len(plaintext) >> 8)
	framed[3] = byte(len(plaintext))
	target := len(framed)
	bucketUsed := int64(0)
	switch choice := padding.(type) {
	case nil:
		// unpadded
	case bool:
		if !choice {
			return nil, 0, fmt.Errorf(
				"bad_padding: padding must be null, true, or " +
					"one of 256, 1024, 4096")
		}
		target = ((len(framed) + 4095) / 4096) * 4096
		for _, size := range []int{256, 1024, 4096} {
			if len(framed) <= size {
				target = size
				break
			}
		}
		bucketUsed = int64(target)
	default:
		bucket, ok := sessionJSONInt(padding)
		if !ok || (bucket != 256 && bucket != 1024 &&
			bucket != 4096) {
			return nil, 0, fmt.Errorf(
				"bad_padding: padding must be null, true, or " +
					"one of 256, 1024, 4096")
		}
		if len(framed) > int(bucket) {
			return nil, 0, fmt.Errorf(
				"bad_padding: framed payload does not fit " +
					"padding bucket")
		}
		target = int(bucket)
		bucketUsed = bucket
	}
	out := make([]byte, target)
	copy(out, framed)
	return out, bucketUsed, nil
}

func sessionUnpad(padded []byte) ([]byte, error) {
	if len(padded) < 4 {
		return nil, fmt.Errorf("bad_padding: framed payload truncated")
	}
	length := int(padded[0])<<24 | int(padded[1])<<16 |
		int(padded[2])<<8 | int(padded[3])
	if length < 0 || 4+length > len(padded) {
		return nil, fmt.Errorf(
			"bad_padding: framed payload length out of bounds")
	}
	for _, b := range padded[4+length:] {
		if b != 0 {
			return nil, fmt.Errorf(
				"bad_padding: padding bytes are not zero")
		}
	}
	return padded[4 : 4+length], nil
}

func sessionDerive(raw []byte) ([]byte, error) {
	decoded, err := decodeJSONValue(raw)
	if err != nil {
		return nil, fmt.Errorf("bad_session: stdin is not JSON")
	}
	input, ok := decoded.(map[string]any)
	if !ok {
		return nil, fmt.Errorf(
			"bad_session: stdin must be one JSON object")
	}
	sessionID, _ := input["session_id"].(string)
	if sessionID == "" || len(sessionID) > 128 {
		return nil, fmt.Errorf("bad_session: session_id out of bounds")
	}
	epoch, ok := sessionJSONInt(input["epoch"])
	if !ok || epoch < 1 || epoch > 2147483647 {
		return nil, fmt.Errorf("bad_session: epoch out of bounds")
	}
	role, _ := input["role"].(string)
	if role != "initiator" && role != "responder" {
		return nil, fmt.Errorf(
			"bad_session: role must be initiator or responder")
	}
	seedText, _ := input["private_seed_b64"].(string)
	seed, err := decodeCanonicalB64(seedText, 32)
	if err != nil {
		return nil, fmt.Errorf(
			"bad_session: private_seed_b64 %v", err)
	}
	privateKey, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("bad_session: private seed invalid")
	}
	ownPEM, err := publicKeyPEM(privateKey.PublicKey())
	if err != nil {
		return nil, err
	}
	initiatorPEM, _ := input["initiator_public_key"].(string)
	responderPEM, _ := input["responder_public_key"].(string)
	if initiatorPEM == "" || responderPEM == "" ||
		len(initiatorPEM) > 4096 || len(responderPEM) > 4096 {
		return nil, fmt.Errorf(
			"bad_session: initiator/responder public keys required")
	}
	initiatorPub, err := parseX25519PublicPEM(initiatorPEM)
	if err != nil {
		return nil, fmt.Errorf(
			"bad_session: initiator_public_key is not X25519 PEM")
	}
	responderPub, err := parseX25519PublicPEM(responderPEM)
	if err != nil {
		return nil, fmt.Errorf(
			"bad_session: responder_public_key is not X25519 PEM")
	}
	peerPub := responderPub
	ownExpectedPEM := initiatorPEM
	if role == "responder" {
		peerPub = initiatorPub
		ownExpectedPEM = responderPEM
	}
	if ownExpectedPEM != ownPEM {
		return nil, fmt.Errorf(
			"bad_session: our public key does not match the " +
				"private seed (canonical PEM required)")
	}
	// Transcript binding + downgrade rules, mirroring
	// SessionEndpoint._validate_peer_message.
	transcript, bound, err := sessionOptString(input,
		"transcript_hash")
	if err != nil {
		return nil, err
	}
	if bound {
		if err := checkTranscriptHex(transcript); err != nil {
			return nil, err
		}
	}
	expected, hasExpected, err := sessionOptString(input,
		"expected_transcript_hash")
	if err != nil {
		return nil, err
	}
	if hasExpected {
		if err := checkTranscriptHex(expected); err != nil {
			return nil, err
		}
		if !bound {
			return nil, fmt.Errorf(
				"downgrade_stripped: negotiated transcript binding " +
					"was stripped; refusing session-v1 derivation")
		}
		if transcript != expected {
			return nil, fmt.Errorf(
				"transcript_mismatch: transcript_hash does not " +
					"match the negotiated transcript")
		}
	}
	peerTranscript, hasPeerTranscript, err := sessionOptString(
		input, "peer_transcript_hash")
	if err != nil {
		return nil, err
	}
	if hasPeerTranscript {
		if err := checkTranscriptHex(peerTranscript); err != nil {
			return nil, err
		}
		if !bound {
			return nil, fmt.Errorf(
				"transcript_mismatch: peer hello is transcript-" +
					"bound but this derivation is not")
		}
		if peerTranscript != transcript {
			return nil, fmt.Errorf(
				"transcript_mismatch: peer transcript_hash does " +
					"not match ours")
		}
	}
	if rawCaps, present := input["peer_capabilities"]; present &&
		rawCaps != nil {
		caps, ok := rawCaps.([]any)
		if !ok || len(caps) > 32 {
			return nil, fmt.Errorf(
				"bad_session: peer_capabilities out of bounds")
		}
		hasV2 := false
		for _, item := range caps {
			if item == "session-v2" {
				hasV2 = true
			}
		}
		if bound && !hasV2 {
			return nil, fmt.Errorf(
				"downgrade_stripped: peer does not advertise " +
					"session-v2 but this session is transcript-" +
					"bound; refusing to downgrade")
		}
	}
	shared, err := privateKey.ECDH(peerPub)
	if err != nil || len(shared) != 32 {
		return nil, fmt.Errorf(
			"bad_session: key agreement with the peer ephemeral " +
				"key failed")
	}
	nonzero := false
	for _, b := range shared {
		if b != 0 {
			nonzero = true
		}
	}
	if !nonzero {
		return nil, fmt.Errorf(
			"bad_session: key agreement produced a weak secret")
	}
	saltHash := sha256.New()
	saltHash.Write([]byte("hum-session-v1\x00"))
	saltHash.Write([]byte(sessionID))
	saltHash.Write([]byte("\x00"))
	saltHash.Write(sessionBE64(epoch))
	saltHash.Write([]byte(initiatorPEM))
	saltHash.Write([]byte(responderPEM))
	salt := saltHash.Sum(nil)
	label := "session-v1-unnegotiated"
	if bound {
		transcriptBytes, _ := hex.DecodeString(transcript)
		context := append([]byte("hum-alg-negotiation-v1\x00"),
			transcriptBytes...)
		boundSalt := sha256.Sum256(append(salt, context...))
		salt = boundSalt[:]
		label = "session-v2-transcript-bound"
	}
	directional := map[string][]byte{}
	for _, direction := range []string{
		"initiator->responder", "responder->initiator"} {
		directional[direction] = hkdfSHA256(shared, salt,
			[]byte("hum-session-v1 "+direction+" epoch="+
				strconv.FormatInt(epoch, 10)), 64)
	}
	sendDirection, recvDirection := "initiator->responder",
		"responder->initiator"
	if role == "responder" {
		sendDirection, recvDirection = recvDirection, sendDirection
	}
	sendKeys := directional[sendDirection]
	recvKeys := directional[recvDirection]
	fingerprint := func(key []byte) string {
		sum := sha256.Sum256(key)
		return hex.EncodeToString(sum[:])
	}
	out := map[string]any{
		"type": "hum-session-derived",
		"session_id": sessionID, "epoch": epoch, "role": role,
		"key_derivation":   label,
		"transcript_bound": bound,
		"send_enc_sha256":  fingerprint(sendKeys[:32]),
		"send_mac_sha256":  fingerprint(sendKeys[32:]),
		"recv_enc_sha256":  fingerprint(recvKeys[:32]),
		"recv_mac_sha256":  fingerprint(recvKeys[32:]),
	}
	if bound {
		out["transcript_hash"] = transcript
	} else {
		out["transcript_hash"] = nil
	}
	aad := []byte{}
	if aadText, present := input["aad_b64"]; present &&
		aadText != nil {
		text, _ := aadText.(string)
		decodedAAD, err := base64.StdEncoding.Strict().
			DecodeString(text)
		if err != nil || len(decodedAAD) > 1000000 ||
			base64.StdEncoding.EncodeToString(decodedAAD) != text {
			return nil, fmt.Errorf("bad_session: aad_b64 invalid")
		}
		aad = decodedAAD
	}
	if plaintextText, present := input["seal_plaintext_b64"]; present &&
		plaintextText != nil {
		text, _ := plaintextText.(string)
		plaintext, err := base64.StdEncoding.Strict().
			DecodeString(text)
		if err != nil || len(plaintext) > 16*1024*1024 ||
			base64.StdEncoding.EncodeToString(plaintext) != text {
			return nil, fmt.Errorf(
				"bad_session: seal_plaintext_b64 invalid")
		}
		seq := int64(1)
		if rawSeq, present := input["seal_seq"]; present {
			parsed, ok := sessionJSONInt(rawSeq)
			if !ok || parsed < 1 {
				return nil, fmt.Errorf(
					"bad_session: seal_seq out of bounds")
			}
			seq = parsed
		}
		padded, bucketUsed, err := sessionPad(plaintext,
			input["padding"])
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 16)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		ciphertext, err := aes256CTR(sendKeys[:32], iv, padded)
		if err != nil {
			return nil, err
		}
		mac := hmac.New(sha256.New, sendKeys[32:])
		mac.Write(sessionMacInput(sessionID, epoch, seq,
			sendDirection, bucketUsed, aad, iv, ciphertext))
		out["sealed"] = map[string]any{
			"v": 1, "alg": sessionAlg,
			"session_id": sessionID, "epoch": epoch, "seq": seq,
			"iv": base64.StdEncoding.EncodeToString(iv),
			"ciphertext": base64.StdEncoding.EncodeToString(
				ciphertext),
			"tag": base64.StdEncoding.EncodeToString(mac.Sum(nil)),
			"padding": bucketUsed,
		}
	}
	if rawSealed, present := input["open_sealed"]; present &&
		rawSealed != nil {
		sealed, ok := rawSealed.(map[string]any)
		if !ok || fmt.Sprint(sealed["v"]) != "1" ||
			sealed["alg"] != sessionAlg ||
			sealed["session_id"] != sessionID {
			return nil, fmt.Errorf(
				"bad_session: sealed message is not for this session")
		}
		sealedEpoch, ok := sessionJSONInt(sealed["epoch"])
		if !ok || sealedEpoch != epoch {
			return nil, fmt.Errorf(
				"bad_session: sealed message epoch does not match")
		}
		seq, ok := sessionJSONInt(sealed["seq"])
		if !ok || seq < 1 {
			return nil, fmt.Errorf(
				"bad_session: sealed message seq is invalid")
		}
		padding, ok := sessionJSONInt(sealed["padding"])
		if !ok || padding < 0 || padding > 16*1024*1024 {
			return nil, fmt.Errorf(
				"bad_session: sealed message padding is invalid")
		}
		decodeField := func(field string, want int) ([]byte, error) {
			text, _ := sealed[field].(string)
			raw, err := base64.StdEncoding.Strict().
				DecodeString(text)
			if err != nil || text == "" ||
				base64.StdEncoding.EncodeToString(raw) != text ||
				(want > 0 && len(raw) != want) {
				return nil, fmt.Errorf(
					"bad_session: sealed message %s invalid", field)
			}
			return raw, nil
		}
		iv, err := decodeField("iv", 16)
		if err != nil {
			return nil, err
		}
		ciphertext, err := decodeField("ciphertext", 0)
		if err != nil || len(ciphertext) == 0 ||
			len(ciphertext) > 16*1024*1024 {
			return nil, fmt.Errorf(
				"bad_session: sealed message ciphertext invalid")
		}
		tag, err := decodeField("tag", 32)
		if err != nil {
			return nil, err
		}
		mac := hmac.New(sha256.New, recvKeys[32:])
		mac.Write(sessionMacInput(sessionID, epoch, seq,
			recvDirection, padding, aad, iv, ciphertext))
		if !hmac.Equal(tag, mac.Sum(nil)) {
			return nil, fmt.Errorf(
				"decrypt_failed: sealed message authentication " +
					"failed (tampered, wrong direction, or AAD " +
					"mismatch)")
		}
		if padding != 0 && int64(len(ciphertext)) != padding {
			return nil, fmt.Errorf(
				"bad_padding: ciphertext length does not match " +
					"its padding bucket")
		}
		padded, err := aes256CTR(recvKeys[:32], iv, ciphertext)
		if err != nil {
			return nil, err
		}
		plaintext, err := sessionUnpad(padded)
		if err != nil {
			return nil, err
		}
		out["opened_plaintext_b64"] =
			base64.StdEncoding.EncodeToString(plaintext)
	}
	return canonicalJSON(out)
}


type options struct {
	url, call, stream, argsJSON, register, name string
	secretEnv, identityKey, sealTo              string
	recipientName, encryptionKey, tlsCAFile     string
	list, handshake                             bool
	algNegotiate, algRequirePQ                  bool
	pqExchange, pqSelftest, sessionDerive       bool
	registerSet                                 bool
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: prog [--list] | --url URL "+
		"(--handshake | --alg-negotiate [--alg-require-pq] | "+
		"--pq-exchange | --call TOOL | --stream TOOL) | "+
		"--pq-selftest | --session-derive < stdin.json "+
		"[--args JSON] [--register .kun] [--name NAME] "+
		"[--secret-env ENV_NAME] [--identity-key FILE] "+
		"[--seal-to RECORD_FILE [--recipient-name NAME] "+
		"[--encryption-key FILE]] [--tls-cafile CA_PEM]")
}

func parseArgs(argv []string) (options, error) {
	opts := options{argsJSON: "{}", name: "hum-compiled"}
	value := func(i *int, flag, inline string, hasInline bool) (string, error) {
		if hasInline {
			return inline, nil
		}
		if *i+1 >= len(argv) {
			return "", fmt.Errorf("%s needs a value", flag)
		}
		*i++
		return argv[*i], nil
	}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		flag, inline, hasInline := arg, "", false
		if eq := strings.Index(arg, "="); strings.HasPrefix(arg, "--") &&
			eq > 0 {
			flag, inline, hasInline = arg[:eq], arg[eq+1:], true
		}
		var err error
		switch flag {
		case "--list":
			opts.list = true
		case "--handshake":
			opts.handshake = true
		case "--alg-negotiate":
			opts.algNegotiate = true
		case "--alg-require-pq":
			opts.algRequirePQ = true
		case "--pq-exchange":
			opts.pqExchange = true
		case "--pq-selftest":
			opts.pqSelftest = true
		case "--session-derive":
			opts.sessionDerive = true
		case "--help", "-h":
			usage()
			os.Exit(0)
		case "--url":
			opts.url, err = value(&i, flag, inline, hasInline)
		case "--call":
			opts.call, err = value(&i, flag, inline, hasInline)
		case "--stream":
			opts.stream, err = value(&i, flag, inline, hasInline)
		case "--args":
			opts.argsJSON, err = value(&i, flag, inline, hasInline)
		case "--register":
			opts.register, err = value(&i, flag, inline, hasInline)
			opts.registerSet = err == nil
		case "--name":
			opts.name, err = value(&i, flag, inline, hasInline)
		case "--secret-env":
			opts.secretEnv, err = value(&i, flag, inline, hasInline)
		case "--identity-key":
			opts.identityKey, err = value(&i, flag, inline, hasInline)
		case "--seal-to":
			opts.sealTo, err = value(&i, flag, inline, hasInline)
		case "--recipient-name":
			opts.recipientName, err = value(&i, flag, inline, hasInline)
		case "--encryption-key":
			opts.encryptionKey, err = value(&i, flag, inline, hasInline)
		case "--tls-cafile":
			opts.tlsCAFile, err = value(&i, flag, inline, hasInline)
		default:
			return opts, fmt.Errorf("unknown argument %q", arg)
		}
		if err != nil {
			return opts, err
		}
	}
	modes := 0
	for _, on := range []bool{opts.list, opts.handshake,
		opts.algNegotiate, opts.pqExchange, opts.pqSelftest,
		opts.sessionDerive, opts.call != "", opts.stream != ""} {
		if on {
			modes++
		}
	}
	if modes > 1 {
		return opts, fmt.Errorf(
			"pick one of --list, --handshake, --alg-negotiate, --pq-exchange, --pq-selftest, --session-derive, --call, --stream")
	}
	if (opts.handshake || opts.algNegotiate || opts.pqExchange ||
		opts.call != "" || opts.stream != "") && opts.url == "" {
		return opts, fmt.Errorf("--url is required for that mode")
	}
	if opts.name == "" {
		return opts, fmt.Errorf("--name must not be empty")
	}
	if opts.registerSet && !validRegisters[opts.register] {
		return opts, fmt.Errorf("bad register %q (want .kun, .san, "+
			".chan or .hum)", opts.register)
	}
	if opts.secretEnv != "" && !validEnvName(opts.secretEnv) {
		return opts, fmt.Errorf(
			"--secret-env %q is not an environment variable name",
			opts.secretEnv)
	}
	if opts.recipientName != "" && opts.sealTo == "" {
		return opts, fmt.Errorf(
			"--recipient-name only makes sense with --seal-to")
	}
	if opts.encryptionKey != "" && opts.sealTo == "" {
		return opts, fmt.Errorf("--encryption-key only makes sense " +
			"with --seal-to (it opens the sealed reply)")
	}
	return opts, nil
}

func validEnvName(name string) bool {
	for i, r := range name {
		if r == '_' || ('a' <= r && r <= 'z') ||
			('A' <= r && r <= 'Z') ||
			(i > 0 && '0' <= r && r <= '9') {
			continue
		}
		return false
	}
	return name != ""
}

func (o options) registerFor(tool, fallback string) string {
	if o.registerSet {
		return o.register
	}
	if reg, ok := toolRegisters[tool]; ok {
		return reg
	}
	return fallback
}

func fail(message string, err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "hum-compiled:", message, err)
	} else {
		fmt.Fprintln(os.Stderr, "hum-compiled:", message)
	}
	os.Exit(2)
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "hum-compiled:", err)
		usage()
		os.Exit(2)
	}
	if opts.pqSelftest {
		body, err := pqSelftest(opts.name)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hum-compiled:", err)
			os.Exit(1)
		}
		fmt.Println(string(body))
		return
	}
	if opts.sessionDerive {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin,
			maxReplyBytes))
		if err != nil {
			fmt.Fprintln(os.Stderr, "hum-compiled:", err)
			os.Exit(1)
		}
		body, err := sessionDerive(raw)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hum-compiled:", err)
			os.Exit(1)
		}
		fmt.Println(string(body))
		return
	}
	if opts.list || (!opts.handshake && !opts.algNegotiate &&
		!opts.pqExchange && opts.call == "" && opts.stream == "") {
		fmt.Printf("hum compiled client tools: %s\n",
			strings.Join(toolNames, ", "))
		return
	}

	// Credentials are loaded before any network traffic; the HMAC
	// secret comes from the named environment variable, never argv.
	var secret []byte
	if opts.secretEnv != "" {
		value, present := os.LookupEnv(opts.secretEnv)
		if !present || value == "" {
			fail(fmt.Sprintf("environment variable %s (named by "+
				"--secret-env) is unset or empty", opts.secretEnv),
				nil)
		}
		secret = []byte(value)
	}
	var identity *identityKey
	if opts.identityKey != "" {
		identity, err = loadIdentity(opts.identityKey)
		if err != nil {
			fail("", err)
		}
	}
	var sealTo *recipientRecord
	if opts.sealTo != "" {
		sealTo, err = loadRecipient(opts.sealTo, opts.recipientName)
		if err != nil {
			fail("", err)
		}
	}
	var encKey *encryptionKey
	if opts.encryptionKey != "" {
		encKey, err = loadEncryptionKey(opts.encryptionKey)
		if err != nil {
			fail("", err)
		}
	}
	tr, err := newTransport(opts.url, opts.name, opts.tlsCAFile,
		secret, identity, sealTo, encKey)
	if err != nil {
		fail("", err)
	}
	// The generated typed client over the same real transport. CLI
	// dispatch uses the transport directly so --args JSON passes
	// through untouched and the full reply envelope can be printed.
	_ = hc.New__CLIENT__(tr)

	if opts.handshake {
		body, err := tr.handshake()
		if len(body) > 0 {
			fmt.Println(string(body))
		}
		if err != nil {
			if len(body) == 0 {
				fmt.Fprintln(os.Stderr, "hum-compiled:", err)
			}
			os.Exit(1)
		}
		return
	}

	if opts.algNegotiate {
		body, err := tr.algNegotiate(opts.algRequirePQ)
		if err != nil {
			fmt.Fprintln(os.Stderr, "hum-compiled:", err)
			os.Exit(1)
		}
		fmt.Println(string(body))
		return
	}

	if opts.pqExchange {
		body, err := tr.pqExchange()
		if err != nil {
			fmt.Fprintln(os.Stderr, "hum-compiled:", err)
			os.Exit(1)
		}
		fmt.Println(string(body))
		return
	}

	decodedArgs, err := decodeJSONValue([]byte(opts.argsJSON))
	args, isObject := decodedArgs.(map[string]any)
	if err != nil || !isObject {
		fmt.Fprintln(os.Stderr,
			"hum-compiled: --args must be a JSON object")
		os.Exit(2)
	}

	if opts.call != "" {
		_, err := tr.Call(opts.call,
			opts.registerFor(opts.call, ".kun"), args)
		if len(tr.lastReply) > 0 {
			fmt.Println(string(tr.lastReply))
		}
		if err != nil {
			if len(tr.lastReply) == 0 || tr.checkFailed {
				fmt.Fprintln(os.Stderr, "hum-compiled:", err)
			}
			os.Exit(1)
		}
		return
	}

	// --stream: print each NDJSON line as it arrives.
	tr.onLine = func(line []byte) {
		os.Stdout.Write(line)
		os.Stdout.Write([]byte("\n"))
	}
	_, err = tr.Stream(opts.stream,
		opts.registerFor(opts.stream, ".chan"), args)
	if err != nil {
		if tr.printed == 0 || tr.checkFailed {
			fmt.Fprintln(os.Stderr, "hum-compiled:", err)
		}
		os.Exit(1)
	}
}
'''

_RUST_MAIN = r'''mod client;

// Generated by hum_compile: typed client + real HTTP transport.
// serde/serde_json plus a std TcpStream HTTP/1.1 client (chunked
// decoding for streams), rustls for https:// (--tls-cafile pins
// the root CA bundle; otherwise webpki-roots). Envelopes can be
// HMAC-signed (--secret-env NAME, secret read from the
// environment, never argv), origin-signed with an Ed25519 identity
// (--identity-key), and sealed to a recipient's X25519 record
// (--seal-to), wire-compatible with the Python machine (hum.py
// sign_envelope / sign_origin, hum_crypto seal_payload). Sealed
// replies are opened with --encryption-key, or an ephemeral
// receiving key generated per invocation when sealing without one.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use cipher::{KeyIvInit, StreamCipher};
use client::*;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

const TOOL_NAMES: &[&str] = &[__TOOL_NAMES__];

fn tool_register(tool: &str) -> Option<&'static str> {
    match tool {
__TOOL_REGISTERS__
        _ => None,
    }
}

const MAX_REPLY_BYTES: usize = 10 << 20;

// ---------------------------------------------------------------------------
// Canonical JSON, byte-identical to Python hum._canonical:
// json.dumps(body, sort_keys=True, separators=(",", ":"),
// ensure_ascii=False).encode("utf-8"). Sorted keys, raw UTF-8
// strings with only " \ and control characters escaped (\b \f \n
// \r \t, else \u00xx), and floats in Python repr() form (shortest
// round-trip, ".0" on integral values, scientific outside
// [1e-4, 1e16) with a signed at-least-two-digit exponent). The
// signature is over these bytes, and the wire body is these bytes
// too, so a Python peer re-canonicalizing the parsed envelope gets
// exactly what was signed.
//
// Honest limit: serde_json's default number type holds i64/u64/
// f64, so an integer argument outside that range in --args is
// parsed as f64 and cannot canonicalize to the integer Python
// would see. When signing/sealing, such literals are rejected up
// front (see check_args_numbers) instead of producing a signature
// the peer must refuse.
// ---------------------------------------------------------------------------

fn write_canonical_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Format f exactly like Python repr(float) / json.dumps(float).
fn python_float(f: f64) -> Result<String, String> {
    if !f.is_finite() {
        return Err(format!(
            "non-finite number {f} is not canonicalizable"));
    }
    if f == 0.0 {
        return Ok(if f.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        });
    }
    // Shortest round-trip digits via scientific form: d.dddde±XX.
    // Rust's LowerExp for f64 is shortest round-trip, like repr.
    let s = format!("{f:e}");
    let (mant, exp_text) = s.split_once('e').unwrap();
    let exp: i32 = exp_text.parse().map_err(|_| {
        format!("cannot canonicalize float {f}")
    })?;
    let (sign, mant) = match mant.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mant),
    };
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let decpt = exp + 1; // decimal point sits after decpt digits
    if decpt <= -4 || decpt > 16 {
        let mut out = format!("{sign}{}", &digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push_str(&format!(
            "e{}{:02}",
            if exp < 0 { "-" } else { "+" },
            exp.abs()
        ));
        return Ok(out);
    }
    if decpt <= 0 {
        Ok(format!(
            "{sign}0.{}{digits}",
            "0".repeat((-decpt) as usize)
        ))
    } else if (decpt as usize) >= digits.len() {
        Ok(format!(
            "{sign}{digits}{}.0",
            "0".repeat(decpt as usize - digits.len())
        ))
    } else {
        Ok(format!(
            "{sign}{}.{}",
            &digits[..decpt as usize],
            &digits[decpt as usize..]
        ))
    }
}

fn canonical_json(value: &serde_json::Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(&mut out, value)?;
    Ok(out)
}

fn write_canonical(
    out: &mut String,
    value: &serde_json::Value,
) -> Result<(), String> {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::String(s) => write_canonical_string(out, s),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&python_float(f)?);
            } else {
                return Err(format!("number {n} is not canonicalizable"));
            }
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(out, item)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_string(out, key);
                out.push(':');
                write_canonical(out, &map[*key])?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn filtered(
    env: &serde_json::Map<String, serde_json::Value>,
    exclude: &[&str],
) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    for (k, v) in env {
        if !exclude.contains(&k.as_str()) {
            out.insert(k.clone(), v.clone());
        }
    }
    serde_json::Value::Object(out)
}

/// hum._sealed_aad: routing identity binding for a sealed payload.
fn sealed_aad(
    env: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<u8>, String> {
    let get = |k: &str| {
        env.get(k).cloned().unwrap_or(serde_json::Value::Null)
    };
    let aad = serde_json::json!({
        "hum": get("hum"), "tool": get("tool"),
        "register": get("register"), "nonce": get("nonce"),
        "ts": get("ts"), "recipient": get("recipient"),
        "recipient_fingerprint": get("recipient_fingerprint"),
    });
    Ok(canonical_json(&aad)?.into_bytes())
}

/// Reject --args integer literals serde_json cannot hold exactly
/// (outside i64/u64) when the envelope will be signed or sealed:
/// they would parse as f64 here but as int in Python, so no
/// signature over them could verify. Floats are fine.
fn check_args_numbers(args_json: &str) -> Result<(), String> {
    let bytes = args_json.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < bytes.len()
                    && matches!(bytes[i],
                        b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                let token = &args_json[start..i];
                if !token.contains(['.', 'e', 'E']) {
                    let digits = token.trim_start_matches('-');
                    let exact = digits.len() < 19
                        || (token.starts_with('-')
                            && token.parse::<i64>().is_ok())
                        || token.parse::<u64>().is_ok();
                    if !exact {
                        return Err(format!(
                            "--args integer {token} is outside the \
                             i64/u64 range the Rust binary can \
                             canonicalize exactly; use a float or \
                             a string for big integers when \
                             signing/sealing"));
                    }
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Keys: identity (Ed25519 or HMAC), recipient encryption record,
// own X25519 receiving key. Accepted files:
//   identity:    hum_identity identity.json record, PEM PKCS#8
//                Ed25519 private key, or a raw 32-byte seed
//                (binary, 64 hex chars, or base64 text)
//   seal-to:     encryption public record JSON (or a handshake
//                JSON carrying encryption_record), or PEM
//                SubjectPublicKeyInfo X25519 public key
//                (+ --recipient-name)
//   encryption:  hum_crypto encryption.json record, PEM PKCS#8
//                X25519 private key, or a raw 32-byte seed
//                (binary, 64 hex chars, or base64 text)
// PEM/DER handling is encoding only (fixed Ed25519/X25519
// prefixes, checked exactly); the primitives are ed25519-dalek
// and x25519-dalek. Fingerprints are hum_identity.fingerprint_of
// over the canonical PEM (the form OpenSSL emits), so records
// exported by Python verify unchanged.
// ---------------------------------------------------------------------------

// SubjectPublicKeyInfo prefix for Ed25519 (OID 1.3.101.112) and
// X25519 (OID 1.3.101.110); the 32-byte key follows.
const ED25519_SPKI_PREFIX: [u8; 12] =
    [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const X25519_SPKI_PREFIX: [u8; 12] =
    [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00];
// PKCS#8 PrivateKeyInfo prefix; the 32-byte seed follows inside
// an OCTET STRING wrapper.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
    0x04, 0x22, 0x04, 0x20,
];
const X25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,
    0x04, 0x22, 0x04, 0x20,
];

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn fingerprint_of(backend: &str, public_material: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"hum-identity-v1\0");
    hasher.update(backend.as_bytes());
    hasher.update(b"\0");
    hasher.update(public_material);
    hex_encode(&hasher.finalize())
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    let mut rest = encoded.as_str();
    while rest.len() > 64 {
        out.push_str(&rest[..64]);
        out.push('\n');
        rest = &rest[64..];
    }
    out.push_str(rest);
    out.push_str(&format!("\n-----END {label}-----\n"));
    out
}

fn pem_decode(data: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(data).ok()?;
    let start = text.find("-----BEGIN ")?;
    let body_start = text[start..].find("-----\n")? + start + 6;
    let end = text[body_start..].find("-----END ")? + body_start;
    let cleaned: String = text[body_start..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    B64.decode(cleaned).ok()
}

fn public_key_pem(prefix: &[u8; 12], key: &[u8; 32]) -> String {
    let mut der = prefix.to_vec();
    der.extend_from_slice(key);
    pem_encode("PUBLIC KEY", &der)
}

fn parse_public_pem(
    text: &str,
    prefix: &[u8; 12],
    what: &str,
) -> Result<[u8; 32], String> {
    let der = pem_decode(text.as_bytes())
        .ok_or_else(|| format!("not a PEM public key"))?;
    if der.len() != 44 || der[..12] != prefix[..] {
        return Err(format!("public key is not {what}"));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&der[12..]);
    Ok(key)
}

fn raw_seed(data: &[u8]) -> Option<[u8; 32]> {
    if let Ok(text) = std::str::from_utf8(data) {
        let text = text.trim();
        if text.len() == 64
            && text.chars().all(|c| c.is_ascii_hexdigit())
        {
            let mut seed = [0u8; 32];
            for i in 0..32 {
                seed[i] =
                    u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
                        .ok()?;
            }
            return Some(seed);
        }
        if text.len() >= 40 {
            if let Ok(decoded) = B64.decode(text) {
                if decoded.len() == 32 {
                    let mut seed = [0u8; 32];
                    seed.copy_from_slice(&decoded);
                    return Some(seed);
                }
            }
        }
    }
    if data.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(data);
        return Some(seed);
    }
    None
}

/// Extract (name, backend, fingerprint, private bytes) from a
/// hum_identity/hum_crypto JSON record; Ok(None) when data is not
/// a JSON record at all.
fn private_material(
    data: &[u8],
) -> Result<Option<(String, String, String, Vec<u8>)>, String> {
    let trimmed: &[u8] = {
        let mut slice = data;
        while let Some((first, rest)) = slice.split_first() {
            if first.is_ascii_whitespace() {
                slice = rest;
            } else {
                break;
            }
        }
        slice
    };
    if trimmed.first() != Some(&b'{') {
        return Ok(None);
    }
    let record: serde_json::Value = serde_json::from_slice(trimmed)
        .map_err(|e| format!("bad JSON key record: {e}"))?;
    let encoded = record
        .get("private_material_b64")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "JSON key record has no private_material_b64 (a public \
             record cannot sign or open)"
                .to_string()
        })?;
    let private = B64
        .decode(encoded)
        .map_err(|_| "private_material_b64 is not base64".to_string())?;
    let field = |k: &str| {
        record
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    Ok(Some((
        field("name"),
        field("backend"),
        field("fingerprint"),
        private,
    )))
}

#[derive(Clone)]
struct IdentityKey {
    name: String, // from the record; "" -> envelope --name
    backend: String, // "ed25519-openssl" or "hmac"
    fingerprint: String,
    public_pem: String, // Ed25519 only
    seed: [u8; 32],     // Ed25519 seed
    hmac_secret: Vec<u8>,
}

fn load_identity(path: &str) -> Result<IdentityKey, String> {
    let data = std::fs::read(path)
        .map_err(|e| format!("--identity-key: {e}"))?;
    let record = private_material(&data)
        .map_err(|e| format!("--identity-key {path}: {e}"))?;
    let (name, backend, fingerprint, key_data) = match &record {
        Some((name, backend, fingerprint, private)) => {
            if backend == "hmac" {
                if private.len() < 16 {
                    return Err(format!(
                        "--identity-key {path}: hmac identity \
                         secret too short"));
                }
                let fp = fingerprint_of("hmac", private);
                if !fingerprint.is_empty() && *fingerprint != fp {
                    return Err(format!(
                        "--identity-key {path}: fingerprint \
                         mismatch"));
                }
                return Ok(IdentityKey {
                    name: name.clone(),
                    backend: "hmac".to_string(),
                    fingerprint: fp,
                    public_pem: String::new(),
                    seed: [0u8; 32],
                    hmac_secret: private.clone(),
                });
            }
            (name.clone(), backend.clone(), fingerprint.clone(),
             private.clone())
        }
        None => (String::new(), String::new(), String::new(), data),
    };
    let _ = backend;
    let seed = if let Some(der) = pem_decode(&key_data) {
        if der.len() != 48 || der[..16] != ED25519_PKCS8_PREFIX[..] {
            return Err(format!(
                "--identity-key {path}: PEM key is not an Ed25519 \
                 PKCS#8 private key"));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&der[16..]);
        seed
    } else if let Some(seed) = raw_seed(&key_data) {
        seed
    } else {
        return Err(format!(
            "--identity-key {path}: expected an identity.json \
             record, PEM PKCS#8 Ed25519 key, or a raw 32-byte \
             seed (binary/hex/base64)"));
    };
    let signing = SigningKey::from_bytes(&seed);
    let public_pem = public_key_pem(
        &ED25519_SPKI_PREFIX,
        &signing.verifying_key().to_bytes(),
    );
    let fp = fingerprint_of("ed25519-openssl", public_pem.as_bytes());
    if record.is_some() && !fingerprint.is_empty() && fingerprint != fp {
        return Err(format!(
            "--identity-key {path}: fingerprint mismatch"));
    }
    Ok(IdentityKey {
        name,
        backend: "ed25519-openssl".to_string(),
        fingerprint: fp,
        public_pem,
        seed,
        hmac_secret: Vec::new(),
    })
}

impl IdentityKey {
    fn sign(&self, payload: &[u8]) -> String {
        if self.backend == "hmac" {
            hex_encode(&hmac_sha256(&self.hmac_secret, &[payload]))
        } else {
            let signing = SigningKey::from_bytes(&self.seed);
            B64.encode(signing.sign(payload).to_bytes())
        }
    }
}

#[derive(Clone)]
struct RecipientRecord {
    name: String,
    fingerprint: String,
    public_pem: String, // canonical PEM
    public_key: [u8; 32],
}

fn load_recipient(
    path: &str,
    name_override: &str,
) -> Result<RecipientRecord, String> {
    let data = std::fs::read(path)
        .map_err(|e| format!("--seal-to: {e}"))?;
    let mut name = String::new();
    let mut fingerprint = String::new();
    let public_key_text: String;
    let trimmed_start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(data.len());
    if data.get(trimmed_start) == Some(&b'{') {
        let parsed: serde_json::Value =
            serde_json::from_slice(&data[trimmed_start..]).map_err(
                |e| format!("--seal-to {path}: bad JSON: {e}"))?;
        // A handshake manifest carries the record nested.
        let record = parsed
            .get("encryption_record")
            .filter(|v| v.is_object())
            .unwrap_or(&parsed);
        if let Some(backend) =
            record.get("backend").and_then(|v| v.as_str())
        {
            if !backend.is_empty() && backend != "x25519-openssl" {
                return Err(format!(
                    "--seal-to {path}: backend {backend:?}, want \
                     x25519-openssl"));
            }
        }
        name = record
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        fingerprint = record
            .get("fingerprint")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        public_key_text = record
            .get("public_key")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!("--seal-to {path}: record has no public_key")
            })?
            .to_string();
    } else {
        public_key_text = String::from_utf8_lossy(&data).to_string();
    }
    let public_key = parse_public_pem(
        &public_key_text,
        &X25519_SPKI_PREFIX,
        "X25519",
    )
    .map_err(|e| format!("--seal-to {path}: {e}"))?;
    // Normalize to the canonical PEM the recipient itself holds:
    // fingerprint and the HKDF salt are computed over that form,
    // so a record with odd PEM wrapping still seals openably, and
    // a fingerprint that only matched the odd wrapping is refused
    // instead of sealing to a fingerprint nobody holds.
    let canonical_pem =
        public_key_pem(&X25519_SPKI_PREFIX, &public_key);
    let fp = fingerprint_of("x25519-openssl", canonical_pem.as_bytes());
    if !fingerprint.is_empty() && fingerprint != fp {
        return Err(format!(
            "--seal-to {path}: public_key does not match its \
             fingerprint; re-export the recipient's encryption \
             record"));
    }
    if !name_override.is_empty() {
        name = name_override.to_string();
    }
    if name.is_empty() {
        return Err(format!(
            "--seal-to {path}: recipient name unknown; pass \
             --recipient-name NAME (the destination machine name)"));
    }
    Ok(RecipientRecord {
        name,
        fingerprint: fp,
        public_pem: canonical_pem,
        public_key,
    })
}

#[derive(Clone)]
struct EncryptionKey {
    name: String,
    fingerprint: String,
    public_pem: String,
    secret: [u8; 32],
}

fn new_encryption_key(
    name: String,
    secret: [u8; 32],
) -> EncryptionKey {
    let public = X25519Public::from(&StaticSecret::from(secret));
    let public_pem =
        public_key_pem(&X25519_SPKI_PREFIX, public.as_bytes());
    let fingerprint =
        fingerprint_of("x25519-openssl", public_pem.as_bytes());
    EncryptionKey { name, fingerprint, public_pem, secret }
}

fn load_encryption_key(path: &str) -> Result<EncryptionKey, String> {
    let data = std::fs::read(path)
        .map_err(|e| format!("--encryption-key: {e}"))?;
    let record = private_material(&data)
        .map_err(|e| format!("--encryption-key {path}: {e}"))?;
    let (name, fingerprint, key_data) = match &record {
        Some((name, _backend, fingerprint, private)) => {
            (name.clone(), fingerprint.clone(), private.clone())
        }
        None => (String::new(), String::new(), data),
    };
    let secret = if let Some(der) = pem_decode(&key_data) {
        if der.len() != 48 || der[..16] != X25519_PKCS8_PREFIX[..] {
            return Err(format!(
                "--encryption-key {path}: PEM key is not an \
                 X25519 PKCS#8 private key"));
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&der[16..]);
        secret
    } else if let Some(secret) = raw_seed(&key_data) {
        secret
    } else {
        return Err(format!(
            "--encryption-key {path}: expected an \
             encryption.json record, PEM PKCS#8 X25519 key, or a \
             raw 32-byte seed (binary/hex/base64)"));
    };
    let enc = new_encryption_key(name, secret);
    if record.is_some()
        && !fingerprint.is_empty()
        && fingerprint != enc.fingerprint
    {
        return Err(format!(
            "--encryption-key {path}: fingerprint mismatch"));
    }
    Ok(enc)
}

// ---------------------------------------------------------------------------
// Sealed payloads, wire-compatible with hum_crypto v1:
//   shared = X25519(ephemeral_private, recipient_public)
//   salt   = SHA256(ephemeral_public_pem || recipient_public_pem)
//   keys   = HKDF-SHA256(shared, salt, info="hum-e2e-v1", 64)
//   ct     = AES-256-CTR(enc_key, random IV, plaintext)
//   tag    = HMAC-SHA256(mac_key, AAD || IV || ct)
// HKDF is RFC 5869 over HMAC-SHA256; no primitive is implemented
// here (x25519-dalek / aes / ctr / hmac / sha2 do the work).
// ---------------------------------------------------------------------------

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().to_vec()
}

fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Vec<u8> {
    let prk = hmac_sha256(salt, &[ikm]);
    let mut out = Vec::new();
    let mut block: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        block = hmac_sha256(&prk, &[&block, info, &[counter]]);
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(length);
    out
}

fn aes256_ctr(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new(
        cipher::generic_array::GenericArray::from_slice(key),
        cipher::generic_array::GenericArray::from_slice(iv),
    );
    cipher.apply_keystream(&mut out);
    out
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .map_err(|e| format!("random source failed: {e}"))?;
    Ok(buf)
}

fn seal_payload(
    recipient: &RecipientRecord,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<serde_json::Value, String> {
    let ephemeral = StaticSecret::from(random_bytes::<32>()?);
    let ephemeral_public = X25519Public::from(&ephemeral);
    let shared = ephemeral
        .diffie_hellman(&X25519Public::from(recipient.public_key));
    if !shared.was_contributory() {
        return Err("key agreement produced a weak secret".to_string());
    }
    let ephemeral_pem = public_key_pem(
        &X25519_SPKI_PREFIX,
        ephemeral_public.as_bytes(),
    );
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(ephemeral_pem.as_bytes());
    salt_hasher.update(recipient.public_pem.as_bytes());
    let keys = hkdf_sha256(
        shared.as_bytes(),
        &salt_hasher.finalize(),
        b"hum-e2e-v1",
        64,
    );
    let iv = random_bytes::<16>()?;
    let ciphertext = aes256_ctr(&keys[..32], &iv, plaintext);
    let tag = hmac_sha256(&keys[32..], &[aad, &iv, &ciphertext]);
    Ok(serde_json::json!({
        "v": 1, "alg": "x25519-hkdf-sha256-aes256ctr-hmacsha256",
        "recipient": recipient.name,
        "recipient_fingerprint": recipient.fingerprint,
        "ephemeral_public_key": ephemeral_pem,
        "iv": B64.encode(iv),
        "ciphertext": B64.encode(&ciphertext),
        "tag": B64.encode(&tag),
    }))
}

impl EncryptionKey {
    fn open_sealed(
        &self,
        sealed: &serde_json::Map<String, serde_json::Value>,
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        if sealed.get("v").and_then(|v| v.as_i64()) != Some(1)
            || sealed.get("alg").and_then(|v| v.as_str())
                != Some("x25519-hkdf-sha256-aes256ctr-hmacsha256")
        {
            return Err("sealed payload version/alg unknown".to_string());
        }
        if sealed
            .get("recipient_fingerprint")
            .and_then(|v| v.as_str())
            != Some(self.fingerprint.as_str())
        {
            return Err(
                "sealed payload is addressed to a different recipient"
                    .to_string());
        }
        let ephemeral_pem = sealed
            .get("ephemeral_public_key")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ephemeral_key = parse_public_pem(
            ephemeral_pem,
            &X25519_SPKI_PREFIX,
            "X25519",
        )
        .map_err(|e| format!("sealed payload ephemeral key: {e}"))?;
        let shared = StaticSecret::from(self.secret)
            .diffie_hellman(&X25519Public::from(ephemeral_key));
        if !shared.was_contributory() {
            return Err(
                "key agreement produced a weak secret".to_string());
        }
        let mut salt_hasher = Sha256::new();
        salt_hasher.update(ephemeral_pem.as_bytes());
        salt_hasher.update(self.public_pem.as_bytes());
        let keys = hkdf_sha256(
            shared.as_bytes(),
            &salt_hasher.finalize(),
            b"hum-e2e-v1",
            64,
        );
        let decode = |field: &str| -> Result<Vec<u8>, String> {
            let text = sealed
                .get(field)
                .and_then(|v| v.as_str())
                .unwrap_or("");
            B64.decode(text)
                .map_err(|_| format!("sealed payload {field} invalid"))
        };
        let iv = decode("iv")?;
        if iv.len() != 16 {
            return Err("sealed payload iv invalid".to_string());
        }
        let ciphertext = decode("ciphertext")?;
        let tag = decode("tag")?;
        if tag.len() != 32 {
            return Err("sealed payload tag invalid".to_string());
        }
        let expect = hmac_sha256(&keys[32..], &[aad, &iv, &ciphertext]);
        // Constant-time compare, like hmac.compare_digest.
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= tag[i] ^ expect[i];
        }
        if diff != 0 {
            return Err(
                "sealed payload authentication failed (tampered, \
                 wrong key, or AAD mismatch)"
                    .to_string());
        }
        let plaintext = aes256_ctr(&keys[..32], &iv, &ciphertext);
        if let Some(padding) = sealed.get("padding") {
            let bucket = padding.as_u64().unwrap_or(0) as usize;
            if bucket == 0
                || plaintext.len() != bucket
                || plaintext.len() < 4
            {
                return Err("padded payload size mismatch".to_string());
            }
            let n = u32::from_be_bytes([
                plaintext[0],
                plaintext[1],
                plaintext[2],
                plaintext[3],
            ]) as usize;
            if 4 + n > plaintext.len()
                || plaintext[4 + n..].iter().any(|b| *b != 0)
            {
                return Err("padded payload framing invalid".to_string());
            }
            return Ok(plaintext[4..4 + n].to_vec());
        }
        Ok(plaintext)
    }
}

// ---------------------------------------------------------------------------
// URL + HTTP transport (http and https via rustls)
// ---------------------------------------------------------------------------

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    prefix: String,
}

fn parse_base_url(url: &str) -> Result<ParsedUrl, String> {
    let (https, rest, default_port) =
        if let Some(rest) = url.strip_prefix("https://") {
            (true, rest, 443)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest, 80)
        } else {
            return Err(format!(
                "bad URL {url:?}: expected \
                 http(s)://host[:port][/prefix]"));
        };
    if rest.contains('?') || rest.contains('#') {
        return Err(format!(
            "bad URL {url:?}: query/fragment not supported"));
    }
    let (authority, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("bad URL {url:?}: missing host"));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // [ipv6] or [ipv6]:port
        let end = stripped.find(']').ok_or_else(|| {
            format!("bad URL {url:?}: unterminated IPv6 host")
        })?;
        let host = &stripped[..end];
        let port = match stripped[end + 1..].strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| {
                format!("bad URL {url:?}: bad port")
            })?,
            None if stripped.len() == end + 1 => default_port,
            None => return Err(format!("bad URL {url:?}")),
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() => (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| format!("bad URL {url:?}: bad port"))?,
            ),
            _ => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err(format!("bad URL {url:?}: missing host"));
    }
    Ok(ParsedUrl {
        https,
        host,
        port,
        host_header: authority.to_string(),
        prefix: prefix.to_string(),
    })
}

// ring is chosen over rustls's default aws-lc-rs provider for
// build weight and cross-compilation; the tradeoff is no
// post-quantum key exchange (hence the deprecation nudge).
#[allow(deprecated)]
fn build_tls_config(
    cafile: &str,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    if cafile.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        // Pinning: only the supplied CA bundle is trusted.
        let pem = std::fs::read(cafile)
            .map_err(|e| format!("--tls-cafile: {e}"))?;
        let mut reader = std::io::Cursor::new(pem);
        let mut added = 0;
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| {
                format!("--tls-cafile {cafile}: bad PEM: {e}")
            })?;
            roots.add(cert).map_err(|e| {
                format!("--tls-cafile {cafile}: bad certificate: {e}")
            })?;
            added += 1;
        }
        if added == 0 {
            return Err(format!(
                "--tls-cafile {cafile}: no certificates found"));
        }
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS setup failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    ))
}

/// One connection, plain or TLS-wrapped; Read+Write either way so
/// the HTTP framing code below is shared.
enum Conn {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

enum Framing {
    Chunked,
    Length(u64),
    Eof,
}

/// Incremental HTTP body reader: yields body pieces as they arrive,
/// decoding chunked transfer-encoding, so stream lines can be
/// printed as received even when a chunk splits a line.
struct BodyReader {
    reader: BufReader<Conn>,
    framing: Framing,
    chunk_remaining: u64,
    done: bool,
}

impl BodyReader {
    fn next_piece(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.done {
            return Ok(None);
        }
        match self.framing {
            Framing::Length(0) => {
                self.done = true;
                Ok(None)
            }
            Framing::Length(ref mut remaining) => {
                let want = (*remaining).min(8192) as usize;
                let mut buf = vec![0u8; want];
                let n = self.reader.read(&mut buf)
                    .map_err(|e| format!("transport: {e}"))?;
                if n == 0 {
                    self.done = true;
                    return Ok(None);
                }
                *remaining -= n as u64;
                buf.truncate(n);
                Ok(Some(buf))
            }
            Framing::Eof => {
                let mut buf = vec![0u8; 8192];
                let n = self.reader.read(&mut buf)
                    .map_err(|e| format!("transport: {e}"))?;
                if n == 0 {
                    self.done = true;
                    return Ok(None);
                }
                buf.truncate(n);
                Ok(Some(buf))
            }
            Framing::Chunked => {
                if self.chunk_remaining == 0 {
                    let mut size_line = String::new();
                    let n = self.reader.read_line(&mut size_line)
                        .map_err(|e| format!("transport: {e}"))?;
                    if n == 0 {
                        self.done = true;
                        return Ok(None);
                    }
                    let size_text = size_line.trim()
                        .split(';').next().unwrap_or("");
                    let size = u64::from_str_radix(size_text, 16)
                        .map_err(|_| format!(
                            "bad chunk size {size_text:?}"))?;
                    if size == 0 {
                        // Consume trailers up to the blank line.
                        loop {
                            let mut trailer = String::new();
                            let n = self.reader.read_line(&mut trailer)
                                .map_err(|e| format!("transport: {e}"))?;
                            if n == 0 || trailer.trim().is_empty() {
                                break;
                            }
                        }
                        self.done = true;
                        return Ok(None);
                    }
                    if size > MAX_REPLY_BYTES as u64 {
                        return Err("chunk too large".to_string());
                    }
                    self.chunk_remaining = size;
                }
                let want = self.chunk_remaining.min(8192) as usize;
                let mut buf = vec![0u8; want];
                let n = self.reader.read(&mut buf)
                    .map_err(|e| format!("transport: {e}"))?;
                if n == 0 {
                    return Err(
                        "transport: connection closed mid-chunk"
                            .to_string());
                }
                self.chunk_remaining -= n as u64;
                buf.truncate(n);
                if self.chunk_remaining == 0 {
                    // Consume the CRLF after the chunk data.
                    let mut crlf = String::new();
                    self.reader.read_line(&mut crlf)
                        .map_err(|e| format!("transport: {e}"))?;
                }
                Ok(Some(buf))
            }
        }
    }

    fn read_all(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        while let Some(piece) = self.next_piece()? {
            out.extend_from_slice(&piece);
            if out.len() > MAX_REPLY_BYTES {
                return Err("reply too large".to_string());
            }
        }
        Ok(out)
    }
}

fn nonce() -> String {
    if let Ok(bytes) = random_bytes::<16>() {
        return hex_encode(&bytes);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}-{:x}", nanos, std::process::id())
}

/// Real .hum envelope sender over HTTP/1.1 (rustls for https).
/// Satisfies the generated client's HumTransport trait; call keeps
/// the full reply in last_reply, stream prints each NDJSON line as
/// received when print_lines is set and collects the items. With a
/// secret configured, replies must carry a valid sig; with sealing
/// configured, sealed_result/sealed_item replies are opened and
/// printed with the plaintext result in place of the ciphertext.
struct HttpTransport {
    base_url: String,
    name: String,
    secret: Option<Vec<u8>>,
    identity: Option<IdentityKey>,
    seal_to: Option<RecipientRecord>,
    enc_key: Option<EncryptionKey>,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    print_lines: Cell<bool>,
    printed_lines: Cell<usize>,
    // Reply sig/sealed verification failed locally; run() prints
    // the reason on stderr even though the reply itself is
    // printed on stdout for diagnosis.
    check_failed: Cell<bool>,
    last_reply: RefCell<Option<String>>,
}

impl HttpTransport {
    fn envelope(
        &self,
        tool: &str,
        register: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let mut env = serde_json::Map::new();
        env.insert("hum".into(), serde_json::json!("0.2"));
        env.insert("from".into(), serde_json::json!(self.name));
        env.insert("tool".into(), serde_json::json!(tool));
        env.insert("args".into(), args.clone());
        env.insert("register".into(), serde_json::json!(register));
        env.insert("base".into(), serde_json::json!(9));
        env.insert("cell".into(), serde_json::json!(0));
        env.insert("hops".into(), serde_json::json!(0));
        env.insert("max_hops".into(), serde_json::json!(8));
        env.insert("path".into(), serde_json::json!([self.name]));
        env.insert("ts".into(), serde_json::json!(ts));
        env.insert("nonce".into(), serde_json::json!(nonce()));

        if let Some(recipient) = &self.seal_to {
            env.insert(
                "recipient".into(),
                serde_json::json!(recipient.name),
            );
            env.insert(
                "recipient_fingerprint".into(),
                serde_json::json!(recipient.fingerprint),
            );
            if let Some(enc) = &self.enc_key {
                let record_name = if enc.name.is_empty() {
                    self.name.clone()
                } else {
                    enc.name.clone()
                };
                env.insert(
                    "origin_encryption_record".into(),
                    serde_json::json!({
                        "name": record_name,
                        "backend": "x25519-openssl",
                        "fingerprint": enc.fingerprint,
                        "public_key": enc.public_pem,
                    }),
                );
            }
            let plaintext = canonical_json(
                &serde_json::json!({"args": args}),
            )?
            .into_bytes();
            let aad = sealed_aad(&env)?;
            let sealed = seal_payload(recipient, &plaintext, &aad)?;
            env.insert("sealed".into(), sealed);
            env.insert("args".into(), serde_json::json!({}));
        }
        if let Some(identity) = &self.identity {
            let origin = if identity.name.is_empty() {
                self.name.clone()
            } else {
                identity.name.clone()
            };
            env.insert("origin".into(), serde_json::json!(origin));
            env.insert(
                "origin_fingerprint".into(),
                serde_json::json!(identity.fingerprint),
            );
            env.insert(
                "origin_backend".into(),
                serde_json::json!(identity.backend),
            );
            if !identity.public_pem.is_empty() {
                env.insert(
                    "origin_public_key".into(),
                    serde_json::json!(identity.public_pem),
                );
            }
            let payload = canonical_json(&filtered(
                &env,
                &["sig", "origin_sig", "hop_sigs", "hops", "path",
                  "from"],
            ))?
            .into_bytes();
            env.insert(
                "origin_sig".into(),
                serde_json::json!(identity.sign(&payload)),
            );
        }
        if let Some(secret) = &self.secret {
            let body =
                canonical_json(&filtered(&env, &["sig"]))?.into_bytes();
            env.insert(
                "sig".into(),
                serde_json::json!(hex_encode(&hmac_sha256(
                    secret,
                    &[&body],
                ))),
            );
        }
        Ok(serde_json::Value::Object(env))
    }

    fn request(
        &self,
        method: &str,
        suffix: &str,
        body: Option<&str>,
        read_timeout: Option<Duration>,
    ) -> Result<(u16, BodyReader), String> {
        let url = parse_base_url(&self.base_url)?;
        let scheme = if url.https { "https" } else { "http" };
        let addrs: Vec<_> = (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(|e| {
                format!(
                    "transport: {scheme} cannot resolve {}: {e}",
                    url.host)
            })?
            .collect();
        if addrs.is_empty() {
            return Err(format!(
                "transport: {scheme} cannot resolve {}", url.host));
        }
        let mut last_err = String::new();
        let mut stream = None;
        for addr in &addrs {
            match TcpStream::connect_timeout(
                addr,
                Duration::from_secs(10),
            ) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let stream = stream.ok_or_else(|| {
            format!(
                "transport: {scheme} connect {}:{} failed: {last_err}",
                url.host, url.port)
        })?;
        stream
            .set_read_timeout(read_timeout)
            .map_err(|e| format!("transport: {e}"))?;
        let _ = stream.set_nodelay(true);
        let mut conn = if url.https {
            let config = match &self.tls_config {
                Some(config) => config.clone(),
                None => build_tls_config("")?,
            };
            let server_name =
                rustls::pki_types::ServerName::try_from(
                    url.host.clone(),
                )
                .map_err(|_| {
                    format!(
                        "transport: https bad server name {:?}",
                        url.host)
                })?;
            let connection =
                rustls::ClientConnection::new(config, server_name)
                    .map_err(|e| {
                        format!("transport: https setup failed: {e}")
                    })?;
            Conn::Tls(Box::new(rustls::StreamOwned::new(
                connection,
                stream,
            )))
        } else {
            Conn::Plain(stream)
        };
        let path = format!("{}{}", url.prefix, suffix);
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n\
             Accept: application/json, application/x-ndjson\r\n\
             User-Agent: hum-compiled\r\nConnection: close\r\n",
            url.host_header
        );
        if let Some(body) = body {
            req += &format!(
                "Content-Type: application/json\r\n\
                 Content-Length: {}\r\n",
                body.len()
            );
        }
        req += "\r\n";
        conn.write_all(req.as_bytes())
            .map_err(|e| format!("transport: {scheme} {e}"))?;
        if let Some(body) = body {
            conn.write_all(body.as_bytes())
                .map_err(|e| format!("transport: {scheme} {e}"))?;
        }
        conn.flush()
            .map_err(|e| format!("transport: {scheme} {e}"))?;

        let mut reader = BufReader::new(conn);
        let mut status_line = String::new();
        let n = reader
            .read_line(&mut status_line)
            .map_err(|e| format!("transport: {scheme} {e}"))?;
        if n == 0 {
            return Err(format!(
                "transport: {scheme} empty response"));
        }
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                format!("bad HTTP response: {}", status_line.trim())
            })?;
        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("transport: {e}"))?;
            if n == 0 || line.trim().is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(
                    k.trim().to_lowercase(),
                    v.trim().to_lowercase(),
                );
            }
        }
        let framing = if headers
            .get("transfer-encoding")
            .map(|v| v.contains("chunked"))
            .unwrap_or(false)
        {
            Framing::Chunked
        } else if let Some(len) = headers
            .get("content-length")
            .and_then(|v| v.parse::<u64>().ok())
        {
            Framing::Length(len)
        } else {
            Framing::Eof
        };
        Ok((
            status,
            BodyReader {
                reader,
                framing,
                chunk_remaining: 0,
                done: false,
            },
        ))
    }

    fn emit_line(&self, line: &str) {
        if self.print_lines.get() {
            println!("{line}");
            let _ = std::io::stdout().flush();
            self.printed_lines.set(self.printed_lines.get() + 1);
        }
    }

    /// Verify the reply sig when a secret is configured (fail
    /// closed: an unsigned reply is refused, never downgraded) and
    /// open a sealed_result/sealed_item addressed to our
    /// encryption key. Returns the reply to print/process and
    /// whether it was transformed.
    fn check_reply(
        &self,
        reply: serde_json::Value,
    ) -> Result<(serde_json::Value, bool), String> {
        let map = match &reply {
            serde_json::Value::Object(map) => map.clone(),
            _ => return Ok((reply, false)),
        };
        if let Some(secret) = &self.secret {
            let sig = map
                .get("sig")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if sig.is_empty() {
                return Err(
                    "reply is unsigned but --secret-env is set; \
                     refusing possible downgrade"
                        .to_string());
            }
            let body = canonical_json(&filtered(&map, &["sig"]))?
                .into_bytes();
            let expect = hex_encode(&hmac_sha256(secret, &[&body]));
            let mut diff = (sig.len() != expect.len()) as u8;
            for (a, b) in sig.bytes().zip(expect.bytes()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                return Err("reply signature invalid".to_string());
            }
        }
        for field in ["sealed_result", "sealed_item"] {
            let sealed = match map.get(field) {
                Some(serde_json::Value::Object(sealed)) => sealed,
                _ => continue,
            };
            let enc = self.enc_key.as_ref().ok_or_else(|| {
                format!(
                    "reply carries {field} but no encryption key \
                     is configured to open it")
            })?;
            let aad = sealed_aad(&map)?;
            let plaintext = enc.open_sealed(sealed, &aad).map_err(
                |e| format!("sealed reply could not be opened: {e}"),
            )?;
            let payload: serde_json::Value =
                serde_json::from_slice(&plaintext).map_err(|_| {
                    "sealed reply payload is not JSON".to_string()
                })?;
            let payload = match payload {
                serde_json::Value::Object(payload) => payload,
                _ => {
                    return Err(
                        "sealed reply payload is not an object"
                            .to_string())
                }
            };
            let mut opened = map.clone();
            opened.remove(field);
            if field == "sealed_result" {
                opened.insert(
                    "result".to_string(),
                    payload
                        .get("result")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null),
                );
            } else {
                for (k, v) in payload {
                    opened.insert(k, v);
                }
            }
            return Ok((serde_json::Value::Object(opened), true));
        }
        Ok((reply, false))
    }

    fn handshake(&self) -> Result<String, String> {
        let (status, mut body) = self.request(
            "GET",
            "/hum/handshake",
            None,
            Some(Duration::from_secs(30)),
        )?;
        let text = String::from_utf8_lossy(&body.read_all()?)
            .trim()
            .to_string();
        let reply: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| {
                format!("bad handshake reply (HTTP {status}): {text}")
            })?;
        if let Some(err) = reply_error(&reply) {
            // Caller prints the body; keep it reachable.
            *self.last_reply.borrow_mut() = Some(text);
            return Err(err);
        }
        if !(200..300).contains(&status) {
            *self.last_reply.borrow_mut() = Some(text.clone());
            return Err(format!("HTTP {status}: {text}"));
        }
        Ok(text)
    }
}

fn reply_error(reply: &serde_json::Value) -> Option<String> {
    let msg = reply.get("error")?;
    let msg = msg
        .as_str()
        .map(|s| s.to_string())
        .unwrap_or_else(|| msg.to_string());
    match reply.get("code").and_then(|c| c.as_str()) {
        Some(code) => Some(format!("{msg} ({code})")),
        None => Some(msg),
    }
}

impl HumTransport for HttpTransport {
    fn call(
        &self,
        tool: &str,
        register: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, HumError> {
        let payload = canonical_json(
            &self.envelope(tool, register, args).map_err(HumError::new)?,
        )
        .map_err(HumError::new)?;
        let (status, mut body) = self
            .request(
                "POST",
                "/hum",
                Some(&payload),
                Some(Duration::from_secs(30)),
            )
            .map_err(HumError::new)?;
        let text = String::from_utf8_lossy(
            &body.read_all().map_err(HumError::new)?,
        )
        .trim()
        .to_string();
        *self.last_reply.borrow_mut() = Some(text.clone());
        let reply: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| {
                HumError::new(format!(
                    "bad reply (HTTP {status}): {text}"))
            })?;
        let (reply, transformed) = match self.check_reply(reply) {
            Ok(pair) => pair,
            Err(e) => {
                self.check_failed.set(true);
                return Err(HumError::new(e));
            }
        };
        if transformed {
            if let Ok(opened) = canonical_json(&reply) {
                *self.last_reply.borrow_mut() = Some(opened);
            }
        }
        if let Some(err) = reply_error(&reply) {
            return Err(HumError::new(err));
        }
        if !(200..300).contains(&status) {
            return Err(HumError::new(format!("HTTP {status}: {text}")));
        }
        Ok(reply
            .get("result")
            .cloned()
            .unwrap_or(serde_json::Value::Null))
    }

    fn stream(
        &self,
        tool: &str,
        register: &str,
        args: serde_json::Value,
    ) -> Result<Vec<serde_json::Value>, HumError> {
        let payload = canonical_json(
            &self.envelope(tool, register, args).map_err(HumError::new)?,
        )
        .map_err(HumError::new)?;
        // No read timeout: a channel may idle between items.
        let (status, mut body) = self
            .request("POST", "/hum/stream", Some(&payload), None)
            .map_err(HumError::new)?;
        let mut items = Vec::new();
        let mut stream_err: Option<String> = None;
        let mut pending: Vec<u8> = Vec::new();
        let process = |transport: &HttpTransport,
                       raw: &[u8],
                       items: &mut Vec<serde_json::Value>,
                       stream_err: &mut Option<String>| {
            let line =
                String::from_utf8_lossy(raw).trim().to_string();
            if line.is_empty() {
                return;
            }
            let mut print_line = line.clone();
            match serde_json::from_str::<serde_json::Value>(&line) {
                Ok(event) => {
                    let (event, transformed) =
                        match transport.check_reply(event) {
                            Ok(pair) => pair,
                            Err(e) => {
                                transport.check_failed.set(true);
                                if stream_err.is_none() {
                                    *stream_err = Some(e);
                                }
                                transport.emit_line(&print_line);
                                return;
                            }
                        };
                    if transformed {
                        if let Ok(opened) = canonical_json(&event) {
                            print_line = opened;
                        }
                    }
                    transport.emit_line(&print_line);
                    let is_error = event
                        .get("event")
                        .and_then(|e| e.as_str())
                        == Some("error");
                    if is_error || reply_error(&event).is_some() {
                        if stream_err.is_none() {
                            *stream_err = Some(
                                reply_error(&event).unwrap_or_else(
                                    || "stream error event".to_string(),
                                ),
                            );
                        }
                    } else if event
                        .get("event")
                        .and_then(|e| e.as_str())
                        == Some("item")
                    {
                        items.push(
                            event
                                .get("result")
                                .cloned()
                                .unwrap_or(serde_json::Value::Null),
                        );
                    } else if event.get("event").is_none()
                        && event.get("result").is_some()
                    {
                        items.push(event["result"].clone());
                    }
                }
                Err(_) => {
                    transport.emit_line(&print_line);
                    if stream_err.is_none() {
                        *stream_err =
                            Some(format!("bad stream line: {line}"));
                    }
                }
            }
        };
        loop {
            match body.next_piece() {
                Ok(Some(piece)) => {
                    pending.extend_from_slice(&piece);
                    if pending.len() > MAX_REPLY_BYTES {
                        return Err(HumError::new(
                            "stream line too large"));
                    }
                    while let Some(pos) =
                        pending.iter().position(|b| *b == b'\n')
                    {
                        let line: Vec<u8> =
                            pending.drain(..=pos).collect();
                        process(self, &line, &mut items, &mut stream_err);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    if stream_err.is_none() {
                        stream_err = Some(e);
                    }
                    break;
                }
            }
        }
        if !pending.is_empty() {
            let rest = std::mem::take(&mut pending);
            process(self, &rest, &mut items, &mut stream_err);
        }
        if let Some(err) = stream_err {
            return Err(HumError::new(err));
        }
        if !(200..300).contains(&status) {
            return Err(HumError::new(format!(
                "HTTP {status} from /hum/stream")));
        }
        Ok(items)
    }
}

// ---------------------------------------------------------------------------
// Session-hello algorithm negotiation (v2.3), verified in-binary.
//
// --alg-negotiate sends a hum-session-hello carrying this
// binary's algorithm offer (only ids this binary actually
// implements -- never offer what you cannot do; PQ ids are not
// offered by this Rust binary, whose offline crate set has no
// ML-KEM/ML-DSA backend -- the Go binary offers and performs
// them) to POST /hum/alg-hello, then
// verifies the reply locally before trusting it: the selection
// is recomputed deterministically from both offers under the
// local policy floor, the transcript hash is recomputed over
// both offers + selection, and a signed confirmation, when
// present, is Ed25519-verified against its identity record. A
// weaker-than-recomputed selection is refused as
// downgrade_stripped; a selection below the floor (raised to
// the hybrid PQ ids by --alg-require-pq) is below_policy_floor.
// The strength table mirrors hum_algorithms.REGISTRY (current,
// implemented ids); unknown ids in a peer offer fail closed.
// ---------------------------------------------------------------------------

fn alg_strength(purpose: &str, id: &str) -> Option<i64> {
    Some(match (purpose, id) {
        ("hash", "sha-256") => 100,
        ("mac", "hmac-sha-256") => 100,
        ("signature", "hmac-sha-256-identity") => 10,
        ("signature", "ed25519") => 100,
        ("signature", "slh-dsa-sha2-128s") => 190,
        ("signature", "ml-dsa-65") => 200,
        ("signature", "ed25519+slh-dsa-sha2-128s") => 290,
        ("signature", "ed25519+ml-dsa-65") => 300,
        ("kem", "x25519") => 100,
        ("kem", "ml-kem-768") => 200,
        ("kem", "ml-kem-1024") => 210,
        ("kem", "x25519+ml-kem-768") => 300,
        ("kem", "x25519+ml-kem-1024") => 310,
        ("kdf", "hkdf-sha-256") => 100,
        ("aead-or-composite", "aes-256-ctr+hmac-sha-256") => 100,
        ("aead-or-composite",
         "x25519-hkdf-sha256-aes256ctr-hmacsha256") => 110,
        ("aead-or-composite",
         "x25519-session-hkdf-sha256-aes256ctr-hmacsha256") => 120,
        ("transport", "tls-1.2+") => 100,
        _ => return None,
    })
}

const ALG_PURPOSES: &[&str] = &[
    "hash", "mac", "signature", "kem", "kdf",
    "aead-or-composite", "transport",
];

fn alg_offer(name: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "hum-alg-offer", "v": 1, "from": name,
        "nonce": nonce(),
        "algorithms": {
            "hash": ["sha-256"],
            "mac": ["hmac-sha-256"],
            "signature": ["ed25519", "hmac-sha-256-identity"],
            "kem": ["x25519"],
            "kdf": ["hkdf-sha-256"],
            "aead-or-composite": [
                "x25519-session-hkdf-sha256-aes256ctr-hmacsha256",
                "x25519-hkdf-sha256-aes256ctr-hmacsha256",
                "aes-256-ctr+hmac-sha-256"],
            "transport": ["tls-1.2+"],
        },
    })
}

/// Validate a peer offer and return it in the canonical form
/// hum_algorithms.validate_offer produces (ids strongest first
/// per purpose), or an error naming the refusal.
fn normalize_offer(
    offer: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let obj = offer.as_object().ok_or_else(|| {
        "malformed_offer: not a hum-alg-offer".to_string()
    })?;
    if obj.get("type").and_then(|v| v.as_str())
        != Some("hum-alg-offer")
        || obj.get("v").and_then(|v| v.as_i64()) != Some(1)
    {
        return Err(
            "malformed_offer: not a hum-alg-offer v1".to_string());
    }
    let from = obj.get("from").and_then(|v| v.as_str())
        .unwrap_or("");
    let nonce_text = obj.get("nonce").and_then(|v| v.as_str())
        .unwrap_or("");
    let algorithms = obj.get("algorithms")
        .and_then(|v| v.as_object());
    let algorithms = match algorithms {
        Some(map) if !from.is_empty() && !nonce_text.is_empty()
            && !map.is_empty() && map.len() <= 7 => map,
        _ => return Err(
            "malformed_offer: offer fields out of bounds"
                .to_string()),
    };
    let mut normalised = serde_json::Map::new();
    for (purpose, raw) in algorithms {
        if !ALG_PURPOSES.contains(&purpose.as_str()) {
            return Err(format!(
                "malformed_offer: unknown purpose {purpose:?}"));
        }
        let ids = raw.as_array().filter(|ids| {
            !ids.is_empty() && ids.len() <= 32
        }).ok_or_else(|| format!(
            "malformed_offer: offer[{purpose}] out of bounds"))?;
        let mut names: Vec<String> = Vec::new();
        for item in ids {
            let id = item.as_str().ok_or_else(|| format!(
                "unknown_algorithm: non-string id in \
                 offer[{purpose}]"))?;
            if alg_strength(purpose, id).is_none() {
                return Err(format!(
                    "unknown_algorithm: {id:?} is not a known \
                     {purpose} algorithm"));
            }
            if names.iter().any(|seen| seen == id) {
                return Err(format!(
                    "malformed_offer: duplicate algorithm id {id}"));
            }
            names.push(id.to_string());
        }
        names.sort_by(|a, b| {
            alg_strength(purpose, b).cmp(&alg_strength(purpose, a))
                .then_with(|| a.cmp(b))
        });
        normalised.insert(
            purpose.clone(),
            serde_json::Value::Array(
                names.into_iter()
                    .map(serde_json::Value::String).collect()));
    }
    Ok(serde_json::json!({
        "type": "hum-alg-offer", "v": 1, "from": from,
        "nonce": nonce_text,
        "algorithms": serde_json::Value::Object(normalised),
    }))
}

fn offer_ids<'a>(
    offer: &'a serde_json::Value,
    purpose: &str,
) -> Vec<&'a str> {
    offer.get("algorithms")
        .and_then(|a| a.get(purpose))
        .and_then(|ids| ids.as_array())
        .map(|ids| ids.iter()
            .filter_map(|id| id.as_str()).collect())
        .unwrap_or_default()
}

/// Recompute the deterministic selection from both offers under
/// the local floor, mirroring hum_algorithms.negotiate.
fn expected_selection(
    initiator: &serde_json::Value,
    responder: &serde_json::Value,
    require_pq: bool,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let floor = |purpose: &str| -> i64 {
        match (purpose, require_pq) {
            ("signature", true) | ("kem", true) => 300,
            ("signature", false) | ("kem", false) => 100,
            _ => 0,
        }
    };
    let mut purposes: std::collections::BTreeSet<String> =
        ["signature".to_string(), "kem".to_string()]
            .into_iter().collect();
    for offer in [initiator, responder] {
        if let Some(map) = offer.get("algorithms")
            .and_then(|a| a.as_object())
        {
            purposes.extend(map.keys().cloned());
        }
    }
    let mut selected = serde_json::Map::new();
    for purpose in &purposes {
        let peer = offer_ids(responder, purpose);
        let best = offer_ids(initiator, purpose).into_iter()
            .filter(|id| peer.contains(id))
            .max_by_key(|id| alg_strength(purpose, id));
        let required = purpose == "signature" || purpose == "kem";
        match best {
            None if required => return Err(format!(
                "no_common_algorithm: no common {purpose} \
                 algorithm")),
            None => {}
            Some(id) => {
                let strength = alg_strength(purpose, id)
                    .unwrap_or(0);
                if strength < floor(purpose) {
                    return Err(format!(
                        "below_policy_floor: strongest common \
                         {purpose} algorithm {id} (strength \
                         {strength}) is below the local policy \
                         floor ({}); refusing to downgrade",
                        floor(purpose)));
                }
                selected.insert(
                    purpose.clone(),
                    serde_json::Value::String(id.to_string()));
            }
        }
    }
    Ok(selected)
}

fn alg_transcript_hash(
    initiator: &serde_json::Value,
    responder: &serde_json::Value,
    selected: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, String> {
    let body = canonical_json(&serde_json::json!({
        "type": "hum-alg-transcript", "v": 1,
        "initiator_offer": initiator,
        "responder_offer": responder,
        "selected": serde_json::Value::Object(selected.clone()),
    }))?;
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    Ok(hex_encode(&hasher.finalize()))
}

fn verify_alg_confirmation(
    confirmation: &serde_json::Map<String, serde_json::Value>,
    expected: &serde_json::Map<String, serde_json::Value>,
    transcript: &str,
) -> Result<(), String> {
    let get = |k: &str| confirmation.get(k)
        .and_then(|v| v.as_str()).unwrap_or("");
    if get("type") != "hum-alg-confirmation"
        || get("transcript_hash") != transcript
    {
        return Err(
            "transcript_mismatch: confirmation does not cover \
             our transcript".to_string());
    }
    let selected = confirmation.get("selected")
        .and_then(|v| v.as_object());
    match selected {
        Some(map) if map.len() == expected.len()
            && expected.iter().all(|(k, v)| map.get(k) == Some(v))
            => {}
        _ => return Err(
            "downgrade_stripped: confirmation selection differs \
             from the offers".to_string()),
    }
    let record = confirmation.get("identity_record")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            "malformed_confirmation: identity record missing"
                .to_string()
        })?;
    let record_get = |k: &str| record.get(k)
        .and_then(|v| v.as_str()).unwrap_or("");
    if record_get("name") != get("from") {
        return Err(
            "malformed_confirmation: identity record mismatched"
                .to_string());
    }
    if record_get("backend") != "ed25519-openssl" {
        return Err(format!(
            "malformed_confirmation: confirmation backend {} \
             cannot be verified in-binary",
            record_get("backend")));
    }
    let public_pem = record_get("public_key");
    let fingerprint = record_get("fingerprint");
    if !fingerprint.is_empty()
        && fingerprint
            != fingerprint_of("ed25519-openssl",
                              public_pem.as_bytes())
    {
        return Err(
            "malformed_confirmation: identity fingerprint \
             mismatch".to_string());
    }
    let key_bytes = parse_public_pem(
        public_pem, &ED25519_SPKI_PREFIX, "Ed25519")
        .map_err(|_| {
            "malformed_confirmation: identity key is not \
             Ed25519".to_string()
        })?;
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(
        &key_bytes).map_err(|_| {
            "malformed_confirmation: identity key invalid"
                .to_string()
        })?;
    let sig_bytes = B64.decode(get("identity_sig"))
        .map_err(|_| {
            "bad_confirmation_signature: signature is not \
             base64".to_string()
        })?;
    let signature = ed25519_dalek::Signature::from_slice(
        &sig_bytes).map_err(|_| {
            "bad_confirmation_signature: signature malformed"
                .to_string()
        })?;
    let payload = canonical_json(&filtered(
        confirmation, &["identity_sig"]))?.into_bytes();
    use ed25519_dalek::Verifier;
    verifying.verify(&payload, &signature).map_err(|_| {
        "bad_confirmation_signature: confirmation signature \
         does not verify".to_string()
    })
}

fn alg_negotiate(
    transport: &HttpTransport,
    require_pq: bool,
) -> Result<String, String> {
    let offer = alg_offer(&transport.name);
    let mut hello = serde_json::json!({
        "type": "hum-session-hello", "v": 1,
        "from": transport.name,
        "algorithms": offer.clone(),
        "require_pq": require_pq,
    });
    if let Some(identity) = &transport.identity {
        let origin = if identity.name.is_empty() {
            transport.name.clone()
        } else {
            identity.name.clone()
        };
        hello["identity_record"] = serde_json::json!({
            "name": origin, "backend": identity.backend,
            "fingerprint": identity.fingerprint,
            "public_key": identity.public_pem,
        });
        let payload = canonical_json(&hello)?.into_bytes();
        hello["identity_sig"] =
            serde_json::Value::String(identity.sign(&payload));
    }
    let payload = canonical_json(&hello)?;
    let (status, mut body) = transport.request(
        "POST", "/hum/alg-hello", Some(&payload),
        Some(Duration::from_secs(30)))?;
    let text = String::from_utf8_lossy(&body.read_all()?)
        .trim().to_string();
    let reply: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| {
            format!("bad algorithm reply (HTTP {status}): {text}")
        })?;
    if let Some(err) = reply_error(&reply) {
        return Err(err);
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}: {text}"));
    }
    if reply.get("type").and_then(|v| v.as_str())
        != Some("hum-session-reply")
        || reply.get("to").and_then(|v| v.as_str())
            != Some(transport.name.as_str())
    {
        return Err(
            "transcript_mismatch: reply is not a \
             hum-session-reply addressed to us".to_string());
    }
    let responder = normalize_offer(
        reply.get("algorithms").unwrap_or(&serde_json::Value::Null))?;
    if responder.get("from") != reply.get("from") {
        return Err(
            "transcript_mismatch: responder offer sender does \
             not match reply sender".to_string());
    }
    let expected = expected_selection(
        &offer, &responder, require_pq)?;
    let selected = reply.get("selected")
        .and_then(|v| v.as_object());
    match selected {
        Some(map) if map.len() == expected.len() => {
            for (purpose, want) in &expected {
                let got = map.get(purpose)
                    .and_then(|v| v.as_str()).unwrap_or("");
                if got != want.as_str().unwrap_or("") {
                    let got_strength =
                        alg_strength(purpose, got).unwrap_or(-1);
                    let want_strength = alg_strength(
                        purpose, want.as_str().unwrap_or(""))
                        .unwrap_or(0);
                    if got_strength < want_strength {
                        return Err(format!(
                            "downgrade_stripped: peer selected \
                             {purpose} {got:?}, weaker than the \
                             {want} the offers support; refusing"));
                    }
                    return Err(format!(
                        "transcript_mismatch: peer selected \
                         {purpose} {got:?}, expected {want}"));
                }
            }
        }
        _ => return Err(
            "downgrade_stripped: peer selection does not match \
             the offers".to_string()),
    }
    let transcript =
        alg_transcript_hash(&offer, &responder, &expected)?;
    if reply.get("transcript_hash").and_then(|v| v.as_str())
        != Some(transcript.as_str())
    {
        return Err(
            "transcript_mismatch: peer transcript hash does not \
             match the offers and selection".to_string());
    }
    let mut confirmation_verified = false;
    if let Some(confirmation) = reply.get("confirmation")
        .and_then(|v| v.as_object())
    {
        verify_alg_confirmation(
            confirmation, &expected, &transcript)?;
        confirmation_verified = true;
    }
    canonical_json(&serde_json::json!({
        "type": "hum-alg-negotiated",
        "from": reply.get("from").cloned()
            .unwrap_or(serde_json::Value::Null),
        "selected": serde_json::Value::Object(expected),
        "transcript_hash": transcript,
        "confirmation_verified": confirmation_verified,
        "transcript_bound": true,
        "key_derivation": "session-v2-transcript-bound",
    }))
}

// ---------------------------------------------------------------------------
// Session key derivation (v2.8), byte-identical to Python
// hum_session.SessionEndpoint._derive_keys / seal / open and to
// the Go client's --session-derive. Input contract: see
// SPEC-v2.8 (one JSON object on stdin; secrets never in argv;
// output is directional key fingerprints, never the keys, plus
// the session-v2-transcript-bound / session-v1-unnegotiated
// label and optional seal/open results). The crates already in
// this binary's offline set (x25519-dalek, sha2, hmac, aes,
// ctr) suffice; no new dependency is introduced.
//
// PQ operations are NOT implemented in this binary: its
// offline crate set has no ML-KEM-768/ML-DSA-65 backend, so it
// offers classical ids only, --alg-require-pq refuses
// below_policy_floor, and --pq-exchange/--pq-selftest refuse
// pq_unavailable naming the Go compiled client, which performs
// them in-binary via crypto/mlkem + crypto/mldsa. Offering PQ
// ids this binary cannot perform would be a lie; refusing
// precisely is the honest surface.
// ---------------------------------------------------------------------------

const SESSION_ALG: &str =
    "x25519-session-hkdf-sha256-aes256ctr-hmacsha256";
const PQ_UNAVAILABLE: &str = "pq_unavailable: the Rust compiled \
    client has no ML-KEM-768/ML-DSA-65 backend in its offline \
    crate set, so it offers classical ids only and cannot \
    perform PQ operations; use the Go compiled client \
    (crypto/mlkem + crypto/mldsa in-binary)";

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0
        || !text.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn check_transcript_hex(text: &str) -> Result<Vec<u8>, String> {
    match hex_decode(text) {
        Some(raw)
            if raw.len() == 32 && hex_encode(&raw) == text =>
        {
            Ok(raw)
        }
        _ => Err(
            "transcript_mismatch: transcript_hash is not a \
             lowercase SHA-256 hex digest".to_string()),
    }
}

fn session_opt_string<'a>(
    input: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<&'a str>, String> {
    match input.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(format!(
            "bad_session: {field} must be a string or null")),
    }
}

fn decode_canonical_b64(
    text: &str,
    want: Option<usize>,
) -> Result<Vec<u8>, String> {
    let raw = B64.decode(text)
        .map_err(|_| "not canonical base64".to_string())?;
    if B64.encode(&raw) != text
        || want.map(|size| raw.len() != size).unwrap_or(false)
    {
        return Err("not canonical base64 of the expected size"
            .to_string());
    }
    Ok(raw)
}

fn length_prefixed_field(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

fn session_mac_input(
    session_id: &str,
    epoch: i64,
    seq: i64,
    direction: &str,
    padding: i64,
    aad: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"hum-session-v1\0");
    out.extend(length_prefixed_field(session_id.as_bytes()));
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend(length_prefixed_field(direction.as_bytes()));
    out.extend_from_slice(&padding.to_be_bytes());
    out.extend(length_prefixed_field(aad));
    out.extend(length_prefixed_field(iv));
    out.extend_from_slice(ciphertext);
    out
}

fn session_pad(
    plaintext: &[u8],
    padding: Option<&serde_json::Value>,
) -> Result<(Vec<u8>, i64), String> {
    let mut framed =
        (plaintext.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(plaintext);
    let (target, bucket_used) = match padding {
        None | Some(serde_json::Value::Null) => (framed.len(), 0),
        Some(serde_json::Value::Bool(true)) => {
            let mut target =
                ((framed.len() + 4095) / 4096) * 4096;
            for size in [256usize, 1024, 4096] {
                if framed.len() <= size {
                    target = size;
                    break;
                }
            }
            (target, target as i64)
        }
        Some(value) => {
            let bucket = value.as_i64().filter(|bucket| {
                [256, 1024, 4096].contains(bucket)
            }).ok_or_else(|| {
                "bad_padding: padding must be null, true, or \
                 one of 256, 1024, 4096".to_string()
            })?;
            if framed.len() > bucket as usize {
                return Err(
                    "bad_padding: framed payload does not fit \
                     padding bucket".to_string());
            }
            (bucket as usize, bucket)
        }
    };
    framed.resize(target, 0);
    Ok((framed, bucket_used))
}

fn session_unpad(padded: &[u8]) -> Result<Vec<u8>, String> {
    if padded.len() < 4 {
        return Err(
            "bad_padding: framed payload truncated".to_string());
    }
    let length = u32::from_be_bytes(
        [padded[0], padded[1], padded[2], padded[3]]) as usize;
    if 4 + length > padded.len() {
        return Err(
            "bad_padding: framed payload length out of bounds"
                .to_string());
    }
    if padded[4 + length..].iter().any(|b| *b != 0) {
        return Err(
            "bad_padding: padding bytes are not zero".to_string());
    }
    Ok(padded[4..4 + length].to_vec())
}

fn session_derive(raw: &str) -> Result<String, String> {
    let decoded: serde_json::Value = serde_json::from_str(raw)
        .map_err(|_| {
            "bad_session: stdin is not JSON".to_string()
        })?;
    let input = decoded.as_object().ok_or_else(|| {
        "bad_session: stdin must be one JSON object".to_string()
    })?;
    let session_id = input.get("session_id")
        .and_then(|v| v.as_str()).unwrap_or("");
    if session_id.is_empty() || session_id.len() > 128 {
        return Err(
            "bad_session: session_id out of bounds".to_string());
    }
    let epoch = input.get("epoch").and_then(|v| v.as_i64())
        .filter(|epoch| (1..=2147483647).contains(epoch))
        .ok_or_else(|| {
            "bad_session: epoch out of bounds".to_string()
        })?;
    let role = input.get("role").and_then(|v| v.as_str())
        .unwrap_or("");
    if role != "initiator" && role != "responder" {
        return Err(
            "bad_session: role must be initiator or responder"
                .to_string());
    }
    let seed_text = input.get("private_seed_b64")
        .and_then(|v| v.as_str()).unwrap_or("");
    let seed = decode_canonical_b64(seed_text, Some(32))
        .map_err(|e| format!("bad_session: private_seed_b64 {e}"))?;
    let mut seed_array = [0u8; 32];
    seed_array.copy_from_slice(&seed);
    let private_key = StaticSecret::from(seed_array);
    let own_public = X25519Public::from(&private_key);
    let own_pem = public_key_pem(
        &X25519_SPKI_PREFIX, own_public.as_bytes());
    let initiator_pem = input.get("initiator_public_key")
        .and_then(|v| v.as_str()).unwrap_or("");
    let responder_pem = input.get("responder_public_key")
        .and_then(|v| v.as_str()).unwrap_or("");
    if initiator_pem.is_empty() || responder_pem.is_empty()
        || initiator_pem.len() > 4096
        || responder_pem.len() > 4096
    {
        return Err(
            "bad_session: initiator/responder public keys \
             required".to_string());
    }
    let initiator_key = parse_public_pem(
        initiator_pem, &X25519_SPKI_PREFIX, "X25519")
        .map_err(|_| {
            "bad_session: initiator_public_key is not X25519 PEM"
                .to_string()
        })?;
    let responder_key = parse_public_pem(
        responder_pem, &X25519_SPKI_PREFIX, "X25519")
        .map_err(|_| {
            "bad_session: responder_public_key is not X25519 PEM"
                .to_string()
        })?;
    let (peer_key, own_expected_pem) = if role == "initiator" {
        (responder_key, initiator_pem)
    } else {
        (initiator_key, responder_pem)
    };
    if own_expected_pem != own_pem {
        return Err(
            "bad_session: our public key does not match the \
             private seed (canonical PEM required)".to_string());
    }
    // Transcript binding + downgrade rules, mirroring
    // SessionEndpoint._validate_peer_message.
    let transcript = session_opt_string(input, "transcript_hash")?;
    let transcript_bytes = match transcript {
        Some(text) => Some(check_transcript_hex(text)?),
        None => None,
    };
    let bound = transcript.is_some();
    if let Some(expected) =
        session_opt_string(input, "expected_transcript_hash")?
    {
        check_transcript_hex(expected)?;
        if !bound {
            return Err(
                "downgrade_stripped: negotiated transcript \
                 binding was stripped; refusing session-v1 \
                 derivation".to_string());
        }
        if transcript != Some(expected) {
            return Err(
                "transcript_mismatch: transcript_hash does not \
                 match the negotiated transcript".to_string());
        }
    }
    if let Some(peer_transcript) =
        session_opt_string(input, "peer_transcript_hash")?
    {
        check_transcript_hex(peer_transcript)?;
        if !bound {
            return Err(
                "transcript_mismatch: peer hello is transcript-\
                 bound but this derivation is not".to_string());
        }
        if transcript != Some(peer_transcript) {
            return Err(
                "transcript_mismatch: peer transcript_hash does \
                 not match ours".to_string());
        }
    }
    if let Some(caps) = input.get("peer_capabilities") {
        if !caps.is_null() {
            let caps = caps.as_array()
                .filter(|caps| caps.len() <= 32)
                .ok_or_else(|| {
                    "bad_session: peer_capabilities out of bounds"
                        .to_string()
                })?;
            let has_v2 = caps.iter()
                .any(|cap| cap.as_str() == Some("session-v2"));
            if bound && !has_v2 {
                return Err(
                    "downgrade_stripped: peer does not advertise \
                     session-v2 but this session is transcript-\
                     bound; refusing to downgrade".to_string());
            }
        }
    }
    let shared = private_key
        .diffie_hellman(&X25519Public::from(peer_key));
    if !shared.was_contributory() {
        return Err(
            "bad_session: key agreement produced a weak secret"
                .to_string());
    }
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(b"hum-session-v1\0");
    salt_hasher.update(session_id.as_bytes());
    salt_hasher.update(b"\0");
    salt_hasher.update(epoch.to_be_bytes());
    salt_hasher.update(initiator_pem.as_bytes());
    salt_hasher.update(responder_pem.as_bytes());
    let mut salt = salt_hasher.finalize().to_vec();
    let label = if bound {
        let mut context = b"hum-alg-negotiation-v1\0".to_vec();
        context.extend_from_slice(
            transcript_bytes.as_ref().expect("bound transcript"));
        let mut bound_hasher = Sha256::new();
        bound_hasher.update(&salt);
        bound_hasher.update(&context);
        salt = bound_hasher.finalize().to_vec();
        "session-v2-transcript-bound"
    } else {
        "session-v1-unnegotiated"
    };
    let directional = |direction: &str| {
        hkdf_sha256(
            shared.as_bytes(),
            &salt,
            format!("hum-session-v1 {direction} epoch={epoch}")
                .as_bytes(),
            64,
        )
    };
    let (send_direction, recv_direction) =
        if role == "initiator" {
            ("initiator->responder", "responder->initiator")
        } else {
            ("responder->initiator", "initiator->responder")
        };
    let send_keys = directional(send_direction);
    let recv_keys = directional(recv_direction);
    let fingerprint = |key: &[u8]| {
        let mut hasher = Sha256::new();
        hasher.update(key);
        hex_encode(&hasher.finalize())
    };
    let mut out = serde_json::json!({
        "type": "hum-session-derived",
        "session_id": session_id, "epoch": epoch, "role": role,
        "key_derivation": label,
        "transcript_bound": bound,
        "transcript_hash": transcript
            .map(|text| serde_json::Value::String(text.to_string()))
            .unwrap_or(serde_json::Value::Null),
        "send_enc_sha256": fingerprint(&send_keys[..32]),
        "send_mac_sha256": fingerprint(&send_keys[32..]),
        "recv_enc_sha256": fingerprint(&recv_keys[..32]),
        "recv_mac_sha256": fingerprint(&recv_keys[32..]),
    });
    let aad = match input.get("aad_b64") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(value) => {
            let text = value.as_str().unwrap_or("");
            let decoded = decode_canonical_b64(text, None)
                .map_err(|_| {
                    "bad_session: aad_b64 invalid".to_string()
                })?;
            if decoded.len() > 1_000_000 {
                return Err(
                    "bad_session: aad_b64 invalid".to_string());
            }
            decoded
        }
    };
    if let Some(value) = input.get("seal_plaintext_b64") {
        if !value.is_null() {
            let text = value.as_str().unwrap_or("");
            let plaintext = decode_canonical_b64(text, None)
                .map_err(|_| {
                    "bad_session: seal_plaintext_b64 invalid"
                        .to_string()
                })?;
            if plaintext.len() > 16 * 1024 * 1024 {
                return Err(
                    "bad_session: seal_plaintext_b64 invalid"
                        .to_string());
            }
            let seq = match input.get("seal_seq") {
                None => 1,
                Some(value) => value.as_i64()
                    .filter(|seq| *seq >= 1)
                    .ok_or_else(|| {
                        "bad_session: seal_seq out of bounds"
                            .to_string()
                    })?,
            };
            let (padded, bucket_used) = session_pad(
                &plaintext, input.get("padding"))?;
            let iv = random_bytes::<16>()?;
            let ciphertext =
                aes256_ctr(&send_keys[..32], &iv, &padded);
            let tag = hmac_sha256(&send_keys[32..], &[
                &session_mac_input(
                    session_id, epoch, seq, send_direction,
                    bucket_used, &aad, &iv, &ciphertext),
            ]);
            out["sealed"] = serde_json::json!({
                "v": 1, "alg": SESSION_ALG,
                "session_id": session_id, "epoch": epoch,
                "seq": seq,
                "iv": B64.encode(iv),
                "ciphertext": B64.encode(&ciphertext),
                "tag": B64.encode(&tag),
                "padding": bucket_used,
            });
        }
    }
    if let Some(value) = input.get("open_sealed") {
        if !value.is_null() {
            let sealed = value.as_object().ok_or_else(|| {
                "bad_session: sealed message is not for this \
                 session".to_string()
            })?;
            if sealed.get("v").and_then(|v| v.as_i64()) != Some(1)
                || sealed.get("alg").and_then(|v| v.as_str())
                    != Some(SESSION_ALG)
                || sealed.get("session_id")
                    .and_then(|v| v.as_str()) != Some(session_id)
            {
                return Err(
                    "bad_session: sealed message is not for this \
                     session".to_string());
            }
            if sealed.get("epoch").and_then(|v| v.as_i64())
                != Some(epoch)
            {
                return Err(
                    "bad_session: sealed message epoch does not \
                     match".to_string());
            }
            let seq = sealed.get("seq")
                .and_then(|v| v.as_i64())
                .filter(|seq| *seq >= 1)
                .ok_or_else(|| {
                    "bad_session: sealed message seq is invalid"
                        .to_string()
                })?;
            let padding = sealed.get("padding")
                .and_then(|v| v.as_i64())
                .filter(|padding| {
                    (0..=16 * 1024 * 1024).contains(padding)
                })
                .ok_or_else(|| {
                    "bad_session: sealed message padding is \
                     invalid".to_string()
                })?;
            let decode_field = |field: &str,
                                want: Option<usize>|
             -> Result<Vec<u8>, String> {
                let text = sealed.get(field)
                    .and_then(|v| v.as_str()).unwrap_or("");
                if text.is_empty() {
                    return Err(format!(
                        "bad_session: sealed message {field} \
                         invalid"));
                }
                decode_canonical_b64(text, want).map_err(|_| {
                    format!(
                        "bad_session: sealed message {field} \
                         invalid")
                })
            };
            let iv = decode_field("iv", Some(16))?;
            let ciphertext = decode_field("ciphertext", None)?;
            if ciphertext.is_empty()
                || ciphertext.len() > 16 * 1024 * 1024
            {
                return Err(
                    "bad_session: sealed message ciphertext \
                     invalid".to_string());
            }
            let tag = decode_field("tag", Some(32))?;
            let expect = hmac_sha256(&recv_keys[32..], &[
                &session_mac_input(
                    session_id, epoch, seq, recv_direction,
                    padding, &aad, &iv, &ciphertext),
            ]);
            let mut diff = 0u8;
            for i in 0..32 {
                diff |= tag[i] ^ expect[i];
            }
            if diff != 0 {
                return Err(
                    "decrypt_failed: sealed message \
                     authentication failed (tampered, wrong \
                     direction, or AAD mismatch)".to_string());
            }
            if padding != 0
                && ciphertext.len() as i64 != padding
            {
                return Err(
                    "bad_padding: ciphertext length does not \
                     match its padding bucket".to_string());
            }
            let padded =
                aes256_ctr(&recv_keys[..32], &iv, &ciphertext);
            let plaintext = session_unpad(&padded)?;
            out["opened_plaintext_b64"] =
                serde_json::Value::String(B64.encode(&plaintext));
        }
    }
    canonical_json(&out)
}


#[derive(Default)]
struct Options {
    url: String,
    call: String,
    stream: String,
    args_json: String,
    register: String,
    register_set: bool,
    name: String,
    secret_env: String,
    identity_key: String,
    seal_to: String,
    recipient_name: String,
    encryption_key: String,
    tls_cafile: String,
    list: bool,
    handshake: bool,
    alg_negotiate: bool,
    alg_require_pq: bool,
    pq_exchange: bool,
    pq_selftest: bool,
    session_derive: bool,
}

fn usage() {
    eprintln!(
        "usage: prog [--list] | --url URL \
         (--handshake | --alg-negotiate [--alg-require-pq] | \
         --pq-exchange | --call TOOL | --stream TOOL) | \
         --pq-selftest | --session-derive < stdin.json \
         [--args JSON] [--register .kun] [--name NAME] \
         [--secret-env ENV_NAME] [--identity-key FILE] \
         [--seal-to RECORD_FILE [--recipient-name NAME] \
         [--encryption-key FILE]] [--tls-cafile CA_PEM]"
    );
}

fn parse_args(argv: &[String]) -> Result<Options, String> {
    let mut opts = Options {
        args_json: "{}".to_string(),
        name: "hum-compiled".to_string(),
        ..Default::default()
    };
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => {
                (f.to_string(), Some(v.to_string()))
            }
            _ => (arg.clone(), None),
        };
        let take_value = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            if *i + 1 >= argv.len() {
                return Err(format!("{flag} needs a value"));
            }
            *i += 1;
            Ok(argv[*i].clone())
        };
        match flag.as_str() {
            "--list" => opts.list = true,
            "--handshake" => opts.handshake = true,
            "--alg-negotiate" => opts.alg_negotiate = true,
            "--alg-require-pq" => opts.alg_require_pq = true,
            "--pq-exchange" => opts.pq_exchange = true,
            "--pq-selftest" => opts.pq_selftest = true,
            "--session-derive" => opts.session_derive = true,
            "--help" | "-h" => {
                usage();
                std::process::exit(0);
            }
            "--url" => opts.url = take_value(&mut i)?,
            "--call" => opts.call = take_value(&mut i)?,
            "--stream" => opts.stream = take_value(&mut i)?,
            "--args" => opts.args_json = take_value(&mut i)?,
            "--register" => {
                opts.register = take_value(&mut i)?;
                opts.register_set = true;
            }
            "--name" => opts.name = take_value(&mut i)?,
            "--secret-env" => opts.secret_env = take_value(&mut i)?,
            "--identity-key" => {
                opts.identity_key = take_value(&mut i)?
            }
            "--seal-to" => opts.seal_to = take_value(&mut i)?,
            "--recipient-name" => {
                opts.recipient_name = take_value(&mut i)?
            }
            "--encryption-key" => {
                opts.encryption_key = take_value(&mut i)?
            }
            "--tls-cafile" => opts.tls_cafile = take_value(&mut i)?,
            other => {
                return Err(format!("unknown argument {other:?}"))
            }
        }
        i += 1;
    }
    let modes = [
        opts.list,
        opts.handshake,
        opts.alg_negotiate,
        opts.pq_exchange,
        opts.pq_selftest,
        opts.session_derive,
        !opts.call.is_empty(),
        !opts.stream.is_empty(),
    ]
    .iter()
    .filter(|on| **on)
    .count();
    if modes > 1 {
        return Err(
            "pick one of --list, --handshake, --alg-negotiate, --pq-exchange, --pq-selftest, --session-derive, --call, --stream"
                .to_string());
    }
    if (opts.handshake || opts.alg_negotiate || opts.pq_exchange
        || !opts.call.is_empty() || !opts.stream.is_empty())
        && opts.url.is_empty()
    {
        return Err("--url is required for that mode".to_string());
    }
    if opts.name.is_empty() {
        return Err("--name must not be empty".to_string());
    }
    if opts.register_set
        && !matches!(
            opts.register.as_str(),
            ".kun" | ".san" | ".chan" | ".hum"
        )
    {
        return Err(format!(
            "bad register {:?} (want .kun, .san, .chan or .hum)",
            opts.register));
    }
    if !opts.secret_env.is_empty()
        && !opts
            .secret_env
            .chars()
            .enumerate()
            .all(|(i, c)| {
                c == '_'
                    || c.is_ascii_alphabetic()
                    || (i > 0 && c.is_ascii_digit())
            })
    {
        return Err(format!(
            "--secret-env {:?} is not an environment variable name",
            opts.secret_env));
    }
    if !opts.recipient_name.is_empty() && opts.seal_to.is_empty() {
        return Err(
            "--recipient-name only makes sense with --seal-to"
                .to_string());
    }
    if !opts.encryption_key.is_empty() && opts.seal_to.is_empty() {
        return Err(
            "--encryption-key only makes sense with --seal-to (it \
             opens the sealed reply)"
                .to_string());
    }
    Ok(opts)
}

impl Options {
    fn register_for(&self, tool: &str, fallback: &str) -> String {
        if self.register_set {
            return self.register.clone();
        }
        tool_register(tool).unwrap_or(fallback).to_string()
    }
}

fn run() -> i32 {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_args(&argv) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("hum-compiled: {e}");
            usage();
            return 2;
        }
    };
    if opts.pq_exchange || opts.pq_selftest {
        eprintln!("hum-compiled: {PQ_UNAVAILABLE}");
        return 1;
    }
    if opts.session_derive {
        let mut raw = String::new();
        if let Err(e) = std::io::Read::read_to_string(
            &mut std::io::stdin(), &mut raw)
        {
            eprintln!("hum-compiled: bad_session: stdin: {e}");
            return 1;
        }
        return match session_derive(&raw) {
            Ok(body) => {
                println!("{body}");
                0
            }
            Err(e) => {
                eprintln!("hum-compiled: {e}");
                1
            }
        };
    }
    if opts.list
        || (!opts.handshake && !opts.alg_negotiate
            && opts.call.is_empty() && opts.stream.is_empty())
    {
        println!("hum compiled client tools: {}", TOOL_NAMES.join(", "));
        return 0;
    }

    // Credentials are loaded before any network traffic; the HMAC
    // secret comes from the named environment variable, never argv.
    let secret = if opts.secret_env.is_empty() {
        None
    } else {
        match std::env::var(&opts.secret_env) {
            Ok(value) if !value.is_empty() => {
                Some(value.into_bytes())
            }
            _ => {
                eprintln!(
                    "hum-compiled: environment variable {} (named \
                     by --secret-env) is unset or empty",
                    opts.secret_env);
                return 2;
            }
        }
    };
    let identity = if opts.identity_key.is_empty() {
        None
    } else {
        match load_identity(&opts.identity_key) {
            Ok(identity) => Some(identity),
            Err(e) => {
                eprintln!("hum-compiled: {e}");
                return 2;
            }
        }
    };
    let seal_to = if opts.seal_to.is_empty() {
        None
    } else {
        match load_recipient(&opts.seal_to, &opts.recipient_name) {
            Ok(recipient) => Some(recipient),
            Err(e) => {
                eprintln!("hum-compiled: {e}");
                return 2;
            }
        }
    };
    let mut enc_key = if opts.encryption_key.is_empty() {
        None
    } else {
        match load_encryption_key(&opts.encryption_key) {
            Ok(enc) => Some(enc),
            Err(e) => {
                eprintln!("hum-compiled: {e}");
                return 2;
            }
        }
    };
    if seal_to.is_some() && enc_key.is_none() {
        // Ephemeral receiving key so the destination can seal its
        // reply back and this invocation can open it.
        match random_bytes::<32>() {
            Ok(secret) => {
                enc_key = Some(new_encryption_key(
                    opts.name.clone(),
                    secret,
                ));
            }
            Err(e) => {
                eprintln!("hum-compiled: {e}");
                return 2;
            }
        }
    }
    if (secret.is_some() || identity.is_some() || seal_to.is_some())
        && (!opts.call.is_empty() || !opts.stream.is_empty())
    {
        if let Err(e) = check_args_numbers(&opts.args_json) {
            eprintln!("hum-compiled: {e}");
            return 2;
        }
    }
    // Validate the CA bundle up front when given, even for http://
    // (a typo'd pin should fail loudly, not be silently ignored);
    // https without a cafile builds webpki-roots lazily per request.
    let tls_config = if opts.tls_cafile.is_empty() {
        None
    } else {
        match build_tls_config(&opts.tls_cafile) {
            Ok(config) => Some(config),
            Err(e) => {
                eprintln!("hum-compiled: {e}");
                return 2;
            }
        }
    };
    let make_transport = || HttpTransport {
        base_url: opts.url.clone(),
        name: opts.name.clone(),
        secret: secret.clone(),
        identity: identity.clone(),
        seal_to: seal_to.clone(),
        enc_key: enc_key.clone(),
        tls_config: tls_config.clone(),
        print_lines: Cell::new(false),
        printed_lines: Cell::new(0),
        check_failed: Cell::new(false),
        last_reply: RefCell::new(None),
    };
    let transport = make_transport();
    // The generated typed client over the same real transport type.
    // CLI dispatch uses the transport directly so --args JSON passes
    // through untouched and the full reply envelope can be printed.
    let _typed_client = __CLIENT__::new(make_transport());

    if opts.handshake {
        return match transport.handshake() {
            Ok(body) => {
                println!("{body}");
                0
            }
            Err(e) => {
                if let Some(body) =
                    transport.last_reply.borrow().as_ref()
                {
                    println!("{body}");
                } else {
                    eprintln!("hum-compiled: {e}");
                }
                1
            }
        };
    }

    if opts.alg_negotiate {
        return match alg_negotiate(&transport, opts.alg_require_pq) {
            Ok(body) => {
                println!("{body}");
                0
            }
            Err(e) => {
                eprintln!("hum-compiled: {e}");
                1
            }
        };
    }

    let args: serde_json::Value =
        match serde_json::from_str::<serde_json::Value>(&opts.args_json)
        {
            Ok(v) if v.is_object() => v,
            _ => {
                eprintln!(
                    "hum-compiled: --args must be a JSON object");
                return 2;
            }
        };

    if !opts.call.is_empty() {
        let register = opts.register_for(&opts.call, ".kun");
        return match transport.call(&opts.call, &register, args) {
            Ok(_) => {
                if let Some(reply) =
                    transport.last_reply.borrow().as_ref()
                {
                    println!("{reply}");
                }
                0
            }
            Err(e) => {
                if let Some(reply) =
                    transport.last_reply.borrow().as_ref()
                {
                    println!("{reply}");
                    if transport.check_failed.get() {
                        eprintln!("hum-compiled: {e}");
                    }
                } else {
                    eprintln!("hum-compiled: {e}");
                }
                1
            }
        };
    }

    // --stream: print each NDJSON line as it arrives.
    transport.print_lines.set(true);
    let register = opts.register_for(&opts.stream, ".chan");
    match transport.stream(&opts.stream, &register, args) {
        Ok(_) => 0,
        Err(e) => {
            if transport.printed_lines.get() == 0
                || transport.check_failed.get()
            {
                eprintln!("hum-compiled: {e}");
            }
            1
        }
    }
}

fn main() {
    std::process::exit(run());
}
'''


def _go_main_source(tools, client):
    names = ", ".join(json.dumps(t.name) for t in tools)
    registers = ", ".join(
        f"{json.dumps(t.name)}: {json.dumps(t.register)}"
        for t in tools)
    return (_GO_MAIN
            .replace("__TOOL_NAMES__", names)
            .replace("__TOOL_REGISTERS__", registers)
            .replace("__CLIENT__", client))


def _rust_main_source(tools, client):
    names = ", ".join(json.dumps(t.name) for t in tools)
    registers = "".join(
        f"        {json.dumps(t.name)} => "
        f"Some({json.dumps(t.register)}),\n"
        for t in tools)
    return (_RUST_MAIN
            .replace("__TOOL_NAMES__", names)
            .replace("__TOOL_REGISTERS__", registers)
            .replace("__CLIENT__", client))


def compile_manifest(manifest_text, lang, out_path, client="HumClient",
                     workdir=None, target=None):
    """Compile a manifest into a native binary with real transport.

    ``target``: Go -- ``linux/amd64`` | ``linux/arm64`` |
    ``darwin/arm64`` | ``windows/amd64``; Rust -- a target triple
    that must already be installed via rustup (see module docstring).
    Raises HumError with code ``bad_language``, ``bad_target``,
    ``target_unavailable``, ``compiler_missing`` or
    ``compile_failed``. Returns the absolute output path.
    """
    tools = parse_manifest(manifest_text)
    if lang not in ("go", "rust"):
        raise HumError(f"unsupported compile language {lang!r}",
                       code="bad_language")
    target = _validate_target(lang, target)
    compiler = _find("go" if lang == "go" else "cargo")
    if lang == "go" and compiler \
            and not go_toolchain_supports_pq(compiler):
        raise HumError(
            "Go toolchain present but its standard library lacks "
            "crypto/mlkem + crypto/mldsa (need Go 1.27+); the "
            "generated Go binary imports both. Install Go 1.27+ "
            "or point HUM_TOOLCHAINS at one.",
            code="compiler_missing")
    if not compiler:
        raise HumError(
            f"{lang} compiler not found on PATH "
            f"(set HUM_TOOLCHAINS to a toolchain root)",
            code="compiler_missing")
    env = _base_env()
    if lang == "rust" and target is not None:
        _check_rust_target(target, env)
    out_path = os.path.abspath(out_path)
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    own_tmp = workdir is None
    workdir = workdir or tempfile.mkdtemp(prefix="hum-compile-")
    try:
        if lang == "go":
            pkg = os.path.join(workdir, "humclient")
            os.makedirs(pkg, exist_ok=True)
            with open(os.path.join(pkg, "client.go"), "w") as f:
                f.write(generate_go(tools, client_name=client))
            with open(os.path.join(workdir, "go.mod"), "w") as f:
                f.write("module humcompiled\n\ngo 1.21\n")
            with open(os.path.join(workdir, "main.go"), "w") as f:
                f.write(_go_main_source(tools, client))
            env.update(
                GOPROXY="off",
                GOTOOLCHAIN="local",
                CGO_ENABLED="0",
                # Build temp inside the workdir too: cross-compile
                # caches overflow small tmpfs /tmp mounts.
                GOTMPDIR=env.get("GOTMPDIR") or workdir,
                GOCACHE=env.get("GOCACHE")
                or os.path.join(workdir, ".gocache"),
                GOPATH=env.get("GOPATH")
                or os.path.join(workdir, ".gopath"))
            if target is not None:
                goos, goarch = GO_TARGETS[target]
                env.update(GOOS=goos, GOARCH=goarch)
            proc = subprocess.run(
                [compiler, "build", "-o", out_path, "."],
                cwd=workdir, env=env, capture_output=True, text=True,
                timeout=600)
        else:
            src = os.path.join(workdir, "src")
            os.makedirs(src, exist_ok=True)
            with open(os.path.join(workdir, "Cargo.toml"), "w") as f:
                f.write('[package]\nname = "hum-compiled"\n'
                        'version = "0.1.0"\nedition = "2021"\n\n'
                        "[dependencies]\n"
                        'serde = { version = "1", features = '
                        '["derive"] }\n'
                        # float_roundtrip: serde_json's default
                        # float parser can be 1 ulp off, which
                        # would break canonical-JSON signatures
                        # and sealed AAD over float fields (ts).
                        'serde_json = { version = "1", features = '
                        '["float_roundtrip"] }\n'
                        # Envelope crypto + TLS (see module
                        # docstring). First build needs crates.io
                        # or a warm cargo cache.
                        'sha2 = "0.10"\nhmac = "0.12"\n'
                        'ed25519-dalek = "2"\n'
                        'x25519-dalek = { version = "2", '
                        'features = ["static_secrets"] }\n'
                        'aes = "0.8"\nctr = "0.9"\ncipher = "0.4"\n'
                        'base64 = "0.22"\ngetrandom = "0.2"\n'
                        'rustls = { version = "0.23", '
                        'default-features = false, features = '
                        '["ring", "std", "tls12"] }\n'
                        'rustls-pemfile = "2"\n'
                        'webpki-roots = "0.26"\n')
            with open(os.path.join(src, "client.rs"), "w") as f:
                f.write(generate_rust(tools, client_name=client))
            with open(os.path.join(src, "main.rs"), "w") as f:
                f.write(_rust_main_source(tools, client))
            cmd = [compiler, "build", "--release"]
            if target is not None:
                cmd += ["--target", target]
            proc = subprocess.run(
                cmd, cwd=workdir, env=env,
                capture_output=True, text=True, timeout=900)
            if proc.returncode == 0:
                built = os.path.join(workdir, "target")
                if target is not None:
                    built = os.path.join(built, target)
                built = os.path.join(built, "release", "hum-compiled")
                if target is not None and "windows" in target:
                    built += ".exe"
                if not os.path.exists(built):
                    raise HumError(
                        f"rust compile reported success but {built} "
                        f"is missing:\n{proc.stdout[-4096:]}\n"
                        f"{proc.stderr[-4096:]}",
                        code="compile_failed")
                shutil.copyfile(built, out_path)
                os.chmod(out_path, 0o755)
        if proc.returncode != 0:
            raise HumError(
                f"{lang} compile failed:\n{proc.stdout[-4096:]}\n"
                f"{proc.stderr[-4096:]}",
                code="compile_failed")
        return out_path
    finally:
        if own_tmp:
            _remove_tree(workdir)
