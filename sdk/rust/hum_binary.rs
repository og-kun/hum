//! Rust reference implementation of the .hum canonical binary
//! encoding v1 (SPEC-v1.6-binary.md). Standard library only, no
//! crates: integers are `i128` (the format's bound was chosen so
//! Rust needs no bignum), floats are `f64` bit patterns.
//! Bytes are identical to the Python reference (`hum_binary.py`)
//! for every value, pinned by `conformance/vectors.json`.
//!
//! The decoder is strict: overlong varints, duplicate/unsorted
//! keys, trailing bytes, invalid UTF-8, reserved tags,
//! NaN/infinity/-0.0 float patterns, and over-cap inputs are
//! refused with a structured [`BinaryError`] whose `code` matches
//! the Python codes. Nothing is coerced or repaired.
//!
//! Include it as a module:
//!
//! ```ignore
//! #[path = "hum_binary.rs"]
//! mod hum_binary;
//! ```

use std::fmt;

pub const MAX_ENCODED_BYTES: usize = 16_777_216;
pub const MAX_DEPTH: usize = 64;
pub const MAX_NODES: usize = 1_000_000;
pub const MAX_ITEMS: usize = 1_000_000;
pub const MAX_KEY_BYTES: usize = 1_048_576;

pub const FRAME_MAGIC: &[u8; 4] = b"HUMB";
pub const FRAME_VERSION: u8 = 1;

/// Domain-separation prefix for hashes/signatures over the binary
/// canonical form; disjoint from the canonical-JSON domain.
pub const DOMAIN_PREFIX: &[u8] = b".hum/binary-canonical/v1\0";

/// A value in the .hum binary data model. `Dict` entries are
/// sorted by UTF-8 key bytes on encode (duplicates refused) and
/// returned in canonical order on decode.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(Vec<(String, Value)>),
}

/// Structured failure; `code` is stable across implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryError {
    pub code: &'static str,
    pub message: String,
}

impl fmt::Display for BinaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BinaryError {}

fn fail<T>(code: &'static str, message: &str) -> Result<T, BinaryError> {
    Err(BinaryError {
        code,
        message: message.to_string(),
    })
}

fn push_uvarint(out: &mut Vec<u8>, mut value: u128) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

struct Encoder {
    out: Vec<u8>,
    nodes: usize,
}

impl Encoder {
    fn emit(&mut self, chunk: &[u8]) -> Result<(), BinaryError> {
        self.out.extend_from_slice(chunk);
        if self.out.len() > MAX_ENCODED_BYTES {
            return fail("binary_too_large", "encoded form exceeds size cap");
        }
        Ok(())
    }

    fn encode(&mut self, value: &Value, depth: usize) -> Result<(), BinaryError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return fail("binary_too_large", "value exceeds node cap");
        }
        match value {
            Value::Null => self.emit(&[0x00]),
            Value::Bool(false) => self.emit(&[0x01]),
            Value::Bool(true) => self.emit(&[0x02]),
            Value::Int(v) => {
                // i128 is exactly the format range; no check needed.
                let zigzag: u128 = if *v >= 0 {
                    (*v as u128) << 1
                } else {
                    // |v| fits u128 even for i128::MIN.
                    ((v.unsigned_abs()) << 1) - 1
                };
                let mut chunk = vec![0x03];
                push_uvarint(&mut chunk, zigzag);
                self.emit(&chunk)
            }
            Value::Float(v) => {
                if v.is_nan() || v.is_infinite() {
                    return fail(
                        "binary_float",
                        "NaN and infinities have no canonical binary form",
                    );
                }
                let normalised = if *v == 0.0 { 0.0 } else { *v };
                let mut chunk = vec![0x04];
                chunk.extend_from_slice(&normalised.to_bits().to_be_bytes());
                self.emit(&chunk)
            }
            Value::Str(s) => {
                // Rust String is always valid UTF-8, no surrogates.
                let mut chunk = vec![0x05];
                push_uvarint(&mut chunk, s.len() as u128);
                self.emit(&chunk)?;
                self.emit(s.as_bytes())
            }
            Value::Bytes(b) => {
                let mut chunk = vec![0x06];
                push_uvarint(&mut chunk, b.len() as u128);
                self.emit(&chunk)?;
                self.emit(b)
            }
            Value::List(items) => {
                if depth >= MAX_DEPTH {
                    return fail("binary_too_deep", "nesting exceeds depth cap");
                }
                if items.len() > MAX_ITEMS {
                    return fail("binary_too_large", "list exceeds item cap");
                }
                let mut chunk = vec![0x07];
                push_uvarint(&mut chunk, items.len() as u128);
                self.emit(&chunk)?;
                for item in items {
                    self.encode(item, depth + 1)?;
                }
                Ok(())
            }
            Value::Dict(entries) => {
                if depth >= MAX_DEPTH {
                    return fail("binary_too_deep", "nesting exceeds depth cap");
                }
                if entries.len() > MAX_ITEMS {
                    return fail("binary_too_large", "dict exceeds item cap");
                }
                let mut sorted: Vec<&(String, Value)> = entries.iter().collect();
                // &str order in Rust is byte order for UTF-8.
                sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                for pair in sorted.windows(2) {
                    if pair[0].0 == pair[1].0 {
                        return fail("binary_noncanonical", "duplicate dict key");
                    }
                }
                let mut chunk = vec![0x08];
                push_uvarint(&mut chunk, sorted.len() as u128);
                self.emit(&chunk)?;
                for (key, item) in sorted {
                    if key.len() > MAX_KEY_BYTES {
                        return fail("binary_too_large", "dict key exceeds size cap");
                    }
                    let mut header = Vec::new();
                    push_uvarint(&mut header, key.len() as u128);
                    self.emit(&header)?;
                    self.emit(key.as_bytes())?;
                    self.encode(item, depth + 1)?;
                }
                Ok(())
            }
        }
    }
}

/// Encode a value to its canonical binary form.
pub fn encode(value: &Value) -> Result<Vec<u8>, BinaryError> {
    let mut encoder = Encoder {
        out: Vec::new(),
        nodes: 0,
    };
    encoder.encode(value, 0)?;
    Ok(encoder.out)
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> Decoder<'a> {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_uvarint(&mut self, limit: u128, what: &str) -> Result<u128, BinaryError> {
        let start = self.pos;
        let mut value: u128 = 0;
        for i in 0..19 {
            if self.pos >= self.data.len() {
                return fail("binary_truncated", &format!("truncated {what}"));
            }
            let byte = self.data[self.pos];
            self.pos += 1;
            // 19 bytes * 7 bits = 133; bits beyond 128 make the
            // value exceed every limit, checked below. Shift is
            // capped so overflow cannot wrap into a small value.
            if i == 18 && byte & 0x7f > 0x03 {
                // Would set bits >= 128: over every cap.
                if byte & 0x80 != 0 {
                    return fail(
                        "binary_noncanonical",
                        &format!("varint for {what} is overlong"),
                    );
                }
                return fail("binary_too_large", &format!("{what} exceeds its cap"));
            }
            value |= ((byte & 0x7f) as u128) << (7 * i);
            if byte & 0x80 == 0 {
                let mut minimal = 1usize;
                let mut v = value;
                while v >= 0x80 {
                    v >>= 7;
                    minimal += 1;
                }
                if self.pos - start != minimal {
                    return fail(
                        "binary_noncanonical",
                        &format!("non-minimal varint for {what}"),
                    );
                }
                if value > limit {
                    return fail("binary_too_large", &format!("{what} exceeds its cap"));
                }
                return Ok(value);
            }
        }
        fail("binary_noncanonical", &format!("varint for {what} is overlong"))
    }

    fn read_count(&mut self, limit: usize, what: &str) -> Result<usize, BinaryError> {
        Ok(self.read_uvarint(limit as u128, what)? as usize)
    }

    fn read_bytes(&mut self, n: usize, what: &str) -> Result<&'a [u8], BinaryError> {
        if n > self.remaining() {
            return fail("binary_truncated", &format!("truncated {what}"));
        }
        let raw = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(raw)
    }

    fn read_string(
        &mut self,
        n: usize,
        what: &str,
    ) -> Result<(String, &'a [u8]), BinaryError> {
        let raw = self.read_bytes(n, what)?;
        // Strict UTF-8: overlong forms, encoded surrogates, and
        // code points above U+10FFFF are all refused.
        match std::str::from_utf8(raw) {
            Ok(s) => Ok((s.to_string(), raw)),
            Err(_) => fail("binary_bad_utf8", &format!("{what} is not valid UTF-8")),
        }
    }

    fn decode(&mut self, depth: usize) -> Result<Value, BinaryError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return fail("binary_too_large", "value exceeds node cap");
        }
        if self.pos >= self.data.len() {
            return fail("binary_truncated", "truncated value");
        }
        let tag = self.data[self.pos];
        self.pos += 1;
        match tag {
            0x00 => Ok(Value::Null),
            0x01 => Ok(Value::Bool(false)),
            0x02 => Ok(Value::Bool(true)),
            0x03 => {
                let zigzag = self.read_uvarint(u128::MAX, "integer")?;
                if zigzag & 1 == 1 {
                    // (zigzag+1)/2 fits i128 magnitude incl. MIN.
                    let magnitude = (zigzag >> 1) + 1;
                    if magnitude == (1u128 << 127) {
                        Ok(Value::Int(i128::MIN))
                    } else {
                        Ok(Value::Int(-(magnitude as i128)))
                    }
                } else {
                    Ok(Value::Int((zigzag >> 1) as i128))
                }
            }
            0x04 => {
                let raw = self.read_bytes(8, "float")?;
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(raw);
                let bits = u64::from_be_bytes(bytes);
                if (bits >> 52) & 0x7ff == 0x7ff {
                    return fail("binary_float", "NaN/infinity float pattern refused");
                }
                if bits == 0x8000_0000_0000_0000 {
                    return fail(
                        "binary_noncanonical",
                        "-0.0 is not canonical; +0.0 is the only zero",
                    );
                }
                Ok(Value::Float(f64::from_bits(bits)))
            }
            0x05 => {
                let n = self.read_count(MAX_ENCODED_BYTES, "string length")?;
                let (s, _) = self.read_string(n, "string")?;
                Ok(Value::Str(s))
            }
            0x06 => {
                let n = self.read_count(MAX_ENCODED_BYTES, "bytes length")?;
                Ok(Value::Bytes(self.read_bytes(n, "bytes")?.to_vec()))
            }
            0x07 => {
                if depth >= MAX_DEPTH {
                    return fail("binary_too_deep", "nesting exceeds depth cap");
                }
                let count = self.read_count(MAX_ITEMS, "list count")?;
                if count > self.remaining() {
                    return fail("binary_truncated", "truncated list");
                }
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    out.push(self.decode(depth + 1)?);
                }
                Ok(Value::List(out))
            }
            0x08 => {
                if depth >= MAX_DEPTH {
                    return fail("binary_too_deep", "nesting exceeds depth cap");
                }
                let count = self.read_count(MAX_ITEMS, "dict count")?;
                if count > 0 && count > self.remaining() / 2 {
                    return fail("binary_truncated", "truncated dict");
                }
                let mut out: Vec<(String, Value)> = Vec::with_capacity(count);
                let mut previous: Option<&[u8]> = None;
                for _ in 0..count {
                    let key_len = self.read_count(MAX_KEY_BYTES, "key length")?;
                    let (key, raw_key) = self.read_string(key_len, "dict key")?;
                    if let Some(prev) = previous {
                        if raw_key <= prev {
                            return fail(
                                "binary_noncanonical",
                                "dict keys must be strictly increasing by UTF-8 bytes",
                            );
                        }
                    }
                    previous = Some(raw_key);
                    let item = self.decode(depth + 1)?;
                    out.push((key, item));
                }
                Ok(Value::Dict(out))
            }
            _ => fail(
                "binary_bad_tag",
                &format!("unknown/reserved tag 0x{tag:02x}"),
            ),
        }
    }
}

/// Strictly decode canonical binary data.
pub fn decode(data: &[u8]) -> Result<Value, BinaryError> {
    if data.len() > MAX_ENCODED_BYTES {
        return fail("binary_too_large", "encoded form exceeds size cap");
    }
    if data.is_empty() {
        return fail("binary_truncated", "empty input is not a value");
    }
    let mut decoder = Decoder {
        data,
        pos: 0,
        nodes: 0,
    };
    let value = decoder.decode(0)?;
    if decoder.pos != data.len() {
        return fail("binary_trailing", "trailing bytes after top-level value");
    }
    Ok(value)
}

/// Wrap a value in HUMB transport framing.
pub fn encode_framed(value: &Value) -> Result<Vec<u8>, BinaryError> {
    let payload = encode(value)?;
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.extend_from_slice(FRAME_MAGIC);
    out.push(FRAME_VERSION);
    push_uvarint(&mut out, payload.len() as u128);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Strictly decode HUMB-framed data.
pub fn decode_framed(data: &[u8]) -> Result<Value, BinaryError> {
    if data.len() < 6 || &data[..4] != FRAME_MAGIC {
        return fail("bad_binary_frame", "missing HUMB frame magic");
    }
    if data[4] != FRAME_VERSION {
        return fail(
            "bad_binary_frame",
            &format!("unknown frame version {}", data[4]),
        );
    }
    let mut decoder = Decoder {
        data,
        pos: 5,
        nodes: 0,
    };
    let length = decoder
        .read_count(MAX_ENCODED_BYTES, "frame length")
        .map_err(|e| BinaryError {
            code: "bad_binary_frame",
            message: e.message,
        })?;
    if decoder.remaining() != length {
        return fail(
            "bad_binary_frame",
            "frame length does not match remaining bytes",
        );
    }
    decode(&data[decoder.pos..])
}

/// The exact bytes a hash/signature over the binary canonical form
/// covers: `DOMAIN_PREFIX + encode(value)`.
pub fn signing_bytes(value: &Value) -> Result<Vec<u8>, BinaryError> {
    let encoded = encode(value)?;
    let mut out = Vec::with_capacity(DOMAIN_PREFIX.len() + encoded.len());
    out.extend_from_slice(DOMAIN_PREFIX);
    out.extend_from_slice(&encoded);
    Ok(out)
}
