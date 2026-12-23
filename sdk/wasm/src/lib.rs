//! .hum canonical binary codec for WebAssembly (v3.1).
//!
//! A raw C ABI over linear memory -- no wasm-bindgen, no crates --
//! wrapping the exact Rust codec in `sdk/rust/hum_binary.rs`, so
//! the bytes a browser/edge/embedded host produces are the bytes
//! every other .hum surface produces (61/61 binary conformance
//! vectors, verified by `verify.mjs` under Node once the wasm32
//! target is installed; see README.md for the offline status).
//!
//! Values cross the boundary in the JSON notation of
//! `hum_binary.to_json_notation` / `from_json_notation`: plain
//! JSON for null/bool/safe-int/string/list/dict, with `$int`,
//! `$float_bits`, `$bytes`, and `$dict` tags for values JSON
//! cannot spell exactly. Plain JSON floats are refused, exactly
//! as the Python notation refuses them.
//!
//! ABI (all pointers are wasm32 linear-memory offsets):
//! - `hum_wasm_abi_version() -> u32` -- currently 1.
//! - `hum_wasm_alloc(len) -> ptr` / `hum_wasm_dealloc(ptr, len)`
//!   -- host-owned input buffers.
//! - `hum_wasm_encode(ptr, len, mode) -> result_ptr` -- input is
//!   JSON-notation text; mode 0 = canonical encode, 1 = framed,
//!   2 = signing bytes.
//! - `hum_wasm_decode(ptr, len, mode) -> result_ptr` -- input is
//!   canonical binary; mode 0 = plain, 1 = framed; output is
//!   JSON-notation text.
//! - A result buffer is `[u32 total_len][u32 status][payload]`
//!   (little-endian); status 0 = payload is the output, status 1
//!   = payload is UTF-8 JSON `{"code": ..., "error": ...}` with
//!   the same structured code every .hum surface emits. Free it
//!   with `hum_wasm_free_result(result_ptr)` exactly once.
//!
//! Fail-closed: null/oversized inputs, malformed notation,
//! duplicate keys, and non-canonical binary are refused with a
//! structured code, never repaired.

#[path = "../../rust/hum_binary.rs"]
mod hum_binary;

use hum_binary::{decode, decode_framed, encode, encode_framed,
                 signing_bytes, BinaryError, Value,
                 MAX_ENCODED_BYTES};

const SAFE_JSON_INT: i128 = (1i128 << 53) - 1;
const MAX_NOTATION_DEPTH: usize = 64;
const MAX_NOTATION_NODES: usize = 1_000_000;

fn fail<T>(code: &'static str, message: &str) -> Result<T, BinaryError> {
    Err(BinaryError {
        code,
        message: message.to_string(),
    })
}

// ---------------------------------------------------------------------
// JSON notation parser: text -> Value, strict like from_json_notation.
// ---------------------------------------------------------------------

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), BinaryError> {
        self.skip_ws();
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            fail("bad_binary", "malformed JSON notation")
        }
    }

    fn literal(&mut self, text: &str) -> Result<(), BinaryError> {
        if self.bytes[self.pos..].starts_with(text.as_bytes()) {
            self.pos += text.len();
            Ok(())
        } else {
            fail("bad_binary", "malformed JSON notation literal")
        }
    }

    fn parse_string(&mut self) -> Result<String, BinaryError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek()
                .ok_or_else(|| BinaryError {
                    code: "bad_binary",
                    message: "unterminated string".to_string(),
                })?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or_else(|| BinaryError {
                        code: "bad_binary",
                        message: "unterminated escape".to_string(),
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            if (0xd800..0xdc00).contains(&unit) {
                                // High surrogate: a low one must
                                // follow, spelled \uXXXX.
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    if self.peek() == Some(b'u') {
                                        self.pos += 1;
                                        let low = self.parse_hex4()?;
                                        if (0xdc00..0xe000)
                                            .contains(&low)
                                        {
                                            let c = 0x10000
                                                + ((unit - 0xd800)
                                                    << 10)
                                                + (low - 0xdc00);
                                            out.push(
                                                char::from_u32(c)
                                                    .ok_or_else(
                                                        || BinaryError {
                                                            code: "bad_binary",
                                                            message: "bad surrogate pair".to_string(),
                                                        },
                                                    )?);
                                            continue;
                                        }
                                    }
                                }
                                return fail(
                                    "bad_binary",
                                    "unpaired surrogate in string");
                            }
                            if (0xdc00..0xe000).contains(&unit) {
                                return fail(
                                    "bad_binary",
                                    "unpaired surrogate in string");
                            }
                            out.push(char::from_u32(unit).ok_or_else(
                                || BinaryError {
                                    code: "bad_binary",
                                    message: "bad unicode escape"
                                        .to_string(),
                                })?);
                        }
                        _ => return fail("bad_binary",
                                         "bad string escape"),
                    }
                }
                0x00..=0x1f => {
                    return fail("bad_binary",
                                "control character in string")
                }
                _ => {
                    // Copy one UTF-8 scalar; the input was already
                    // validated as UTF-8 by the caller.
                    let start = self.pos - 1;
                    let width = if byte < 0x80 {
                        1
                    } else if byte >> 5 == 0b110 {
                        2
                    } else if byte >> 4 == 0b1110 {
                        3
                    } else {
                        4
                    };
                    let end = start + width;
                    if end > self.bytes.len() {
                        return fail("bad_binary", "truncated UTF-8");
                    }
                    match std::str::from_utf8(
                        &self.bytes[start..end]) {
                        Ok(s) => out.push_str(s),
                        Err(_) => {
                            return fail("bad_binary",
                                        "invalid UTF-8 in string")
                        }
                    }
                    self.pos = end;
                }
            }
            if out.len() > MAX_ENCODED_BYTES {
                return fail("binary_too_large",
                            "notation string exceeds size cap");
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, BinaryError> {
        if self.pos + 4 > self.bytes.len() {
            return fail("bad_binary", "truncated unicode escape");
        }
        let text = std::str::from_utf8(
            &self.bytes[self.pos..self.pos + 4])
            .map_err(|_| BinaryError {
                code: "bad_binary",
                message: "bad unicode escape".to_string(),
            })?;
        let value = u32::from_str_radix(text, 16).map_err(|_| {
            BinaryError {
                code: "bad_binary",
                message: "bad unicode escape".to_string(),
            }
        })?;
        self.pos += 4;
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Value, BinaryError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return fail("bad_binary", "malformed number"),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            // Plain floats are refused in the notation: spell
            // floats as $float_bits so no decimal rounding can
            // creep in (from_json_notation's rule).
            return fail("binary_float",
                        "plain notation floats are refused; \
                         use $float_bits");
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap_or("");
        let value: i128 = text.parse().map_err(|_| BinaryError {
            code: "binary_int_range",
            message: "plain notation int outside JSON safe range; \
                      use $int"
                .to_string(),
        })?;
        if !(-SAFE_JSON_INT..=SAFE_JSON_INT).contains(&value) {
            return fail("binary_int_range",
                        "plain notation int outside JSON safe \
                         range; use $int");
        }
        Ok(Value::Int(value))
    }

    fn parse_value(&mut self, depth: usize)
        -> Result<Value, BinaryError>
    {
        self.nodes += 1;
        if self.nodes > MAX_NOTATION_NODES {
            return fail("binary_too_large",
                        "notation exceeds node cap");
        }
        if depth > MAX_NOTATION_DEPTH {
            return fail("binary_too_deep",
                        "notation nesting exceeds depth cap");
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.literal("null")?;
                Ok(Value::Null)
            }
            Some(b't') => {
                self.literal("true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.literal("false")?;
                Ok(Value::Bool(false))
            }
            Some(b'"') => Ok(Value::Str(self.parse_string()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::List(items));
                }
                loop {
                    items.push(self.parse_value(depth + 1)?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Value::List(items));
                        }
                        _ => return fail("bad_binary",
                                         "malformed list"),
                    }
                }
            }
            Some(b'{') => self.parse_object(depth),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => fail("bad_binary", "malformed JSON notation"),
        }
    }

    fn parse_object(&mut self, depth: usize)
        -> Result<Value, BinaryError>
    {
        self.expect(b'{')?;
        let mut entries: Vec<(String, Value)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Dict(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect(b':')?;
            let value = self.parse_value(depth + 1)?;
            if entries.iter().any(|(k, _)| *k == key) {
                return fail("binary_noncanonical",
                            "duplicate key in notation object");
            }
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return fail("bad_binary", "malformed object"),
            }
        }
        // Tagged forms must be exact single-key objects.
        if entries.len() == 1 {
            let (tag, payload) = &entries[0];
            match tag.as_str() {
                "$int" => return parse_int_tag(payload),
                "$float_bits" => return parse_float_tag(payload),
                "$bytes" => return parse_bytes_tag(payload),
                "$dict" => return parse_dict_tag(payload),
                _ => {}
            }
        }
        Ok(Value::Dict(entries))
    }
}

fn parse_int_tag(payload: &Value) -> Result<Value, BinaryError> {
    let text = match payload {
        Value::Str(s) => s,
        _ => return fail("bad_binary", "malformed $int notation"),
    };
    if text.is_empty() || text.len() > 40 || text == "-"
        || text == "-0"
        || !text.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_digit() || (i == 0 && b == b'-')
        })
        || (text.trim_start_matches('-').len() > 1
            && text.trim_start_matches('-').starts_with('0'))
    {
        return fail("bad_binary", "malformed $int notation");
    }
    match text.parse::<i128>() {
        Ok(v) => Ok(Value::Int(v)),
        Err(_) => fail("bad_binary", "malformed $int notation"),
    }
}

fn parse_float_tag(payload: &Value) -> Result<Value, BinaryError> {
    let text = match payload {
        Value::Str(s) if s.len() == 16 => s,
        _ => return fail("bad_binary",
                         "malformed $float_bits notation"),
    };
    match u64::from_str_radix(text, 16) {
        Ok(bits) => Ok(Value::Float(f64::from_bits(bits))),
        Err(_) => fail("bad_binary",
                       "malformed $float_bits notation"),
    }
}

fn parse_bytes_tag(payload: &Value) -> Result<Value, BinaryError> {
    let text = match payload {
        Value::Str(s) => s,
        _ => return fail("bad_binary", "malformed $bytes notation"),
    };
    if text.len() > 2 * MAX_ENCODED_BYTES || text.len() % 2 != 0 {
        return fail("bad_binary", "malformed $bytes notation");
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => return fail("bad_binary",
                             "malformed $bytes notation"),
        }
    }
    Ok(Value::Bytes(out))
}

fn parse_dict_tag(payload: &Value) -> Result<Value, BinaryError> {
    let pairs = match payload {
        Value::List(items) => items,
        _ => return fail("bad_binary", "malformed $dict notation"),
    };
    let mut entries: Vec<(String, Value)> = Vec::new();
    for pair in pairs {
        match pair {
            Value::List(kv) if kv.len() == 2 => match &kv[0] {
                Value::Str(key) => {
                    if entries.iter().any(|(k, _)| k == key) {
                        return fail(
                            "binary_noncanonical",
                            "duplicate key in $dict notation");
                    }
                    entries.push((key.clone(), kv[1].clone()));
                }
                _ => return fail("bad_binary",
                                 "malformed $dict notation"),
            },
            _ => return fail("bad_binary",
                             "malformed $dict notation"),
        }
    }
    Ok(Value::Dict(entries))
}

pub fn notation_to_value(text: &str) -> Result<Value, BinaryError> {
    if text.len() > MAX_ENCODED_BYTES {
        return fail("binary_too_large",
                    "notation exceeds size cap");
    }
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return fail("bad_binary", "trailing data after notation");
    }
    encode(&value)?; // range/caps/float rules, one place
    Ok(value)
}

// ---------------------------------------------------------------------
// JSON notation serializer: Value -> text, like to_json_notation.
// ---------------------------------------------------------------------

fn escape_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

fn write_notation(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Int(v) => {
            if (-SAFE_JSON_INT..=SAFE_JSON_INT).contains(v) {
                out.push_str(&v.to_string());
            } else {
                out.push_str("{\"$int\":\"");
                out.push_str(&v.to_string());
                out.push_str("\"}");
            }
        }
        Value::Float(v) => {
            let normalised = if *v == 0.0 { 0.0 } else { *v };
            out.push_str(&format!(
                "{{\"$float_bits\":\"{:016x}\"}}",
                normalised.to_bits()));
        }
        Value::Str(s) => escape_string(out, s),
        Value::Bytes(b) => {
            out.push_str("{\"$bytes\":\"");
            for byte in b {
                out.push_str(&format!("{byte:02x}"));
            }
            out.push_str("\"}");
        }
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_notation(out, item);
            }
            out.push(']');
        }
        Value::Dict(entries) => {
            let tagged = entries.iter().any(|(k, _)| {
                matches!(k.as_str(),
                         "$int" | "$float_bits" | "$bytes" | "$dict")
            });
            if tagged {
                let mut sorted: Vec<&(String, Value)> =
                    entries.iter().collect();
                sorted.sort_by(|a, b| {
                    a.0.as_bytes().cmp(b.0.as_bytes())
                });
                out.push_str("{\"$dict\":[");
                for (i, (key, item)) in sorted.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('[');
                    escape_string(out, key);
                    out.push(',');
                    write_notation(out, item);
                    out.push(']');
                }
                out.push_str("]}");
            } else {
                out.push('{');
                for (i, (key, item)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    escape_string(out, key);
                    out.push(':');
                    write_notation(out, item);
                }
                out.push('}');
            }
        }
    }
}

pub fn value_to_notation(value: &Value) -> Result<String, BinaryError> {
    encode(value)?; // validate model/caps/range exactly once
    let mut out = String::new();
    write_notation(&mut out, value);
    Ok(out)
}

// ---------------------------------------------------------------------
// C ABI over linear memory.
// ---------------------------------------------------------------------

fn result_buffer(status: u32, payload: &[u8]) -> *mut u8 {
    let total = 8 + payload.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(total as u32).to_le_bytes());
    buf.extend_from_slice(&status.to_le_bytes());
    buf.extend_from_slice(payload);
    let boxed: Box<[u8]> = buf.into_boxed_slice();
    Box::leak(boxed).as_mut_ptr()
}

fn error_buffer(error: &BinaryError) -> *mut u8 {
    let mut text = String::from("{\"code\":");
    escape_string(&mut text, error.code);
    text.push_str(",\"error\":");
    escape_string(&mut text, &error.message);
    text.push('}');
    result_buffer(1, text.as_bytes())
}

unsafe fn input_slice<'a>(ptr: *const u8, len: usize)
    -> Result<&'a [u8], BinaryError>
{
    if len > MAX_ENCODED_BYTES {
        return fail("binary_too_large", "input exceeds size cap");
    }
    if ptr.is_null() && len > 0 {
        return fail("bad_binary", "null input pointer");
    }
    if len == 0 {
        return Ok(&[]);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

#[no_mangle]
pub extern "C" fn hum_wasm_abi_version() -> u32 {
    1
}

#[no_mangle]
pub extern "C" fn hum_wasm_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_ENCODED_BYTES {
        return std::ptr::null_mut();
    }
    let buf: Box<[u8]> = vec![0u8; len].into_boxed_slice();
    Box::leak(buf).as_mut_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn hum_wasm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 || len > MAX_ENCODED_BYTES {
        return;
    }
    let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    drop(unsafe { Box::from_raw(slice as *mut [u8]) });
}

#[no_mangle]
pub unsafe extern "C" fn hum_wasm_free_result(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let header = unsafe { std::slice::from_raw_parts(ptr, 8) };
    let total = u32::from_le_bytes([
        header[0], header[1], header[2], header[3],
    ]) as usize;
    if total < 8 || total > MAX_ENCODED_BYTES + 8 {
        return;
    }
    let slice =
        unsafe { std::slice::from_raw_parts_mut(ptr, total) };
    drop(unsafe { Box::from_raw(slice as *mut [u8]) });
}

/// mode: 0 canonical, 1 framed, 2 signing bytes.
#[no_mangle]
pub unsafe extern "C" fn hum_wasm_encode(
    ptr: *const u8, len: usize, mode: u32) -> *mut u8
{
    let result = (|| -> Result<Vec<u8>, BinaryError> {
        let input = unsafe { input_slice(ptr, len)? };
        let text = std::str::from_utf8(input).map_err(|_| {
            BinaryError {
                code: "bad_binary",
                message: "notation input is not UTF-8".to_string(),
            }
        })?;
        let value = notation_to_value(text)?;
        match mode {
            0 => encode(&value),
            1 => encode_framed(&value),
            2 => signing_bytes(&value),
            _ => fail("bad_binary", "unknown encode mode"),
        }
    })();
    match result {
        Ok(bytes) => result_buffer(0, &bytes),
        Err(e) => error_buffer(&e),
    }
}

/// mode: 0 plain, 1 framed. Output is JSON-notation text.
#[no_mangle]
pub unsafe extern "C" fn hum_wasm_decode(
    ptr: *const u8, len: usize, mode: u32) -> *mut u8
{
    let result = (|| -> Result<String, BinaryError> {
        let input = unsafe { input_slice(ptr, len)? };
        let value = match mode {
            0 => decode(input)?,
            1 => decode_framed(input)?,
            _ => return fail("bad_binary", "unknown decode mode"),
        };
        value_to_notation(&value)
    })();
    match result {
        Ok(text) => result_buffer(0, text.as_bytes()),
        Err(e) => error_buffer(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(notation: &str) -> Vec<u8> {
        let value = notation_to_value(notation).unwrap();
        let encoded = encode(&value).unwrap();
        let decoded = decode(&encoded).unwrap();
        assert_eq!(encode(&decoded).unwrap(), encoded);
        encoded
    }

    #[test]
    fn notation_vectors() {
        assert_eq!(roundtrip("null"), vec![0x00]);
        assert_eq!(roundtrip("true"), vec![0x02]);
        assert_eq!(roundtrip("{\"a\":1}").len(), 6);
        // $int beyond i64, $float_bits, $bytes, $dict tag escape.
        roundtrip("{\"$int\":\"170141183460469231731687303715884105727\"}");
        roundtrip("{\"$float_bits\":\"3fb999999999999a\"}");
        roundtrip("[{\"$bytes\":\"61\"},\"a\"]");
        roundtrip("{\"$dict\":[[\"$int\",\"not a tag\"]]}");
        roundtrip("{\"nested\":[1,\"x\",null,true,{\"k\":[]}]}");
        roundtrip("\"unicode \\u00e9 \\ud83d\\ude00\"");
    }

    #[test]
    fn notation_refusals() {
        for (text, code) in [
            ("1.5", "binary_float"),
            ("9007199254740992", "binary_int_range"),
            ("{\"a\":1,\"a\":2}", "binary_noncanonical"),
            ("{\"$int\":\"01\"}", "bad_binary"),
            ("{\"$bytes\":\"0\"}", "bad_binary"),
            ("[1,]", "bad_binary"),
            ("\"\\ud800\"", "bad_binary"),
            ("null null", "bad_binary"),
        ] {
            let err = notation_to_value(text).unwrap_err();
            assert_eq!(err.code, code, "{text}");
        }
    }

    #[test]
    fn notation_serializer_roundtrip() {
        for text in [
            "null", "false", "42", "\"ante\"",
            "{\"$int\":\"18446744073709551615\"}",
            "{\"$float_bits\":\"4004000000000000\"}",
            "{\"$bytes\":\"00fffe\"}",
            "{\"$dict\":[[\"$int\",\"not a tag\"]]}",
            "[1,\"a\",null,true]",
        ] {
            let value = notation_to_value(text).unwrap();
            let spelled = value_to_notation(&value).unwrap();
            let again = notation_to_value(&spelled).unwrap();
            assert_eq!(encode(&again).unwrap(),
                       encode(&value).unwrap(), "{text}");
        }
    }

    #[test]
    fn abi_roundtrip() {
        unsafe {
            assert_eq!(hum_wasm_abi_version(), 1);
            let input = b"{\"a\":1}";
            let ptr = hum_wasm_alloc(input.len());
            assert!(!ptr.is_null());
            std::ptr::copy_nonoverlapping(
                input.as_ptr(), ptr, input.len());
            let result = hum_wasm_encode(ptr, input.len(), 0);
            hum_wasm_dealloc(ptr, input.len());
            let header = std::slice::from_raw_parts(result, 8);
            let total = u32::from_le_bytes([
                header[0], header[1], header[2], header[3],
            ]) as usize;
            let status = u32::from_le_bytes([
                header[4], header[5], header[6], header[7],
            ]);
            assert_eq!(status, 0);
            let payload =
                std::slice::from_raw_parts(result.add(8),
                                           total - 8).to_vec();
            hum_wasm_free_result(result);
            assert_eq!(payload, encode(&notation_to_value(
                "{\"a\":1}").unwrap()).unwrap());
            // Refusal carries the structured code.
            let bad = b"1.5";
            let ptr = hum_wasm_alloc(bad.len());
            std::ptr::copy_nonoverlapping(
                bad.as_ptr(), ptr, bad.len());
            let result = hum_wasm_encode(ptr, bad.len(), 0);
            hum_wasm_dealloc(ptr, bad.len());
            let header = std::slice::from_raw_parts(result, 8);
            let total = u32::from_le_bytes([
                header[0], header[1], header[2], header[3],
            ]) as usize;
            let status = u32::from_le_bytes([
                header[4], header[5], header[6], header[7],
            ]);
            assert_eq!(status, 1);
            let payload = String::from_utf8(
                std::slice::from_raw_parts(result.add(8),
                                           total - 8).to_vec())
                .unwrap();
            hum_wasm_free_result(result);
            assert!(payload.contains("\"binary_float\""), "{payload}");
        }
    }
}
