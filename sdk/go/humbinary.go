// Package humbinary is the Go reference implementation of the .hum
// canonical binary encoding v1 (SPEC-v1.6-binary.md). Standard
// library only. Its bytes are identical to the Python reference
// (hum_binary.py) for every value; conformance/vectors.json pins
// that equality and the test suite runs this package against the
// golden vectors.
//
// Value model (Go spelling):
//
//	nil              null
//	bool             false / true
//	*big.Int         integer, signed 128-bit range enforced
//	int, int64,
//	uint64           integer (converted, range enforced)
//	float64          IEEE 754 binary64, finite only, -0.0 -> +0.0
//	string           UTF-8, unnormalised, must be valid UTF-8
//	[]byte           bytes (distinct from string)
//	[]any            list
//	map[string]any   dict, keys sorted by UTF-8 bytes
//
// Decode returns *big.Int for integers. The decoder is strict:
// overlong varints, duplicate/unsorted keys, trailing bytes,
// invalid UTF-8, reserved tags, NaN/infinity/-0.0 float patterns,
// and over-cap inputs are refused. Nothing is coerced or repaired.
package humbinary

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"unicode/utf8"
)

const (
	TagNull   = 0x00
	TagFalse  = 0x01
	TagTrue   = 0x02
	TagInt    = 0x03
	TagFloat  = 0x04
	TagString = 0x05
	TagBytes  = 0x06
	TagList   = 0x07
	TagDict   = 0x08
)

const (
	MaxEncodedBytes = 16_777_216
	MaxDepth        = 64
	MaxNodes        = 1_000_000
	MaxItems        = 1_000_000
	MaxKeyBytes     = 1_048_576
)

// FrameMagic / FrameVersion: optional transport framing.
var FrameMagic = []byte("HUMB")

const FrameVersion = 1

// DomainPrefix separates binary-canonical hashes/signatures from
// canonical-JSON ones.
var DomainPrefix = []byte(".hum/binary-canonical/v1\x00")

var (
	intMin = new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 127))
	intMax = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127),
		big.NewInt(1))
	zigzagMax = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128),
		big.NewInt(1))
)

// Error is a structured encoding failure; Code is stable and
// matches the Python BinaryError codes.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func appendUvarint(out []byte, v *big.Int) []byte {
	tmp := new(big.Int).Set(v)
	seven := big.NewInt(0x7f)
	for {
		b := byte(new(big.Int).And(tmp, seven).Int64())
		tmp.Rsh(tmp, 7)
		if tmp.Sign() == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func appendUvarint64(out []byte, v uint64) []byte {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

type encoder struct {
	out   []byte
	nodes int
}

func (e *encoder) emit(chunk []byte) error {
	e.out = append(e.out, chunk...)
	if len(e.out) > MaxEncodedBytes {
		return fail("binary_too_large", "encoded form exceeds size cap")
	}
	return nil
}

func (e *encoder) encode(value any, depth int) error {
	e.nodes++
	if e.nodes > MaxNodes {
		return fail("binary_too_large", "value exceeds node cap")
	}
	switch v := value.(type) {
	case nil:
		return e.emit([]byte{TagNull})
	case bool:
		if v {
			return e.emit([]byte{TagTrue})
		}
		return e.emit([]byte{TagFalse})
	case int:
		return e.encodeInt(big.NewInt(int64(v)))
	case int64:
		return e.encodeInt(big.NewInt(v))
	case uint64:
		return e.encodeInt(new(big.Int).SetUint64(v))
	case *big.Int:
		if v == nil {
			return fail("binary_type", "nil *big.Int is not a value")
		}
		return e.encodeInt(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fail("binary_float",
				"NaN and infinities have no canonical binary form")
		}
		if v == 0 {
			v = 0 // normalise -0.0 to +0.0
		}
		bits := math.Float64bits(v)
		chunk := []byte{TagFloat, byte(bits >> 56), byte(bits >> 48),
			byte(bits >> 40), byte(bits >> 32), byte(bits >> 24),
			byte(bits >> 16), byte(bits >> 8), byte(bits)}
		return e.emit(chunk)
	case string:
		if !utf8.ValidString(v) {
			return fail("binary_bad_utf8", "string is not valid UTF-8")
		}
		if err := e.emit(appendUvarint64([]byte{TagString},
			uint64(len(v)))); err != nil {
			return err
		}
		return e.emit([]byte(v))
	case []byte:
		if err := e.emit(appendUvarint64([]byte{TagBytes},
			uint64(len(v)))); err != nil {
			return err
		}
		return e.emit(v)
	case []any:
		if depth >= MaxDepth {
			return fail("binary_too_deep", "nesting exceeds depth cap")
		}
		if len(v) > MaxItems {
			return fail("binary_too_large", "list exceeds item cap")
		}
		if err := e.emit(appendUvarint64([]byte{TagList},
			uint64(len(v)))); err != nil {
			return err
		}
		for _, item := range v {
			if err := e.encode(item, depth+1); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		if depth >= MaxDepth {
			return fail("binary_too_deep", "nesting exceeds depth cap")
		}
		if len(v) > MaxItems {
			return fail("binary_too_large", "dict exceeds item cap")
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			if !utf8.ValidString(k) {
				return fail("binary_bad_utf8",
					"dict key is not valid UTF-8")
			}
			if len(k) > MaxKeyBytes {
				return fail("binary_too_large",
					"dict key exceeds size cap")
			}
			keys = append(keys, k)
		}
		sort.Strings(keys) // Go string order is byte order
		if err := e.emit(appendUvarint64([]byte{TagDict},
			uint64(len(keys)))); err != nil {
			return err
		}
		for _, k := range keys {
			if err := e.emit(appendUvarint64(nil,
				uint64(len(k)))); err != nil {
				return err
			}
			if err := e.emit([]byte(k)); err != nil {
				return err
			}
			if err := e.encode(v[k], depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return fail("binary_type",
			"value outside the .hum binary data model: %T", value)
	}
}

func (e *encoder) encodeInt(v *big.Int) error {
	if v.Cmp(intMin) < 0 || v.Cmp(intMax) > 0 {
		return fail("binary_int_range",
			"integer outside signed 128-bit range")
	}
	zigzag := new(big.Int)
	if v.Sign() >= 0 {
		zigzag.Lsh(v, 1)
	} else {
		zigzag.Lsh(new(big.Int).Neg(v), 1)
		zigzag.Sub(zigzag, big.NewInt(1))
	}
	return e.emit(appendUvarint([]byte{TagInt}, zigzag))
}

// Encode returns the canonical binary form of value.
func Encode(value any) ([]byte, error) {
	e := &encoder{}
	if err := e.encode(value, 0); err != nil {
		return nil, err
	}
	return e.out, nil
}

type decoder struct {
	data  []byte
	pos   int
	nodes int
}

func uvarintLen(v *big.Int) int {
	n := 1
	tmp := new(big.Int).Set(v)
	for tmp.Cmp(big.NewInt(0x80)) >= 0 {
		tmp.Rsh(tmp, 7)
		n++
	}
	return n
}

// readUvarint reads a minimal LEB128 uvarint <= limit.
func (d *decoder) readUvarint(limit *big.Int, what string) (*big.Int, error) {
	start := d.pos
	value := big.NewInt(0)
	for i := 0; i < 19; i++ {
		if d.pos >= len(d.data) {
			return nil, fail("binary_truncated", "truncated %s", what)
		}
		b := d.data[d.pos]
		d.pos++
		part := new(big.Int).Lsh(big.NewInt(int64(b&0x7f)),
			uint(7*i))
		value.Or(value, part)
		if b&0x80 == 0 {
			if d.pos-start != uvarintLen(value) {
				return nil, fail("binary_noncanonical",
					"non-minimal varint for %s", what)
			}
			if value.Cmp(limit) > 0 {
				return nil, fail("binary_too_large",
					"%s exceeds its cap", what)
			}
			return value, nil
		}
	}
	return nil, fail("binary_noncanonical", "varint for %s is overlong",
		what)
}

func (d *decoder) readCount(limit int64, what string) (int, error) {
	v, err := d.readUvarint(big.NewInt(limit), what)
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func (d *decoder) readBytes(n int, what string) ([]byte, error) {
	if n > len(d.data)-d.pos {
		return nil, fail("binary_truncated", "truncated %s", what)
	}
	raw := d.data[d.pos : d.pos+n]
	d.pos += n
	return raw, nil
}

func (d *decoder) readString(n int, what string) (string, []byte, error) {
	raw, err := d.readBytes(n, what)
	if err != nil {
		return "", nil, err
	}
	if !utf8.Valid(raw) {
		return "", nil, fail("binary_bad_utf8",
			"%s is not valid UTF-8", what)
	}
	return string(raw), raw, nil
}

func (d *decoder) decode(depth int) (any, error) {
	d.nodes++
	if d.nodes > MaxNodes {
		return nil, fail("binary_too_large", "value exceeds node cap")
	}
	if d.pos >= len(d.data) {
		return nil, fail("binary_truncated", "truncated value")
	}
	tag := d.data[d.pos]
	d.pos++
	switch tag {
	case TagNull:
		return nil, nil
	case TagFalse:
		return false, nil
	case TagTrue:
		return true, nil
	case TagInt:
		zigzag, err := d.readUvarint(zigzagMax, "integer")
		if err != nil {
			return nil, err
		}
		if zigzag.Bit(0) == 1 {
			v := new(big.Int).Add(zigzag, big.NewInt(1))
			v.Rsh(v, 1)
			return v.Neg(v), nil
		}
		return new(big.Int).Rsh(zigzag, 1), nil
	case TagFloat:
		raw, err := d.readBytes(8, "float")
		if err != nil {
			return nil, err
		}
		var bits uint64
		for _, b := range raw {
			bits = bits<<8 | uint64(b)
		}
		if (bits>>52)&0x7ff == 0x7ff {
			return nil, fail("binary_float",
				"NaN/infinity float pattern refused")
		}
		if bits == 0x8000000000000000 {
			return nil, fail("binary_noncanonical",
				"-0.0 is not canonical; +0.0 is the only zero")
		}
		return math.Float64frombits(bits), nil
	case TagString:
		n, err := d.readCount(MaxEncodedBytes, "string length")
		if err != nil {
			return nil, err
		}
		s, _, err := d.readString(n, "string")
		return s, err
	case TagBytes:
		n, err := d.readCount(MaxEncodedBytes, "bytes length")
		if err != nil {
			return nil, err
		}
		raw, err := d.readBytes(n, "bytes")
		if err != nil {
			return nil, err
		}
		return append([]byte{}, raw...), nil
	case TagList:
		if depth >= MaxDepth {
			return nil, fail("binary_too_deep",
				"nesting exceeds depth cap")
		}
		count, err := d.readCount(MaxItems, "list count")
		if err != nil {
			return nil, err
		}
		if count > len(d.data)-d.pos {
			return nil, fail("binary_truncated", "truncated list")
		}
		out := make([]any, 0, count)
		for i := 0; i < count; i++ {
			item, err := d.decode(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, item)
		}
		return out, nil
	case TagDict:
		if depth >= MaxDepth {
			return nil, fail("binary_too_deep",
				"nesting exceeds depth cap")
		}
		count, err := d.readCount(MaxItems, "dict count")
		if err != nil {
			return nil, err
		}
		if count > 0 && count > (len(d.data)-d.pos)/2 {
			return nil, fail("binary_truncated", "truncated dict")
		}
		out := make(map[string]any, count)
		var prev []byte
		for i := 0; i < count; i++ {
			keyLen, err := d.readCount(MaxKeyBytes, "key length")
			if err != nil {
				return nil, err
			}
			key, rawKey, err := d.readString(keyLen, "dict key")
			if err != nil {
				return nil, err
			}
			if prev != nil && bytes.Compare(rawKey, prev) <= 0 {
				return nil, fail("binary_noncanonical",
					"dict keys must be strictly increasing by UTF-8 bytes")
			}
			prev = append([]byte{}, rawKey...)
			item, err := d.decode(depth + 1)
			if err != nil {
				return nil, err
			}
			out[key] = item
		}
		return out, nil
	default:
		return nil, fail("binary_bad_tag",
			"unknown/reserved tag 0x%02x", tag)
	}
}

// Decode strictly decodes canonical binary data.
func Decode(data []byte) (any, error) {
	if len(data) > MaxEncodedBytes {
		return nil, fail("binary_too_large",
			"encoded form exceeds size cap")
	}
	if len(data) == 0 {
		return nil, fail("binary_truncated", "empty input is not a value")
	}
	d := &decoder{data: data}
	value, err := d.decode(0)
	if err != nil {
		return nil, err
	}
	if d.pos != len(d.data) {
		return nil, fail("binary_trailing",
			"trailing bytes after top-level value")
	}
	return value, nil
}

// EncodeFramed wraps Encode in HUMB transport framing.
func EncodeFramed(value any) ([]byte, error) {
	payload, err := Encode(value)
	if err != nil {
		return nil, err
	}
	out := append([]byte{}, FrameMagic...)
	out = append(out, FrameVersion)
	out = appendUvarint64(out, uint64(len(payload)))
	return append(out, payload...), nil
}

// DecodeFramed strictly decodes HUMB-framed data.
func DecodeFramed(data []byte) (any, error) {
	header := len(FrameMagic) + 1
	if len(data) < header+1 ||
		!bytes.Equal(data[:len(FrameMagic)], FrameMagic) {
		return nil, fail("bad_binary_frame", "missing HUMB frame magic")
	}
	if data[len(FrameMagic)] != FrameVersion {
		return nil, fail("bad_binary_frame",
			"unknown frame version %d", data[len(FrameMagic)])
	}
	d := &decoder{data: data, pos: header}
	length, err := d.readCount(MaxEncodedBytes, "frame length")
	if err != nil {
		var be *Error
		if errors.As(err, &be) {
			return nil, &Error{Code: "bad_binary_frame",
				Message: be.Message}
		}
		return nil, err
	}
	if len(data)-d.pos != length {
		return nil, fail("bad_binary_frame",
			"frame length does not match remaining bytes")
	}
	return Decode(data[d.pos:])
}

// SigningBytes returns DomainPrefix + Encode(value): the exact
// bytes a hash/signature over the binary canonical form covers.
func SigningBytes(value any) ([]byte, error) {
	encoded, err := Encode(value)
	if err != nil {
		return nil, err
	}
	return append(append([]byte{}, DomainPrefix...), encoded...), nil
}
