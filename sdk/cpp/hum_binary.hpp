// C++ reference implementation of the .hum canonical binary
// encoding v1 (SPEC-v1.6-binary.md). Header-only C++17, standard
// library only: integers cover the format's full signed 128-bit
// range without a compiler-specific __int128 (magnitude is four
// 32-bit limbs), floats are double bit patterns. Bytes are
// identical to the Python reference (hum_binary.py) for every
// value, pinned by conformance/vectors.json and executed by
// tools/conformance_runner.py (--only cpp).
//
// The decoder is strict: overlong varints, duplicate/unsorted
// keys, trailing bytes, invalid UTF-8, reserved tags,
// NaN/infinity/-0.0 float patterns, and over-cap inputs are
// refused with a hum_binary::BinaryError whose code matches the
// Python codes. Nothing is coerced or repaired. The encoder
// likewise refuses non-finite floats, invalid UTF-8 strings/keys,
// duplicate dict keys, and over-cap values.
//
// Include it directly:
//
//   #include "hum_binary.hpp"
//   auto bytes = hum_binary::encode(
//       hum_binary::Value::dict({{"a", hum_binary::Value::integer(1)}}));
//
// No cryptography is implemented here; signing_bytes() only
// returns the domain-separated bytes a hash/signature covers.

#ifndef HUM_BINARY_HPP
#define HUM_BINARY_HPP

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <string>
#include <utility>
#include <vector>

namespace hum_binary {

inline constexpr std::size_t kMaxEncodedBytes = 16777216;
inline constexpr std::size_t kMaxDepth = 64;
inline constexpr std::size_t kMaxNodes = 1000000;
inline constexpr std::size_t kMaxItems = 1000000;
inline constexpr std::size_t kMaxKeyBytes = 1048576;

inline constexpr std::uint8_t kFrameMagic[4] = {'H', 'U', 'M', 'B'};
inline constexpr std::uint8_t kFrameVersion = 1;

// Domain-separation prefix for hashes/signatures over the binary
// canonical form; disjoint from the canonical-JSON domain.
inline constexpr char kDomainPrefix[] = ".hum/binary-canonical/v1";
inline constexpr std::size_t kDomainPrefixBytes =
    sizeof(kDomainPrefix);  // includes the terminating NUL byte

/// Structured failure; `code` is stable across implementations.
struct BinaryError : std::exception {
    std::string code;
    std::string message;

    BinaryError(std::string error_code, std::string error_message)
        : code(std::move(error_code)),
          message(std::move(error_message)) {}

    const char* what() const noexcept override {
        return message.c_str();
    }
};

namespace detail {

[[noreturn]] inline void fail(const char* code,
                              const std::string& message) {
    throw BinaryError(code, message);
}

// Unsigned 128-bit magnitude as little-endian 32-bit limbs, so the
// full format integer range works in portable C++17.
using Limbs = std::array<std::uint32_t, 4>;

inline bool limbs_is_zero(const Limbs& limbs) {
    return limbs[0] == 0 && limbs[1] == 0 && limbs[2] == 0 &&
           limbs[3] == 0;
}

inline int limbs_compare(const Limbs& a, const Limbs& b) {
    for (int i = 3; i >= 0; --i) {
        if (a[static_cast<std::size_t>(i)] !=
            b[static_cast<std::size_t>(i)]) {
            return a[static_cast<std::size_t>(i)] <
                           b[static_cast<std::size_t>(i)]
                       ? -1
                       : 1;
        }
    }
    return 0;
}

// 2^127 as limbs (the magnitude of the format's minimum integer).
inline Limbs limbs_two_pow_127() {
    return Limbs{0, 0, 0, 0x80000000u};
}

inline Limbs limbs_shift_left_1(const Limbs& limbs) {
    Limbs out{0, 0, 0, 0};
    std::uint32_t carry = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        out[i] = (limbs[i] << 1) | carry;
        carry = limbs[i] >> 31;
    }
    return out;
}

inline Limbs limbs_shift_right_1(const Limbs& limbs) {
    Limbs out{0, 0, 0, 0};
    std::uint32_t carry = 0;
    for (int i = 3; i >= 0; --i) {
        std::size_t index = static_cast<std::size_t>(i);
        out[index] = (limbs[index] >> 1) | (carry << 31);
        carry = limbs[index] & 1u;
    }
    return out;
}

// Caller guarantees limbs is nonzero.
inline Limbs limbs_minus_1(Limbs limbs) {
    for (std::size_t i = 0; i < 4; ++i) {
        if (limbs[i] != 0) {
            limbs[i] -= 1;
            return limbs;
        }
        limbs[i] = 0xffffffffu;
    }
    return limbs;
}

inline Limbs limbs_plus_1(Limbs limbs) {
    for (std::size_t i = 0; i < 4; ++i) {
        limbs[i] += 1;
        if (limbs[i] != 0) return limbs;
    }
    return limbs;
}

inline void push_uvarint(std::vector<std::uint8_t>& out,
                         Limbs value) {
    for (;;) {
        std::uint8_t byte =
            static_cast<std::uint8_t>(value[0] & 0x7fu);
        // value >>= 7
        Limbs shifted{0, 0, 0, 0};
        for (std::size_t i = 0; i < 4; ++i) {
            std::uint32_t high = 0;
            if (i + 1 < 4) {
                high = value[i + 1] << (32 - 7);
            }
            shifted[i] = (value[i] >> 7) | high;
        }
        value = shifted;
        if (limbs_is_zero(value)) {
            out.push_back(byte);
            return;
        }
        out.push_back(static_cast<std::uint8_t>(byte | 0x80u));
    }
}

inline void push_uvarint_size(std::vector<std::uint8_t>& out,
                              std::size_t value) {
    Limbs limbs{static_cast<std::uint32_t>(value),
                static_cast<std::uint32_t>(
                    static_cast<std::uint64_t>(value) >> 32),
                0, 0};
    push_uvarint(out, limbs);
}

// Strict UTF-8: overlong forms, encoded surrogates, code points
// above U+10FFFF, and truncated sequences are all refused.
inline bool valid_utf8(const std::uint8_t* data, std::size_t size) {
    std::size_t i = 0;
    while (i < size) {
        std::uint8_t lead = data[i];
        if (lead < 0x80) {
            ++i;
            continue;
        }
        std::size_t length = 0;
        std::uint32_t code_point = 0;
        std::uint32_t minimum = 0;
        if (lead >= 0xc2 && lead <= 0xdf) {
            length = 2;
            code_point = lead & 0x1fu;
            minimum = 0x80;
        } else if (lead >= 0xe0 && lead <= 0xef) {
            length = 3;
            code_point = lead & 0x0fu;
            minimum = 0x800;
        } else if (lead >= 0xf0 && lead <= 0xf4) {
            length = 4;
            code_point = lead & 0x07u;
            minimum = 0x10000;
        } else {
            return false;  // 0x80-0xc1 and 0xf5-0xff never lead
        }
        if (i + length > size) return false;
        for (std::size_t j = 1; j < length; ++j) {
            std::uint8_t cont = data[i + j];
            if ((cont & 0xc0u) != 0x80u) return false;
            code_point = (code_point << 6) | (cont & 0x3fu);
        }
        if (code_point < minimum || code_point > 0x10ffffu ||
            (code_point >= 0xd800u && code_point <= 0xdfffu)) {
            return false;
        }
        i += length;
    }
    return true;
}

inline bool valid_utf8(const std::string& text) {
    return valid_utf8(
        reinterpret_cast<const std::uint8_t*>(text.data()),
        text.size());
}

}  // namespace detail

/// A value in the .hum binary data model. Dict entries are sorted
/// by UTF-8 key bytes on encode (duplicates refused) and returned
/// in canonical order on decode.
class Value {
public:
    enum class Type {
        Null,
        Bool,
        Int,
        Float,
        String,
        Bytes,
        List,
        Dict,
    };

    using List = std::vector<Value>;
    using Dict = std::vector<std::pair<std::string, Value>>;

    Value() = default;  // null

    static Value null() { return Value(); }

    static Value boolean(bool value) {
        Value out;
        out.type_ = Type::Bool;
        out.bool_ = value;
        return out;
    }

    static Value integer(std::int64_t value) {
        Value out;
        out.type_ = Type::Int;
        out.int_negative_ = value < 0;
        std::uint64_t magnitude =
            value < 0
                ? static_cast<std::uint64_t>(-(value + 1)) + 1
                : static_cast<std::uint64_t>(value);
        out.int_limbs_ = detail::Limbs{
            static_cast<std::uint32_t>(magnitude),
            static_cast<std::uint32_t>(magnitude >> 32), 0, 0};
        if (magnitude == 0) out.int_negative_ = false;
        return out;
    }

    // Full-range integer from decimal text, e.g. the format's
    // minimum "-170141183460469231731687303715884105728".
    // Malformed text and out-of-range values throw BinaryError
    // (binary_too_large for range); nothing is clamped.
    static Value integer_decimal(const std::string& text) {
        std::size_t pos = 0;
        bool negative = false;
        if (pos < text.size() && text[pos] == '-') {
            negative = true;
            ++pos;
        }
        if (pos >= text.size()) {
            detail::fail("binary_too_large",
                         "integer text has no digits");
        }
        detail::Limbs limbs{0, 0, 0, 0};
        for (; pos < text.size(); ++pos) {
            char ch = text[pos];
            if (ch < '0' || ch > '9') {
                detail::fail("binary_too_large",
                             "integer text is not decimal");
            }
            // limbs = limbs * 10 + digit, with overflow refused.
            std::uint64_t carry = static_cast<std::uint64_t>(ch - '0');
            for (std::size_t i = 0; i < 4; ++i) {
                std::uint64_t next =
                    static_cast<std::uint64_t>(limbs[i]) * 10 + carry;
                limbs[i] = static_cast<std::uint32_t>(next);
                carry = next >> 32;
            }
            if (carry != 0) {
                detail::fail("binary_too_large",
                             "integer exceeds the format range");
            }
        }
        detail::Limbs limit = detail::limbs_two_pow_127();
        int compared = detail::limbs_compare(limbs, limit);
        if (compared > 0 || (compared == 0 && !negative)) {
            detail::fail("binary_too_large",
                         "integer exceeds the format range");
        }
        Value out;
        out.type_ = Type::Int;
        out.int_limbs_ = limbs;
        out.int_negative_ =
            negative && !detail::limbs_is_zero(limbs);
        return out;
    }

    static Value floating(double value) {
        Value out;
        out.type_ = Type::Float;
        out.float_ = value;
        return out;
    }

    static Value string(std::string value) {
        Value out;
        out.type_ = Type::String;
        out.string_ = std::move(value);
        return out;
    }

    static Value bytes(std::vector<std::uint8_t> value) {
        Value out;
        out.type_ = Type::Bytes;
        out.bytes_ = std::move(value);
        return out;
    }

    static Value list(List value) {
        Value out;
        out.type_ = Type::List;
        out.list_ = std::move(value);
        return out;
    }

    static Value dict(Dict value) {
        Value out;
        out.type_ = Type::Dict;
        out.dict_ = std::move(value);
        return out;
    }

    Type type() const { return type_; }
    bool as_bool() const { return bool_; }
    double as_float() const { return float_; }
    const std::string& as_string() const { return string_; }
    const std::vector<std::uint8_t>& as_bytes() const {
        return bytes_;
    }
    const List& as_list() const { return list_; }
    const Dict& as_dict() const { return dict_; }

    // Exact decimal spelling of an Int value ("0" for other types
    // is never returned: non-Int values throw BinaryError).
    std::string int_decimal() const {
        if (type_ != Type::Int) {
            detail::fail("binary_bad_tag",
                         "int_decimal() on a non-integer value");
        }
        if (detail::limbs_is_zero(int_limbs_)) return "0";
        detail::Limbs limbs = int_limbs_;
        std::string digits;
        while (!detail::limbs_is_zero(limbs)) {
            std::uint64_t remainder = 0;
            for (int i = 3; i >= 0; --i) {
                std::size_t index = static_cast<std::size_t>(i);
                std::uint64_t current =
                    (remainder << 32) | limbs[index];
                limbs[index] =
                    static_cast<std::uint32_t>(current / 10);
                remainder = current % 10;
            }
            digits.push_back(
                static_cast<char>('0' + remainder));
        }
        if (int_negative_) digits.push_back('-');
        std::reverse(digits.begin(), digits.end());
        return digits;
    }

    bool operator==(const Value& other) const {
        if (type_ != other.type_) return false;
        switch (type_) {
        case Type::Null:
            return true;
        case Type::Bool:
            return bool_ == other.bool_;
        case Type::Int:
            return int_negative_ == other.int_negative_ &&
                   int_limbs_ == other.int_limbs_;
        case Type::Float: {
            std::uint64_t a = 0;
            std::uint64_t b = 0;
            std::memcpy(&a, &float_, sizeof a);
            std::memcpy(&b, &other.float_, sizeof b);
            return a == b;
        }
        case Type::String:
            return string_ == other.string_;
        case Type::Bytes:
            return bytes_ == other.bytes_;
        case Type::List:
            return list_ == other.list_;
        case Type::Dict:
            return dict_ == other.dict_;
        }
        return false;
    }
    bool operator!=(const Value& other) const {
        return !(*this == other);
    }

private:
    Type type_ = Type::Null;
    bool bool_ = false;
    bool int_negative_ = false;
    detail::Limbs int_limbs_{0, 0, 0, 0};
    double float_ = 0.0;
    std::string string_;
    std::vector<std::uint8_t> bytes_;
    List list_;
    Dict dict_;

    friend struct Encoder;
    friend struct Decoder;
};

struct Encoder {
    std::vector<std::uint8_t> out;
    std::size_t nodes = 0;

    void emit(const std::uint8_t* data, std::size_t size) {
        out.insert(out.end(), data, data + size);
        if (out.size() > kMaxEncodedBytes) {
            detail::fail("binary_too_large",
                         "encoded form exceeds size cap");
        }
    }
    void emit_byte(std::uint8_t byte) { emit(&byte, 1); }
    void emit_chunk(const std::vector<std::uint8_t>& chunk) {
        emit(chunk.data(), chunk.size());
    }

    void encode(const Value& value, std::size_t depth) {
        ++nodes;
        if (nodes > kMaxNodes) {
            detail::fail("binary_too_large",
                         "value exceeds node cap");
        }
        switch (value.type_) {
        case Value::Type::Null:
            emit_byte(0x00);
            return;
        case Value::Type::Bool:
            emit_byte(value.bool_ ? 0x02 : 0x01);
            return;
        case Value::Type::Int: {
            detail::Limbs zigzag =
                detail::limbs_shift_left_1(value.int_limbs_);
            if (value.int_negative_) {
                zigzag = detail::limbs_minus_1(zigzag);
            }
            std::vector<std::uint8_t> chunk{0x03};
            detail::push_uvarint(chunk, zigzag);
            emit_chunk(chunk);
            return;
        }
        case Value::Type::Float: {
            if (std::isnan(value.float_) ||
                std::isinf(value.float_)) {
                detail::fail(
                    "binary_float",
                    "NaN and infinities have no canonical "
                    "binary form");
            }
            double normalised =
                value.float_ == 0.0 ? 0.0 : value.float_;
            std::uint64_t bits = 0;
            std::memcpy(&bits, &normalised, sizeof bits);
            std::uint8_t chunk[9];
            chunk[0] = 0x04;
            for (int i = 0; i < 8; ++i) {
                chunk[1 + i] = static_cast<std::uint8_t>(
                    bits >> (56 - 8 * i));
            }
            emit(chunk, sizeof chunk);
            return;
        }
        case Value::Type::String: {
            if (!detail::valid_utf8(value.string_)) {
                detail::fail("binary_bad_utf8",
                             "string is not valid UTF-8");
            }
            std::vector<std::uint8_t> chunk{0x05};
            detail::push_uvarint_size(chunk, value.string_.size());
            emit_chunk(chunk);
            emit(reinterpret_cast<const std::uint8_t*>(
                     value.string_.data()),
                 value.string_.size());
            return;
        }
        case Value::Type::Bytes: {
            std::vector<std::uint8_t> chunk{0x06};
            detail::push_uvarint_size(chunk, value.bytes_.size());
            emit_chunk(chunk);
            emit(value.bytes_.data(), value.bytes_.size());
            return;
        }
        case Value::Type::List: {
            if (depth >= kMaxDepth) {
                detail::fail("binary_too_deep",
                             "nesting exceeds depth cap");
            }
            if (value.list_.size() > kMaxItems) {
                detail::fail("binary_too_large",
                             "list exceeds item cap");
            }
            std::vector<std::uint8_t> chunk{0x07};
            detail::push_uvarint_size(chunk, value.list_.size());
            emit_chunk(chunk);
            for (const Value& item : value.list_) {
                encode(item, depth + 1);
            }
            return;
        }
        case Value::Type::Dict: {
            if (depth >= kMaxDepth) {
                detail::fail("binary_too_deep",
                             "nesting exceeds depth cap");
            }
            if (value.dict_.size() > kMaxItems) {
                detail::fail("binary_too_large",
                             "dict exceeds item cap");
            }
            std::vector<const Value::Dict::value_type*> sorted;
            sorted.reserve(value.dict_.size());
            for (const auto& entry : value.dict_) {
                sorted.push_back(&entry);
            }
            // std::string comparison is by unsigned byte values.
            std::sort(sorted.begin(), sorted.end(),
                      [](const Value::Dict::value_type* a,
                         const Value::Dict::value_type* b) {
                          return a->first < b->first;
                      });
            for (std::size_t i = 1; i < sorted.size(); ++i) {
                if (sorted[i - 1]->first == sorted[i]->first) {
                    detail::fail("binary_noncanonical",
                                 "duplicate dict key");
                }
            }
            std::vector<std::uint8_t> chunk{0x08};
            detail::push_uvarint_size(chunk, sorted.size());
            emit_chunk(chunk);
            for (const auto* entry : sorted) {
                if (entry->first.size() > kMaxKeyBytes) {
                    detail::fail("binary_too_large",
                                 "dict key exceeds size cap");
                }
                if (!detail::valid_utf8(entry->first)) {
                    detail::fail("binary_bad_utf8",
                                 "dict key is not valid UTF-8");
                }
                std::vector<std::uint8_t> header;
                detail::push_uvarint_size(header,
                                          entry->first.size());
                emit_chunk(header);
                emit(reinterpret_cast<const std::uint8_t*>(
                         entry->first.data()),
                     entry->first.size());
                encode(entry->second, depth + 1);
            }
            return;
        }
        }
    }
};

/// Encode a value to its canonical binary form.
inline std::vector<std::uint8_t> encode(const Value& value) {
    Encoder encoder;
    encoder.encode(value, 0);
    return encoder.out;
}

struct Decoder {
    const std::uint8_t* data;
    std::size_t size;
    std::size_t pos = 0;
    std::size_t nodes = 0;

    std::size_t remaining() const { return size - pos; }

    // limit is a small cap, or nullptr for the full u128 range
    // (the integer payload, where every value is in range).
    detail::Limbs read_uvarint(const std::size_t* limit,
                               const char* what) {
        std::size_t start = pos;
        detail::Limbs value{0, 0, 0, 0};
        for (int i = 0; i < 19; ++i) {
            if (pos >= size) {
                detail::fail("binary_truncated",
                             std::string("truncated ") + what);
            }
            std::uint8_t byte = data[pos];
            ++pos;
            // 19 bytes * 7 bits = 133; bits beyond 128 exceed
            // every limit. Checked before shifting so overflow
            // cannot wrap into a small value.
            if (i == 18 && (byte & 0x7fu) > 0x03u) {
                if ((byte & 0x80u) != 0) {
                    detail::fail(
                        "binary_noncanonical",
                        std::string("varint for ") + what +
                            " is overlong");
                }
                detail::fail("binary_too_large",
                             std::string(what) +
                                 " exceeds its cap");
            }
            // value |= (byte & 0x7f) << (7 * i)
            int shift = 7 * i;
            std::size_t limb = static_cast<std::size_t>(shift / 32);
            int offset = shift % 32;
            std::uint32_t low =
                static_cast<std::uint32_t>(byte & 0x7fu) << offset;
            value[limb] |= low;
            if (offset > 25 && limb + 1 < 4) {
                value[limb + 1] |=
                    static_cast<std::uint32_t>(byte & 0x7fu) >>
                    (32 - offset);
            }
            if ((byte & 0x80u) == 0) {
                std::size_t minimal = 1;
                detail::Limbs rest = value;
                for (;;) {
                    // rest >>= 7 until zero
                    detail::Limbs shifted{0, 0, 0, 0};
                    for (std::size_t j = 0; j < 4; ++j) {
                        std::uint32_t high = 0;
                        if (j + 1 < 4) {
                            high = rest[j + 1] << (32 - 7);
                        }
                        shifted[j] = (rest[j] >> 7) | high;
                    }
                    rest = shifted;
                    if (detail::limbs_is_zero(rest)) break;
                    ++minimal;
                }
                if (pos - start != minimal) {
                    detail::fail(
                        "binary_noncanonical",
                        std::string("non-minimal varint for ") +
                            what);
                }
                if (limit != nullptr) {
                    detail::Limbs cap{
                        static_cast<std::uint32_t>(*limit),
                        static_cast<std::uint32_t>(
                            static_cast<std::uint64_t>(*limit) >>
                            32),
                        0, 0};
                    if (detail::limbs_compare(value, cap) > 0) {
                        detail::fail("binary_too_large",
                                     std::string(what) +
                                         " exceeds its cap");
                    }
                }
                return value;
            }
        }
        detail::fail("binary_noncanonical",
                     std::string("varint for ") + what +
                         " is overlong");
    }

    std::size_t read_count(std::size_t limit, const char* what) {
        detail::Limbs value = read_uvarint(&limit, what);
        return static_cast<std::size_t>(
            static_cast<std::uint64_t>(value[0]) |
            (static_cast<std::uint64_t>(value[1]) << 32));
    }

    const std::uint8_t* read_bytes(std::size_t count,
                                   const char* what) {
        if (count > remaining()) {
            detail::fail("binary_truncated",
                         std::string("truncated ") + what);
        }
        const std::uint8_t* raw = data + pos;
        pos += count;
        return raw;
    }

    std::string read_string(std::size_t count, const char* what,
                            const std::uint8_t** raw_out) {
        const std::uint8_t* raw = read_bytes(count, what);
        if (!detail::valid_utf8(raw, count)) {
            detail::fail("binary_bad_utf8",
                         std::string(what) +
                             " is not valid UTF-8");
        }
        if (raw_out != nullptr) *raw_out = raw;
        return std::string(
            reinterpret_cast<const char*>(raw), count);
    }

    Value decode(std::size_t depth) {
        ++nodes;
        if (nodes > kMaxNodes) {
            detail::fail("binary_too_large",
                         "value exceeds node cap");
        }
        if (pos >= size) {
            detail::fail("binary_truncated", "truncated value");
        }
        std::uint8_t tag = data[pos];
        ++pos;
        switch (tag) {
        case 0x00:
            return Value::null();
        case 0x01:
            return Value::boolean(false);
        case 0x02:
            return Value::boolean(true);
        case 0x03: {
            detail::Limbs zigzag = read_uvarint(nullptr, "integer");
            Value out;
            out.type_ = Value::Type::Int;
            if ((zigzag[0] & 1u) != 0) {
                out.int_negative_ = true;
                out.int_limbs_ = detail::limbs_plus_1(
                    detail::limbs_shift_right_1(zigzag));
            } else {
                out.int_limbs_ =
                    detail::limbs_shift_right_1(zigzag);
            }
            return out;
        }
        case 0x04: {
            const std::uint8_t* raw = read_bytes(8, "float");
            std::uint64_t bits = 0;
            for (int i = 0; i < 8; ++i) {
                bits = (bits << 8) | raw[i];
            }
            if (((bits >> 52) & 0x7ffu) == 0x7ffu) {
                detail::fail(
                    "binary_float",
                    "NaN/infinity float pattern refused");
            }
            if (bits == 0x8000000000000000ull) {
                detail::fail(
                    "binary_noncanonical",
                    "-0.0 is not canonical; +0.0 is the only zero");
            }
            double value = 0.0;
            std::memcpy(&value, &bits, sizeof value);
            return Value::floating(value);
        }
        case 0x05: {
            std::size_t count =
                read_count(kMaxEncodedBytes, "string length");
            return Value::string(
                read_string(count, "string", nullptr));
        }
        case 0x06: {
            std::size_t count =
                read_count(kMaxEncodedBytes, "bytes length");
            const std::uint8_t* raw = read_bytes(count, "bytes");
            return Value::bytes(
                std::vector<std::uint8_t>(raw, raw + count));
        }
        case 0x07: {
            if (depth >= kMaxDepth) {
                detail::fail("binary_too_deep",
                             "nesting exceeds depth cap");
            }
            std::size_t count =
                read_count(kMaxItems, "list count");
            if (count > remaining()) {
                detail::fail("binary_truncated", "truncated list");
            }
            Value::List out;
            out.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                out.push_back(decode(depth + 1));
            }
            return Value::list(std::move(out));
        }
        case 0x08: {
            if (depth >= kMaxDepth) {
                detail::fail("binary_too_deep",
                             "nesting exceeds depth cap");
            }
            std::size_t count =
                read_count(kMaxItems, "dict count");
            if (count > 0 && count > remaining() / 2) {
                detail::fail("binary_truncated", "truncated dict");
            }
            Value::Dict out;
            out.reserve(count);
            const std::uint8_t* previous = nullptr;
            std::size_t previous_size = 0;
            for (std::size_t i = 0; i < count; ++i) {
                std::size_t key_size =
                    read_count(kMaxKeyBytes, "key length");
                const std::uint8_t* raw_key = nullptr;
                std::string key = read_string(
                    key_size, "dict key", &raw_key);
                if (previous != nullptr) {
                    std::size_t shared = previous_size < key_size
                                             ? previous_size
                                             : key_size;
                    int compared =
                        shared == 0
                            ? 0
                            : std::memcmp(raw_key, previous,
                                          shared);
                    if (compared == 0) {
                        compared = key_size < previous_size
                                       ? -1
                                       : (key_size > previous_size
                                              ? 1
                                              : 0);
                    }
                    if (compared <= 0) {
                        detail::fail(
                            "binary_noncanonical",
                            "dict keys must be strictly "
                            "increasing by UTF-8 bytes");
                    }
                }
                previous = raw_key;
                previous_size = key_size;
                Value item = decode(depth + 1);
                out.emplace_back(std::move(key),
                                 std::move(item));
            }
            return Value::dict(std::move(out));
        }
        default: {
            const char* digits = "0123456789abcdef";
            std::string message = "unknown/reserved tag 0x";
            message.push_back(digits[tag >> 4]);
            message.push_back(digits[tag & 0x0f]);
            detail::fail("binary_bad_tag", message);
        }
        }
    }
};

/// Strictly decode canonical binary data.
inline Value decode(const std::uint8_t* data, std::size_t size) {
    if (size > kMaxEncodedBytes) {
        detail::fail("binary_too_large",
                     "encoded form exceeds size cap");
    }
    if (size == 0) {
        detail::fail("binary_truncated",
                     "empty input is not a value");
    }
    Decoder decoder{data, size};
    Value value = decoder.decode(0);
    if (decoder.pos != size) {
        detail::fail("binary_trailing",
                     "trailing bytes after top-level value");
    }
    return value;
}

inline Value decode(const std::vector<std::uint8_t>& data) {
    return decode(data.data(), data.size());
}

/// Wrap a value in HUMB transport framing.
inline std::vector<std::uint8_t> encode_framed(
    const Value& value) {
    std::vector<std::uint8_t> payload = encode(value);
    std::vector<std::uint8_t> out;
    out.reserve(payload.size() + 8);
    out.insert(out.end(), kFrameMagic, kFrameMagic + 4);
    out.push_back(kFrameVersion);
    detail::push_uvarint_size(out, payload.size());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

/// Strictly decode HUMB-framed data.
inline Value decode_framed(const std::uint8_t* data,
                           std::size_t size) {
    if (size < 6 ||
        std::memcmp(data, kFrameMagic, 4) != 0) {
        detail::fail("bad_binary_frame",
                     "missing HUMB frame magic");
    }
    if (data[4] != kFrameVersion) {
        detail::fail("bad_binary_frame",
                     "unknown frame version " +
                         std::to_string(data[4]));
    }
    Decoder decoder{data, size};
    decoder.pos = 5;
    std::size_t length = 0;
    try {
        length = decoder.read_count(kMaxEncodedBytes,
                                    "frame length");
    } catch (const BinaryError& error) {
        throw BinaryError("bad_binary_frame", error.message);
    }
    if (decoder.remaining() != length) {
        detail::fail("bad_binary_frame",
                     "frame length does not match remaining "
                     "bytes");
    }
    return decode(data + decoder.pos, length);
}

inline Value decode_framed(
    const std::vector<std::uint8_t>& data) {
    return decode_framed(data.data(), data.size());
}

/// The exact bytes a hash/signature over the binary canonical
/// form covers: domain prefix (with its NUL) + encode(value).
inline std::vector<std::uint8_t> signing_bytes(
    const Value& value) {
    std::vector<std::uint8_t> encoded = encode(value);
    std::vector<std::uint8_t> out;
    out.reserve(kDomainPrefixBytes + encoded.size());
    const std::uint8_t* prefix =
        reinterpret_cast<const std::uint8_t*>(kDomainPrefix);
    out.insert(out.end(), prefix, prefix + kDomainPrefixBytes);
    out.insert(out.end(), encoded.begin(), encoded.end());
    return out;
}

}  // namespace hum_binary

#endif  // HUM_BINARY_HPP
