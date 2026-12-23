/* C reference implementation of the .hum canonical binary
 * encoding v1 (SPEC-v1.6-binary.md). Header-only C11, standard
 * library only: integers cover the format's full signed 128-bit
 * range without a compiler-specific __int128 (magnitude is four
 * 32-bit limbs), floats are double bit patterns. Bytes are
 * identical to the Python reference (hum_binary.py) and the C++
 * header (sdk/cpp/hum_binary.hpp) for every value, pinned by
 * conformance/vectors.json and executed by
 * tools/conformance_runner.py (--only c).
 *
 * The decoder is strict: overlong varints, duplicate/unsorted
 * keys, trailing bytes, invalid UTF-8, reserved tags,
 * NaN/infinity/-0.0 float patterns, and over-cap inputs are
 * refused with a hum_binary_error whose code matches the Python
 * codes. Nothing is coerced or repaired. The encoder likewise
 * refuses non-finite floats, invalid UTF-8 strings/keys,
 * duplicate dict keys, and over-cap values.
 *
 * Ownership: a hum_binary_value owns its heap parts (string/bytes
 * buffers, list items, dict entries and keys). Constructors copy
 * their inputs; hum_binary_list_take / hum_binary_dict_take take
 * ownership of a heap array of values/entries. Release every
 * constructed or decoded value with hum_binary_value_free (safe
 * on NULL and on a zeroed/null value; it resets the value to
 * null). Encoded output buffers are malloc'd; free() them.
 *
 * Include it directly:
 *
 *   #include "hum_binary.h"
 *   hum_binary_entry entries[1];
 *   entries[0] = hum_binary_entry_make("a",
 *                                      hum_binary_integer(1));
 *   hum_binary_value value = hum_binary_dict_take(entries, 1);
 *   uint8_t *bytes = NULL; size_t size = 0;
 *   hum_binary_error error;
 *   if (hum_binary_encode(&value, &bytes, &size, &error)) { ... }
 *   free(bytes);
 *   hum_binary_value_free(&value);
 *
 * No cryptography is implemented here; hum_binary_signing_bytes
 * only returns the domain-separated bytes a hash/signature
 * covers. (The C standard library has no SHA-256 and none is
 * hand-rolled; the conformance runner pins the signing bytes
 * for the hash vector, as it does for Rust and C++.)
 */

#ifndef HUM_BINARY_H
#define HUM_BINARY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HUM_BINARY_MAX_ENCODED_BYTES ((size_t)16777216)
#define HUM_BINARY_MAX_DEPTH ((size_t)64)
#define HUM_BINARY_MAX_NODES ((size_t)1000000)
#define HUM_BINARY_MAX_ITEMS ((size_t)1000000)
#define HUM_BINARY_MAX_KEY_BYTES ((size_t)1048576)
#define HUM_BINARY_FRAME_VERSION ((uint8_t)1)

/* Domain-separation prefix for hashes/signatures over the binary
 * canonical form; disjoint from the canonical-JSON domain. The
 * byte count includes the terminating NUL byte. */
#define HUM_BINARY_DOMAIN_PREFIX ".hum/binary-canonical/v1"
#define HUM_BINARY_DOMAIN_PREFIX_BYTES \
    (sizeof(HUM_BINARY_DOMAIN_PREFIX))

/* Structured failure; `code` is stable across implementations
 * and identical to the Python hum_binary error codes. */
typedef struct {
    const char *code;
    char message[128];
} hum_binary_error;

typedef enum {
    HUM_BINARY_NULL = 0,
    HUM_BINARY_BOOL,
    HUM_BINARY_INT,
    HUM_BINARY_FLOAT,
    HUM_BINARY_STRING,
    HUM_BINARY_BYTES,
    HUM_BINARY_LIST,
    HUM_BINARY_DICT
} hum_binary_type;

typedef struct hum_binary_value hum_binary_value;
typedef struct hum_binary_entry hum_binary_entry;

struct hum_binary_value {
    hum_binary_type type;
    union {
        bool boolean;
        struct {
            bool negative;
            uint32_t limbs[4]; /* magnitude, little-endian */
        } integer;
        double floating;
        struct {
            uint8_t *data; /* owned; data[len] == 0 for strings */
            size_t len;
        } bytes; /* also used for strings */
        struct {
            hum_binary_value *items; /* owned array */
            size_t len;
        } list;
        struct {
            hum_binary_entry *entries; /* owned array */
            size_t len;
        } dict;
    } as;
};

struct hum_binary_entry {
    char *key; /* owned, NUL-terminated */
    size_t key_len;
    hum_binary_value value;
};

static inline void hum_binary_error_clear(hum_binary_error *error) {
    if (error != NULL) {
        error->code = NULL;
        error->message[0] = '\0';
    }
}

static inline bool hum_binary_fail(hum_binary_error *error,
                                   const char *code,
                                   const char *message) {
    if (error != NULL) {
        error->code = code;
        size_t i = 0;
        if (message != NULL) {
            for (; message[i] != '\0' &&
                   i + 1 < sizeof(error->message); ++i) {
                error->message[i] = message[i];
            }
        }
        error->message[i] = '\0';
    }
    return false;
}

static inline hum_binary_value hum_binary_null(void) {
    hum_binary_value value;
    memset(&value, 0, sizeof(value));
    value.type = HUM_BINARY_NULL;
    return value;
}

static inline hum_binary_value hum_binary_boolean(bool boolean) {
    hum_binary_value value = hum_binary_null();
    value.type = HUM_BINARY_BOOL;
    value.as.boolean = boolean;
    return value;
}

static inline hum_binary_value hum_binary_integer(int64_t integer) {
    hum_binary_value value = hum_binary_null();
    uint64_t magnitude = integer < 0
        ? (uint64_t)(-(integer + 1)) + 1u
        : (uint64_t)integer;
    value.type = HUM_BINARY_INT;
    value.as.integer.negative = integer < 0 && magnitude != 0;
    value.as.integer.limbs[0] = (uint32_t)magnitude;
    value.as.integer.limbs[1] = (uint32_t)(magnitude >> 32);
    return value;
}

static inline hum_binary_value hum_binary_floating(double floating) {
    hum_binary_value value = hum_binary_null();
    value.type = HUM_BINARY_FLOAT;
    value.as.floating = floating;
    return value;
}

/* Copying constructors. On allocation failure they return a null
 * value; callers that must distinguish that from a real null can
 * check the input length against the result length. Encoding a
 * value whose buffer is NULL with a nonzero length fails closed
 * with bad_binary rather than reading through the pointer. */
static inline hum_binary_value hum_binary_string_len(
        const char *data, size_t len) {
    hum_binary_value value = hum_binary_null();
    value.type = HUM_BINARY_STRING;
    value.as.bytes.data = (uint8_t *)malloc(len + 1);
    if (value.as.bytes.data == NULL) {
        value.as.bytes.len = len;
        return value;
    }
    if (len > 0 && data != NULL) {
        memcpy(value.as.bytes.data, data, len);
    }
    value.as.bytes.data[len] = 0;
    value.as.bytes.len = len;
    return value;
}

static inline hum_binary_value hum_binary_string(const char *text) {
    return hum_binary_string_len(text,
                                 text != NULL ? strlen(text) : 0);
}

static inline hum_binary_value hum_binary_bytes(const uint8_t *data,
                                                size_t len) {
    hum_binary_value value = hum_binary_string_len(
        (const char *)data, len);
    value.type = HUM_BINARY_BYTES;
    return value;
}

/* Take ownership of a malloc'd array of `len` values. */
static inline hum_binary_value hum_binary_list_take(
        hum_binary_value *items, size_t len) {
    hum_binary_value value = hum_binary_null();
    value.type = HUM_BINARY_LIST;
    value.as.list.items = items;
    value.as.list.len = len;
    return value;
}

static inline hum_binary_entry hum_binary_entry_make_len(
        const char *key, size_t key_len, hum_binary_value value) {
    hum_binary_entry entry;
    entry.key = (char *)malloc(key_len + 1);
    if (entry.key != NULL) {
        if (key_len > 0 && key != NULL) {
            memcpy(entry.key, key, key_len);
        }
        entry.key[key_len] = '\0';
    }
    entry.key_len = key_len;
    entry.value = value;
    return entry;
}

static inline hum_binary_entry hum_binary_entry_make(
        const char *key, hum_binary_value value) {
    return hum_binary_entry_make_len(
        key, key != NULL ? strlen(key) : 0, value);
}

/* Take ownership of a malloc'd array of `len` entries. Dict
 * entries are sorted by UTF-8 key bytes on encode (duplicates
 * refused) and returned in canonical order on decode. */
static inline hum_binary_value hum_binary_dict_take(
        hum_binary_entry *entries, size_t len) {
    hum_binary_value value = hum_binary_null();
    value.type = HUM_BINARY_DICT;
    value.as.dict.entries = entries;
    value.as.dict.len = len;
    return value;
}

static inline void hum_binary_value_free(hum_binary_value *value) {
    if (value == NULL) {
        return;
    }
    switch (value->type) {
    case HUM_BINARY_STRING:
    case HUM_BINARY_BYTES:
        free(value->as.bytes.data);
        break;
    case HUM_BINARY_LIST:
        for (size_t i = 0; i < value->as.list.len; ++i) {
            hum_binary_value_free(&value->as.list.items[i]);
        }
        free(value->as.list.items);
        break;
    case HUM_BINARY_DICT:
        for (size_t i = 0; i < value->as.dict.len; ++i) {
            free(value->as.dict.entries[i].key);
            hum_binary_value_free(
                &value->as.dict.entries[i].value);
        }
        free(value->as.dict.entries);
        break;
    default:
        break;
    }
    *value = hum_binary_null();
}

/* ------------------------------------------------------------------ */
/* Detail: 128-bit limb arithmetic, strict UTF-8, growable buffer.    */
/* ------------------------------------------------------------------ */

static inline bool hum_binary_detail_limbs_is_zero(
        const uint32_t limbs[4]) {
    return limbs[0] == 0 && limbs[1] == 0 && limbs[2] == 0 &&
           limbs[3] == 0;
}

static inline int hum_binary_detail_limbs_compare(
        const uint32_t a[4], const uint32_t b[4]) {
    for (int i = 3; i >= 0; --i) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

/* Full-range integer from decimal text, e.g. the format's
 * minimum "-170141183460469231731687303715884105728".
 * Malformed text and out-of-range values fail with
 * binary_too_large (mirroring the C++ header); nothing is
 * clamped. On failure *out is left as null. */
static inline bool hum_binary_integer_decimal(
        const char *text, hum_binary_value *out,
        hum_binary_error *error) {
    hum_binary_error_clear(error);
    if (out == NULL) {
        return hum_binary_fail(error, "bad_binary",
                               "integer_decimal needs an output");
    }
    *out = hum_binary_null();
    if (text == NULL) {
        return hum_binary_fail(error, "binary_too_large",
                               "integer text has no digits");
    }
    size_t pos = 0;
    bool negative = false;
    if (text[pos] == '-') {
        negative = true;
        ++pos;
    }
    if (text[pos] == '\0') {
        return hum_binary_fail(error, "binary_too_large",
                               "integer text has no digits");
    }
    uint32_t limbs[4] = {0, 0, 0, 0};
    for (; text[pos] != '\0'; ++pos) {
        char ch = text[pos];
        if (ch < '0' || ch > '9') {
            return hum_binary_fail(error, "binary_too_large",
                                   "integer text is not decimal");
        }
        /* limbs = limbs * 10 + digit, with overflow refused. */
        uint64_t carry = (uint64_t)(ch - '0');
        for (size_t i = 0; i < 4; ++i) {
            uint64_t next = (uint64_t)limbs[i] * 10u + carry;
            limbs[i] = (uint32_t)next;
            carry = next >> 32;
        }
        if (carry != 0) {
            return hum_binary_fail(
                error, "binary_too_large",
                "integer exceeds the format range");
        }
    }
    /* 2^127, the magnitude of the format's minimum integer. */
    const uint32_t limit[4] = {0, 0, 0, 0x80000000u};
    int compared = hum_binary_detail_limbs_compare(limbs, limit);
    if (compared > 0 || (compared == 0 && !negative)) {
        return hum_binary_fail(error, "binary_too_large",
                               "integer exceeds the format range");
    }
    out->type = HUM_BINARY_INT;
    memcpy(out->as.integer.limbs, limbs, sizeof(limbs));
    out->as.integer.negative =
        negative && !hum_binary_detail_limbs_is_zero(limbs);
    return true;
}

/* Exact decimal spelling of an Int value into `buffer`
 * (NUL-terminated). Returns false with binary_bad_tag for a
 * non-integer value (mirroring the C++ header) and with
 * binary_too_large when the buffer cannot hold the spelling
 * plus its terminator (42 bytes always suffices). */
static inline bool hum_binary_int_decimal(
        const hum_binary_value *value, char *buffer, size_t cap,
        hum_binary_error *error) {
    hum_binary_error_clear(error);
    if (value == NULL || value->type != HUM_BINARY_INT) {
        return hum_binary_fail(
            error, "binary_bad_tag",
            "int_decimal() on a non-integer value");
    }
    char digits[48];
    size_t used = 0;
    if (hum_binary_detail_limbs_is_zero(value->as.integer.limbs)) {
        digits[used++] = '0';
    } else {
        uint32_t limbs[4];
        memcpy(limbs, value->as.integer.limbs, sizeof(limbs));
        char reversed[40];
        size_t count = 0;
        while (!hum_binary_detail_limbs_is_zero(limbs)) {
            uint64_t remainder = 0;
            for (int i = 3; i >= 0; --i) {
                uint64_t current =
                    (remainder << 32) | (uint64_t)limbs[i];
                limbs[i] = (uint32_t)(current / 10u);
                remainder = current % 10u;
            }
            reversed[count++] = (char)('0' + remainder);
        }
        if (value->as.integer.negative) {
            digits[used++] = '-';
        }
        while (count > 0) {
            digits[used++] = reversed[--count];
        }
    }
    digits[used] = '\0';
    if (buffer == NULL || cap < used + 1) {
        return hum_binary_fail(error, "binary_too_large",
                               "int_decimal buffer too small");
    }
    memcpy(buffer, digits, used + 1);
    return true;
}

/* Structural equality. Dict entries compare in stored order
 * (decoded dicts are in canonical order), floats by bit
 * pattern, exactly like the C++ Value equality. */
static inline bool hum_binary_equal(const hum_binary_value *a,
                                    const hum_binary_value *b) {
    if (a == NULL || b == NULL) {
        return a == b;
    }
    if (a->type != b->type) {
        return false;
    }
    switch (a->type) {
    case HUM_BINARY_NULL:
        return true;
    case HUM_BINARY_BOOL:
        return a->as.boolean == b->as.boolean;
    case HUM_BINARY_INT:
        return a->as.integer.negative == b->as.integer.negative &&
               memcmp(a->as.integer.limbs, b->as.integer.limbs,
                      sizeof(a->as.integer.limbs)) == 0;
    case HUM_BINARY_FLOAT: {
        uint64_t bits_a = 0, bits_b = 0;
        memcpy(&bits_a, &a->as.floating, sizeof(bits_a));
        memcpy(&bits_b, &b->as.floating, sizeof(bits_b));
        return bits_a == bits_b;
    }
    case HUM_BINARY_STRING:
    case HUM_BINARY_BYTES:
        return a->as.bytes.len == b->as.bytes.len &&
               (a->as.bytes.len == 0 ||
                (a->as.bytes.data != NULL &&
                 b->as.bytes.data != NULL &&
                 memcmp(a->as.bytes.data, b->as.bytes.data,
                        a->as.bytes.len) == 0));
    case HUM_BINARY_LIST:
        if (a->as.list.len != b->as.list.len) {
            return false;
        }
        for (size_t i = 0; i < a->as.list.len; ++i) {
            if (!hum_binary_equal(&a->as.list.items[i],
                                  &b->as.list.items[i])) {
                return false;
            }
        }
        return true;
    case HUM_BINARY_DICT:
        if (a->as.dict.len != b->as.dict.len) {
            return false;
        }
        for (size_t i = 0; i < a->as.dict.len; ++i) {
            const hum_binary_entry *entry_a =
                &a->as.dict.entries[i];
            const hum_binary_entry *entry_b =
                &b->as.dict.entries[i];
            if (entry_a->key_len != entry_b->key_len ||
                (entry_a->key_len > 0 &&
                 (entry_a->key == NULL || entry_b->key == NULL ||
                  memcmp(entry_a->key, entry_b->key,
                         entry_a->key_len) != 0)) ||
                !hum_binary_equal(&entry_a->value,
                                  &entry_b->value)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

/* Strict UTF-8: overlong forms, encoded surrogates, code
 * points above U+10FFFF, and truncated sequences are refused. */
static inline bool hum_binary_detail_valid_utf8(
        const uint8_t *data, size_t size) {
    size_t i = 0;
    while (i < size) {
        uint8_t lead = data[i];
        if (lead < 0x80) {
            ++i;
            continue;
        }
        size_t length = 0;
        uint32_t code_point = 0;
        uint32_t minimum = 0;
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
            return false; /* 0x80-0xc1 and 0xf5-0xff never lead */
        }
        if (i + length > size) {
            return false;
        }
        for (size_t j = 1; j < length; ++j) {
            uint8_t cont = data[i + j];
            if ((cont & 0xc0u) != 0x80u) {
                return false;
            }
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

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    /* Append cap: the encoded-form cap for encode(), a few
     * bytes more for framed/signing forms (whose payload is
     * already capped by encode()). Zero means the encoded cap. */
    size_t limit;
} hum_binary_detail_buffer;

static inline bool hum_binary_detail_buffer_append(
        hum_binary_detail_buffer *buffer, const uint8_t *data,
        size_t size, hum_binary_error *error) {
    size_t limit = buffer->limit != 0
        ? buffer->limit : HUM_BINARY_MAX_ENCODED_BYTES;
    if (buffer->len > limit || size > limit - buffer->len) {
        return hum_binary_fail(error, "binary_too_large",
                               "encoded form exceeds size cap");
    }
    if (buffer->len + size > buffer->cap) {
        size_t wanted = buffer->cap != 0 ? buffer->cap : 64;
        while (wanted < buffer->len + size) {
            wanted *= 2;
        }
        uint8_t *grown =
            (uint8_t *)realloc(buffer->data, wanted);
        if (grown == NULL) {
            return hum_binary_fail(error, "bad_binary",
                                   "out of memory");
        }
        buffer->data = grown;
        buffer->cap = wanted;
    }
    if (size > 0) {
        memcpy(buffer->data + buffer->len, data, size);
        buffer->len += size;
    }
    return true;
}

static inline bool hum_binary_detail_buffer_byte(
        hum_binary_detail_buffer *buffer, uint8_t byte,
        hum_binary_error *error) {
    return hum_binary_detail_buffer_append(buffer, &byte, 1, error);
}

static inline bool hum_binary_detail_push_uvarint(
        hum_binary_detail_buffer *buffer, const uint32_t limbs_in[4],
        hum_binary_error *error) {
    uint32_t value[4];
    memcpy(value, limbs_in, sizeof(value));
    for (;;) {
        uint8_t byte = (uint8_t)(value[0] & 0x7fu);
        /* value >>= 7 */
        uint32_t shifted[4] = {0, 0, 0, 0};
        for (size_t i = 0; i < 4; ++i) {
            uint32_t high = 0;
            if (i + 1 < 4) {
                high = value[i + 1] << (32 - 7);
            }
            shifted[i] = (value[i] >> 7) | high;
        }
        memcpy(value, shifted, sizeof(value));
        if (hum_binary_detail_limbs_is_zero(value)) {
            return hum_binary_detail_buffer_byte(buffer, byte,
                                                 error);
        }
        if (!hum_binary_detail_buffer_byte(
                buffer, (uint8_t)(byte | 0x80u), error)) {
            return false;
        }
    }
}

static inline bool hum_binary_detail_push_uvarint_size(
        hum_binary_detail_buffer *buffer, size_t size,
        hum_binary_error *error) {
    uint32_t limbs[4] = {(uint32_t)size,
                         (uint32_t)((uint64_t)size >> 32), 0, 0};
    return hum_binary_detail_push_uvarint(buffer, limbs, error);
}

/* ------------------------------------------------------------------ */
/* Encoder.                                                            */
/* ------------------------------------------------------------------ */

typedef struct {
    hum_binary_detail_buffer out;
    size_t nodes;
} hum_binary_detail_encoder;

static inline int hum_binary_detail_entry_compare(
        const void *left, const void *right) {
    const hum_binary_entry *a =
        *(const hum_binary_entry *const *)left;
    const hum_binary_entry *b =
        *(const hum_binary_entry *const *)right;
    size_t shared = a->key_len < b->key_len ? a->key_len
                                            : b->key_len;
    int compared = shared == 0
        ? 0 : memcmp(a->key, b->key, shared);
    if (compared != 0) {
        return compared;
    }
    if (a->key_len < b->key_len) {
        return -1;
    }
    if (a->key_len > b->key_len) {
        return 1;
    }
    return 0;
}

static inline bool hum_binary_detail_encode(
        hum_binary_detail_encoder *encoder,
        const hum_binary_value *value, size_t depth,
        hum_binary_error *error) {
    encoder->nodes += 1;
    if (encoder->nodes > HUM_BINARY_MAX_NODES) {
        return hum_binary_fail(error, "binary_too_large",
                               "value exceeds node cap");
    }
    if (value == NULL) {
        return hum_binary_fail(error, "binary_type",
                               "value outside the data model");
    }
    switch (value->type) {
    case HUM_BINARY_NULL:
        return hum_binary_detail_buffer_byte(&encoder->out, 0x00,
                                             error);
    case HUM_BINARY_BOOL:
        return hum_binary_detail_buffer_byte(
            &encoder->out, value->as.boolean ? 0x02 : 0x01, error);
    case HUM_BINARY_INT: {
        /* zigzag: (magnitude << 1), minus 1 when negative. The
         * magnitude is at most 2^127, so the shift cannot lose
         * a bit; a hand-built value beyond the format range is
         * refused instead of wrapping. */
        const uint32_t limit[4] = {0, 0, 0, 0x80000000u};
        int compared = hum_binary_detail_limbs_compare(
            value->as.integer.limbs, limit);
        if (compared > 0 ||
            (compared == 0 && !value->as.integer.negative)) {
            return hum_binary_fail(
                error, "binary_int_range",
                "integer outside signed 128-bit range");
        }
        uint32_t zigzag[4];
        uint32_t carry = 0;
        for (size_t i = 0; i < 4; ++i) {
            zigzag[i] = (value->as.integer.limbs[i] << 1) | carry;
            carry = value->as.integer.limbs[i] >> 31;
        }
        if (value->as.integer.negative) {
            for (size_t i = 0; i < 4; ++i) {
                if (zigzag[i] != 0) {
                    zigzag[i] -= 1;
                    break;
                }
                zigzag[i] = 0xffffffffu;
            }
        }
        return hum_binary_detail_buffer_byte(&encoder->out, 0x03,
                                             error) &&
               hum_binary_detail_push_uvarint(&encoder->out, zigzag,
                                              error);
    }
    case HUM_BINARY_FLOAT: {
        if (isnan(value->as.floating) ||
            isinf(value->as.floating)) {
            return hum_binary_fail(
                error, "binary_float",
                "NaN and infinities have no canonical binary form");
        }
        double normalised =
            value->as.floating == 0.0 ? 0.0 : value->as.floating;
        uint64_t bits = 0;
        memcpy(&bits, &normalised, sizeof(bits));
        uint8_t chunk[9];
        chunk[0] = 0x04;
        for (int i = 0; i < 8; ++i) {
            chunk[1 + i] = (uint8_t)(bits >> (56 - 8 * i));
        }
        return hum_binary_detail_buffer_append(
            &encoder->out, chunk, sizeof(chunk), error);
    }
    case HUM_BINARY_STRING:
    case HUM_BINARY_BYTES: {
        size_t len = value->as.bytes.len;
        if (len > HUM_BINARY_MAX_ENCODED_BYTES) {
            return hum_binary_fail(error, "binary_too_large",
                                   "string/bytes exceed size cap");
        }
        if (len > 0 && value->as.bytes.data == NULL) {
            return hum_binary_fail(error, "bad_binary",
                                   "value buffer is missing");
        }
        if (value->type == HUM_BINARY_STRING &&
            !hum_binary_detail_valid_utf8(value->as.bytes.data,
                                          len)) {
            return hum_binary_fail(error, "binary_bad_utf8",
                                   "string is not valid UTF-8");
        }
        return hum_binary_detail_buffer_byte(
                   &encoder->out,
                   value->type == HUM_BINARY_STRING ? 0x05 : 0x06,
                   error) &&
               hum_binary_detail_push_uvarint_size(&encoder->out,
                                                   len, error) &&
               hum_binary_detail_buffer_append(
                   &encoder->out, value->as.bytes.data, len, error);
    }
    case HUM_BINARY_LIST: {
        if (depth >= HUM_BINARY_MAX_DEPTH) {
            return hum_binary_fail(error, "binary_too_deep",
                                   "nesting exceeds depth cap");
        }
        if (value->as.list.len > HUM_BINARY_MAX_ITEMS) {
            return hum_binary_fail(error, "binary_too_large",
                                   "list exceeds item cap");
        }
        if (value->as.list.len > 0 &&
            value->as.list.items == NULL) {
            return hum_binary_fail(error, "bad_binary",
                                   "list items are missing");
        }
        if (!hum_binary_detail_buffer_byte(&encoder->out, 0x07,
                                           error) ||
            !hum_binary_detail_push_uvarint_size(
                &encoder->out, value->as.list.len, error)) {
            return false;
        }
        for (size_t i = 0; i < value->as.list.len; ++i) {
            if (!hum_binary_detail_encode(
                    encoder, &value->as.list.items[i], depth + 1,
                    error)) {
                return false;
            }
        }
        return true;
    }
    case HUM_BINARY_DICT: {
        if (depth >= HUM_BINARY_MAX_DEPTH) {
            return hum_binary_fail(error, "binary_too_deep",
                                   "nesting exceeds depth cap");
        }
        if (value->as.dict.len > HUM_BINARY_MAX_ITEMS) {
            return hum_binary_fail(error, "binary_too_large",
                                   "dict exceeds item cap");
        }
        if (value->as.dict.len > 0 &&
            value->as.dict.entries == NULL) {
            return hum_binary_fail(error, "bad_binary",
                                   "dict entries are missing");
        }
        for (size_t i = 0; i < value->as.dict.len; ++i) {
            const hum_binary_entry *entry =
                &value->as.dict.entries[i];
            if (entry->key_len > HUM_BINARY_MAX_KEY_BYTES) {
                return hum_binary_fail(
                    error, "binary_too_large",
                    "dict key exceeds size cap");
            }
            if (entry->key_len > 0 && entry->key == NULL) {
                return hum_binary_fail(error, "bad_binary",
                                       "dict key is missing");
            }
            if (!hum_binary_detail_valid_utf8(
                    (const uint8_t *)entry->key, entry->key_len)) {
                return hum_binary_fail(
                    error, "binary_bad_utf8",
                    "dict key is not valid UTF-8");
            }
        }
        const hum_binary_entry **sorted = NULL;
        if (value->as.dict.len > 0) {
            sorted = (const hum_binary_entry **)malloc(
                value->as.dict.len * sizeof(*sorted));
            if (sorted == NULL) {
                return hum_binary_fail(error, "bad_binary",
                                       "out of memory");
            }
            for (size_t i = 0; i < value->as.dict.len; ++i) {
                sorted[i] = &value->as.dict.entries[i];
            }
            /* Canonical order: ascending UTF-8 key bytes. */
            qsort(sorted, value->as.dict.len, sizeof(*sorted),
                  hum_binary_detail_entry_compare);
            for (size_t i = 1; i < value->as.dict.len; ++i) {
                if (sorted[i - 1]->key_len == sorted[i]->key_len &&
                    (sorted[i]->key_len == 0 ||
                     memcmp(sorted[i - 1]->key, sorted[i]->key,
                            sorted[i]->key_len) == 0)) {
                    free(sorted);
                    return hum_binary_fail(
                        error, "binary_noncanonical",
                        "duplicate dict key");
                }
            }
        }
        bool ok = hum_binary_detail_buffer_byte(&encoder->out,
                                                0x08, error) &&
                  hum_binary_detail_push_uvarint_size(
                      &encoder->out, value->as.dict.len, error);
        for (size_t i = 0; ok && i < value->as.dict.len; ++i) {
            const hum_binary_entry *entry = sorted[i];
            ok = hum_binary_detail_push_uvarint_size(
                     &encoder->out, entry->key_len, error) &&
                 hum_binary_detail_buffer_append(
                     &encoder->out, (const uint8_t *)entry->key,
                     entry->key_len, error) &&
                 hum_binary_detail_encode(encoder, &entry->value,
                                          depth + 1, error);
        }
        free(sorted);
        return ok;
    }
    }
    return hum_binary_fail(error, "binary_type",
                           "value outside the data model");
}

/* Encode a value to its canonical binary form. On success
 * *out is a malloc'd buffer of *out_len bytes (free() it); on
 * failure *out is NULL and *out_len is 0. */
static inline bool hum_binary_encode(const hum_binary_value *value,
                                     uint8_t **out,
                                     size_t *out_len,
                                     hum_binary_error *error) {
    hum_binary_error_clear(error);
    if (out == NULL || out_len == NULL) {
        return hum_binary_fail(error, "bad_binary",
                               "encode needs output pointers");
    }
    *out = NULL;
    *out_len = 0;
    hum_binary_detail_encoder encoder;
    memset(&encoder, 0, sizeof(encoder));
    if (!hum_binary_detail_encode(&encoder, value, 0, error)) {
        free(encoder.out.data);
        return false;
    }
    *out = encoder.out.data;
    *out_len = encoder.out.len;
    return true;
}

/* ------------------------------------------------------------------ */
/* Decoder (strict: canonical encodings only).                         */
/* ------------------------------------------------------------------ */

typedef struct {
    const uint8_t *data;
    size_t size;
    size_t pos;
    size_t nodes;
} hum_binary_detail_decoder;

/* Read a minimal LEB128 uvarint. When `limit` is non-NULL the
 * value must be <= *limit; NULL means the full u128 range (the
 * integer payload, where every value is in range). At most 19
 * bytes; a 20th byte, a non-minimal spelling, or an over-limit
 * value is refused before any allocation. */
static inline bool hum_binary_detail_read_uvarint(
        hum_binary_detail_decoder *decoder, const size_t *limit,
        const char *what, uint32_t value_out[4],
        hum_binary_error *error) {
    size_t start = decoder->pos;
    uint32_t value[4] = {0, 0, 0, 0};
    for (int i = 0; i < 19; ++i) {
        if (decoder->pos >= decoder->size) {
            char message[128];
            size_t used = 0;
            const char *prefix = "truncated ";
            for (size_t j = 0; prefix[j] != '\0'; ++j) {
                message[used++] = prefix[j];
            }
            for (size_t j = 0; what[j] != '\0' &&
                 used + 1 < sizeof(message); ++j) {
                message[used++] = what[j];
            }
            message[used] = '\0';
            return hum_binary_fail(error, "binary_truncated",
                                   message);
        }
        uint8_t byte = decoder->data[decoder->pos];
        decoder->pos += 1;
        /* 19 bytes * 7 bits = 133; bits beyond 128 exceed every
         * limit. Checked before shifting so overflow cannot
         * wrap into a small value. */
        if (i == 18 && (byte & 0x7fu) > 0x03u) {
            if ((byte & 0x80u) != 0) {
                return hum_binary_fail(
                    error, "binary_noncanonical",
                    "varint is overlong");
            }
            return hum_binary_fail(error, "binary_too_large",
                                   "varint exceeds its cap");
        }
        /* value |= (byte & 0x7f) << (7 * i) */
        int shift = 7 * i;
        size_t limb = (size_t)(shift / 32);
        int offset = shift % 32;
        value[limb] |= (uint32_t)(byte & 0x7fu) << offset;
        if (offset > 25 && limb + 1 < 4) {
            value[limb + 1] |=
                (uint32_t)(byte & 0x7fu) >> (32 - offset);
        }
        if ((byte & 0x80u) == 0) {
            size_t minimal = 1;
            uint32_t rest[4];
            memcpy(rest, value, sizeof(rest));
            for (;;) {
                uint32_t shifted[4] = {0, 0, 0, 0};
                for (size_t j = 0; j < 4; ++j) {
                    uint32_t high = 0;
                    if (j + 1 < 4) {
                        high = rest[j + 1] << (32 - 7);
                    }
                    shifted[j] = (rest[j] >> 7) | high;
                }
                memcpy(rest, shifted, sizeof(rest));
                if (hum_binary_detail_limbs_is_zero(rest)) {
                    break;
                }
                minimal += 1;
            }
            if (decoder->pos - start != minimal) {
                return hum_binary_fail(
                    error, "binary_noncanonical",
                    "non-minimal varint");
            }
            if (limit != NULL) {
                uint32_t cap[4] = {
                    (uint32_t)*limit,
                    (uint32_t)((uint64_t)*limit >> 32), 0, 0};
                if (hum_binary_detail_limbs_compare(value, cap) >
                    0) {
                    return hum_binary_fail(
                        error, "binary_too_large",
                        "varint exceeds its cap");
                }
            }
            memcpy(value_out, value, sizeof(value));
            return true;
        }
    }
    return hum_binary_fail(error, "binary_noncanonical",
                           "varint is overlong");
}

static inline bool hum_binary_detail_read_count(
        hum_binary_detail_decoder *decoder, size_t limit,
        const char *what, size_t *out, hum_binary_error *error) {
    uint32_t limbs[4];
    if (!hum_binary_detail_read_uvarint(decoder, &limit, what,
                                       limbs, error)) {
        return false;
    }
    *out = (size_t)((uint64_t)limbs[0] |
                    ((uint64_t)limbs[1] << 32));
    return true;
}

static inline bool hum_binary_detail_read_bytes(
        hum_binary_detail_decoder *decoder, size_t count,
        const char *what, const uint8_t **out,
        hum_binary_error *error) {
    if (count > decoder->size - decoder->pos) {
        char message[128];
        size_t used = 0;
        const char *prefix = "truncated ";
        for (size_t j = 0; prefix[j] != '\0'; ++j) {
            message[used++] = prefix[j];
        }
        for (size_t j = 0; what[j] != '\0' &&
             used + 1 < sizeof(message); ++j) {
            message[used++] = what[j];
        }
        message[used] = '\0';
        return hum_binary_fail(error, "binary_truncated", message);
    }
    *out = decoder->data + decoder->pos;
    decoder->pos += count;
    return true;
}

static inline bool hum_binary_detail_decode(
        hum_binary_detail_decoder *decoder, size_t depth,
        hum_binary_value *out, hum_binary_error *error) {
    *out = hum_binary_null();
    decoder->nodes += 1;
    if (decoder->nodes > HUM_BINARY_MAX_NODES) {
        return hum_binary_fail(error, "binary_too_large",
                               "value exceeds node cap");
    }
    if (decoder->pos >= decoder->size) {
        return hum_binary_fail(error, "binary_truncated",
                               "truncated value");
    }
    uint8_t tag = decoder->data[decoder->pos];
    decoder->pos += 1;
    switch (tag) {
    case 0x00:
        return true;
    case 0x01:
        *out = hum_binary_boolean(false);
        return true;
    case 0x02:
        *out = hum_binary_boolean(true);
        return true;
    case 0x03: {
        uint32_t zigzag[4];
        if (!hum_binary_detail_read_uvarint(decoder, NULL,
                                           "integer", zigzag,
                                           error)) {
            return false;
        }
        /* magnitude = zigzag >> 1, plus 1 when negative. */
        uint32_t magnitude[4];
        uint32_t carry = 0;
        for (int i = 3; i >= 0; --i) {
            magnitude[i] = (zigzag[i] >> 1) | (carry << 31);
            carry = zigzag[i] & 1u;
        }
        out->type = HUM_BINARY_INT;
        if ((zigzag[0] & 1u) != 0) {
            out->as.integer.negative = true;
            for (size_t i = 0; i < 4; ++i) {
                magnitude[i] += 1;
                if (magnitude[i] != 0) {
                    break;
                }
            }
        }
        memcpy(out->as.integer.limbs, magnitude,
               sizeof(magnitude));
        return true;
    }
    case 0x04: {
        const uint8_t *raw = NULL;
        if (!hum_binary_detail_read_bytes(decoder, 8, "float",
                                          &raw, error)) {
            return false;
        }
        uint64_t bits = 0;
        for (int i = 0; i < 8; ++i) {
            bits = (bits << 8) | (uint64_t)raw[i];
        }
        if (((bits >> 52) & 0x7ffu) == 0x7ffu) {
            return hum_binary_fail(
                error, "binary_float",
                "NaN/infinity float pattern refused");
        }
        if (bits == 0x8000000000000000ull) {
            return hum_binary_fail(
                error, "binary_noncanonical",
                "-0.0 is not canonical; +0.0 is the only zero");
        }
        double floating = 0.0;
        memcpy(&floating, &bits, sizeof(floating));
        *out = hum_binary_floating(floating);
        return true;
    }
    case 0x05:
    case 0x06: {
        size_t count = 0;
        const uint8_t *raw = NULL;
        if (!hum_binary_detail_read_count(
                decoder, HUM_BINARY_MAX_ENCODED_BYTES,
                tag == 0x05 ? "string length" : "bytes length",
                &count, error) ||
            !hum_binary_detail_read_bytes(
                decoder, count, tag == 0x05 ? "string" : "bytes",
                &raw, error)) {
            return false;
        }
        if (tag == 0x05 &&
            !hum_binary_detail_valid_utf8(raw, count)) {
            return hum_binary_fail(error, "binary_bad_utf8",
                                   "string is not valid UTF-8");
        }
        *out = tag == 0x05
            ? hum_binary_string_len((const char *)raw, count)
            : hum_binary_bytes(raw, count);
        if (count > 0 && out->as.bytes.data == NULL) {
            return hum_binary_fail(error, "bad_binary",
                                   "out of memory");
        }
        return true;
    }
    case 0x07: {
        if (depth >= HUM_BINARY_MAX_DEPTH) {
            return hum_binary_fail(error, "binary_too_deep",
                                   "nesting exceeds depth cap");
        }
        size_t count = 0;
        if (!hum_binary_detail_read_count(
                decoder, HUM_BINARY_MAX_ITEMS, "list count",
                &count, error)) {
            return false;
        }
        /* Every item is at least one byte; a count larger than
         * the remaining input is truncated by construction.
         * Refuse before looping/allocating. */
        if (count > decoder->size - decoder->pos) {
            return hum_binary_fail(error, "binary_truncated",
                                   "truncated list");
        }
        hum_binary_value *items = NULL;
        if (count > 0) {
            items = (hum_binary_value *)calloc(count,
                                               sizeof(*items));
            if (items == NULL) {
                return hum_binary_fail(error, "bad_binary",
                                       "out of memory");
            }
        }
        for (size_t i = 0; i < count; ++i) {
            if (!hum_binary_detail_decode(decoder, depth + 1,
                                          &items[i], error)) {
                for (size_t j = 0; j < i; ++j) {
                    hum_binary_value_free(&items[j]);
                }
                free(items);
                return false;
            }
        }
        *out = hum_binary_list_take(items, count);
        return true;
    }
    case 0x08: {
        if (depth >= HUM_BINARY_MAX_DEPTH) {
            return hum_binary_fail(error, "binary_too_deep",
                                   "nesting exceeds depth cap");
        }
        size_t count = 0;
        if (!hum_binary_detail_read_count(
                decoder, HUM_BINARY_MAX_ITEMS, "dict count",
                &count, error)) {
            return false;
        }
        /* Every entry is at least two bytes (key length + value
         * tag, with an empty key). */
        if (count > 0 &&
            count > (decoder->size - decoder->pos) / 2) {
            return hum_binary_fail(error, "binary_truncated",
                                   "truncated dict");
        }
        hum_binary_entry *entries = NULL;
        if (count > 0) {
            entries = (hum_binary_entry *)calloc(count,
                                                 sizeof(*entries));
            if (entries == NULL) {
                return hum_binary_fail(error, "bad_binary",
                                       "out of memory");
            }
        }
        const uint8_t *previous = NULL;
        size_t previous_size = 0;
        for (size_t i = 0; i < count; ++i) {
            size_t key_size = 0;
            const uint8_t *raw_key = NULL;
            bool ok = hum_binary_detail_read_count(
                          decoder, HUM_BINARY_MAX_KEY_BYTES,
                          "key length", &key_size, error) &&
                      hum_binary_detail_read_bytes(
                          decoder, key_size, "dict key", &raw_key,
                          error);
            if (ok && !hum_binary_detail_valid_utf8(raw_key,
                                                    key_size)) {
                ok = hum_binary_fail(error, "binary_bad_utf8",
                                     "dict key is not valid UTF-8");
            }
            if (ok && previous != NULL) {
                size_t shared = previous_size < key_size
                    ? previous_size : key_size;
                int compared = shared == 0
                    ? 0 : memcmp(raw_key, previous, shared);
                if (compared == 0) {
                    compared = key_size < previous_size ? -1
                        : (key_size > previous_size ? 1 : 0);
                }
                if (compared <= 0) {
                    ok = hum_binary_fail(
                        error, "binary_noncanonical",
                        "dict keys must be strictly increasing "
                        "by UTF-8 bytes");
                }
            }
            if (ok) {
                previous = raw_key;
                previous_size = key_size;
                entries[i] = hum_binary_entry_make_len(
                    (const char *)raw_key, key_size,
                    hum_binary_null());
                if (key_size > 0 && entries[i].key == NULL) {
                    ok = hum_binary_fail(error, "bad_binary",
                                         "out of memory");
                } else {
                    ok = hum_binary_detail_decode(
                        decoder, depth + 1, &entries[i].value,
                        error);
                }
            }
            if (!ok) {
                for (size_t j = 0; j <= i; ++j) {
                    free(entries[j].key);
                    hum_binary_value_free(&entries[j].value);
                }
                free(entries);
                return false;
            }
        }
        *out = hum_binary_dict_take(entries, count);
        return true;
    }
    default: {
        char message[64];
        const char *digits = "0123456789abcdef";
        const char *prefix = "unknown/reserved tag 0x";
        size_t used = 0;
        for (size_t j = 0; prefix[j] != '\0'; ++j) {
            message[used++] = prefix[j];
        }
        message[used++] = digits[tag >> 4];
        message[used++] = digits[tag & 0x0f];
        message[used] = '\0';
        return hum_binary_fail(error, "binary_bad_tag", message);
    }
    }
}

/* Strictly decode canonical binary data. On success *out owns
 * its heap parts (hum_binary_value_free it); on failure *out is
 * null. */
static inline bool hum_binary_decode(const uint8_t *data,
                                     size_t size,
                                     hum_binary_value *out,
                                     hum_binary_error *error) {
    hum_binary_error_clear(error);
    if (out == NULL) {
        return hum_binary_fail(error, "bad_binary",
                               "decode needs an output");
    }
    *out = hum_binary_null();
    if (size > HUM_BINARY_MAX_ENCODED_BYTES) {
        return hum_binary_fail(error, "binary_too_large",
                               "encoded form exceeds size cap");
    }
    if (size == 0) {
        return hum_binary_fail(error, "binary_truncated",
                               "empty input is not a value");
    }
    if (data == NULL) {
        return hum_binary_fail(error, "binary_type",
                               "decode requires bytes");
    }
    hum_binary_detail_decoder decoder;
    decoder.data = data;
    decoder.size = size;
    decoder.pos = 0;
    decoder.nodes = 0;
    if (!hum_binary_detail_decode(&decoder, 0, out, error)) {
        hum_binary_value_free(out);
        return false;
    }
    if (decoder.pos != size) {
        hum_binary_value_free(out);
        return hum_binary_fail(
            error, "binary_trailing",
            "trailing bytes after top-level value");
    }
    return true;
}

/* Wrap a value in HUMB transport framing. */
static inline bool hum_binary_encode_framed(
        const hum_binary_value *value, uint8_t **out,
        size_t *out_len, hum_binary_error *error) {
    hum_binary_error_clear(error);
    if (out == NULL || out_len == NULL) {
        return hum_binary_fail(error, "bad_binary",
                               "encode needs output pointers");
    }
    *out = NULL;
    *out_len = 0;
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    if (!hum_binary_encode(value, &payload, &payload_len, error)) {
        return false;
    }
    hum_binary_detail_buffer buffer;
    memset(&buffer, 0, sizeof(buffer));
    buffer.limit = HUM_BINARY_MAX_ENCODED_BYTES + 16;
    const uint8_t magic[4] = {'H', 'U', 'M', 'B'};
    bool ok = hum_binary_detail_buffer_append(&buffer, magic, 4,
                                              error) &&
              hum_binary_detail_buffer_byte(
                  &buffer, HUM_BINARY_FRAME_VERSION, error) &&
              hum_binary_detail_push_uvarint_size(
                  &buffer, payload_len, error) &&
              hum_binary_detail_buffer_append(&buffer, payload,
                                              payload_len, error);
    free(payload);
    if (!ok) {
        free(buffer.data);
        return false;
    }
    *out = buffer.data;
    *out_len = buffer.len;
    return true;
}

/* Strictly decode HUMB-framed data. */
static inline bool hum_binary_decode_framed(
        const uint8_t *data, size_t size, hum_binary_value *out,
        hum_binary_error *error) {
    hum_binary_error_clear(error);
    if (out == NULL) {
        return hum_binary_fail(error, "bad_binary",
                               "decode needs an output");
    }
    *out = hum_binary_null();
    if (data == NULL || size < 6 ||
        memcmp(data, "HUMB", 4) != 0) {
        return hum_binary_fail(error, "bad_binary_frame",
                               "missing HUMB frame magic");
    }
    if (data[4] != HUM_BINARY_FRAME_VERSION) {
        return hum_binary_fail(error, "bad_binary_frame",
                               "unknown frame version");
    }
    hum_binary_detail_decoder decoder;
    decoder.data = data;
    decoder.size = size;
    decoder.pos = 5;
    decoder.nodes = 0;
    size_t length = 0;
    hum_binary_error inner;
    if (!hum_binary_detail_read_count(
            &decoder, HUM_BINARY_MAX_ENCODED_BYTES, "frame length",
            &length, &inner)) {
        return hum_binary_fail(error, "bad_binary_frame",
                               inner.message);
    }
    if (decoder.size - decoder.pos != length) {
        return hum_binary_fail(
            error, "bad_binary_frame",
            "frame length does not match remaining bytes");
    }
    return hum_binary_decode(data + decoder.pos, length, out,
                             error);
}

/* The exact bytes a hash/signature over the binary canonical
 * form covers: domain prefix (with its NUL) + encode(value). */
static inline bool hum_binary_signing_bytes(
        const hum_binary_value *value, uint8_t **out,
        size_t *out_len, hum_binary_error *error) {
    hum_binary_error_clear(error);
    if (out == NULL || out_len == NULL) {
        return hum_binary_fail(error, "bad_binary",
                               "encode needs output pointers");
    }
    *out = NULL;
    *out_len = 0;
    uint8_t *encoded = NULL;
    size_t encoded_len = 0;
    if (!hum_binary_encode(value, &encoded, &encoded_len, error)) {
        return false;
    }
    hum_binary_detail_buffer buffer;
    memset(&buffer, 0, sizeof(buffer));
    buffer.limit = HUM_BINARY_MAX_ENCODED_BYTES +
                   HUM_BINARY_DOMAIN_PREFIX_BYTES;
    bool ok = hum_binary_detail_buffer_append(
                  &buffer,
                  (const uint8_t *)HUM_BINARY_DOMAIN_PREFIX,
                  HUM_BINARY_DOMAIN_PREFIX_BYTES, error) &&
              hum_binary_detail_buffer_append(&buffer, encoded,
                                              encoded_len, error);
    free(encoded);
    if (!ok) {
        free(buffer.data);
        return false;
    }
    *out = buffer.data;
    *out_len = buffer.len;
    return true;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HUM_BINARY_H */
