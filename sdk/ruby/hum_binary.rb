# frozen_string_literal: true

# Hum canonical binary encoding v1 -- Ruby reference implementation
# (SPEC-v1.6-binary.md). Standard library only; bytes are identical
# to the Python reference (hum_binary.py) for every value, pinned
# by conformance/vectors.json.
#
# Value model (Ruby spelling):
#
#   nil                     null
#   true / false            boolean
#   Integer                 integer, signed 128-bit range enforced
#   Float                   IEEE 754 binary64, finite only, -0.0
#                           normalised to +0.0. A Float is always a
#                           float here, even 1.0 -- use 1 for the
#                           integer. That distinction is the point.
#   String (UTF-8)          string, unnormalised; invalid UTF-8
#                           refused. US-ASCII strings (a UTF-8
#                           subset) are accepted as strings.
#   String (BINARY)         bytes, distinct from string: "a".b and
#                           "a" never collide. Decode returns
#                           BINARY strings for bytes and UTF-8
#                           strings for strings.
#   Array                   list
#   Hash{String => value}   dict; keys sorted by UTF-8 bytes
#
# Symbols and every other Ruby object are refused, never coerced.
# The decoder is strict: overlong varints, duplicate/unsorted
# keys, trailing bytes, invalid UTF-8, reserved tags,
# NaN/infinity/-0.0 float patterns, and over-cap inputs raise
# HumBinary::Error with a stable `code` matching the Python codes.
#
# Verification level: golden/structure tested only on the build
# host for this release (no Ruby interpreter there). The
# conformance runner executes this codec against the 61 binary
# vectors whenever a Ruby interpreter is present, and lists ruby
# unavailable-with-reason otherwise. See docs/LANGUAGES.md.

require "digest"
require "openssl"

module HumBinary
  BINARY_VERSION = 1

  TAG_NULL = 0x00
  TAG_FALSE = 0x01
  TAG_TRUE = 0x02
  TAG_INT = 0x03
  TAG_FLOAT = 0x04
  TAG_STRING = 0x05
  TAG_BYTES = 0x06
  TAG_LIST = 0x07
  TAG_DICT = 0x08

  INT_MIN = -(2**127)
  INT_MAX = (2**127) - 1

  MAX_ENCODED_BYTES = 16_777_216
  MAX_DEPTH = 64
  MAX_NODES = 1_000_000
  MAX_ITEMS = 1_000_000
  MAX_KEY_BYTES = 1_048_576

  FRAME_MAGIC = "HUMB".b.freeze
  FRAME_VERSION = 1

  # Domain-separation prefix for every hash/signature over the
  # binary canonical form; disjoint from canonical JSON by
  # construction.
  DOMAIN_PREFIX = ".hum/binary-canonical/v1\x00".b.freeze

  ERROR_CODES = %w[
    bad_binary binary_type binary_int_range binary_float
    binary_bad_utf8 binary_bad_tag binary_noncanonical
    binary_truncated binary_trailing binary_too_large
    binary_too_deep bad_binary_frame
  ].freeze

  # Binary encoding/decoding failure with a stable code; `code`
  # is the branchable part and is always one of ERROR_CODES.
  class Error < StandardError
    attr_reader :code

    def initialize(message, code = "bad_binary")
      super(message)
      @code = code
    end
  end

  module_function

  def fail!(message, code)
    raise Error.new(message, code)
  end

  def check_caps(max_bytes, max_depth, max_nodes)
    {
      "max_bytes" => [max_bytes, MAX_ENCODED_BYTES],
      "max_depth" => [max_depth, MAX_DEPTH],
      "max_nodes" => [max_nodes, MAX_NODES]
    }.each do |name, (value, hard)|
      unless value.is_a?(Integer) && value >= 1 && value <= hard
        fail!("#{name} must be an Integer in 1..#{hard}",
              "binary_too_large")
      end
    end
  end

  def append_uvarint(out, value)
    while value >= 0x80
      out << ((value & 0x7F) | 0x80)
      value >>= 7
    end
    out << value
    out
  end

  def uvarint_length(value)
    length = 1
    while value >= 0x80
      value >>= 7
      length += 1
    end
    length
  end

  # -- Encoder ------------------------------------------------------

  class Encoder
    def initialize(max_bytes, max_depth, max_nodes)
      @out = String.new(encoding: Encoding::BINARY)
      @max_bytes = max_bytes
      @max_depth = max_depth
      @max_nodes = max_nodes
      @nodes = 0
    end

    def result
      @out
    end

    def check_size!
      return unless @out.bytesize > @max_bytes

      HumBinary.fail!("encoded form exceeds size cap",
                      "binary_too_large")
    end

    def encode(value, depth)
      @nodes += 1
      if @nodes > @max_nodes
        HumBinary.fail!("value exceeds node cap",
                        "binary_too_large")
      end
      case value
      when nil
        @out << TAG_NULL
      when true
        @out << TAG_TRUE
      when false
        @out << TAG_FALSE
      when Integer
        if value < INT_MIN || value > INT_MAX
          HumBinary.fail!(
            "integer outside signed 128-bit range",
            "binary_int_range")
        end
        zigzag = value >= 0 ? (value << 1) : ((-value << 1) - 1)
        @out << TAG_INT
        HumBinary.append_uvarint(@out, zigzag)
      when Float
        if value.nan? || value.infinite?
          HumBinary.fail!(
            "NaN and infinities have no canonical binary form",
            "binary_float")
        end
        value = 0.0 if value == 0.0 # normalise -0.0 to +0.0
        @out << TAG_FLOAT
        @out << [value].pack("G")
      when String
        encode_string(value)
      when Array
        encode_list(value, depth)
        return
      when Hash
        encode_dict(value, depth)
        return
      else
        HumBinary.fail!(
          "value outside the .hum binary data model: " \
          "#{value.class} (symbols and objects are refused; " \
          "use String/Array/Hash)",
          "binary_type")
      end
      check_size!
    end

    private

    def encode_string(value)
      if value.encoding == Encoding::BINARY
        raw = value
        tag = TAG_BYTES
      elsif value.encoding == Encoding::UTF_8 ||
            value.encoding == Encoding::US_ASCII
        unless value.valid_encoding?
          HumBinary.fail!("string is not valid UTF-8",
                          "binary_bad_utf8")
        end
        raw = value.b
        tag = TAG_STRING
      else
        HumBinary.fail!(
          "string encoding #{value.encoding} is outside the " \
          "data model (UTF-8 for string, BINARY for bytes)",
          "binary_bad_utf8")
      end
      if raw.bytesize > @max_bytes
        HumBinary.fail!("string/bytes exceeds size cap",
                        "binary_too_large")
      end
      @out << tag
      HumBinary.append_uvarint(@out, raw.bytesize)
      @out << raw
    end

    def encode_list(value, depth)
      if depth >= @max_depth
        HumBinary.fail!("nesting exceeds depth cap",
                        "binary_too_deep")
      end
      if value.length > MAX_ITEMS
        HumBinary.fail!("list exceeds item cap",
                        "binary_too_large")
      end
      @out << TAG_LIST
      HumBinary.append_uvarint(@out, value.length)
      check_size!
      value.each { |item| encode(item, depth + 1) }
    end

    def encode_dict(value, depth)
      if depth >= @max_depth
        HumBinary.fail!("nesting exceeds depth cap",
                        "binary_too_deep")
      end
      if value.length > MAX_ITEMS
        HumBinary.fail!("dict exceeds item cap",
                        "binary_too_large")
      end
      entries = value.map do |key, item|
        unless key.is_a?(String)
          HumBinary.fail!("dict keys must be strings",
                          "binary_type")
        end
        unless key.encoding == Encoding::UTF_8 ||
               key.encoding == Encoding::US_ASCII
          HumBinary.fail!("dict key is not UTF-8 text",
                          "binary_bad_utf8")
        end
        unless key.valid_encoding?
          HumBinary.fail!("dict key is not valid UTF-8",
                          "binary_bad_utf8")
        end
        raw_key = key.b
        if raw_key.bytesize > MAX_KEY_BYTES
          HumBinary.fail!("dict key exceeds size cap",
                          "binary_too_large")
        end
        [raw_key, item]
      end
      entries.sort_by! { |raw_key, _item| raw_key }
      @out << TAG_DICT
      HumBinary.append_uvarint(@out, entries.length)
      check_size!
      entries.each do |raw_key, item|
        HumBinary.append_uvarint(@out, raw_key.bytesize)
        @out << raw_key
        check_size!
        encode(item, depth + 1)
      end
    end
  end

  # Encode `value` to its canonical binary form (a BINARY String).
  # Callers may lower (never raise) the caps per call.
  def encode(value, max_bytes: MAX_ENCODED_BYTES,
             max_depth: MAX_DEPTH, max_nodes: MAX_NODES)
    check_caps(max_bytes, max_depth, max_nodes)
    encoder = Encoder.new(max_bytes, max_depth, max_nodes)
    encoder.encode(value, 0)
    encoder.result
  end

  # -- Decoder (strict: canonical encodings only) -------------------

  class Decoder
    def initialize(data, max_depth, max_nodes)
      @data = data
      @pos = 0
      @max_depth = max_depth
      @max_nodes = max_nodes
      @nodes = 0
    end

    attr_accessor :pos

    def remaining
      @data.bytesize - @pos
    end

    def read_uvarint(limit, what)
      start = @pos
      if start < @data.bytesize
        first = @data.getbyte(start)
        if first < 0x80
          if first > limit
            HumBinary.fail!("#{what} exceeds its cap",
                            "binary_too_large")
          end
          @pos = start + 1
          return first
        end
      end
      value = 0
      shift = 0
      19.times do
        if @pos >= @data.bytesize
          HumBinary.fail!("truncated #{what}",
                          "binary_truncated")
        end
        byte = @data.getbyte(@pos)
        @pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        next if (byte & 0x80) != 0

        if @pos - start != HumBinary.uvarint_length(value)
          HumBinary.fail!("non-minimal varint for #{what}",
                          "binary_noncanonical")
        end
        if value > limit
          HumBinary.fail!("#{what} exceeds its cap",
                          "binary_too_large")
        end
        return value
      end
      HumBinary.fail!("varint for #{what} is overlong",
                      "binary_noncanonical")
    end

    def read_bytes(length, what)
      if length > remaining
        HumBinary.fail!("truncated #{what}", "binary_truncated")
      end
      raw = @data.byteslice(@pos, length)
      @pos += length
      raw
    end

    def read_string(length, what)
      raw = read_bytes(length, what)
      text = raw.dup.force_encoding(Encoding::UTF_8)
      unless text.valid_encoding?
        HumBinary.fail!("#{what} is not valid UTF-8",
                        "binary_bad_utf8")
      end
      [text, raw]
    end

    def decode(depth)
      @nodes += 1
      if @nodes > @max_nodes
        HumBinary.fail!("value exceeds node cap",
                        "binary_too_large")
      end
      if @pos >= @data.bytesize
        HumBinary.fail!("truncated value", "binary_truncated")
      end
      tag = @data.getbyte(@pos)
      @pos += 1
      case tag
      when TAG_NULL then nil
      when TAG_FALSE then false
      when TAG_TRUE then true
      when TAG_INT
        zigzag = read_uvarint((2**128) - 1, "integer")
        zigzag.odd? ? -((zigzag + 1) >> 1) : (zigzag >> 1)
      when TAG_FLOAT
        raw = read_bytes(8, "float")
        bits = raw.unpack1("Q>")
        exponent = (bits >> 52) & 0x7FF
        if exponent == 0x7FF
          HumBinary.fail!("NaN/infinity float pattern refused",
                          "binary_float")
        end
        if bits == 0x8000_0000_0000_0000
          HumBinary.fail!(
            "-0.0 is not canonical; +0.0 is the only zero",
            "binary_noncanonical")
        end
        raw.unpack1("G")
      when TAG_STRING
        length = read_uvarint(MAX_ENCODED_BYTES, "string length")
        read_string(length, "string").first
      when TAG_BYTES
        length = read_uvarint(MAX_ENCODED_BYTES, "bytes length")
        read_bytes(length, "bytes")
      when TAG_LIST
        decode_list(depth)
      when TAG_DICT
        decode_dict(depth)
      else
        HumBinary.fail!(
          format("unknown/reserved tag 0x%02x", tag),
          "binary_bad_tag")
      end
    end

    private

    def decode_list(depth)
      if depth >= @max_depth
        HumBinary.fail!("nesting exceeds depth cap",
                        "binary_too_deep")
      end
      count = read_uvarint(MAX_ITEMS, "list count")
      if count > remaining
        HumBinary.fail!("truncated list", "binary_truncated")
      end
      Array.new(count) { decode(depth + 1) }
    end

    def decode_dict(depth)
      if depth >= @max_depth
        HumBinary.fail!("nesting exceeds depth cap",
                        "binary_too_deep")
      end
      count = read_uvarint(MAX_ITEMS, "dict count")
      if count > remaining / 2 && count > 0
        HumBinary.fail!("truncated dict", "binary_truncated")
      end
      result = {}
      previous_key = nil
      count.times do
        key_length = read_uvarint(MAX_KEY_BYTES, "key length")
        key, raw_key = read_string(key_length, "dict key")
        if !previous_key.nil? && raw_key <= previous_key
          HumBinary.fail!(
            "dict keys must be strictly increasing by UTF-8 " \
            "bytes (duplicate or unsorted key)",
            "binary_noncanonical")
        end
        previous_key = raw_key
        result[key] = decode(depth + 1)
      end
      result
    end
  end

  # Decode canonical binary `data` to a value, strictly. `data`
  # must be a String; its bytes are the input whatever its
  # encoding label says.
  def decode(data, max_bytes: MAX_ENCODED_BYTES,
             max_depth: MAX_DEPTH, max_nodes: MAX_NODES)
    check_caps(max_bytes, max_depth, max_nodes)
    unless data.is_a?(String)
      fail!("decode requires a String, got #{data.class}",
            "binary_type")
    end
    if data.bytesize > max_bytes
      fail!("encoded form exceeds size cap", "binary_too_large")
    end
    if data.empty?
      fail!("empty input is not a value", "binary_truncated")
    end
    decoder = Decoder.new(data.b, max_depth, max_nodes)
    value = decoder.decode(0)
    if decoder.pos != data.bytesize
      fail!("trailing bytes after top-level value",
            "binary_trailing")
    end
    value
  end

  # True iff `data` is exactly the canonical encoding of some
  # value (strict decode, then byte-identical re-encode).
  def canonical?(data)
    encode(decode(data)) == data.b
  rescue Error, TypeError
    false
  end

  # -- Framing (optional carriage for constrained links) ------------

  def encode_framed(value, **caps)
    payload = encode(value, **caps)
    out = String.new(encoding: Encoding::BINARY)
    out << FRAME_MAGIC
    out << FRAME_VERSION
    append_uvarint(out, payload.bytesize)
    out << payload
    out
  end

  def decode_framed(data, **caps)
    unless data.is_a?(String)
      fail!("decode_framed requires a String, got #{data.class}",
            "binary_type")
    end
    raw = data.b
    header = FRAME_MAGIC.bytesize + 1
    if raw.bytesize < header + 1 ||
       raw.byteslice(0, FRAME_MAGIC.bytesize) != FRAME_MAGIC
      fail!("missing HUMB frame magic", "bad_binary_frame")
    end
    if raw.getbyte(FRAME_MAGIC.bytesize) != FRAME_VERSION
      fail!("unknown frame version " \
            "#{raw.getbyte(FRAME_MAGIC.bytesize)}",
            "bad_binary_frame")
    end
    probe = Decoder.new(raw, MAX_DEPTH, MAX_NODES)
    probe.pos = header
    begin
      length = probe.read_uvarint(MAX_ENCODED_BYTES, "frame length")
    rescue Error => e
      raise Error.new(e.message, "bad_binary_frame")
    end
    if probe.remaining != length
      fail!("frame length does not match remaining bytes",
            "bad_binary_frame")
    end
    decode(raw.byteslice(probe.pos..-1), **caps)
  end

  # -- Domain-separated hashing / signing ---------------------------
  # Standard-library Digest/OpenSSL only; no cryptography is
  # implemented here.

  def signing_bytes(value)
    DOMAIN_PREFIX + encode(value)
  end

  def hash_value(value)
    Digest::SHA256.hexdigest(signing_bytes(value))
  end

  def secret_bytes(secret)
    secret = secret.b if secret.is_a?(String)
    unless secret.is_a?(String) && !secret.empty?
      fail!("signing requires a non-empty secret", "bad_binary")
    end
    secret
  end

  def sign_value_hmac(value, secret)
    OpenSSL::HMAC.hexdigest("SHA256", secret_bytes(secret),
                            signing_bytes(value))
  end

  def verify_value_hmac(value, secret, signature)
    return false unless signature.is_a?(String)

    expected = sign_value_hmac(value, secret)
    return false unless signature.bytesize == expected.bytesize

    OpenSSL.fixed_length_secure_compare(signature, expected)
  rescue Error
    false
  end
end
