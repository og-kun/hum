# frozen_string_literal: true
# .hum runtime adapter for Ruby — enforces a compiled .hum policy
# (tools + policy JSON from humc.py) with the same decision order as
# the Python authoring simulator:
#   unknown_tool -> bad_args -> guard_failed -> cap_exceeded ->
#   approval_required -> err:<code>/undeclared_error -> ok
# A guard only narrows; it never replaces owner approval.
# © 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
require "json"
require "digest"
require "bigdecimal"
require "openssl"
require "securerandom"

module Hum
  class Error < StandardError
    attr_reader :code
    def initialize(code)
      @code = code.to_s
      super(code.to_s)
    end
  end

  # Hash-chained audit: args hashed, never recorded in content.
  class AuditLog
    attr_reader :entries
    def initialize
      @entries = []
      @prev = "0" * 64
    end

    def self.canonical(obj)
      case obj
      when Hash
        "{" + obj.keys.map(&:to_s).sort.map { |k|
          "#{JSON.generate(k)}: #{canonical(obj.key?(k) ? obj[k] : obj[k.to_sym])}"
        }.join(", ") + "}"
      when Array then "[" + obj.map { |v| canonical(v) }.join(", ") + "]"
      when Rational then canonical({ "$rational" => [obj.numerator, obj.denominator] })
      when Float
        obj.finite? ? JSON.generate(obj)
                    : canonical({ "$non_finite" => obj.nan? ? "nan" : "inf" })
      else JSON.generate(obj)
      end
    end

    def record(event, tool, detail)
      entry = { "seq" => @entries.length, "event" => event,
                "tool" => tool, "detail" => detail, "prev" => @prev }
      entry["hash"] = Digest::SHA256.hexdigest(self.class.canonical(entry))
      @prev = entry["hash"]
      @entries << entry
      entry
    end

    def valid_chain?
      prev = "0" * 64
      @entries.all? do |e|
        body = e.reject { |k, _| k == "hash" }
        ok = e["prev"] == prev &&
             e["hash"] == Digest::SHA256.hexdigest(self.class.canonical(body))
        prev = e["hash"]
        ok
      end
    end
  end

  # Owner approval grant, minted only by OwnerAuthority. Bound to
  # (tool, exact normalized args hash, policy approval mode, approver,
  # monotonic expiry, single-use nonce), HMAC'd with a per-authority
  # secret. A caller-supplied boolean is not an approval.
  ApprovalGrant = Struct.new(:tool, :args_hash, :mode, :approver,
                             :nonce, :expires_ns, :mac, :manifest_hash)

  class OwnerAuthority
    APPROVAL_MODES = ["exact-args single-use", "exact-args",
                      "each-time"].freeze
    attr_reader :owner_id

    # clock_ns: monotonic nanoseconds source (injectable for tests).
    def initialize(owner_id, ttl_ns: 300_000_000_000, clock_ns: nil,
                   verify: nil)
      raise ArgumentError, "owner_id required" if owner_id.nil? || owner_id.to_s.empty?
      raise ArgumentError, "ttl_ns must be positive Integer" unless ttl_ns.is_a?(Integer) && ttl_ns > 0
      @owner_id = owner_id
      @ttl_ns = ttl_ns
      @clock_ns = clock_ns || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) }
      @verify = verify
      @secret = SecureRandom.random_bytes(32)
      @used_nonces = {}
      @mutex = Mutex.new
    end

    def self.args_hash(normalized_args)
      Digest::SHA256.hexdigest(AuditLog.canonical(normalized_args))
    end

    def mac(tool, args_hash, mode, approver, nonce, expires_ns,
            manifest_hash = "")
      msg = AuditLog.canonical([tool, args_hash, mode, approver, nonce,
                                expires_ns, manifest_hash])
      OpenSSL::HMAC.hexdigest("SHA256", @secret, msg)
    end

    # Mint a grant for one exact call. Mode comes from the compiled
    # policy; approver must be the policy owner (authenticated by the
    # harness transport, or by the verify callback).
    def issue(doc, tool_name, args, approver, normalized_args)
      tool = (doc["tools"] || []).find { |t| t["name"] == tool_name }
      raise ArgumentError, "unknown_tool #{tool_name}" unless tool
      pol = (doc["policy"] || {})[tool_name] || {}
      mode = pol["approval"]
      required = tool["effect"] == "write" || tool["register"] == ".san"
      raise ArgumentError, "#{tool_name} needs no approval" unless required
      unless APPROVAL_MODES.include?(mode)
        raise ArgumentError, "#{tool_name} has no approval binding in policy"
      end
      if doc["owner"] && doc["owner"] != @owner_id
        raise ArgumentError, "authority owner does not match policy owner"
      end
      authenticated = @verify ? @verify.call(approver, tool_name, args)
                              : approver == @owner_id
      raise ArgumentError, "approver is not the policy owner" unless authenticated
      ah = self.class.args_hash(normalized_args)
      manifest_hash = Digest::SHA256.hexdigest(AuditLog.canonical(doc))
      nonce = SecureRandom.hex(16)
      expires = @clock_ns.call + @ttl_ns
      ApprovalGrant.new(tool_name, ah, mode, approver, nonce, expires,
                        mac(tool_name, ah, mode, approver, nonce, expires,
                            manifest_hash), manifest_hash)
    end

    # Returns [ok, reason]; consumes nonce for single-use modes.
    def verify_and_consume(grant, tool_name, args_hash, mode,
                           manifest_hash = nil)
      return [false, "not_a_grant"] unless grant.is_a?(ApprovalGrant)
      return [false, "mode_or_tool_mismatch"] if grant.tool != tool_name || grant.mode != mode
      return [false, "args_mismatch"] if grant.args_hash != args_hash
      return [false, "not_owner"] if grant.approver != @owner_id
      if !manifest_hash.nil? && grant.manifest_hash != manifest_hash
        return [false, "manifest_mismatch"]
      end
      expect = mac(grant.tool, grant.args_hash, grant.mode,
                   grant.approver, grant.nonce, grant.expires_ns,
                   grant.manifest_hash)
      unless grant.mac.is_a?(String) && grant.mac.length == expect.length &&
             OpenSSL.fixed_length_secure_compare(expect, grant.mac)
        return [false, "forged"]
      end
      return [false, "expired"] if @clock_ns.call >= grant.expires_ns
      if ["exact-args single-use", "each-time"].include?(mode)
        @mutex.synchronize do
          return [false, "replayed"] if @used_nonces[grant.nonce]
          @used_nonces[grant.nonce] = true
        end
      end
      [true, "ok"]
    end
  end

  class Gate
    attr_reader :audit

    RATE_WINDOWS = { "hour" => 3600.0, "day" => 86400.0 }.freeze

    # clock: monotonic seconds source (injectable for tests).
    # Rate state lives in the Gate: one Gate = one counter domain.
    def initialize(doc, audit: AuditLog.new, clock: nil, authority: nil)
      raise ArgumentError, "policy block missing — refusing" unless doc.is_a?(Hash) && doc.key?("policy")
      @doc = self.class.complete_defaults(doc)
      @authority = authority
      @audit = audit
      @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      @rate_hits = Hash.new { |h, k| h[k] = [] } # [tool, per] => [times]
      @rate_mutex = Mutex.new
    end

    # Complete policy defaults: every tool carries approval/caps/
    # guards/logos_params/errors explicitly; every param carries
    # has_default + default. Older docs are filled, never guessed
    # differently per adapter.
    def self.complete_defaults(doc)
      doc = Marshal.load(Marshal.dump(doc)) rescue JSON.parse(JSON.generate(doc))
      doc["policy"] ||= {}
      (doc["tools"] || []).each do |tool|
        pol = (doc["policy"][tool["name"]] ||= {})
        pol["approval"] = nil unless pol.key?("approval")
        pol["caps"] ||= []
        pol["guards"] ||= []
        pol["logos_params"] ||= []
        pol["errors"] = nil unless pol.key?("errors")
        if pol["errors"].is_a?(Hash)
          pol["errors"]["codes"] ||= []
          pol["errors"]["on_err"] = nil unless pol["errors"].key?("on_err")
        end
        (tool["params"] || []).each do |param|
          unless param.key?("has_default")
            param["has_default"] = !param["default"].nil?
          end
          param["default"] = nil unless param.key?("default")
        end
      end
      doc
    end

    # Harness helper: mint an owner grant for an exact call (args are
    # normalized the same way call() normalizes them).
    def issue_approval(tool_name, args, approver)
      raise ArgumentError, "no authority configured" unless @authority
      tool = (@doc["tools"] || []).find { |t| t["name"] == tool_name }
      raise ArgumentError, "unknown_tool #{tool_name}" unless tool
      pol = (@doc["policy"] || {})[tool_name] || {}
      normalized, error = validate_args(tool, args, pol)
      raise ArgumentError, "bad_args: #{error.inspect}" if error
      @authority.issue(@doc, tool_name, args, approver, normalized)
    end

    def rate_count(tool_name, per, now = nil)
      now ||= @clock.call
      window = RATE_WINDOWS[per]
      @rate_mutex.synchronize do
        @rate_hits[[tool_name, per]].count { |t| t > now - window }
      end
    end

    def self.from_json(text)
      new(JSON.parse(text))
    end

    # Returns [ok, code, message]. With a block, the block runs only
    # after every check passes; raise Hum::Error, :code inside it to
    # return a structured error. Without a block this is a pure gate
    # decision (outcome_error simulates the tool body's error).
    def call(tool_name, args, approval: nil, outcome_error: nil, state: nil, now: nil)
      tool = (@doc["tools"] || []).find { |t| t["name"] == tool_name }
      args_hash = Digest::SHA256.hexdigest(AuditLog.canonical(args || {}))[0, 16]
      unless tool
        @audit.record("refused", tool_name, { "code" => "unknown_tool", "args_sha256" => args_hash })
        return [false, "unknown_tool", "no such tool: #{tool_name}"]
      end
      pol = (@doc["policy"] || {})[tool_name] || {}
      normalized, error = validate_args(tool, args, pol)
      if error
        param, expected, got = error
        @audit.record("refused", tool_name,
                      { "code" => "bad_args", "param" => param, "expected" => expected,
                        "got" => got, "args_sha256" => args_hash, "ran" => false })
        msg = got == "missing" ? "missing arg: #{param}" :
              "bad arg #{param}: expected #{expected}, got #{got}"
        return [false, "bad_args", msg]
      end
      (pol["guards"] || []).each do |guard|
        next if guard_holds?(guard, normalized, state)
        @audit.record("refused", tool_name,
                      { "code" => "guard_failed", "guard" => guard_text(guard),
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "guard_failed",
                "#{tool_name} refused: guard [#{guard_text(guard)}] does not hold — not run"]
      end
      param_names = tool["params"].map { |pp| pp["name"] }
      (pol["caps"] || []).each do |cap|
        unless %w[max allowlist calls].include?(cap["kind"]) &&
               (cap["kind"] == "calls" || param_names.include?(cap["param"]))
          @audit.record("refused", tool_name,
                        { "code" => "cap_exceeded", "kind" => cap["kind"],
                          "reason" => "unknown_cap_or_param",
                          "args_sha256" => args_hash, "ran" => false })
          return [false, "cap_exceeded",
                  "#{tool_name} declares unknown cap #{cap['kind'].inspect} — refused fail-closed"]
        end
        case cap["kind"]
        when "max"
          next unless normalized.key?(cap["param"])
          v = normalized[cap["param"]]
          size = (v.is_a?(String) || v.is_a?(Array)) ? v.length : v
          cap_max = decode_rational(cap["max"]) || cap["max"]
          # NaN/inf size or bound refuses explicitly: NaN compares
          # false to every bound and must never pass by comparison.
          if !number?(size) || !number?(cap_max) || exact_cmp(size, cap_max) > 0
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"], "max" => cap["max"].to_s })
            return [false, "cap_exceeded", "#{cap['param']} exceeds cap #{cap_max}"]
          end
        when "allowlist"
          next unless normalized.key?(cap["param"])
          unless strict_in?(normalized[cap["param"]], cap["values"])
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"] })
            return [false, "cap_exceeded",
                    "#{cap['param']} not in allowlist #{cap['values'].inspect}"]
          end
        end
      end
      # Rate caps: counted, sliding window, monotonic clock.
      # Reserved atomically at the cap stage; refunded if owner
      # approval is then refused. Error outcomes keep the slot.
      calls_caps = (pol["caps"] || []).select { |c| c["kind"] == "calls" }
      rate_now = nil
      unless calls_caps.empty?
        rate_now = now.nil? ? @clock.call : now
        unless rate_now.is_a?(Numeric) && !(rate_now.is_a?(Float) && !rate_now.finite?)
          @audit.record("refused", tool_name,
                        { "code" => "cap_exceeded", "kind" => "calls",
                          "reason" => "non_finite_clock",
                          "args_sha256" => args_hash, "ran" => false })
          return [false, "cap_exceeded", "non-finite rate clock — refused"]
        end
        violated = nil
        @rate_mutex.synchronize do
          # Independent counter per (tool, window).
          calls_caps.each do |cap|
            window = RATE_WINDOWS[cap["per"]]
            hits = @rate_hits[[tool_name, cap["per"]]]
            hits.reject! { |t| t <= rate_now - window } if window
            if window.nil? || !cap["max"].is_a?(Integer) || cap["max"] < 0 ||
               hits.length >= cap["max"]
              violated = cap
              break
            end
          end
          calls_caps.each { |cap| @rate_hits[[tool_name, cap["per"]]] << rate_now } unless violated
        end
        if violated
          @audit.record("refused", tool_name,
                        { "code" => "cap_exceeded", "kind" => "calls",
                          "max" => violated["max"], "per" => violated["per"],
                          "args_sha256" => args_hash, "ran" => false })
          return [false, "cap_exceeded",
                  "#{tool_name} exceeds cap calls<=#{violated['max']}/#{violated['per']}"]
        end
      end
      approval_required = tool["effect"] == "write" ||
                          tool["register"] == ".san"
      mode = pol["approval"]
      auth_ok = false
      auth_reason = "no_grant"
      if approval_required
        if !OwnerAuthority::APPROVAL_MODES.include?(mode)
          auth_reason = "no_approval_binding_in_policy"
        elsif @authority.nil?
          auth_reason = "no_authority"
        else
          auth_ok, auth_reason = @authority.verify_and_consume(
            approval, tool_name,
            OwnerAuthority.args_hash(normalized), mode,
            Digest::SHA256.hexdigest(AuditLog.canonical(@doc)))
        end
      end
      if approval_required && !auth_ok
        unless calls_caps.empty?
          @rate_mutex.synchronize do
            calls_caps.each do |cap|
              hits = @rate_hits[[tool_name, cap["per"]]]
              hits.delete_at(hits.index(rate_now)) if hits.include?(rate_now)
            end
          end
        end
        @audit.record("refused", tool_name,
                      { "code" => "approval_required", "approval" => mode,
                        "reason" => auth_reason,
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "approval_required",
                "#{tool_name} is a .san write; owner approval (#{mode}) required — not run (#{auth_reason})"]
      end
      if block_given?
        begin
          result = yield(normalized)
        rescue Hum::Error => e
          return error_result(tool_name, pol, e.code, args_hash)
        end
        @audit.record("allowed", tool_name,
                      { "effect" => tool["effect"], "args_sha256" => args_hash,
                        "guards_passed" => (pol["guards"] || []).length })
        return [true, "ok", result]
      end
      return error_result(tool_name, pol, outcome_error, args_hash) if outcome_error
      @audit.record("allowed", tool_name,
                    { "effect" => tool["effect"], "args_sha256" => args_hash,
                      "guards_passed" => (pol["guards"] || []).length })
      [true, "ok", "#{tool_name} would run (gate only; nothing executed)"]
    end

    private

    def error_result(tool_name, pol, code, args_hash)
      declared = pol["errors"]
      if declared.nil? || (!declared["codes"].empty? && !declared["codes"].include?(code))
        @audit.record("refused", tool_name,
                      { "code" => "undeclared_error", "error" => code,
                        "args_sha256" => args_hash, "ran" => true })
        return [false, "undeclared_error",
                "#{tool_name} returned undeclared error #{code.inspect}; declare it in `| err(code|code)` — fail-closed"]
      end
      detail = { "code" => code, "args_sha256" => args_hash, "ran" => true }
      detail["on_err"] = declared["on_err"] if declared["on_err"]
      @audit.record("error", tool_name, detail)
      routed = declared["on_err"] ? "; routed to #{declared['on_err']}" : ""
      [false, "err:#{code}", "#{tool_name} returned structured error #{code}#{routed}"]
    end

    def decimalish?(v)
      v.is_a?(BigDecimal) || (v.is_a?(String) && v.match?(/\A-?\d+\.\d+\z/))
    end

    def number?(v)
      return true if v.is_a?(Integer) || v.is_a?(Rational)
      v.is_a?(Float) && v.finite?
    end

    def non_finite?(obj)
      case obj
      when Float then !obj.finite?
      when BigDecimal then !obj.finite?
      when Hash then obj.values.any? { |v| non_finite?(v) }
      when Array then obj.any? { |v| non_finite?(v) }
      else false
      end
    end

    # {"$rational" => [num, den]} -> Rational (Integer when integral)
    def decode_rational(v)
      return v if v.is_a?(Rational)
      return nil unless v.is_a?(Hash) && v.keys == ["$rational"]
      pair = v["$rational"]
      return nil unless pair.is_a?(Array) && pair.length == 2 &&
                        pair.all? { |x| x.is_a?(Integer) } && pair[1] != 0
      r = Rational(pair[0], pair[1])
      r.denominator == 1 ? r.numerator : r
    end

    # Exact numeric comparison: rationals as rationals, a Float by its
    # exact binary value (Float 0.1 is not 1/10).
    def exact_cmp(a, b)
      Rational(a) <=> Rational(b)
    end

    def type_ok?(value, type)
      case type
      when "any" then true
      when "string" then value.is_a?(String)
      when "boolean" then value == true || value == false
      when "integer" then value.is_a?(Integer)
      when "number" then number?(value)
      when "logos" then value.is_a?(Integer) || value.is_a?(Rational)
      when "decimal" then value.is_a?(Integer) || value.is_a?(BigDecimal) ||
        (value.is_a?(String) && value.match?(/\A-?\d+(\.\d+)?\z/))
      when "array" then value.is_a?(Array)
      when "object" then value.is_a?(Hash)
      else false
      end
    end

    def type_name(v)
      case v
      when String then "str" when Integer then "int" when Float then "float"
      when true, false then v ? "TrueType" : "FalseType"
      when Array then "list" when Hash then "dict" when nil then "NoneType"
      else v.class.name
      end
    end

    def parse_shadow(digits, base)
      return nil unless base.is_a?(Integer) && (2..36).cover?(base)
      sign = digits.start_with?("-") ? -1 : 1
      digits = digits.sub(/\A-/, "")
      if digits.include?(".")
        whole, frac = digits.split(".", 2)
        return nil if whole.empty? || frac.nil? || frac.empty?
        # Exact invariant: 0.1@3 == Rational(1, 3), never a Float.
        value = Rational(Integer(whole, base)) +
                frac.chars.each_with_index.sum { |d, i| Rational(Integer(d, base), base**(i + 1)) }
        v = sign * value
        v.denominator == 1 ? v.numerator : v
      else
        sign * Integer(digits, base)
      end
    rescue ArgumentError
      nil
    end

    def validate_args(tool, args, pol)
      return [nil, [nil, "object", type_name(args)]] unless args.is_a?(Hash)
      return [nil, [nil, "finite values only", "non_finite"]] if non_finite?(args)
      args = args.transform_keys(&:to_s)
      params = tool["params"].map { |p| [p["name"], p] }.to_h
      args.each_key do |k|
        return [nil, [k, "no such param", type_name(args[k])]] unless params.key?(k)
      end
      normalized = {}
      logos = pol["logos_params"] || []
      params.each do |name, param|
        unless args.key?(name)
          return [nil, [name, param["type"], "missing"]] if param["required"]
          if param["has_default"]
            dv = decode_rational(param["default"])
            normalized[name] = dv.nil? ? param["default"] : dv
          end
          next
        end
        value = args[name]
        if logos.include?(name) && value.is_a?(Hash) &&
           value.keys != ["$rational"]
          value = parse_shadow(value["digits"].to_s, value["base"])
          return [nil, [name, "logos shadow {base, digits}", "object"]] if value.nil?
        end
        if logos.include?(name)
          dv = decode_rational(value)
          if !dv.nil?
            value = dv
          elsif value.is_a?(Float)
            return [nil, [name, "logos exact rational", "float"]]
          end
        end
        return [nil, [name, param["type"], type_name(value)]] unless type_ok?(value, param["type"])
        normalized[name] = value
      end
      [normalized, nil]
    end

    def strict_in?(value, values)
      values.any? do |v|
        dv = decode_rational(v)
        v = dv unless dv.nil?
        if [true, false].include?(value) || [true, false].include?(v)
          value.class == v.class && value == v
        elsif decimalish?(value) || decimalish?(v)
          decimalish?(value) && decimalish?(v) &&
            BigDecimal(value.to_s) == BigDecimal(v.to_s)
        elsif number?(value) && number?(v)
          exact_cmp(value, v) == 0
        else
          value.class == v.class && value == v
        end
      end
    end

    def guard_holds?(guard, args, state)
      source = guard["source"] == "state" ? state : args
      return false unless source.is_a?(Hash) && source.key?(guard["param"])
      left = source[guard["param"]]
      dv = decode_rational(left)
      left = dv unless dv.nil?
      return false if non_finite?(left)
      op = guard["op"]
      return left == true if op == "truthy"
      return strict_in?(left, guard["values"]) if op == "in"
      right =
        if guard.key?("state")
          return false unless state.is_a?(Hash) && state.key?(guard["state"])
          state[guard["state"]]
        elsif guard.key?("other_param")
          return false unless args.key?(guard["other_param"])
          args[guard["other_param"]]
        else
          guard["value"]
        end
      dv = decode_rational(right)
      right = dv unless dv.nil?
      return false if non_finite?(right)
      return false if [true, false].include?(left) != [true, false].include?(right)
      # Incompatible types satisfy neither == nor !=.
      compat =
        (number?(left) && number?(right)) ||
        (decimalish?(left) && decimalish?(right)) ||
        (left.class == right.class &&
         (left.is_a?(String) || [true, false].include?(left) ||
          left.is_a?(Array) || left.is_a?(Hash) || left.nil?))
      return false unless compat
      if %w[== !=].include?(op)
        equal = strict_in?(left, [right])
        return op == "==" ? equal : !equal
      end
      if decimalish?(left) && decimalish?(right)
        left = BigDecimal(left.to_s); right = BigDecimal(right.to_s)
        return false unless left.finite? && right.finite?
      elsif number?(left) && number?(right)
        cmp = exact_cmp(left, right)
        return { "<=" => cmp <= 0, ">=" => cmp >= 0,
                 "<" => cmp < 0, ">" => cmp > 0 }.fetch(op, false)
      elsif !(left.is_a?(String) && right.is_a?(String))
        return false
      end
      case op
      when "<=" then left <= right
      when ">=" then left >= right
      when "<" then left < right
      when ">" then left > right
      else false
      end
    end

    def guard_text(guard)
      lhs = (guard["source"] == "state" ? "state." : "") + guard["param"]
      return lhs if guard["op"] == "truthy"
      if guard["op"] == "in"
        vals = guard["values"].map { |v| [true, false].include?(v) ? v.to_s : v }.join("|")
        return "#{lhs} in #{vals}"
      end
      rhs =
        if guard.key?("state") then "state.#{guard['state']}"
        elsif guard.key?("other_param") then guard["other_param"]
        else
          v = guard["value"]
          [true, false].include?(v) ? v.to_s : v
        end
      "#{lhs}#{guard['op']}#{rhs}"
    end
  end
end
