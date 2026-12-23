# frozen_string_literal: true
# .hum runtime adapter for Ruby — enforces a compiled .hum policy
# (tools + policy JSON from humc.py) with the same decision order as
# the Python authoring simulator:
#   unknown_tool -> malformed_policy -> bad_args -> stale_snapshot ->
#   guard_failed -> cap_exceeded -> approval_required ->
#   err:<code>/undeclared_error -> ok
# Round 7: state-dependent calls (non-read effect, .san register, or
# an approval binding — unless the policy declares stateless) need a
# store-issued Snapshot, content-bound by HMAC and consumed once per
# store domain across tools, mirroring Python hum_toctou
# SnapshotStore. Caller-minted integer versions refuse unless the
# gate was explicitly built allow_asserted_state_version: true.
# A guard only narrows; it never replaces owner approval.
# Malformed policy, malformed guards/caps and uncanonicalizable args
# all refuse fail-closed as structured [false, code, message] results;
# the gate never raises for caller/policy-shaped input.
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
  # record/entries/valid_chain? are thread-safe: seq assignment, the
  # prev-hash link and the append happen under one lock.
  class AuditLog
    MAX_DEPTH = 200
    MAX_BITS = 262_144

    def initialize
      @entries = []
      @prev = "0" * 64
      @mutex = Mutex.new
    end

    # Snapshot copy; callers cannot mutate the chain through it.
    def entries
      @mutex.synchronize { @entries.map { |e| Marshal.load(Marshal.dump(e)) } }
    end

    # Type-tagged canonical encoding. Every value carries its type, so
    # Rational(1,2) != {"$rational" => [1,2]}, :live != "live",
    # {a: 1} != {"a" => 1}, 1 != 1.0, BigDecimal("1.5") != "1.5" and
    # +Infinity != -Infinity != NaN. Circular / over-deep /
    # uncanonicalizable values raise ArgumentError (callers turn that
    # into a structured refusal); they never recurse forever.
    def self.canonical(obj, seen = {}, depth = 0)
      raise ArgumentError, "value nested too deeply" if depth > MAX_DEPTH
      case obj
      when nil then "null:"
      when true then "bool:true"
      when false then "bool:false"
      when Integer
        raise ArgumentError, "integer too large" if obj.bit_length > MAX_BITS
        "int:#{obj}"
      when Rational
        if obj.numerator.bit_length > MAX_BITS ||
           obj.denominator.bit_length > MAX_BITS
          raise ArgumentError, "rational too large"
        end
        "rational:#{obj.numerator}/#{obj.denominator}"
      when BigDecimal
        return "decimal:nan" if obj.nan?
        inf = obj.infinite?
        return inf > 0 ? "decimal:+inf" : "decimal:-inf" if inf
        raise ArgumentError, "decimal exponent too large" if obj.exponent.abs > 10_000
        r = obj.to_r
        "decimal:#{r.numerator}/#{r.denominator}"
      when Float
        return "float:nan" if obj.nan?
        return obj > 0 ? "float:+inf" : "float:-inf" if obj.infinite?
        "float:#{[obj].pack('G').unpack1('H*')}"
      when String then "str:#{obj.bytesize}:#{obj.unpack1('H*')}"
      when Symbol
        s = obj.to_s
        "sym:#{s.bytesize}:#{s.unpack1('H*')}"
      when Array
        raise ArgumentError, "circular value" if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          "arr:[" + obj.map { |v| canonical(v, seen, depth + 1) }.join(",") + "]"
        ensure
          seen.delete(obj.object_id)
        end
      when Hash
        raise ArgumentError, "circular value" if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          pairs = obj.map do |k, v|
            [canonical(k, seen, depth + 1), canonical(v, seen, depth + 1)]
          end
          pairs.sort!
          "map:{" + pairs.map { |k, v| "#{k}=>#{v}" }.join(",") + "}"
        ensure
          seen.delete(obj.object_id)
        end
      else
        raise ArgumentError, "uncanonicalizable type #{obj.class}"
      end
    end

    # Audit details are reduced to plain data before recording, so a
    # malformed policy value in a detail can never crash the record
    # or break the chain. Circular detail becomes a marker.
    def self.sanitize(obj, seen = {}, depth = 0)
      return "too_deep" if depth > MAX_DEPTH
      case obj
      when nil, true, false, Integer then obj
      when Float then obj.finite? ? obj : obj.to_s
      when String then obj.dup
      when Symbol then obj.to_s
      when Array
        return "circular" if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          obj.map { |v| sanitize(v, seen, depth + 1) }
        ensure
          seen.delete(obj.object_id)
        end
      when Hash
        return { "circular" => true } if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          out = {}
          obj.each { |k, v| out[k.to_s] = sanitize(v, seen, depth + 1) }
          out
        ensure
          seen.delete(obj.object_id)
        end
      else
        obj.to_s
      end
    end

    def record(event, tool, detail)
      safe_detail =
        begin
          self.class.sanitize(detail.is_a?(Hash) ? detail : { "detail" => detail })
        rescue StandardError
          { "detail" => "unsanitizable" }
        end
      safe_tool =
        begin
          tool.to_s
        rescue StandardError
          tool.class.to_s
        end
      @mutex.synchronize do
        entry = { "seq" => @entries.length, "event" => event.to_s,
                  "tool" => safe_tool, "detail" => safe_detail,
                  "prev" => @prev }
        entry["hash"] = Digest::SHA256.hexdigest(self.class.canonical(entry))
        @prev = entry["hash"]
        @entries << entry
        Marshal.load(Marshal.dump(entry))
      end
    end

    def valid_chain?
      prev = "0" * 64
      entries.all? do |e|
        body = e.reject { |k, _| k == "hash" }
        ok = e["prev"] == prev &&
             e["hash"] == Digest::SHA256.hexdigest(self.class.canonical(body))
        prev = e["hash"]
        ok
      end
    rescue StandardError
      false
    end
  end

  # Store-issued, content-bound snapshot capability (round 7,
  # mirroring Python hum_toctou Snapshot). Frozen, and its strings
  # and bound state are frozen copies: mutating the caller's state
  # hash, its keys, or this object's fields after issue cannot
  # rewrite what the MAC binds. Constructing one by hand is
  # harmless — without the store key the MAC cannot verify.
  class Snapshot
    attr_reader :store_id, :version, :state_hash, :observed_ns,
                :state, :mac
    def initialize(store_id, version, state_hash, observed_ns, state, mac)
      @store_id = store_id.is_a?(String) ? store_id.dup.freeze : store_id
      @version = version
      @state_hash = state_hash.is_a?(String) ? state_hash.dup.freeze : state_hash
      @observed_ns = observed_ns
      @state = state
      @mac = mac.is_a?(String) ? mac.dup.freeze : mac
      freeze
    end
  end

  # Authoritative store issuing CAS snapshots. issue(state) binds
  # (store_id, version, state_hash, observed_ns) under HMAC;
  # cas(snapshot) atomically consumes that version ONCE, across
  # every tool and gate sharing this store (domain = store_id) —
  # two deductions against one balance cannot both spend it, even
  # through different tools. Caller-minted integers and lied-about
  # state cannot verify. In-process reference: a cross-process
  # store must persist consumed versions durably, or a restart
  # resurrects spent snapshots.
  class SnapshotStore
    attr_reader :store_id

    # key: >= 16 bytes (String); clock_ns: monotonic ns callable.
    def initialize(key: nil, store_id: nil, clock_ns: nil)
      key = SecureRandom.random_bytes(32) if key.nil?
      unless key.is_a?(String) && key.bytesize >= 16
        raise ArgumentError, "snapshot store key must be >=16 bytes"
      end
      sid = store_id.nil? ? SecureRandom.hex(8) : store_id
      unless sid.is_a?(String) && !sid.empty?
        raise ArgumentError, "store_id must be a non-empty string"
      end
      if !clock_ns.nil? && !clock_ns.respond_to?(:call)
        raise ArgumentError, "clock_ns must be callable"
      end
      @key = key.dup.freeze
      @store_id = sid.dup.freeze
      @clock_ns = clock_ns ||
        -> { Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) }
      @version = 0
      @consumed = {} # Integer version => true (immutable keys only)
      @mutex = Mutex.new
    end

    def now_ns
      v = @clock_ns.call
      v.is_a?(Integer) && v >= 0 ? v : nil
    rescue StandardError
      nil
    end

    def self.state_hash(state)
      Digest::SHA256.hexdigest(AuditLog.canonical(state))
    end

    # Exact, finite, acyclic deep copy with frozen string keys and
    # frozen containers — the mutable-key alignment: a hash keyed
    # by a caller string (or worse, an array) whose content later
    # mutates must not change the bound state's identity or make
    # lookups miss. Exact classes only, so a String subclass with
    # lying bytesize/unpack cannot spoof the canonical form.
    # Raises ArgumentError on anything else.
    def self.exact_copy(obj, seen = {}, depth = 0)
      raise ArgumentError, "snapshot state nested too deeply" if depth > AuditLog::MAX_DEPTH
      case obj
      when nil, true, false then obj
      when Integer
        raise ArgumentError, "snapshot state must be exact" unless obj.class == Integer
        raise ArgumentError, "snapshot integer too large" if obj.bit_length > AuditLog::MAX_BITS
        obj
      when Rational
        raise ArgumentError, "snapshot state must be exact" unless obj.class == Rational
        if obj.numerator.bit_length > AuditLog::MAX_BITS ||
           obj.denominator.bit_length > AuditLog::MAX_BITS
          raise ArgumentError, "snapshot rational too large"
        end
        obj
      when Float
        raise ArgumentError, "snapshot state must be exact/finite" unless obj.class == Float && obj.finite?
        obj
      when BigDecimal
        unless obj.class == BigDecimal && obj.finite? && obj.exponent.abs <= 10_000
          raise ArgumentError, "snapshot state must be exact/finite"
        end
        obj.dup.freeze
      when String
        raise ArgumentError, "snapshot state must be exact" unless obj.class == String
        obj.dup.freeze
      when Symbol
        raise ArgumentError, "snapshot state must be exact" unless obj.class == Symbol
        obj
      when Array
        raise ArgumentError, "snapshot state must be exact" unless obj.class == Array
        raise ArgumentError, "circular snapshot state" if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          obj.map { |v| exact_copy(v, seen, depth + 1) }.freeze
        ensure
          seen.delete(obj.object_id)
        end
      when Hash
        raise ArgumentError, "snapshot state must be exact" unless obj.class == Hash
        raise ArgumentError, "circular snapshot state" if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          out = {}
          obj.each do |k, v|
            key =
              case k
              when String
                raise ArgumentError, "snapshot key must be exact" unless k.class == String
                k.dup.freeze
              when Symbol, Integer, true, false, nil then k
              else
                raise ArgumentError, "snapshot keys must be scalar (mutable keys refused)"
              end
            raise ArgumentError, "duplicate snapshot key" if out.key?(key)
            out[key] = exact_copy(v, seen, depth + 1)
          end
          out.freeze
        ensure
          seen.delete(obj.object_id)
        end
      else
        raise ArgumentError, "snapshot state must be exact/finite data"
      end
    end

    def mac(version, state_hash, observed_ns)
      msg = AuditLog.canonical([@store_id, version, state_hash, observed_ns])
      OpenSSL::HMAC.hexdigest("SHA256", @key, ".hum/snapshot/v1\x00" + msg)
    end

    def issue(state, observed_ns: nil)
      copy = self.class.exact_copy(state)
      observed = observed_ns.nil? ? now_ns : observed_ns
      unless observed.is_a?(Integer) && observed >= 0
        raise ArgumentError, "observed_ns must be Integer >= 0"
      end
      version = @mutex.synchronize { @version += 1 }
      sh = self.class.state_hash(copy)
      Snapshot.new(@store_id, version, sh, observed, copy,
                   mac(version, sh, observed))
    end

    # MAC + (when state is given) content binding. Fields are
    # snapshotted into locals first, as with ApprovalGrant.
    def verify(snap, state = nil)
      return false unless snap.is_a?(Snapshot) && snap.class == Snapshot
      sid = snap.store_id
      version = snap.version
      sh = snap.state_hash
      observed = snap.observed_ns
      given_mac = snap.mac
      unless sid.is_a?(String) && sid == @store_id &&
             version.is_a?(Integer) && version > 0 &&
             sh.is_a?(String) && observed.is_a?(Integer) && observed >= 0 &&
             given_mac.is_a?(String)
        return false
      end
      expect = mac(version, sh, observed)
      return false unless given_mac.length == expect.length &&
        OpenSSL.fixed_length_secure_compare(expect, given_mac)
      return true if state.nil?
      begin
        self.class.state_hash(self.class.exact_copy(state)) == sh
      rescue StandardError
        false
      end
    end

    def consumed?(snap)
      verify(snap) && @mutex.synchronize { @consumed.key?(snap.version) }
    end

    # Atomic single-use consumption, domain-wide for this store.
    def cas(snap)
      return false unless verify(snap)
      @mutex.synchronize do
        return false if @consumed.key?(snap.version)
        @consumed[snap.version] = true
        true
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
      unless owner_id.is_a?(String) && !owner_id.empty?
        raise ArgumentError, "owner_id must be a non-empty string"
      end
      raise ArgumentError, "ttl_ns must be positive Integer" unless ttl_ns.is_a?(Integer) && ttl_ns > 0
      raise ArgumentError, "clock_ns must be callable" if !clock_ns.nil? && !clock_ns.respond_to?(:call)
      raise ArgumentError, "verify must be callable" if !verify.nil? && !verify.respond_to?(:call)
      @owner_id = owner_id.dup.freeze
      @ttl_ns = ttl_ns
      @clock_ns = clock_ns || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond) }
      @verify = verify
      @secret = SecureRandom.random_bytes(32).freeze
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
    # harness transport, or by the verify callback — a delegate the
    # callback authenticates may approve; the MAC proves this
    # authority minted the grant only after that authentication).
    #
    # Normalization is DERIVED here through the same Gate validation
    # call() applies, never trusted from the caller: the supplied
    # normalized_args must canonical-equal the derived form or
    # minting refuses, so an approver who approved args X cannot be
    # handed a grant bound to different normalized args Y. The doc
    # goes through Gate.complete_defaults, so direct issue(raw_doc)
    # and Gate#issue_approval grants are interchangeable.
    def issue(doc, tool_name, args, approver, normalized_args)
      raise ArgumentError, "policy document must be an object" unless doc.is_a?(Hash)
      unless approver.is_a?(String) && !approver.empty?
        raise ArgumentError, "approver identity required"
      end
      gate = Gate.new(doc)
      tool, pol, derived, manifest_hash = gate.normalized_for(tool_name, args)
      mode = pol["approval"]
      required = tool["effect"] == "write" || tool["register"] == ".san" ||
                 !mode.nil?
      raise ArgumentError, "#{tool_name} needs no approval" unless required
      unless APPROVAL_MODES.include?(mode)
        raise ArgumentError, "#{tool_name} has no approval binding in policy"
      end
      owner = gate.doc_owner
      if owner && owner != @owner_id
        raise ArgumentError, "authority owner does not match policy owner"
      end
      authenticated =
        begin
          @verify ? @verify.call(approver, tool_name, args)
                  : approver == @owner_id
        rescue StandardError
          false
        end
      raise ArgumentError, "approver is not the policy owner" unless authenticated
      unless normalized_args.is_a?(Hash) &&
             AuditLog.canonical(normalized_args) == AuditLog.canonical(derived)
        raise ArgumentError, "normalized_args does not match derived normalization"
      end
      ah = self.class.args_hash(derived)
      nonce = SecureRandom.hex(16)
      now_ns =
        begin
          @clock_ns.call
        rescue StandardError
          nil
        end
      raise ArgumentError, "authority clock did not return Integer ns" unless now_ns.is_a?(Integer)
      expires = now_ns + @ttl_ns
      # String fields frozen copies: mutating the caller's tool /
      # approver strings after minting cannot retarget the grant.
      ApprovalGrant.new(tool_name.dup.freeze, ah.freeze, mode.dup.freeze,
                        approver.dup.freeze, nonce.freeze, expires,
                        mac(tool_name, ah, mode, approver, nonce, expires,
                            manifest_hash).freeze,
                        manifest_hash.dup.freeze)
    end

    # Returns [ok, reason]; consumes nonce for single-use modes.
    # Tampered grant fields refuse as "forged", never raise.
    # Grant fields are snapshotted into locals FIRST: ApprovalGrant
    # is a mutable Struct, and re-reading fields after the MAC
    # check would let a racing thread swap nonce/expiry between
    # verification and consumption (replay / expiry extension).
    # No approver==owner check: the MAC proves this authority
    # minted the grant, which happens only after owner-or-delegate
    # authentication in issue().
    def verify_and_consume(grant, tool_name, args_hash, mode,
                           manifest_hash = nil)
      return [false, "not_a_grant"] unless grant.is_a?(ApprovalGrant)
      # Dup+freeze string locals too: a racing in-place mutation
      # (String#<< / #replace) of a grant field must not change
      # what was verified or the nonce key that gets consumed.
      snap_str = ->(v) { v.is_a?(String) ? v.dup.freeze : v }
      g_tool = snap_str.call(grant.tool)
      g_args_hash = snap_str.call(grant.args_hash)
      g_mode = snap_str.call(grant.mode)
      g_approver = snap_str.call(grant.approver)
      g_nonce = snap_str.call(grant.nonce)
      g_expires_ns = grant.expires_ns
      g_mac = snap_str.call(grant.mac)
      g_manifest_hash = snap_str.call(grant.manifest_hash)
      unless g_tool.is_a?(String) && g_args_hash.is_a?(String) &&
             g_mode.is_a?(String) && g_approver.is_a?(String) &&
             !g_approver.empty? && g_nonce.is_a?(String) &&
             !g_nonce.empty? && g_expires_ns.is_a?(Integer) &&
             g_mac.is_a?(String) && g_manifest_hash.is_a?(String)
        return [false, "forged"]
      end
      return [false, "mode_or_tool_mismatch"] if g_tool != tool_name || g_mode != mode
      return [false, "args_mismatch"] if g_args_hash != args_hash
      if !manifest_hash.nil? && g_manifest_hash != manifest_hash
        return [false, "manifest_mismatch"]
      end
      expect = mac(g_tool, g_args_hash, g_mode,
                   g_approver, g_nonce, g_expires_ns,
                   g_manifest_hash)
      unless g_mac.length == expect.length &&
             OpenSSL.fixed_length_secure_compare(expect, g_mac)
        return [false, "forged"]
      end
      now_ns =
        begin
          @clock_ns.call
        rescue StandardError
          nil
        end
      return [false, "clock_error"] unless now_ns.is_a?(Integer)
      return [false, "expired"] if now_ns >= g_expires_ns
      if ["exact-args single-use", "each-time"].include?(mode)
        @mutex.synchronize do
          return [false, "replayed"] if @used_nonces[g_nonce]
          @used_nonces[g_nonce] = true
        end
      end
      [true, "ok"]
    end
  end

  class Gate
    attr_reader :audit, :snapshot_store

    EFFECTS = %w[read write channel].freeze
    REGISTERS = %w[.san .kun .chan .hum].freeze
    # Register declares the effect (.hum composes: any effect).
    # A mismatch is a downgrade attempt and refuses — except .san,
    # which requires owner approval whatever its effect (a .san
    # read/channel is gated exactly like a write, never ungated).
    REGISTER_EFFECT = { ".kun" => "read", ".chan" => "channel" }.freeze
    POLICY_FIELDS = %w[approval caps guards logos_params errors
                       stateless effect_override].freeze
    ERROR_FIELDS = %w[codes on_err].freeze
    GUARD_FIELDS = %w[param source op value state other_param values].freeze
    CAP_FIELDS = %w[kind param max per values].freeze
    PARAM_TYPES = %w[string integer number boolean array object any
                     logos decimal].freeze
    GUARD_OPS = %w[truthy in == != <= >= < >].freeze
    RATE_WINDOWS = { "hour" => 3600, "day" => 86_400 }.freeze
    # Exact-number bounds: generous for real values, closed to
    # bignum/decimal-exponent denial of service.
    MAX_NUMBER_BITS = 8192
    MAX_DECIMAL_CHARS = 512
    MAX_LOGOS_CHARS = 512

    # clock: monotonic seconds source (injectable for tests). It is
    # the ONLY rate clock: a caller-supplied time on call() is
    # ignored, never trusted. Rate state lives in the Gate: one
    # Gate = one counter domain, one counter per calls-cap.
    # snapshot_store: the CAS domain for state-dependent calls
    # (default: a fresh store per gate; share one across gates /
    # tools that spend the same state). allow_asserted_state_version
    # is the explicit legacy mode: caller-asserted integer versions
    # (or none) instead of store-issued snapshots — naming it is
    # the point, omission no longer selects it. max_snapshot_age_ns
    # bounds snapshot age on the store's monotonic ns clock.
    def initialize(doc, audit: AuditLog.new, clock: nil, authority: nil,
                   snapshot_store: nil,
                   allow_asserted_state_version: false,
                   max_snapshot_age_ns: nil)
      raise ArgumentError, "policy block missing — refusing" unless doc.is_a?(Hash) && doc.key?("policy")
      raise ArgumentError, "audit must respond to record" unless audit.respond_to?(:record)
      raise ArgumentError, "clock must be callable" if !clock.nil? && !clock.respond_to?(:call)
      unless authority.nil? || authority.is_a?(OwnerAuthority)
        raise ArgumentError, "authority must be an OwnerAuthority"
      end
      unless snapshot_store.nil? || snapshot_store.is_a?(SnapshotStore)
        raise ArgumentError, "snapshot_store must be a SnapshotStore"
      end
      unless [true, false].include?(allow_asserted_state_version)
        raise ArgumentError, "allow_asserted_state_version must be boolean"
      end
      unless max_snapshot_age_ns.nil? ||
             (max_snapshot_age_ns.is_a?(Integer) && max_snapshot_age_ns >= 0)
        raise ArgumentError, "max_snapshot_age_ns must be Integer >= 0 or nil"
      end
      # A stripped doc must not silently ungate: every tool needs
      # its policy entry and every param its type in the ORIGINAL
      # doc; complete_defaults only fills intra-entry defaults.
      if doc["tools"].is_a?(Array) && doc["policy"].is_a?(Hash)
        doc["tools"].each do |tool|
          next unless tool.is_a?(Hash) && tool["name"].is_a?(String)
          unless doc["policy"].key?(tool["name"])
            raise ArgumentError,
                  "policy entry missing for #{tool['name']} — " \
                  "stripped policy refuses, never defaults open"
          end
          if tool["params"].is_a?(Array)
            tool["params"].each do |param|
              if param.is_a?(Hash) && !param.key?("type")
                raise ArgumentError,
                      "param type missing for #{tool['name']} — refuse"
              end
            end
          end
        end
      end
      @doc = self.class.complete_defaults(doc)
      @manifest_hash =
        begin
          Digest::SHA256.hexdigest(AuditLog.canonical(@doc))
        rescue ArgumentError => e
          raise ArgumentError, "malformed policy document: #{e.message}"
        end
      @authority = authority
      @audit = audit
      @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      # [tool, cap_index, per] => [times]; duplicate calls caps (same
      # window, even same max) each keep an independent counter.
      @rate_hits = Hash.new { |h, k| h[k] = [] }
      @rate_mutex = Mutex.new
      @snapshot_store = snapshot_store || SnapshotStore.new
      @allow_asserted_state_version = allow_asserted_state_version
      @max_snapshot_age_ns = max_snapshot_age_ns
      # Legacy asserted mode only: highest committed integer
      # version for THIS gate (domain = gate, not per tool — a
      # version spent by one tool is spent for every tool, and
      # older-or-equal versions refuse, mirroring Python).
      @asserted_last_committed = nil
      @state_version_mutex = Mutex.new
    end

    # Complete policy defaults: every tool carries approval/caps/
    # guards/logos_params/errors explicitly; every param carries
    # type/has_default/default/required. Only ABSENT keys are filled:
    # an explicit null (policy, guards, caps, logos_params, errors
    # codes, ...) is preserved so call() can refuse it fail-closed
    # instead of silently treating it as empty. The input doc is
    # deep-copied, never mutated; uncopyable docs refuse.
    def self.complete_defaults(doc)
      raise ArgumentError, "policy document must be an object" unless doc.is_a?(Hash)
      doc =
        begin
          Marshal.load(Marshal.dump(doc))
        rescue StandardError
          raise ArgumentError, "policy document is not copyable data"
        end
      doc["policy"] = {} unless doc.key?("policy")
      policy = doc["policy"]
      tools = doc["tools"]
      if policy.is_a?(Hash) && tools.is_a?(Array)
        tools.each do |tool|
          next unless tool.is_a?(Hash) && tool["name"].is_a?(String)
          policy[tool["name"]] = {} unless policy.key?(tool["name"])
          pol = policy[tool["name"]]
          if pol.is_a?(Hash)
            pol["approval"] = nil unless pol.key?("approval")
            pol["caps"] = [] unless pol.key?("caps")
            pol["guards"] = [] unless pol.key?("guards")
            pol["logos_params"] = [] unless pol.key?("logos_params")
            pol["errors"] = nil unless pol.key?("errors")
            # Absent stateless = state-dependent (fail-closed);
            # absent effect_override = no override on record.
            pol["stateless"] = false unless pol.key?("stateless")
            pol["effect_override"] = nil unless pol.key?("effect_override")
            if pol["errors"].is_a?(Hash)
              pol["errors"]["codes"] = [] unless pol["errors"].key?("codes")
              pol["errors"]["on_err"] = nil unless pol["errors"].key?("on_err")
            end
          end
          params = tool["params"]
          if params.is_a?(Array)
            params.each do |param|
              next unless param.is_a?(Hash)
              param["type"] = "any" unless param.key?("type")
              unless param.key?("has_default")
                param["has_default"] = !param["default"].nil?
              end
              param["default"] = nil unless param.key?("default")
              unless param.key?("required")
                param["required"] = !param["has_default"]
              end
            end
          end
        end
      end
      doc
    end

    def doc_owner
      @doc["owner"]
    end

    # Validate one call's args exactly as call() does and return
    # [tool, policy_entry, normalized_args, manifest_hash]. Raises
    # ArgumentError on unknown tool / malformed policy / bad args.
    # OwnerAuthority#issue derives normalization through here so a
    # grant can never bind caller-asserted normalized args.
    def normalized_for(tool_name, args)
      tool, lookup_problem = find_tool(tool_name)
      raise ArgumentError, "malformed policy: #{lookup_problem}" if lookup_problem
      raise ArgumentError, "unknown_tool #{tool_name}" unless tool
      pol, pol_problem = policy_entry(tool_name)
      problem = pol_problem || policy_problem(tool, pol)
      raise ArgumentError, "malformed policy: #{problem}" if problem
      normalized, error = validate_args(tool, args, pol)
      raise ArgumentError, "bad_args: #{error.inspect}" if error
      # Deep copies: returning live internals would let a caller
      # delete guards from the gate's own policy by mutation.
      [Marshal.load(Marshal.dump(tool)),
       Marshal.load(Marshal.dump(pol)), normalized, @manifest_hash]
    end

    # Harness helper: mint an owner grant for an exact call (args are
    # normalized the same way call() normalizes them).
    def issue_approval(tool_name, args, approver)
      raise ArgumentError, "no authority configured" unless @authority
      _tool, _pol, normalized, _manifest = normalized_for(tool_name, args)
      @authority.issue(@doc, tool_name, args, approver, normalized)
    end

    # Harness helper: issue a snapshot of authoritative state from
    # this gate's store, to pass as state_version: on call().
    def issue_snapshot(state, observed_ns: nil)
      @snapshot_store.issue(state, observed_ns: observed_ns)
    end

    # Current count for a window (max over that window's per-cap
    # counters). The optional time argument is accepted for
    # compatibility and ignored: only the constructor clock counts.
    def rate_count(tool_name, per, _ignored_now = nil)
      window = RATE_WINDOWS[per]
      raise ArgumentError, "unknown rate window #{per.inspect}" unless window
      now = clock_now_rational
      raise ArgumentError, "non-finite rate clock" if now.nil?
      @rate_mutex.synchronize do
        counts = []
        @rate_hits.each do |key, hits|
          t, _cap_index, p = key
          counts << hits.count { |hit| hit > now - window } if t == tool_name && p == per
        end
        counts.max || 0
      end
    end

    def self.from_json(text)
      new(JSON.parse(text))
    end

    # Returns [ok, code, message]. With a block, the block runs only
    # after every check passes; raise Hum::Error, :code inside it to
    # return a structured error. Any other block exception is
    # audited and returned as [false, "exception", ...] (non-
    # StandardError exceptions are audited, then re-raised). Without
    # a block this is a pure gate decision (outcome_error simulates
    # the tool body's error).
    #
    # state_version: a Snapshot from this gate's snapshot_store
    # (required for state-dependent calls; see header), or — only
    # in explicit allow_asserted_state_version legacy mode — an
    # Integer / nil caller assertion. state: authoritative harness
    # state; with a Snapshot it must content-match the bound state
    # (or be omitted, and the bound state is used for guards).
    #
    # now: is accepted for compatibility and deliberately IGNORED —
    # rate windows run on the constructor's monotonic clock only, so
    # a caller cannot move time to escape or trigger a cap.
    def call(tool_name, args, approval: nil, outcome_error: nil,
             state: nil, now: nil, state_version: nil, &block)
      _ignored_caller_now = now
      call_inner(tool_name, args, approval, outcome_error, state,
                 state_version, &block)
    rescue StandardError => e
      # Safety net: malformed policy/args/state must surface as a
      # structured refusal with an audit record, never as a crash.
      begin
        @audit.record("refused", tool_name,
                      { "code" => "malformed_policy",
                        "reason" => "internal:#{e.class}", "ran" => false })
      rescue StandardError
        nil
      end
      [false, "malformed_policy",
       "malformed policy or gate state (#{e.class}) — refused fail-closed"]
    end

    private

    def call_inner(tool_name, args, approval, outcome_error, state,
                   state_version, &block)
      # Frozen copy: the caller's mutable tool-name string must not
      # retarget rate/consumption keys mid-call.
      tool_name = tool_name.dup.freeze if tool_name.is_a?(String)
      tool, lookup_problem = find_tool(tool_name)
      args_hash = safe_args_hash(args)
      if lookup_problem
        @audit.record("refused", tool_name,
                      { "code" => "malformed_policy",
                        "reason" => lookup_problem,
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "malformed_policy",
                "malformed policy (#{lookup_problem}) — refused fail-closed"]
      end
      unless tool
        @audit.record("refused", tool_name,
                      { "code" => "unknown_tool",
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "unknown_tool", "no such tool: #{tool_name}"]
      end
      pol, pol_problem = policy_entry(tool_name)
      problem = pol_problem || policy_problem(tool, pol)
      if problem
        @audit.record("refused", tool_name,
                      { "code" => "malformed_policy", "reason" => problem,
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "malformed_policy",
                "#{tool_name} policy is malformed (#{problem}) — refused fail-closed"]
      end
      normalized, error = validate_args(tool, args, pol)
      if error
        param, expected, got = error
        if %w[bad_default malformed_policy].include?(got)
          @audit.record("refused", tool_name,
                        { "code" => "malformed_policy", "reason" => got,
                          "param" => param, "args_sha256" => args_hash,
                          "ran" => false })
          return [false, "malformed_policy",
                  "#{tool_name} policy is malformed (#{got}#{param ? " for #{param}" : ''}) — refused fail-closed"]
        end
        @audit.record("refused", tool_name,
                      { "code" => "bad_args", "param" => param,
                        "expected" => expected, "got" => got,
                        "args_sha256" => args_hash, "ran" => false })
        msg = got == "missing" ? "missing arg: #{param}" :
              "bad arg #{param}: expected #{expected}, got #{got}"
        return [false, "bad_args", msg]
      end
      # State-dependent (Python round-7 definition): any non-read
      # effect, .san register, or approval binding, unless the
      # policy declares stateless. Such a call needs a store-issued
      # Snapshot whose bound content is the state guards see; a
      # caller-minted integer is not a snapshot.
      state_dependent =
        pol["stateless"] != true &&
        (tool["effect"] != "read" || tool["register"] == ".san" ||
         !pol["approval"].nil?)
      snap = state_version.is_a?(Snapshot) ? state_version : nil
      stale = false
      if snap
        # Verify even for reads/stateless tools when a snapshot is
        # presented (Python prepare does); consumption below is
        # state-dependent only, so a read cannot spend a snapshot.
        stale = !@snapshot_store.verify(snap, state)
        if !stale && !@max_snapshot_age_ns.nil?
          now_ns = @snapshot_store.now_ns
          stale = now_ns.nil? || snap.observed_ns > now_ns ||
                  now_ns - snap.observed_ns > @max_snapshot_age_ns
        end
        stale ||= state_dependent && @snapshot_store.consumed?(snap)
        # Bound state is authoritative for every guard: one frozen
        # snapshot, never a hash a racing thread can mutate.
        state = snap.state unless stale
      elsif state_dependent
        asserted_ok = @allow_asserted_state_version &&
          (state_version.nil? ||
           (state_version.is_a?(Integer) && state_version >= 0))
        if asserted_ok && state_version.is_a?(Integer)
          asserted_ok = @state_version_mutex.synchronize do
            @asserted_last_committed.nil? ||
              state_version > @asserted_last_committed
          end
        end
        stale = !asserted_ok
      end
      if stale
        @audit.record("refused", tool_name,
                      { "code" => "stale_snapshot",
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "stale_snapshot",
                "#{tool_name} needs a fresh store-issued snapshot " \
                "of authoritative state — not run"]
      end
      unless snap
        # One authoritative state copy for every guard: a harness
        # thread mutating the state hash mid-call must not let
        # guards each see a different state. Uncopyable state
        # fails closed (state guards then cannot hold).
        state =
          if state.is_a?(Hash)
            begin
              Marshal.load(Marshal.dump(state))
            rescue StandardError
              nil
            end
          else
            state
          end
      end
      pol["guards"].each do |guard|
        next if guard_holds?(guard, normalized, state)
        @audit.record("refused", tool_name,
                      { "code" => "guard_failed",
                        "guard" => guard_text(guard),
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "guard_failed",
                "#{tool_name} refused: guard [#{guard_text(guard)}] does not hold — not run"]
      end
      param_types = {}
      tool["params"].each { |pp| param_types[pp["name"]] = pp["type"] }
      calls_caps = [] # [cap_index, cap], each with its own counter
      pol["caps"].each_with_index do |cap, cap_index|
        unless cap.is_a?(Hash) && %w[max allowlist calls].include?(cap["kind"]) &&
               (cap["kind"] == "calls" || param_types.key?(cap["param"])) &&
               cap_shape_ok?(cap)
          kind = cap.is_a?(Hash) ? cap["kind"] : nil
          @audit.record("refused", tool_name,
                        { "code" => "cap_exceeded", "kind" => kind.to_s,
                          "reason" => "unknown_cap_or_param",
                          "args_sha256" => args_hash, "ran" => false })
          return [false, "cap_exceeded",
                  "#{tool_name} declares unknown cap #{kind.inspect} — refused fail-closed"]
        end
        case cap["kind"]
        when "calls"
          calls_caps << [cap_index, cap]
        when "max"
          # A decimal/logos/number cap bound may be written as an
          # exact decimal string ("1.50"); a length cap bound must
          # be numeric. The bound is validated even when the param
          # is absent, so a malformed cap never silently passes.
          numeric_param = %w[decimal logos number integer].include?(param_types[cap["param"]])
          bound = exact_number(cap["max"], numeric_param)
          if bound.nil?
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"],
                            "reason" => "malformed_cap_max",
                            "args_sha256" => args_hash, "ran" => false })
            return [false, "cap_exceeded",
                    "#{cap['param']} cap bound is malformed — refused fail-closed"]
          end
          unless normalized.key?(cap["param"])
            # Absence does not satisfy a cap: omitting an optional
            # capped param is not a way around the bound.
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"],
                            "reason" => "capped_param_absent",
                            "args_sha256" => args_hash, "ran" => false })
            return [false, "cap_exceeded",
                    "#{cap['param']} cap: capped param absent — refused fail-closed"]
          end
          v = normalized[cap["param"]]
          # Decimal values are Rational by now: the cap compares the
          # numeric value, never the string length. String/array
          # params cap by length.
          size =
            if v.is_a?(String) || v.is_a?(Array)
              Rational(v.length, 1)
            else
              exact_number(v, false)
            end
          if size.nil? || size > bound
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"],
                            "max" => cap["max"].to_s,
                            "args_sha256" => args_hash, "ran" => false })
            return [false, "cap_exceeded", "#{cap['param']} exceeds cap #{cap['max']}"]
          end
        when "allowlist"
          unless cap["values"].is_a?(Array)
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"],
                            "reason" => "malformed_allowlist",
                            "args_sha256" => args_hash, "ran" => false })
            return [false, "cap_exceeded",
                    "#{cap['param']} allowlist is malformed — refused fail-closed"]
          end
          unless normalized.key?(cap["param"])
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"],
                            "reason" => "capped_param_absent",
                            "args_sha256" => args_hash, "ran" => false })
            return [false, "cap_exceeded",
                    "#{cap['param']} cap: capped param absent — refused fail-closed"]
          end
          unless strict_in?(normalized[cap["param"]], cap["values"])
            @audit.record("refused", tool_name,
                          { "code" => "cap_exceeded", "param" => cap["param"],
                            "args_sha256" => args_hash, "ran" => false })
            return [false, "cap_exceeded",
                    "#{cap['param']} not in allowlist #{cap['values'].inspect}"]
          end
        end
      end
      # Rate caps: counted, sliding window, constructor monotonic
      # clock only. Reserved atomically at the cap stage, one slot
      # in EACH calls-cap's independent counter; refunded if owner
      # approval is then refused. Error outcomes keep the slot.
      reserved_keys = []
      rate_now = nil
      unless calls_caps.empty?
        rate_now = clock_now_rational
        if rate_now.nil?
          @audit.record("refused", tool_name,
                        { "code" => "cap_exceeded", "kind" => "calls",
                          "reason" => "non_finite_clock",
                          "args_sha256" => args_hash, "ran" => false })
          return [false, "cap_exceeded", "non-finite rate clock — refused"]
        end
        violated = nil
        @rate_mutex.synchronize do
          calls_caps.each do |cap_index, cap|
            window = RATE_WINDOWS[cap["per"]]
            hits = @rate_hits[[tool_name, cap_index,
                               cap["per"].is_a?(String) ? cap["per"].dup.freeze : cap["per"]].freeze]
            hits.reject! { |t| t <= rate_now - window } if window
            if window.nil? || !cap["max"].is_a?(Integer) || cap["max"] < 0 ||
               hits.length >= cap["max"]
              violated = cap
              break
            end
          end
          unless violated
            calls_caps.each do |cap_index, cap|
              # Frozen key with frozen strings: mutable-key
              # mutation must not orphan a rate counter.
              key = [tool_name, cap_index, cap["per"].dup.freeze].freeze
              @rate_hits[key] << rate_now
              reserved_keys << key
            end
          end
        end
        if violated
          @audit.record("refused", tool_name,
                        { "code" => "cap_exceeded", "kind" => "calls",
                          "max" => violated["max"], "per" => violated["per"].to_s,
                          "args_sha256" => args_hash, "ran" => false })
          return [false, "cap_exceeded",
                  "#{tool_name} exceeds cap calls<=#{violated['max']}/#{violated['per']}"]
        end
      end
      # Derived from policy/register, never the caller: write effect
      # or .san register requires approval, and an approval BINDING
      # present in policy requires it whatever the effect claims —
      # a read/channel tool carrying a binding is gated, not open.
      mode = pol["approval"]
      approval_required = tool["effect"] == "write" ||
                          tool["register"] == ".san" || !mode.nil?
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
            OwnerAuthority.args_hash(normalized), mode, @manifest_hash)
        end
      end
      if approval_required && !auth_ok
        refund_rate(reserved_keys, rate_now)
        @audit.record("refused", tool_name,
                      { "code" => "approval_required", "approval" => mode,
                        "reason" => auth_reason,
                        "args_sha256" => args_hash, "ran" => false })
        return [false, "approval_required",
                "#{tool_name} requires owner approval (#{mode}) — not run (#{auth_reason})"]
      end
      if state_dependent
        # CAS before the block runs, domain-wide in the store: a
        # racing call (any tool sharing the store) spending the
        # same snapshot loses here, approval already consumed or
        # not — the snapshot, not the grant, is the spend guard.
        fresh =
          if snap
            @snapshot_store.cas(snap)
          elsif state_version.is_a?(Integer)
            @state_version_mutex.synchronize do
              if !@asserted_last_committed.nil? &&
                 state_version <= @asserted_last_committed
                false
              else
                @asserted_last_committed = state_version
                true
              end
            end
          else
            true # explicit legacy mode, no version asserted
          end
        unless fresh
          refund_rate(reserved_keys, rate_now)
          @audit.record("refused", tool_name,
                        { "code" => "stale_snapshot",
                          "args_sha256" => args_hash, "ran" => false })
          return [false, "stale_snapshot",
                  "#{tool_name} snapshot already consumed — not run"]
        end
      end
      if block
        begin
          result = block.call(normalized)
        rescue Hum::Error => e
          return error_result(tool_name, pol, e.code, args_hash)
        rescue Exception => e
          # The body ran and blew up: always leave an audit record.
          # Class only — exception messages may carry secrets.
          @audit.record("error", tool_name,
                        { "code" => "exception", "error" => e.class.to_s,
                          "args_sha256" => args_hash, "ran" => true })
          raise unless e.is_a?(StandardError)
          return [false, "exception",
                  "#{tool_name} raised #{e.class} — recorded, not ok"]
        end
        @audit.record("allowed", tool_name,
                      { "effect" => tool["effect"],
                        "args_sha256" => args_hash,
                        "guards_passed" => pol["guards"].length })
        return [true, "ok", result]
      end
      return error_result(tool_name, pol, outcome_error, args_hash) unless outcome_error.nil?
      @audit.record("allowed", tool_name,
                    { "effect" => tool["effect"],
                      "args_sha256" => args_hash,
                      "guards_passed" => pol["guards"].length })
      [true, "ok", "#{tool_name} would run (gate only; nothing executed)"]
    end

    def find_tool(tool_name)
      tools = @doc["tools"]
      return [nil, "tools_not_array"] unless tools.is_a?(Array)
      matches = tools.select { |t| t.is_a?(Hash) && t["name"] == tool_name }
      return [nil, "duplicate_tool"] if matches.length > 1
      [matches[0], nil]
    end

    def policy_entry(tool_name)
      policy = @doc["policy"]
      return [nil, "policy_not_object"] unless policy.is_a?(Hash)
      [policy.key?(tool_name) ? policy[tool_name] : {}, nil]
    end

    # Structural policy validation. Anything malformed refuses the
    # call before args are even looked at: unknown effect, missing/
    # non-array params, unknown param type, non-boolean required/
    # has_default, duplicate params, explicit-null or non-array
    # guards/caps/logos_params, unknown logos param, errors present
    # with null/non-array codes or non-string on_err, non-string
    # approval. (Guard/cap entry shapes refuse at their own stage.)
    def policy_problem(tool, pol)
      return "policy_entry_not_object" unless pol.is_a?(Hash)
      # Unknown policy fields refuse: a typo'd "guard" key must not
      # silently drop the guards the policy meant to declare.
      return "unknown_policy_field" unless (pol.keys - POLICY_FIELDS).empty?
      unless tool["name"].is_a?(String) && !tool["name"].empty?
        return "tool_name_missing"
      end
      return "unknown_effect" unless EFFECTS.include?(tool["effect"])
      # Register is required and must be known: stripping it (or
      # spelling it ".SAN") must not downgrade a .san tool to an
      # ungated read. Register/effect mismatch refuses likewise.
      return "unknown_register" unless REGISTERS.include?(tool["register"])
      declared = REGISTER_EFFECT[tool["register"]]
      if declared && tool["effect"] != declared
        return "register_effect_mismatch"
      end
      params = tool["params"]
      return "params_missing_or_not_array" unless params.is_a?(Array)
      names = {}
      params.each do |param|
        return "param_not_object" unless param.is_a?(Hash)
        unless param["name"].is_a?(String) && !param["name"].empty?
          return "param_name_missing"
        end
        return "duplicate_param" if names.key?(param["name"])
        names[param["name"]] = true
        return "unknown_param_type" unless PARAM_TYPES.include?(param["type"])
        unless [true, false].include?(param["required"])
          return "param_required_not_boolean"
        end
        unless [true, false].include?(param["has_default"])
          return "param_has_default_not_boolean"
        end
        if param["required"] && param["has_default"]
          return "param_required_with_default"
        end
      end
      return "guards_not_array" unless pol["guards"].is_a?(Array)
      return "caps_not_array" unless pol["caps"].is_a?(Array)
      logos = pol["logos_params"]
      return "logos_params_not_array" unless logos.is_a?(Array)
      logos.each do |name|
        return "logos_param_unknown" unless name.is_a?(String) && names.key?(name)
      end
      errors = pol["errors"]
      unless errors.nil?
        return "errors_not_object" unless errors.is_a?(Hash)
        return "unknown_errors_field" unless (errors.keys - ERROR_FIELDS).empty?
        codes = errors["codes"]
        unless codes.is_a?(Array) && codes.all? { |c| c.is_a?(String) }
          return "errors_codes_not_array"
        end
        on_err = errors["on_err"]
        return "errors_on_err_not_string" unless on_err.nil? || on_err.is_a?(String)
      end
      approval = pol["approval"]
      return "approval_not_string" unless approval.nil? || approval.is_a?(String)
      stateless = pol["stateless"]
      unless [true, false].include?(stateless)
        return "stateless_not_boolean"
      end
      override = pol["effect_override"]
      unless override.nil?
        return "effect_override_malformed" unless override.is_a?(Hash) &&
          override.keys.sort == %w[declared inferred lead_verb] &&
          override.values.all? { |v| v.nil? || v.is_a?(String) }
      end
      if stateless && pol["guards"].any? { |g| g.is_a?(Hash) &&
          (g["source"] == "state" || g.key?("state")) }
        return "stateless_with_state_guard"
      end
      nil
    end

    # Strict cap shape: unknown fields refuse, and each kind takes
    # only its own fields (explicit null counts as absent). A calls
    # cap carrying a param, or a max cap carrying values, is a
    # malformed policy — never partially enforced.
    def cap_shape_ok?(cap)
      return false unless (cap.keys - CAP_FIELDS).empty?
      case cap["kind"]
      when "calls"
        cap["param"].nil? && cap["values"].nil?
      when "max"
        cap["per"].nil? && cap["values"].nil? && cap.key?("max")
      when "allowlist"
        cap["per"].nil? && cap["max"].nil? &&
          cap["values"].is_a?(Array) && !cap["values"].empty?
      else
        false
      end
    end

    def refund_rate(reserved_keys, rate_now)
      return if reserved_keys.empty?
      @rate_mutex.synchronize do
        reserved_keys.each do |key|
          hits = @rate_hits[key]
          idx = hits.index(rate_now)
          hits.delete_at(idx) unless idx.nil?
        end
      end
    end

    # Constructor clock -> exact Rational seconds, or nil when the
    # clock raises or returns a non-numeric / non-finite value.
    def clock_now_rational
      v = @clock.call
      case v
      when Integer then Rational(v, 1)
      when Rational then v
      when Float then v.finite? ? v.to_r : nil
      when BigDecimal
        v.finite? && v.exponent.abs <= 10_000 ? v.to_r : nil
      else nil
      end
    rescue StandardError
      nil
    end

    def safe_args_hash(args)
      Digest::SHA256.hexdigest(AuditLog.canonical(args || {}))[0, 16]
    rescue StandardError
      "unhashable"
    end

    def error_result(tool_name, pol, code, args_hash)
      code = code.to_s
      declared = pol["errors"]
      codes = declared.is_a?(Hash) ? declared["codes"] : nil
      if declared.nil? || !codes.is_a?(Array) ||
         (!codes.empty? && !codes.include?(code))
        @audit.record("refused", tool_name,
                      { "code" => "undeclared_error", "error" => code,
                        "args_sha256" => args_hash, "ran" => true })
        return [false, "undeclared_error",
                "#{tool_name} returned undeclared error #{code.inspect}; declare it in `| err(code|code)` — fail-closed"]
      end
      on_err = declared["on_err"].is_a?(String) ? declared["on_err"] : nil
      detail = { "code" => code, "args_sha256" => args_hash, "ran" => true }
      detail["on_err"] = on_err if on_err
      @audit.record("error", tool_name, detail)
      routed = on_err ? "; routed to #{on_err}" : ""
      [false, "err:#{code}", "#{tool_name} returned structured error #{code}#{routed}"]
    end

    # --- exact numbers / decimal -----------------------------------
    # Decimal is numeric end to end: a decimal param supplied as
    # "1.50", 2, BigDecimal("1.5") or {"$rational" => [3, 2]}
    # normalizes to the exact Rational 3/2 (Float is refused), and
    # guards, caps and allowlists all compare that Rational exactly
    # against numeric or decimal-string policy literals. String
    # params stay strings: "1.5" == "1.50" is false for them.

    def bounded_rational?(r)
      r.numerator.bit_length <= MAX_NUMBER_BITS &&
        r.denominator.bit_length <= MAX_NUMBER_BITS
    end

    # {"$rational" => [num, den]} -> Rational (Integer when integral),
    # nil when malformed or out of bounds.
    def decode_rational(v)
      return v if v.is_a?(Rational) && bounded_rational?(v)
      return nil unless v.is_a?(Hash) && v.length == 1
      key = v.keys[0]
      return nil unless key.to_s == "$rational"
      pair = v[key]
      return nil unless pair.is_a?(Array) && pair.length == 2 &&
                        pair.all? { |x| x.is_a?(Integer) } && pair[1] != 0
      r = Rational(pair[0], pair[1])
      return nil unless bounded_rational?(r)
      r.denominator == 1 ? r.numerator : r
    end

    def rational_key_hash?(v)
      v.is_a?(Hash) && v.length == 1 && v.keys[0].to_s == "$rational"
    end

    # String decimal / Integer / Rational / BigDecimal / $rational
    # -> exact Rational, else nil. Float never parses as decimal.
    def parse_decimal(v)
      dv = decode_rational(v)
      v = dv unless dv.nil?
      case v
      when Integer
        v.bit_length <= MAX_NUMBER_BITS ? Rational(v, 1) : nil
      when Rational
        bounded_rational?(v) ? v : nil
      when BigDecimal
        v.finite? && v.exponent.abs <= 10_000 ? v.to_r : nil
      when String
        return nil unless v.length <= MAX_DECIMAL_CHARS &&
                          v.match?(/\A-?\d+(\.\d+)?\z/)
        Rational(v)
      else
        nil
      end
    rescue ArgumentError
      nil
    end

    # Exact numeric value of a guard/cap/allowlist operand as a
    # Rational, or nil. A decimal string only counts as a number
    # when the caller allows it (the other side is a Rational /
    # BigDecimal, or a numeric cap bound) — never string-vs-string.
    # A Float counts by its exact binary value (0.1 is not 1/10).
    def exact_number(v, allow_decimal_string)
      dv = decode_rational(v)
      v = dv unless dv.nil?
      case v
      when Integer
        v.bit_length <= MAX_NUMBER_BITS ? Rational(v, 1) : nil
      when Rational
        bounded_rational?(v) ? v : nil
      when Float
        v.finite? ? v.to_r : nil
      when BigDecimal
        v.finite? && v.exponent.abs <= 10_000 ? v.to_r : nil
      when String
        allow_decimal_string ? parse_decimal(v) : nil
      else
        nil
      end
    end

    def number?(v)
      return true if v.is_a?(Integer) || v.is_a?(Rational)
      return v.finite? if v.is_a?(Float) || v.is_a?(BigDecimal)
      false
    end

    # True for non-finite Float/BigDecimal anywhere inside, circular
    # structures and over-deep nesting — all refuse, none recurse
    # forever.
    def invalid_value?(obj, seen = {}, depth = 0)
      return true if depth > AuditLog::MAX_DEPTH
      case obj
      when Float, BigDecimal then !obj.finite?
      when Array
        return true if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          obj.any? { |v| invalid_value?(v, seen, depth + 1) }
        ensure
          seen.delete(obj.object_id)
        end
      when Hash
        return true if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          obj.any? { |k, v| invalid_value?(k, seen, depth + 1) ||
                             invalid_value?(v, seen, depth + 1) }
        ensure
          seen.delete(obj.object_id)
        end
      else
        false
      end
    end

    # Normalized args must be canonicalizable for approval binding:
    # plain data only (nil/bool/String/Symbol/Integer/Rational/
    # Float/BigDecimal/Array/Hash with scalar keys), acyclic.
    def canonicalizable?(obj, seen = {}, depth = 0)
      return false if depth > AuditLog::MAX_DEPTH
      case obj
      when nil, true, false, String, Symbol then true
      when Integer then obj.bit_length <= AuditLog::MAX_BITS
      when Rational
        obj.numerator.bit_length <= AuditLog::MAX_BITS &&
          obj.denominator.bit_length <= AuditLog::MAX_BITS
      when Float then true
      when BigDecimal then !obj.finite? || obj.exponent.abs <= 10_000
      when Array
        return false if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          obj.all? { |v| canonicalizable?(v, seen, depth + 1) }
        ensure
          seen.delete(obj.object_id)
        end
      when Hash
        return false if seen.key?(obj.object_id)
        seen[obj.object_id] = true
        begin
          obj.all? do |k, v|
            (k.is_a?(String) || k.is_a?(Symbol) || k.is_a?(Integer) ||
             k == true || k == false || k.nil?) &&
              canonicalizable?(v, seen, depth + 1)
          end
        ensure
          seen.delete(obj.object_id)
        end
      else
        false
      end
    end

    def type_ok?(value, type)
      case type
      when "any" then true
      when "string" then value.is_a?(String)
      when "boolean" then value == true || value == false
      when "integer" then value.is_a?(Integer)
      when "number" then number?(value)
      when "logos"
        value.is_a?(Integer) || value.is_a?(Rational) ||
          (value.is_a?(BigDecimal) && value.finite?)
      when "decimal" then !parse_decimal(value).nil?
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

    # Logos shadow {base, digits}: exact Rational, bounded digits,
    # strict shape. 0.1@3 == Rational(1, 3), never a Float.
    def parse_shadow(digits, base)
      return nil unless base.is_a?(Integer) && (2..36).cover?(base)
      return nil unless digits.is_a?(String) &&
                        digits.length <= MAX_LOGOS_CHARS &&
                        digits.match?(/\A-?[0-9a-zA-Z]+(\.[0-9a-zA-Z]+)?\z/)
      sign = digits.start_with?("-") ? -1 : 1
      body = digits.sub(/\A-/, "")
      value =
        if body.include?(".")
          whole, frac = body.split(".", 2)
          Rational(Integer(whole, base)) +
            frac.chars.each_with_index.inject(Rational(0, 1)) do |acc, (d, i)|
              acc + Rational(Integer(d, base), base**(i + 1))
            end
        else
          Rational(Integer(body, base), 1)
        end
      v = sign * value
      return nil unless bounded_rational?(v)
      v.denominator == 1 ? v.numerator : v
    rescue ArgumentError
      nil
    end

    def parse_shadow_hash(value)
      keys = value.keys.map { |k| k.to_s }.sort
      return nil unless keys == %w[base digits]
      base = value.key?("base") ? value["base"] : value[:base]
      digits = value.key?("digits") ? value["digits"] : value[:digits]
      parse_shadow(digits, base)
    end

    # One supplied/default value -> [normalized, true] or [nil, false].
    def normalize_value(name, param, value, logos)
      if logos.include?(name)
        if value.is_a?(Hash) && !rational_key_hash?(value)
          value = parse_shadow_hash(value)
          return [nil, false] if value.nil?
        end
        dv = decode_rational(value)
        value = dv unless dv.nil?
        return [nil, false] if value.is_a?(Float)
        return [nil, false] if rational_key_hash?(value)
      end
      if param["type"] == "decimal"
        pv = parse_decimal(value)
        return [nil, false] if pv.nil?
        value = pv
      elsif (param["type"] == "number" || param["type"] == "logos") &&
            value.is_a?(BigDecimal)
        return [nil, false] unless value.finite? && value.exponent.abs <= 10_000
        value = value.to_r
      end
      return [nil, false] unless type_ok?(value, param["type"])
      if value.is_a?(Integer) && value.bit_length > MAX_NUMBER_BITS
        return [nil, false]
      end
      if value.is_a?(Rational) && !bounded_rational?(value)
        return [nil, false]
      end
      return [nil, false] unless canonicalizable?(value)
      # Deep-copy: normalized args must be a snapshot. Aliasing the
      # caller's nested array/hash/string would let a racing thread
      # mutate the value after guards/caps/approval bound it and
      # before the block runs — approval would cover other args
      # than the ones executed.
      copied =
        begin
          Marshal.load(Marshal.dump(value))
        rescue StandardError
          return [nil, false]
        end
      [copied, true]
    end

    def validate_args(tool, args, pol)
      return [nil, [nil, "object", type_name(args)]] unless args.is_a?(Hash)
      unless tool["params"].is_a?(Array) && pol.is_a?(Hash) &&
             pol["logos_params"].is_a?(Array)
        return [nil, [nil, "valid policy", "malformed_policy"]]
      end
      if invalid_value?(args)
        return [nil, [nil, "finite acyclic values only", "non_finite"]]
      end
      by_string = {}
      args.each do |k, v|
        unless k.is_a?(String) || k.is_a?(Symbol)
          return [nil, [k.to_s, "string or symbol key", type_name(k)]]
        end
        ks = k.to_s
        return [nil, [ks, "unique param key", "duplicate"]] if by_string.key?(ks)
        by_string[ks] = v
      end
      params = {}
      tool["params"].each { |p| params[p["name"]] = p }
      by_string.each_key do |k|
        unless params.key?(k)
          return [nil, [k, "no such param", type_name(by_string[k])]]
        end
      end
      normalized = {}
      logos = pol["logos_params"]
      params.each do |name, param|
        unless by_string.key?(name)
          return [nil, [name, param["type"], "missing"]] if param["required"]
          if param["has_default"]
            dv = param["default"]
            if dv.nil?
              # Explicit `= null` default: present, value nil.
              normalized[name] = nil
            else
              # Defaults are validated and normalized exactly like
              # supplied values (decimal string -> Rational, logos
              # shadow -> Rational, ...); a default that does not
              # fit its type is malformed policy, never a silent
              # pass. Copied so the block cannot mutate the policy.
              copied =
                begin
                  Marshal.load(Marshal.dump(dv))
                rescue StandardError
                  return [nil, [name, param["type"], "bad_default"]]
                end
              value, ok = normalize_value(name, param, copied, logos)
              return [nil, [name, param["type"], "bad_default"]] unless ok
              normalized[name] = value
            end
          end
          next
        end
        value, ok = normalize_value(name, param, by_string[name], logos)
        return [nil, [name, param["type"], type_name(by_string[name])]] unless ok
        normalized[name] = value
      end
      [normalized, nil]
    end

    # Strict equality for guards/allowlist: booleans only equal
    # booleans, strings only equal identical strings (no decimal
    # coercion string-vs-string), numbers compare exactly — with a
    # decimal string counting as a number only against a Rational /
    # BigDecimal (i.e. a normalized decimal/logos value).
    def strict_equal?(a, b)
      da = decode_rational(a)
      a = da unless da.nil?
      db = decode_rational(b)
      b = db unless db.nil?
      if [true, false].include?(a) || [true, false].include?(b)
        return a.class == b.class && a == b
      end
      return a == b if a.is_a?(String) && b.is_a?(String)
      a_num = exact_number(a, b.is_a?(Rational) || b.is_a?(BigDecimal))
      b_num = exact_number(b, a.is_a?(Rational) || a.is_a?(BigDecimal))
      if !a_num.nil? || !b_num.nil?
        return !a_num.nil? && !b_num.nil? && a_num == b_num
      end
      a.class == b.class && a == b
    end

    # Are the two sides comparable at all? Incompatible types
    # satisfy neither == nor !=.
    def eq_compat?(a, b)
      da = decode_rational(a)
      a = da unless da.nil?
      db = decode_rational(b)
      b = db unless db.nil?
      if [true, false].include?(a) || [true, false].include?(b)
        return [true, false].include?(a) && [true, false].include?(b)
      end
      return true if a.is_a?(String) && b.is_a?(String)
      a_num = exact_number(a, b.is_a?(Rational) || b.is_a?(BigDecimal))
      b_num = exact_number(b, a.is_a?(Rational) || a.is_a?(BigDecimal))
      return !a_num.nil? && !b_num.nil? if !a_num.nil? || !b_num.nil?
      (a.nil? && b.nil?) || (a.is_a?(Array) && b.is_a?(Array)) ||
        (a.is_a?(Hash) && b.is_a?(Hash))
    end

    def strict_in?(value, values)
      return false unless values.is_a?(Array)
      values.any? { |v| strict_equal?(value, v) }
    end

    # Any malformed guard shape simply does not hold.
    def guard_holds?(guard, args, state)
      return false unless guard.is_a?(Hash)
      return false unless (guard.keys - GUARD_FIELDS).empty?
      param = guard["param"]
      op = guard["op"]
      return false unless param.is_a?(String) && !param.empty? &&
                          GUARD_OPS.include?(op)
      source_name = guard["source"]
      if guard.key?("source")
        return false unless %w[args state].include?(source_name)
      end
      # Exact right-side shape per op: truthy takes none, in takes
      # only non-empty values, comparisons take exactly one of
      # value/state/other_param. Extra fields are malformed policy,
      # never silently ignored.
      rhs_keys = %w[value state other_param values].select { |k| guard.key?(k) }
      case op
      when "truthy"
        return false unless rhs_keys.empty?
      when "in"
        return false unless rhs_keys == ["values"] &&
                            guard["values"].is_a?(Array) &&
                            !guard["values"].empty?
      else
        return false unless rhs_keys.length == 1 && rhs_keys[0] != "values"
      end
      source = source_name == "state" ? state : args
      return false unless source.is_a?(Hash) && source.key?(param)
      left = source[param]
      dv = decode_rational(left)
      left = dv unless dv.nil?
      return false if invalid_value?(left)
      return left == true if op == "truthy"
      return strict_in?(left, guard["values"]) if op == "in"
      rhs_keys = %w[state other_param value].select { |k| guard.key?(k) }
      return false unless rhs_keys.length == 1
      right =
        case rhs_keys[0]
        when "state"
          return false unless guard["state"].is_a?(String) &&
                              state.is_a?(Hash) && state.key?(guard["state"])
          state[guard["state"]]
        when "other_param"
          return false unless guard["other_param"].is_a?(String) &&
                              args.key?(guard["other_param"])
          args[guard["other_param"]]
        else
          guard["value"]
        end
      dv = decode_rational(right)
      right = dv unless dv.nil?
      return false if invalid_value?(right)
      if %w[== !=].include?(op)
        return false unless eq_compat?(left, right)
        equal = strict_equal?(left, right)
        return op == "==" ? equal : !equal
      end
      left_num = exact_number(left, right.is_a?(Rational) || right.is_a?(BigDecimal))
      right_num = exact_number(right, left.is_a?(Rational) || left.is_a?(BigDecimal))
      if !left_num.nil? && !right_num.nil?
        cmp = left_num <=> right_num
        return { "<=" => cmp <= 0, ">=" => cmp >= 0,
                 "<" => cmp < 0, ">" => cmp > 0 }.fetch(op, false)
      end
      return false unless left.is_a?(String) && right.is_a?(String)
      case op
      when "<=" then left <= right
      when ">=" then left >= right
      when "<" then left < right
      when ">" then left > right
      else false
      end
    rescue StandardError
      false
    end

    def guard_text(guard)
      return "malformed_guard" unless guard.is_a?(Hash)
      lhs = (guard["source"] == "state" ? "state." : "") + guard["param"].to_s
      return lhs if guard["op"] == "truthy"
      if guard["op"] == "in"
        vals = guard["values"].is_a?(Array) ?
          guard["values"].map { |v| v.to_s }.join("|") : "?"
        return "#{lhs} in #{vals}"
      end
      rhs =
        if guard.key?("state") then "state.#{guard['state']}"
        elsif guard.key?("other_param") then guard["other_param"].to_s
        else guard["value"].to_s
        end
      "#{lhs}#{guard['op']}#{rhs}"
    rescue StandardError
      "malformed_guard"
    end
  end
end
