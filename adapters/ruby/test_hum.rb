# frozen_string_literal: true
# Conformance: same vectors, same decisions as Python. Run: ruby ruby/test_hum.rb
require "json"
require_relative "hum"

root = File.expand_path("..", __dir__)
data = JSON.parse(File.read(File.join(__dir__, "vectors.json")))
failures = []
data["cases"].each do |c|
  doc = data["docs"][c["doc"]]
  authority = Hum::OwnerAuthority.new(doc["owner"] || "owner")
  gate = Hum::Gate.new(doc, authority: authority)
  # Vector "approved": true = owner approved; harness mints a grant.
  grant = nil
  if c["approved"]
    begin
      grant = gate.issue_approval(c["tool"], c["args"], authority.owner_id)
    rescue ArgumentError
      grant = nil
    end
  end
  snap = gate.snapshot_store.issue(c["state"] || {})
  ok, code, _msg = gate.call(c["tool"], c["args"], approval: grant,
                             outcome_error: c["outcome_error"], state: c["state"],
                             state_version: snap)
  unless ok == c["expected_ok"] && code == c["expected_code"] && gate.audit.valid_chain?
    failures << "#{c['name']}: got [#{ok}, #{code}], want [#{c['expected_ok']}, #{c['expected_code']}]"
  end
end
# Block form: body runs only after the gate passes; structured error routes.
doc = data["docs"]["errors"]
authority = Hum::OwnerAuthority.new(doc["owner"] || "owner")
gate = Hum::Gate.new(doc, authority: authority)
ran = false
snap = -> { gate.snapshot_store.issue({}) }
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" },
                      state_version: snap.call) { ran = true }
failures << "block ran without approval" if ran || ok || code != "approval_required"
# Caller boolean is not an approval.
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" },
                      approval: true, state_version: snap.call) { ran = true }
failures << "boolean approval accepted" if ran || ok || code != "approval_required"
grant = gate.issue_approval("write_note", { "title" => "t", "body" => "b" },
                            authority.owner_id)
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" },
                      approval: grant, state_version: snap.call) {
  raise Hum::Error, :disk_full
}
failures << "block error not routed: #{code}" if ok || code != "err:disk_full"
failures << "audit chain invalid" unless gate.audit.valid_chain?

if failures.empty?
  puts "ruby: #{data['cases'].length}/#{data['cases'].length} conformance + block/audit ok"
else
  warn failures.join("\n")
  exit 1
end

# false/nil: canonical hashing must distinguish false, nil, missing, symbol keys
failures << "canonical false==nil" if Hum::AuditLog.canonical({"a"=>false}) == Hum::AuditLog.canonical({"a"=>nil})
failures << "canonical false dropped" unless Hum::AuditLog.canonical({"a"=>false}).include?("false")
failures << "canonical symbol false" unless Hum::AuditLog.canonical({a: false}).include?("false")
failures << "canonical nil" unless Hum::AuditLog.canonical({"a"=>nil}).include?("null")
# exact decimal: Float refused for decimal type, string decimal exact in guard
doc = {"tools"=>[{"name"=>"price","register"=>".kun","effect"=>"read","params"=>[{"name"=>"amount","type"=>"decimal","required"=>true,"default"=>nil}]}],
       "policy"=>{"price"=>{"guards"=>[{"param"=>"amount","op"=>"<=","value"=>"1.50"}],"caps"=>[]}}}
g = Hum::Gate.new(doc)
ok, code, = g.call("price", {"amount"=>"1.5"}); failures << "decimal 1.5<=1.50 #{code}" unless ok
ok, code, = g.call("price", {"amount"=>1.5}); failures << "decimal float accepted" if ok || code != "bad_args"
ok, code, = g.call("price", {"amount"=>"1.51"}); failures << "decimal over #{code}" if ok || code != "guard_failed"
if failures.empty? then puts "ruby false/nil + decimal ok" else warn failures.join("\n"); exit 1 end

# Rate caps + != compatibility (appended closures)
doc = {"tools" => [{"name" => "write_note", "register" => ".san", "effect" => "write",
  "params" => [{"name" => "body", "type" => "string", "required" => true, "default" => nil}],
  "returns" => "boolean", "doc" => "write", "rhythm" => {}, "layers" => []},
 {"name" => "pick", "register" => ".kun", "effect" => "read",
  "params" => [{"name" => "mode", "type" => "string", "required" => true, "default" => nil}],
  "returns" => "object", "doc" => "pick", "rhythm" => {}, "layers" => []}],
 "policy" => {"write_note" => {"stateless" => true,
   "approval" => "exact-args single-use",
   "caps" => [{"kind" => "calls", "max" => 2, "per" => "hour"},
              {"kind" => "calls", "max" => 3, "per" => "day"}]},
  "pick" => {"guards" => [{"param" => "mode", "op" => "!=", "value" => 1}]}}}
authority = Hum::OwnerAuthority.new("owner")
# Rate time comes from the constructor clock only; caller `now:` is ignored.
clock_box = [0.0]
g = Hum::Gate.new(doc, authority: authority, clock: -> { clock_box[0] })
grant_for = -> { g.issue_approval("write_note", {"body" => "b"}, "owner") }
codes = [0.0, 1.0, 2.0].map { |t| clock_box[0] = t; g.call("write_note", {"body" => "b"}, approval: grant_for.call)[1] }
failures << "ruby rate boundary #{codes}" unless codes == %w[ok ok cap_exceeded]
clock_box[0] = 3600.0
failures << "ruby rate expiry" unless g.call("write_note", {"body" => "b"}, approval: grant_for.call)[1] == "ok"
failures << "ruby independent windows" unless g.rate_count("write_note", "day") == 3
g2 = Hum::Gate.new(doc, clock: -> { 0.0 })
failures << "ruby approval refund" unless g2.call("write_note", {"body" => "b"})[1] == "approval_required" && g2.rate_count("write_note", "hour") == 0
failures << "ruby != incompatible passed" unless g.call("pick", {"mode" => "live"})[1] == "guard_failed"
if failures.empty?
  puts "ruby closures: rate caps + != compat ok"
else
  failures.each { |f| puts "FAIL #{f}" }; exit 1
end

# Round-3: exact Logos rational, NaN refusal, complete defaults.
doc = { "owner" => "alice",
        "tools" => [{ "name" => "get_x", "register" => ".kun",
                      "effect" => "read",
                      "params" => [{ "name" => "v", "type" => "number",
                                     "required" => true, "default" => nil }],
                      "returns" => "number", "doc" => "read",
                      "rhythm" => {}, "layers" => [] }],
        "policy" => { "get_x" => { "logos_params" => ["v"],
          "guards" => [{ "param" => "v", "op" => "<",
                         "value" => { "$rational" => [1, 3] } }],
          "caps" => [{ "kind" => "max", "param" => "v",
                       "max" => { "$rational" => [1, 2] } }] } } }
g = Hum::Gate.new(doc)
ok, code, = g.call("get_x", { "v" => { "base" => 3, "digits" => "0.1" } })
failures << "logos 0.1@3 == 1/3 must fail v<1/3: #{code}" if ok || code != "guard_failed"
ok, code, = g.call("get_x", { "v" => { "$rational" => [1, 4] } })
failures << "logos 1/4 < 1/3 ok: #{code}" unless ok
ok, code, = g.call("get_x", { "v" => Float::NAN })
failures << "NaN accepted: #{code}" if ok || code != "bad_args"
ok, code, = g.call("get_x", { "v" => 0.25 })
failures << "float logos accepted: #{code}" if ok || code != "bad_args"
if failures.empty?
  puts "ruby round3: exact logos + NaN ok"
else
  failures.each { |f| puts "FAIL #{f}" }; exit 1
end

# Round-4: decimal end-to-end, strict string eq, type-tagged canonical,
# constructor-clock rate caps with independent duplicate counters,
# malformed policy fail-closed, crashes -> structured refusal, block
# exception audit, audit thread lock, validated defaults, direct
# OwnerAuthority#issue manifest consistency.
require "bigdecimal"
r4 = []
check = ->(name, cond) { r4 << name unless cond }
mk_param = ->(name, type, required = true) {
  { "name" => name, "type" => type, "required" => required, "default" => nil }
}
mk_tool = ->(name, effect, params) {
  register = { "read" => ".kun", "write" => ".san",
               "channel" => ".chan" }[effect]
  { "name" => name, "register" => register, "effect" => effect,
    "params" => params }
}

# Decimal numeric end-to-end: cap compares value, not string length;
# allowlist/guard accept exact decimal-string literals.
doc = { "tools" => [mk_tool.call("price", "read", [mk_param.call("amount", "decimal")])],
        "policy" => { "price" => { "caps" => [
          { "kind" => "max", "param" => "amount", "max" => "1.50" },
          { "kind" => "allowlist", "param" => "amount",
            "values" => ["1.50", "2.00"] }] } } }
g = Hum::Gate.new(doc)
check.call("decimal cap+allowlist 1.5", g.call("price", { "amount" => "1.5" })[0])
check.call("decimal cap numeric 2", g.call("price", { "amount" => "2" })[1] == "cap_exceeded")
check.call("decimal allowlist 1.25", g.call("price", { "amount" => "1.25" })[1] == "cap_exceeded")
check.call("decimal BigDecimal", g.call("price", { "amount" => BigDecimal("1.5") })[0])
check.call("decimal Integer over cap", g.call("price", { "amount" => 2 })[1] == "cap_exceeded")
doc = { "tools" => [mk_tool.call("price", "read", [mk_param.call("amount", "decimal")])],
        "policy" => { "price" => { "guards" => [
          { "param" => "amount", "op" => ">=", "value" => "2.00" }] } } }
g = Hum::Gate.new(doc)
check.call("decimal guard integer-string 2", g.call("price", { "amount" => "2" })[0])
check.call("decimal guard 1.99", g.call("price", { "amount" => "1.99" })[1] == "guard_failed")
check.call("decimal guard Integer 2", g.call("price", { "amount" => 2 })[0])

# Strict string equality: no decimal coercion string-vs-string.
doc = { "tools" => [mk_tool.call("pick", "read", [mk_param.call("mode", "string")])],
        "policy" => { "pick" => { "guards" => [
          { "param" => "mode", "op" => "==", "value" => "1.50" }] } } }
g = Hum::Gate.new(doc)
check.call("string eq strict 1.5", g.call("pick", { "mode" => "1.5" })[1] == "guard_failed")
check.call("string eq exact 1.50", g.call("pick", { "mode" => "1.50" })[0])
doc = { "tools" => [mk_tool.call("pick", "read", [mk_param.call("mode", "string")])],
        "policy" => { "pick" => { "caps" => [
          { "kind" => "allowlist", "param" => "mode", "values" => ["1.50"] }] } } }
g = Hum::Gate.new(doc)
check.call("string allowlist strict", g.call("pick", { "mode" => "1.5" })[1] == "cap_exceeded")
check.call("string allowlist exact", g.call("pick", { "mode" => "1.50" })[0])

# Type-tagged canonical: no cross-type collisions.
canon = Hum::AuditLog.method(:canonical)
check.call("canon rational vs hash", canon.call(Rational(1, 2)) != canon.call({ "$rational" => [1, 2] }))
check.call("canon symbol vs string", canon.call(:live) != canon.call("live"))
check.call("canon symbol key vs string key", canon.call({ a: 1 }) != canon.call({ "a" => 1 }))
check.call("canon +inf vs -inf", canon.call(Float::INFINITY) != canon.call(-Float::INFINITY))
check.call("canon inf vs nan", canon.call(Float::INFINITY) != canon.call(Float::NAN))
check.call("canon int vs float", canon.call(1) != canon.call(1.0))
check.call("canon decimal vs string", canon.call(BigDecimal("1.5")) != canon.call("1.5"))
check.call("canon decimal vs rational", canon.call(BigDecimal("1.5")) != canon.call(Rational(3, 2)))

# Approval binding follows the same tagging/normalization.
doc = { "owner" => "owner",
        "tools" => [mk_tool.call("pay", "write", [mk_param.call("amount", "decimal")]).merge("register" => ".san"),
                    mk_tool.call("tag", "write", [mk_param.call("v", "any")]).merge("register" => ".san")],
        "policy" => { "pay" => { "stateless" => true,
                                 "approval" => "exact-args single-use" },
                      "tag" => { "stateless" => true,
                                 "approval" => "exact-args single-use" } } }
authority = Hum::OwnerAuthority.new("owner")
g = Hum::Gate.new(doc, authority: authority)
grant = g.issue_approval("pay", { "amount" => "1.50" }, "owner")
check.call("approval decimal 1.50==1.5", g.call("pay", { "amount" => "1.5" }, approval: grant)[0])
grant = g.issue_approval("pay", { "amount" => "1.50" }, "owner")
check.call("approval decimal mismatch", g.call("pay", { "amount" => "1.51" }, approval: grant)[1] == "approval_required")
grant = g.issue_approval("tag", { "v" => :live }, "owner")
check.call("approval symbol vs string", g.call("tag", { "v" => "live" }, approval: grant)[1] == "approval_required")
grant = g.issue_approval("tag", { "v" => :live }, "owner")
check.call("approval symbol exact", g.call("tag", { "v" => :live }, approval: grant)[0])
grant = g.issue_approval("tag", { "v" => Rational(1, 2) }, "owner")
check.call("approval rational vs hash", g.call("tag", { "v" => { "$rational" => [1, 2] } }, approval: grant)[1] == "approval_required")
grant = g.issue_approval("tag", { "v" => Rational(1, 2) }, "owner")
check.call("approval rational exact", g.call("tag", { "v" => Rational(1, 2) }, approval: grant)[0])

# Rate clock: caller now: ignored, constructor clock only, non-finite refused.
rate_doc = ->(caps) {
  { "tools" => [mk_tool.call("ping", "read", [])],
    "policy" => { "ping" => { "caps" => caps } } }
}
clock_box = [100.0]
g = Hum::Gate.new(rate_doc.call([{ "kind" => "calls", "max" => 1, "per" => "hour" }]),
                  clock: -> { clock_box[0] })
check.call("rate first", g.call("ping", {}, now: 999_999.0)[0])
check.call("rate caller past ignored", g.call("ping", {}, now: -999_999.0)[1] == "cap_exceeded")
clock_box[0] = 100.0 + 3601.0
check.call("rate constructor expiry", g.call("ping", {}, now: 0.0)[0])
[Float::INFINITY, -Float::INFINITY, Float::NAN].each do |bad_clock|
  g = Hum::Gate.new(rate_doc.call([{ "kind" => "calls", "max" => 1, "per" => "hour" }]),
                    clock: -> { bad_clock })
  check.call("rate nonfinite clock #{bad_clock}", g.call("ping", {})[1] == "cap_exceeded")
end
# Duplicate calls caps: independent counters, one slot each per call.
clock_box = [0.0]
g = Hum::Gate.new(rate_doc.call([{ "kind" => "calls", "max" => 2, "per" => "hour" },
                                 { "kind" => "calls", "max" => 2, "per" => "hour" }]),
                  clock: -> { clock_box[0] })
codes = [g.call("ping", {})[1], g.call("ping", {})[1], g.call("ping", {})[1]]
check.call("duplicate rate caps #{codes}", codes == %w[ok ok cap_exceeded] && g.rate_count("ping", "hour") == 2)
g = Hum::Gate.new(rate_doc.call([{ "kind" => "calls", "max" => 1, "per" => "hour" },
                                 { "kind" => "calls", "max" => 3, "per" => "hour" }]),
                  clock: -> { clock_box[0] })
codes = [g.call("ping", {})[1], g.call("ping", {})[1]]
check.call("duplicate rate caps tighter wins", codes == %w[ok cap_exceeded] && g.rate_count("ping", "hour") == 1)

# Malformed policy fails closed, block never runs.
base_doc = -> {
  { "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
    "policy" => { "peek" => {} } }
}
malformed = []
d = base_doc.call; d["tools"][0]["effect"] = "delete"; malformed << ["unknown effect", d]
d = base_doc.call; d["policy"]["peek"]["guards"] = nil; malformed << ["nil guards", d]
d = base_doc.call; d["policy"]["peek"]["caps"] = nil; malformed << ["nil caps", d]
d = base_doc.call; d["policy"]["peek"]["logos_params"] = nil; malformed << ["nil logos", d]
d = base_doc.call; d["policy"]["peek"] = nil; malformed << ["nil policy entry", d]
d = base_doc.call; d["policy"] = nil; malformed << ["nil policy", d]
d = base_doc.call; d["policy"]["peek"]["errors"] = { "codes" => nil }; malformed << ["nil error codes", d]
d = base_doc.call; d["policy"]["peek"]["errors"] = { "codes" => "boom" }; malformed << ["string error codes", d]
d = base_doc.call; d["tools"][0].delete("params"); malformed << ["missing params", d]
d = base_doc.call; d["tools"][0]["params"][0]["type"] = "uuid"; malformed << ["unknown param type", d]
malformed.each do |name, d|
  g = Hum::Gate.new(d)
  ran = false
  ok, code, = g.call("peek", { "x" => "a" }) { ran = true }
  check.call("malformed #{name}: #{code}", !ok && !ran && code == "malformed_policy" && g.audit.valid_chain?)
end

# Crashes become structured refusals.
doc = { "tools" => [mk_tool.call("echo", "read", [mk_param.call("v", "any")])],
        "policy" => { "echo" => {} } }
g = Hum::Gate.new(doc)
circ = {}; circ["self"] = circ
check.call("circular args", g.call("echo", { "v" => circ })[1] == "bad_args" && g.audit.valid_chain?)
check.call("duplicate symbol/string key",
           Hum::Gate.new({ "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
                           "policy" => { "peek" => {} } })
                    .call("peek", { "x" => "a", :x => "b" })[1] == "bad_args")
[{ "param" => "mode" }, "nope",
 { "param" => "mode", "op" => "in", "values" => nil },
 { "param" => "mode", "op" => "==" },
 { "param" => "mode", "op" => "~~", "value" => "x" }].each do |guard|
  doc = { "tools" => [mk_tool.call("pick", "read", [mk_param.call("mode", "string")])],
          "policy" => { "pick" => { "guards" => [guard] } } }
  check.call("malformed guard #{guard.inspect}",
             Hum::Gate.new(doc).call("pick", { "mode" => "live" })[1] == "guard_failed")
end
doc = { "tools" => [mk_tool.call("get_x", "read", [mk_param.call("v", "number")])],
        "policy" => { "get_x" => { "logos_params" => ["v"] } } }
g = Hum::Gate.new(doc)
check.call("logos digits too long", g.call("get_x", { "v" => { "base" => 10, "digits" => "1" * 600 } })[1] == "bad_args")
check.call("logos digit out of base", g.call("get_x", { "v" => { "base" => 2, "digits" => "2" } })[1] == "bad_args")
check.call("logos base out of bounds", g.call("get_x", { "v" => { "base" => 99, "digits" => "1" } })[1] == "bad_args")
check.call("logos extra key", g.call("get_x", { "v" => { "base" => 10, "digits" => "1", "x" => 1 } })[1] == "bad_args")
check.call("logos digits not string", g.call("get_x", { "v" => { "base" => 10, "digits" => 1 } })[1] == "bad_args")
check.call("logos rational zero den", g.call("get_x", { "v" => { "$rational" => [1, 0] } })[1] == "bad_args")
check.call("malformed cap entry",
           Hum::Gate.new({ "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
                           "policy" => { "peek" => { "caps" => ["nope"] } } })
                    .call("peek", { "x" => "a" })[1] == "cap_exceeded")
check.call("allowlist values nil",
           Hum::Gate.new({ "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
                           "policy" => { "peek" => { "caps" => [
                             { "kind" => "allowlist", "param" => "x", "values" => nil }] } } })
                    .call("peek", { "x" => "a" })[1] == "cap_exceeded")

# Block exceptions are audited and structured.
doc = { "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
        "policy" => { "peek" => {} } }
g = Hum::Gate.new(doc)
ok, code, = g.call("peek", { "x" => "a" }) { raise "boom" }
last = g.audit.entries[-1]
check.call("block exception audited",
           !ok && code == "exception" && last["detail"]["code"] == "exception" &&
           last["detail"]["error"] == "RuntimeError" && g.audit.valid_chain?)
ok, code, = g.call("peek", { "x" => "a" }) { raise Hum::Error, :nope }
check.call("block undeclared error audited",
           !ok && code == "undeclared_error" && g.audit.valid_chain?)

# Audit log under threads: unique seqs, valid chain.
audit = Hum::AuditLog.new
threads = 8.times.map { Thread.new { 50.times { audit.record("allowed", "t", { "code" => "ok" }) } } }
threads.each(&:join)
check.call("audit thread lock",
           audit.entries.length == 400 &&
           audit.entries.map { |e| e["seq"] }.sort == (0...400).to_a &&
           audit.valid_chain?)

# Defaults validated and normalized like supplied values.
doc = { "tools" => [mk_tool.call("list", "read",
                      [mk_param.call("limit", "integer", false).merge("has_default" => true, "default" => "fifty")])],
        "policy" => { "list" => {} } }
check.call("bad default string for integer", Hum::Gate.new(doc).call("list", {})[1] == "malformed_policy")
doc["tools"][0]["params"][0]["default"] = 5.5
check.call("bad default float for integer", Hum::Gate.new(doc).call("list", {})[1] == "malformed_policy")
doc = { "tools" => [mk_tool.call("price", "read",
                      [mk_param.call("amount", "decimal", false).merge("has_default" => true, "default" => "1.50")])],
        "policy" => { "price" => { "guards" => [
          { "param" => "amount", "op" => "<=", "value" => "1.50" }] } } }
seen = nil
ok, code, = Hum::Gate.new(doc).call("price", {}) { |n| seen = n; true }
check.call("decimal default normalized", ok && seen["amount"] == Rational(3, 2))
doc = { "tools" => [mk_tool.call("note", "read",
                      [mk_param.call("text", "string", false).merge("has_default" => true, "default" => nil)])],
        "policy" => { "note" => {} } }
seen = nil
ok, = Hum::Gate.new(doc).call("note", {}) { |n| seen = n; true }
check.call("explicit null default", ok && seen.key?("text") && seen["text"].nil?)
doc = { "tools" => [mk_tool.call("list", "read",
                      [mk_param.call("limit", "integer", false).merge("has_default" => false, "default" => 999)])],
        "policy" => { "list" => {} } }
seen = nil
ok, = Hum::Gate.new(doc).call("list", {}) { |n| seen = n; true }
check.call("has_default false ignores default", ok && !seen.key?("limit"))

# Direct OwnerAuthority#issue on a raw (incomplete) doc mints a grant
# the Gate accepts: same complete_defaults, same manifest hash.
raw = { "owner" => "owner",
        "tools" => [mk_tool.call("write_note", "write", [mk_param.call("body", "string")]).merge("register" => ".san")],
        "policy" => { "write_note" => { "stateless" => true,
                                        "approval" => "exact-args single-use" } } }
authority = Hum::OwnerAuthority.new("owner")
g = Hum::Gate.new(raw, authority: authority)
grant = authority.issue(raw, "write_note", { "body" => "b" }, "owner", { "body" => "b" })
check.call("direct issue manifest consistent", g.call("write_note", { "body" => "b" }, approval: grant)[0])
check.call("direct issue does not mutate raw doc", !raw["policy"]["write_note"].key?("caps"))
grant = g.issue_approval("write_note", { "body" => "b" }, "owner")
grant.expires_ns = "soon"
check.call("tampered grant refused not crash",
           g.call("write_note", { "body" => "b" }, approval: grant)[1] == "approval_required")

if r4.empty?
  puts "ruby round4: decimal/canonical/rate/malformed/audit/defaults ok"
else
  r4.each { |f| puts "FAIL #{f}" }
  exit 1
end

# Round-5: approval binding honored on any effect, register required
# and consistent, absent capped param fails, unknown policy/guard/cap
# fields refuse, delegate grants, direct-issue normalization derived
# (not caller-asserted), normalized-args snapshot vs caller mutation.
# NOTE: written without a Ruby interpreter on the authoring box —
# static-reviewed only there; CI/WASM execution still owed.
r5 = []
check5 = ->(name, cond) { r5 << name unless cond }

# Approval binding on a read tool gates it (was: silently ignored).
doc = { "owner" => "owner",
        "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
        "policy" => { "peek" => { "stateless" => true,
                                  "approval" => "exact-args single-use" } } }
authority = Hum::OwnerAuthority.new("owner")
g = Hum::Gate.new(doc, authority: authority)
check5.call("binding-on-read requires grant",
            g.call("peek", { "x" => "a" })[1] == "approval_required")
grant = g.issue_approval("peek", { "x" => "a" }, "owner")
check5.call("binding-on-read grant ok", g.call("peek", { "x" => "a" }, approval: grant)[0])
check5.call("binding-on-read single-use",
            g.call("peek", { "x" => "a" }, approval: grant)[1] == "approval_required")
doc["policy"]["peek"]["approval"] = "bogus-mode"
g = Hum::Gate.new(doc, authority: authority)
check5.call("binding garbage mode refuses",
            g.call("peek", { "x" => "a" })[1] == "approval_required")

# Register required/known/consistent; .san read gated like a write.
[["missing register", nil], ["uppercase register", ".SAN"],
 ["kun write mismatch", ".kun"], ["chan read mismatch", ".chan"]].each do |name, reg|
  tool = mk_tool.call("peek", reg == ".kun" ? "write" : "read",
                      [mk_param.call("x", "string")])
  if reg.nil? then tool.delete("register") else tool["register"] = reg end
  d = { "tools" => [tool], "policy" => { "peek" => {} } }
  check5.call(name, Hum::Gate.new(d).call("peek", { "x" => "a" })[1] == "malformed_policy")
end
doc = { "owner" => "owner",
        "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])
                           .merge("register" => ".san")],
        "policy" => { "peek" => { "stateless" => true,
                                  "approval" => "exact-args single-use" } } }
g = Hum::Gate.new(doc, authority: authority)
check5.call("san read requires grant",
            g.call("peek", { "x" => "a" })[1] == "approval_required")
grant = g.issue_approval("peek", { "x" => "a" }, "owner")
check5.call("san read grant ok", g.call("peek", { "x" => "a" }, approval: grant)[0])

# Absent capped param fails max and allowlist caps.
doc = { "tools" => [mk_tool.call("list", "read",
                      [mk_param.call("limit", "integer", false),
                       mk_param.call("mode", "string", false)])],
        "policy" => { "list" => { "caps" => [
          { "kind" => "max", "param" => "limit", "max" => 10 },
          { "kind" => "allowlist", "param" => "mode", "values" => ["live"] }] } } }
g = Hum::Gate.new(doc)
check5.call("absent capped params", g.call("list", {})[1] == "cap_exceeded")
check5.call("absent allowlist param",
            g.call("list", { "limit" => 5 })[1] == "cap_exceeded")
check5.call("capped params present ok",
            g.call("list", { "limit" => 5, "mode" => "live" })[0])

# Unknown policy/errors fields refuse (typo must not drop guards).
doc = { "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
        "policy" => { "peek" => { "guard" => [
          { "param" => "x", "op" => "==", "value" => "live" }] } } }
check5.call("unknown policy field",
            Hum::Gate.new(doc).call("peek", { "x" => "draft" })[1] == "malformed_policy")
doc = { "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")])],
        "policy" => { "peek" => { "errors" => { "codes" => ["boom"],
                                                "route" => "log" } } } }
check5.call("unknown errors field",
            Hum::Gate.new(doc).call("peek", { "x" => "a" })[1] == "malformed_policy")
doc = { "tools" => [mk_tool.call("list", "read",
                      [mk_param.call("limit", "integer")
                               .merge("has_default" => true, "default" => 5)])],
        "policy" => { "list" => {} } }
check5.call("required with default",
            Hum::Gate.new(doc).call("list", {})[1] == "malformed_policy")

# Guard/cap exact shape.
[[{ "param" => "x", "op" => "truthy", "value" => true }, true],
 [{ "param" => "x", "op" => "in", "values" => ["a"], "value" => "a" }, "a"],
 [{ "param" => "x", "op" => "==", "value" => "a", "bogus" => 1 }, "a"],
 [{ "param" => "x", "op" => "==", "value" => "a", "source" => nil }, "a"]
].each do |guard, value|
  d = { "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "any")])],
        "policy" => { "peek" => { "guards" => [guard] } } }
  check5.call("guard shape #{guard.inspect}",
              Hum::Gate.new(d).call("peek", { "x" => value })[1] == "guard_failed")
end
[{ "kind" => "max", "param" => "x", "max" => 10, "values" => [1] },
 { "kind" => "calls", "max" => 5, "per" => "hour", "param" => "x" },
 { "kind" => "allowlist", "param" => "x", "values" => [] },
 { "kind" => "max", "param" => "x", "max" => 10, "bogus" => 1 }].each do |cap|
  d = { "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "integer")])],
        "policy" => { "peek" => { "caps" => [cap] } } }
  check5.call("cap shape #{cap.inspect}",
              Hum::Gate.new(d).call("peek", { "x" => 1 })[1] == "cap_exceeded")
end

# Delegate grant: verify callback authenticates a non-owner approver.
doc = { "owner" => "owner",
        "tools" => [mk_tool.call("write_note", "write", [mk_param.call("body", "string")])],
        "policy" => { "write_note" => { "stateless" => true,
                                        "approval" => "exact-args single-use" } } }
delegate_authority = Hum::OwnerAuthority.new(
  "owner", verify: ->(approver, _tool, _args) { approver == "delegate" })
g = Hum::Gate.new(doc, authority: delegate_authority)
grant = g.issue_approval("write_note", { "body" => "b" }, "delegate")
check5.call("delegate grant ok",
            g.call("write_note", { "body" => "b" }, approval: grant)[0])
plain_authority = Hum::OwnerAuthority.new("owner")
g = Hum::Gate.new(doc, authority: plain_authority)
begin
  g.issue_approval("write_note", { "body" => "b" }, "delegate")
  check5.call("delegate without verify mints", false)
rescue ArgumentError
  check5.call("delegate without verify mints", true)
end

# Direct issue derives normalization; caller-asserted mismatch raises.
begin
  plain_authority.issue(doc, "write_note", { "body" => "b" }, "owner",
                        { "body" => "other" })
  check5.call("direct issue normalized mismatch", false)
rescue ArgumentError
  check5.call("direct issue normalized mismatch", true)
end
grant = plain_authority.issue(doc, "write_note", { "body" => "b" }, "owner",
                              { "body" => "b" })
check5.call("direct issue derived ok",
            Hum::Gate.new(doc, authority: plain_authority)
                     .call("write_note", { "body" => "b" }, approval: grant)[0])
begin
  Hum::OwnerAuthority.new(:owner)
  check5.call("symbol owner_id", false)
rescue ArgumentError
  check5.call("symbol owner_id", true)
end

# Normalized args are a snapshot: block mutation cannot reach the
# caller's nested structures (and vice versa by construction).
doc = { "tools" => [mk_tool.call("echo", "read", [mk_param.call("v", "any"),
                                                  mk_param.call("s", "string")])],
        "policy" => { "echo" => {} } }
g = Hum::Gate.new(doc)
caller_args = { "v" => { "x" => 1 }, "s" => "abc" }
ok, = g.call("echo", caller_args) { |n| n["v"]["x"] = 999; n["s"] << "z"; true }
check5.call("normalized snapshot",
            ok && caller_args["v"]["x"] == 1 && caller_args["s"] == "abc")

# Frozen authoritative state still satisfies state guards.
doc = { "tools" => [mk_tool.call("move", "read", [mk_param.call("amount", "integer")])],
        "policy" => { "move" => { "guards" => [
          { "param" => "amount", "op" => "<=", "state" => "balance" }] } } }
check5.call("frozen state guard",
            Hum::Gate.new(doc).call("move", { "amount" => 5 },
                                    state: { "balance" => 10 }.freeze)[0])

if r5.empty?
  puts "ruby round5: binding/register/absent-cap/shape/delegate/snapshot ok"
else
  r5.each { |f| puts "FAIL #{f}" }
  exit 1
end

# Round 6/7: state-dependent calls need a store-issued snapshot;
# one snapshot spends once domain-wide (100 -> 40 -> never -20).
r6 = []
check6 = ->(name, cond) { r6 << name unless cond }
doc = { "tools" => [mk_tool.call("move_value", "write",
                                 [mk_param.call("amount", "integer")]),
                    mk_tool.call("move_other", "write",
                                 [mk_param.call("amount", "integer")])],
        "policy" => { "move_value" => {
                        "approval" => "exact-args single-use",
                        "guards" => [{ "param" => "amount", "op" => "<=",
                                       "state" => "balance" }] },
                      "move_other" => {
                        "approval" => "exact-args single-use",
                        "guards" => [{ "param" => "amount", "op" => "<=",
                                       "state" => "balance" }] } } }
auth6 = Hum::OwnerAuthority.new("owner")
g = Hum::Gate.new(doc, authority: auth6)
balance = 100
grant = g.issue_approval("move_value", { "amount" => 60 }, "owner")
ok, code, = g.call("move_value", { "amount" => 60 }, approval: grant,
                   state: { "balance" => balance }) { balance -= 60 }
check6.call("unversioned state write", !ok && code == "stale_snapshot" && balance == 100)
grant = g.issue_approval("move_value", { "amount" => 60 }, "owner")
ok, code, = g.call("move_value", { "amount" => 60 }, approval: grant,
                   state: { "balance" => balance },
                   state_version: 1) { balance -= 60 }
check6.call("caller-minted integer version", !ok && code == "stale_snapshot" && balance == 100)
snap = g.issue_snapshot({ "balance" => balance })
grant = g.issue_approval("move_value", { "amount" => 60 }, "owner")
ok, code, = g.call("move_value", { "amount" => 60 }, approval: grant,
                   state_version: snap) { balance -= 60 }
check6.call("snapshot state write (bound state, none passed)",
            ok && balance == 40)
grant = g.issue_approval("move_value", { "amount" => 60 }, "owner")
ok, code, = g.call("move_value", { "amount" => 60 }, approval: grant,
                   state: { "balance" => 100 },
                   state_version: snap) { balance -= 60 }
check6.call("same snapshot replay", !ok && code == "stale_snapshot" && balance == 40)
# Domain consumption: the spent snapshot is spent for other tools too.
grant = g.issue_approval("move_other", { "amount" => 10 }, "owner")
ok, code, = g.call("move_other", { "amount" => 10 }, approval: grant,
                   state_version: snap) { balance -= 10 }
check6.call("domain consumption across tools",
            !ok && code == "stale_snapshot" && balance == 40)
# Lied-about state cannot ride a snapshot bound to other content.
snap2 = g.issue_snapshot({ "balance" => balance })
grant = g.issue_approval("move_value", { "amount" => 60 }, "owner")
ok, code, = g.call("move_value", { "amount" => 60 }, approval: grant,
                   state: { "balance" => 100 },
                   state_version: snap2) { balance -= 60 }
check6.call("lied-about state vs snapshot",
            !ok && code == "stale_snapshot" && balance == 40)
# Fresh snapshot, honest state: guard decides (60 > 40).
grant = g.issue_approval("move_value", { "amount" => 60 }, "owner")
ok, code, = g.call("move_value", { "amount" => 60 }, approval: grant,
                   state_version: snap2) { balance -= 60 }
check6.call("fresh snapshot guard", !ok && code == "guard_failed" && balance == 40)
# Guard refusal did not consume snap2: a fitting call still spends it.
grant = g.issue_approval("move_value", { "amount" => 40 }, "owner")
ok, code, = g.call("move_value", { "amount" => 40 }, approval: grant,
                   state_version: snap2) { balance -= 40 }
check6.call("snapshot survives guard refusal", ok && balance == 0)
if r6.empty?
  puts "ruby round6/7: snapshot mandatory + domain CAS ok"
else
  r6.each { |f| puts "FAIL #{f}" }
  exit 1
end

# Round 7: SnapshotStore units, mutable keys, stateless/effect_override,
# legacy asserted mode, snapshot age, read non-consumption.
r7 = []
check7 = ->(name, cond) { r7 << name unless cond }

store = Hum::SnapshotStore.new
snap = store.issue({ "balance" => 100 })
check7.call("store verify", store.verify(snap, { "balance" => 100 }))
check7.call("store verify wrong state", !store.verify(snap, { "balance" => 99 }))
check7.call("store cas once", store.cas(snap) && !store.cas(snap) && store.consumed?(snap))
forged = Hum::Snapshot.new(store.store_id, 99,
                           Hum::SnapshotStore.state_hash({ "balance" => 100 }),
                           0, { "balance" => 100 }, "0" * 64)
check7.call("forged snapshot", !store.verify(forged) && !store.cas(forged))
other = Hum::SnapshotStore.new
check7.call("foreign store snapshot", !other.verify(snap) && !other.cas(snap))
check7.call("snapshot frozen", snap.frozen? && snap.state.frozen? &&
            snap.store_id.frozen?)
begin
  store.issue({ "x" => Float::NAN })
  check7.call("non-finite snapshot state", false)
rescue ArgumentError
  check7.call("non-finite snapshot state", true)
end
begin
  store.issue({ [1, 2] => "mutable array key" })
  check7.call("mutable array key refused", false)
rescue ArgumentError
  check7.call("mutable array key refused", true)
end
begin
  Hum::SnapshotStore.new(key: "short")
  check7.call("short store key", false)
rescue ArgumentError
  check7.call("short store key", true)
end

# Mutable string key: mutating the caller's key/state after issue
# cannot rewrite the bound state or orphan the snapshot.
key = +"balance"
caller_state = { key => 100 }
snap = store.issue(caller_state)
key.replace("evil")
caller_state["balance"] = 0
check7.call("mutable key bound state intact",
            snap.state == { "balance" => 100 } &&
            store.verify(snap, { "balance" => 100 }))

# Two gates sharing one store share the consumption domain.
shared = Hum::SnapshotStore.new
g_a = Hum::Gate.new(doc, authority: auth6, snapshot_store: shared)
g_b = Hum::Gate.new(doc, authority: auth6, snapshot_store: shared)
snap = shared.issue({ "balance" => 50 })
grant = g_a.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("shared store first spend",
            g_a.call("move_value", { "amount" => 10 }, approval: grant,
                     state_version: snap)[0])
grant = g_b.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("shared store second gate stale",
            g_b.call("move_value", { "amount" => 10 }, approval: grant,
                     state_version: snap)[1] == "stale_snapshot")

# Read with a snapshot verifies but does not consume it.
read_doc = { "tools" => [mk_tool.call("peek", "read", [mk_param.call("x", "string")]),
                         mk_tool.call("move_value", "write",
                                      [mk_param.call("amount", "integer")])],
             "policy" => { "peek" => {},
                           "move_value" => {
                             "approval" => "exact-args single-use",
                             "guards" => [{ "param" => "amount", "op" => "<=",
                                            "state" => "balance" }] } } }
g = Hum::Gate.new(read_doc, authority: auth6)
snap = g.issue_snapshot({ "balance" => 50 })
check7.call("read with snapshot", g.call("peek", { "x" => "a" },
                                         state_version: snap)[0])
check7.call("read again same snapshot", g.call("peek", { "x" => "a" },
                                               state_version: snap)[0])
grant = g.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("write spends snapshot after reads",
            g.call("move_value", { "amount" => 10 }, approval: grant,
                   state_version: snap)[0])
# A forged snapshot presented to a read still refuses stale.
check7.call("read forged snapshot stale",
            g.call("peek", { "x" => "a" }, state_version: forged)[1] ==
              "stale_snapshot")

# Channel (non-read) without stateless needs a snapshot; with
# stateless + effect_override on record it runs plain.
chan_doc = { "tools" => [mk_tool.call("log_skip", "channel",
                                      [mk_param.call("reason", "string")])],
             "policy" => { "log_skip" => {} } }
g = Hum::Gate.new(chan_doc)
check7.call("channel needs snapshot",
            g.call("log_skip", { "reason" => "r" })[1] == "stale_snapshot")
check7.call("channel with snapshot",
            g.call("log_skip", { "reason" => "r" },
                   state_version: g.issue_snapshot({}))[0])
chan_doc["policy"]["log_skip"] = {
  "stateless" => true,
  "effect_override" => { "declared" => "channel",
                         "inferred" => "channel", "lead_verb" => "log" } }
check7.call("stateless channel + effect_override plain",
            Hum::Gate.new(chan_doc).call("log_skip", { "reason" => "r" })[0])
chan_doc["policy"]["log_skip"]["stateless"] = "yes"
check7.call("stateless non-boolean malformed",
            Hum::Gate.new(chan_doc).call("log_skip", { "reason" => "r" })[1] ==
              "malformed_policy")
chan_doc["policy"]["log_skip"] = {
  "stateless" => true,
  "guards" => [{ "param" => "reason", "op" => "==", "state" => "mode" }] }
check7.call("stateless with state guard malformed",
            Hum::Gate.new(chan_doc).call("log_skip", { "reason" => "r" })[1] ==
              "malformed_policy")

# Legacy asserted mode is explicit and domain-wide per gate.
g = Hum::Gate.new(doc, authority: auth6,
                  allow_asserted_state_version: true)
grant = g.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("asserted version ok",
            g.call("move_value", { "amount" => 10 }, approval: grant,
                   state: { "balance" => 50 }, state_version: 5)[0])
grant = g.issue_approval("move_other", { "amount" => 10 }, "owner")
check7.call("asserted version spent across tools",
            g.call("move_other", { "amount" => 10 }, approval: grant,
                   state: { "balance" => 50 }, state_version: 5)[1] ==
              "stale_snapshot")
grant = g.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("asserted older version stale",
            g.call("move_value", { "amount" => 10 }, approval: grant,
                   state: { "balance" => 50 }, state_version: 4)[1] ==
              "stale_snapshot")

# Snapshot age bound on the store clock; future observed refuses.
clock_box = [1_000_000_000]
timed = Hum::SnapshotStore.new(clock_ns: -> { clock_box[0] })
g = Hum::Gate.new(doc, authority: auth6, snapshot_store: timed,
                  max_snapshot_age_ns: 1_000_000)
snap = timed.issue({ "balance" => 50 })
clock_box[0] += 2_000_000
grant = g.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("snapshot too old",
            g.call("move_value", { "amount" => 10 }, approval: grant,
                   state_version: snap)[1] == "stale_snapshot")
snap = timed.issue({ "balance" => 50 },
                   observed_ns: clock_box[0] + 5_000_000)
grant = g.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("snapshot from future",
            g.call("move_value", { "amount" => 10 }, approval: grant,
                   state_version: snap)[1] == "stale_snapshot")
snap = timed.issue({ "balance" => 50 })
grant = g.issue_approval("move_value", { "amount" => 10 }, "owner")
check7.call("snapshot within age",
            g.call("move_value", { "amount" => 10 }, approval: grant,
                   state_version: snap)[0])

# Mutable tool-name string cannot orphan a rate counter.
rate_doc7 = { "tools" => [mk_tool.call("ping", "read", [])],
              "policy" => { "ping" => { "caps" => [
                { "kind" => "calls", "max" => 1, "per" => "hour" }] } } }
g = Hum::Gate.new(rate_doc7, clock: -> { 0.0 })
name = +"ping"
check7.call("rate first by mutable name", g.call(name, {})[0])
name.replace("pong")
check7.call("rate counter survives name mutation",
            g.rate_count("ping", "hour") == 1 &&
            g.call("ping", {})[1] == "cap_exceeded")

if r7.empty?
  puts "ruby round7: snapshot store/mutable-key/stateless/age ok"
else
  r7.each { |f| puts "FAIL #{f}" }
  exit 1
end
