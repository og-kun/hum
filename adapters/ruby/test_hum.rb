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
  ok, code, _msg = gate.call(c["tool"], c["args"], approval: grant,
                             outcome_error: c["outcome_error"], state: c["state"])
  unless ok == c["expected_ok"] && code == c["expected_code"] && gate.audit.valid_chain?
    failures << "#{c['name']}: got [#{ok}, #{code}], want [#{c['expected_ok']}, #{c['expected_code']}]"
  end
end
# Block form: body runs only after the gate passes; structured error routes.
doc = data["docs"]["errors"]
authority = Hum::OwnerAuthority.new(doc["owner"] || "owner")
gate = Hum::Gate.new(doc, authority: authority)
ran = false
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" }) { ran = true }
failures << "block ran without approval" if ran || ok || code != "approval_required"
# Caller boolean is not an approval.
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" },
                      approval: true) { ran = true }
failures << "boolean approval accepted" if ran || ok || code != "approval_required"
grant = gate.issue_approval("write_note", { "title" => "t", "body" => "b" },
                            authority.owner_id)
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" },
                      approval: grant) {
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
doc = {"tools"=>[{"name"=>"price","effect"=>"read","params"=>[{"name"=>"amount","type"=>"decimal","required"=>true,"default"=>nil}]}],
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
 "policy" => {"write_note" => {"approval" => "exact-args single-use",
   "caps" => [{"kind" => "calls", "max" => 2, "per" => "hour"},
              {"kind" => "calls", "max" => 3, "per" => "day"}]},
  "pick" => {"guards" => [{"param" => "mode", "op" => "!=", "value" => 1}]}}}
authority = Hum::OwnerAuthority.new("owner")
g = Hum::Gate.new(doc, authority: authority)
grant_for = -> { g.issue_approval("write_note", {"body" => "b"}, "owner") }
codes = [0.0, 1.0, 2.0].map { |t| g.call("write_note", {"body" => "b"}, approval: grant_for.call, now: t)[1] }
failures << "ruby rate boundary #{codes}" unless codes == %w[ok ok cap_exceeded]
failures << "ruby rate expiry" unless g.call("write_note", {"body" => "b"}, approval: grant_for.call, now: 3600.0)[1] == "ok"
failures << "ruby independent windows" unless g.rate_count("write_note", "day", 3600.0) == 3
g2 = Hum::Gate.new(doc)
failures << "ruby approval refund" unless g2.call("write_note", {"body" => "b"}, now: 0.0)[1] == "approval_required" && g2.rate_count("write_note", "hour", 0.0) == 0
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
