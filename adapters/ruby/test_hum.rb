# frozen_string_literal: true
# Conformance: same vectors, same decisions as Python. Run: ruby ruby/test_hum.rb
require "json"
require_relative "hum"

root = File.expand_path("..", __dir__)
data = JSON.parse(File.read(File.join(root, "conformance/vectors.json")))
failures = []
data["cases"].each do |c|
  gate = Hum::Gate.new(data["docs"][c["doc"]])
  ok, code, _msg = gate.call(c["tool"], c["args"], approved: c["approved"],
                             outcome_error: c["outcome_error"], state: c["state"])
  unless ok == c["expected_ok"] && code == c["expected_code"] && gate.audit.valid_chain?
    failures << "#{c['name']}: got [#{ok}, #{code}], want [#{c['expected_ok']}, #{c['expected_code']}]"
  end
end
# Block form: body runs only after the gate passes; structured error routes.
gate = Hum::Gate.new(data["docs"]["errors"])
ran = false
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" }) { ran = true }
failures << "block ran without approval" if ran || ok || code != "approval_required"
ok, code, = gate.call("write_note", { "title" => "t", "body" => "b" }, approved: true) {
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
