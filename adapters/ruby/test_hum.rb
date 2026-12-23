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
