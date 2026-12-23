# frozen_string_literal: true
# ruby examples/ruby_example.rb  (policy JSON from: humc.py compile guard.hum)
require "json"
require_relative "../ruby/hum"

data = JSON.parse(File.read(File.expand_path("../conformance/vectors.json", __dir__)))
doc = data["docs"]["guard"]
authority = Hum::OwnerAuthority.new(doc["owner"] || "owner")
gate = Hum::Gate.new(doc, authority: authority)
# Approval is an owner-minted grant bound to the exact args —
# never a caller boolean. state is authoritative harness state,
# and a state-dependent write needs a store-issued snapshot.
args = { "account" => "a", "amount" => 50 }
grant = gate.issue_approval("move_value", args, authority.owner_id)
p gate.call("move_value", args, approval: grant,
            snapshot: gate.issue_snapshot({ "balance" => 100 }))[0..1]
# => [true, "ok"]
args = { "account" => "a", "amount" => 500 }
grant = gate.issue_approval("move_value", args, authority.owner_id)
p gate.call("move_value", args, approval: grant,
            snapshot: gate.issue_snapshot({ "balance" => 100 }))[0..1]
# => [false, "guard_failed"]
