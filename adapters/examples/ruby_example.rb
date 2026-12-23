# frozen_string_literal: true
# ruby examples/ruby_example.rb  (policy JSON from: humc.py compile guard.hum)
require "json"
require_relative "../ruby/hum"

data = JSON.parse(File.read(File.expand_path("../conformance/vectors.json", __dir__)))
gate = Hum::Gate.new(data["docs"]["guard"])
# state.balance is authoritative harness state — never caller args.
p gate.call("move_value", { "account" => "a", "amount" => 50 },
            approved: true, state: { "balance" => 100 })[0..1] # [true, "ok"]
p gate.call("move_value", { "account" => "a", "amount" => 500 },
            approved: true, state: { "balance" => 100 })[0..1] # guard_failed
