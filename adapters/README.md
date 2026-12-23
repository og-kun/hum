# .hum runtime adapters — Ruby + Solidity (Sol)

Compiled .hum policy, enforced where the code actually runs.
`.hum` is the contract and approval layer: it defines what tools
may do and what guards must pass before they run, whatever language
the underlying code is written in. These adapters fold two more
runtimes under that blanket — with receipts, and with the limits
stated plainly below.

Decision order is identical in Python (authoring simulator), Ruby,
and Solidity:

```
unknown_tool -> bad_args -> guard_failed -> cap_exceeded ->
approval_required -> err:<code> / undeclared_error -> ok
```

A guard only narrows. It never replaces owner approval.

## Ruby

`ruby/hum.rb` — stdlib only (`json`, `digest`). Loads the compiled
document (`humc.py compile tool.hum`), refuses a document whose
policy block is missing, validates argument types before guards,
resolves `state.*` guards from authoritative harness state (never
caller args), enforces caps and approval, routes structured errors
to the declared `on_err` channel in the audit record, and keeps a
hash-chained audit log (args hashed, never content).

```ruby
gate = Hum::Gate.from_json(File.read("policy.json"))
ok, code, result = gate.call("move_value",
  { "account" => "a", "amount" => 50 },
  approved: true, state: { "balance" => 100 }) { |args| do_move(args) }
# raise Hum::Error, :locked inside the block for a structured error
```

The block runs only after every check passes.

## Solidity

`contracts/HumGate.sol` — the owner registers each tool's compiled
policy (params, guards, caps, error codes, `on_err`, policy hash);
`gate()` decides one call, audits it into a hash chain + events,
and consumes exact-args single-use approval for writes. Structured
errors return `("err", ...)` with an `ErrorRouted` event;
undeclared errors fail closed. Values are typed structs: numbers
are `int256` (scale decimals off-chain, e.g. milli-units), strings
are `keccak256` hash + length. `stateValues` must come from the
calling contract's authoritative state, never the requesting agent.

This contract decides and audits; it does not execute the tool,
move value, or deploy anything. No mainnet anything here.

## Conformance

`conformance/vectors.json` — 28 cases over the compiled guard /
errors / one-write / allowlist policies. `tools/make_vectors.py`
regenerates them and asserts every expected code against the Python
simulator, so the vectors cannot drift from Python silently.

- Ruby: `ruby ruby/test_hum.rb` → 28/28 + block/audit checks.
  (Verified under Ruby 3.4 WASM; native CI still to be wired.)
- Solidity: `npm i` (in `adapters/`) then `node contracts/test_humgate.mjs` →
  compiles with solc 0.8.26 (viaIR) and runs 16 gate decisions on a
  local EVM covering the same decision classes, incl. approval
  single-use and audit sequence. Local only; nothing deployed.

## Honest limits

- `cap calls<=N/day` is declared policy in all three runtimes and
  enforced in none of them yet (parity kept deliberately).
- Solidity: string ordering guards (`a < b` on strings) fail
  closed instead of comparing; numbers are scaled integers, no
  floats; policy registration is owner-translated structs, not
  on-chain JSON parsing — the `policyHash` binds registration to
  the compiled document, but a dishonest owner could register
  weaker structs under a matching-looking hash. Verify before
  trusting a deployment (there is no deployment).
- Ruby audit hashes use canonical JSON; they chain-verify within
  Ruby but are not byte-identical to Python's audit hashes.
- Approval in Ruby is a boolean from the harness (the owner prompt
  lives outside); on-chain it is exact-args and single-use.
- Neither adapter proves the tool body itself is safe — only that
  it runs inside its declared guards, caps, and approval.

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT — see LICENSE.
