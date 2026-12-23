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

`ruby/hum.rb` — stdlib only (`json`, `digest`, `bigdecimal`). Canonical audit hashing distinguishes `false`, `nil`, and missing (key-presence, never truthiness). `decimal` params accept exact string/integer/BigDecimal and refuse Float; decimal guards compare exactly (1.5 == 1.50). Loads the compiled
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
  approval: grant, authority: authority, state: { "balance" => 100 }) { |args| do_move(args) }
# raise Hum::Error, :locked inside the block for a structured error
```

The block runs only after every check passes.

## Solidity

`contracts/HumGate.sol` — the owner registers each tool's compiled
policy (params, guards, caps, error codes, `on_err`, policy hash);
`gate()` decides one call, audits it into a hash chain + events,
and consumes exact-args single-use approval for writes. Structured
errors return `("err:<code>", ...)` via `gateWithErrorCode` (legacy `gate` returns `"err"` + code hash in audit) with an `ErrorRouted` event;
undeclared errors fail closed. Values are typed structs: numbers
are `int256`, decimals are exact coeff+scale (`K_DECIMAL`, cross-scale
comparison, no float), strings are `keccak256` hash + length.
`argsHash` is derived on-chain from `(toolId, caller, values)` —
never caller-supplied — and approval binds that caller. Authoritative
state is trusted-only: the owner-designated `stateProvider` writes it
to storage (`updateState`); `gate()` takes no state from the caller.
Rate (`calls`) caps are enforced on-chain (window + count, counted
when admitted past caps, pre-approval); unknown cap kinds revert at
registration instead of being ignored. `policyHash` is computed
on-chain from the registered structs (`computePolicyHash`) and
registration reverts unless the supplied hash matches, so the hash
cannot describe different policy than what is stored. `!=` across
value kinds fails closed (type-incompatible is not "not equal").

This contract decides and audits; it does not execute the tool,
move value, or deploy anything. No mainnet anything here.

## Conformance

`conformance/vectors.json` — 28 cases over the compiled guard /
errors / one-write / allowlist policies. `tools/make_vectors.py`
regenerates them and asserts every expected code against the Python
simulator, so the vectors cannot drift from Python silently.

- Ruby: `ruby ruby/test_hum.rb` → 28/28 + block/audit checks.
  (Verified under Ruby 3.4 WASM; native CI still to be wired.)
- Solidity: `npm i` (in `adapters/contracts/`) then `node test_humgate.mjs` →
  compiles with solc 0.8.26 (viaIR) and runs 110 checks on a
  local EVM covering the same decision classes, incl. approval
  single-use and audit sequence. Local only; nothing deployed.

## Honest limits

- Rate caps counted in Python, Ruby, and Solidity (sliding window,
  independent per cap, refunded on approval refusal); Python/Ruby
  counters are in-memory, restart persistence is harness duty.
- Solidity enforces hash+length metadata for string/array/object
  values: a trusted integrator must derive Values from actual args;
  the contract alone cannot see off-chain content.
- Solidity: string ordering guards (`a < b` on strings) fail
  closed instead of comparing; numbers are scaled integers, no
  floats; policy registration is owner-translated structs, not
  on-chain JSON parsing — `computePolicyHash` proves the hash
  commits to the stored structs, but cannot prove the owner
  translated the compiled document honestly. Compare the structs
  (or hash of the canonical document) before trusting a deployment
  (there is no deployment).
- Audit equivalence is semantic, not byte-identical: all runtimes
  record (seq, event, tool, code, args_sha256, prev) hash-chained,
  args hashed never stored. Python/Ruby hash canonical JSON with
  SHA-256; Solidity hashes the canonical packed encoding with the
  SHA-256 precompile and emits every field. Chains verify within
  each runtime; cross-runtime byte equality is not claimed.
- Approval is an OwnerAuthority grant (Python/Ruby) or on-chain
  exact-args single-use approval; booleans/caller assertions refuse.
  `.san` tools require approval whatever their effect.
- Neither adapter proves the tool body itself is safe — only that
  it runs inside its declared guards, caps, and approval.

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT — see LICENSE.
