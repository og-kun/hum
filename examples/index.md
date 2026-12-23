# Hum examples

Runnable examples, smallest first. The Python examples need no
install and no network beyond localhost: run them from the
repository root with Python >= 3.9.

## Python

| Example | What it shows | Run |
| --- | --- | --- |
| [`demo.py`](demo.py) | Emerge definitions from original code, wrap, call (v0.1 demo). | `python3 examples/demo.py` |
| [`agent_tool_loop.py`](agent_tool_loop.py) | An agent tool loop over .hum: manifest in, structured `{error, code, hint}` errors out; no LLM, no network. | `python3 examples/agent_tool_loop.py` |
| [`capability_flow.py`](capability_flow.py) | Attenuable capability tokens (v1.4): root grant, narrowing delegation, widening refused, harness gate, capability never overrides owner approval. | `python3 examples/capability_flow.py` |
| [`approval_flow.py`](approval_flow.py) | Who may say yes to a write, and what happens when nobody does: fail-closed approvers, cross-machine approval, HMAC-signed envelopes. | `python3 examples/approval_flow.py` |
| [`harness2_in_hum.py`](harness2_in_hum.py) | Harness²-style recursive harness improvement inside the .hum approval spine: refused without owner approval, applied with it, lesson recorded. | `python3 examples/harness2_in_hum.py` |
| [`algorithm_negotiation.py`](algorithm_negotiation.py) | Algorithm negotiation + hybrid PQ demo (v1.5): offers, PQ policy floor, transcript confirmation, stripped-offer downgrade refused, ML-KEM-768 round trip when a backend is present. | `python3 examples/algorithm_negotiation.py` |
| [`binary_envelope.py`](binary_envelope.py) | Canonical binary envelope demo (v1.6): one envelope in canonical JSON and canonical binary, disjoint signature domains, exact float/big-int/bytes round trip. | `python3 examples/binary_envelope.py` |
| [`mcp_server.py`](mcp_server.py) | Serve a .hum machine as an MCP server over stdio JSON-RPC (v3.1): read/write/channel tools, owner approval fail-closed by default. | `python3 examples/mcp_server.py` (an MCP host spawns it) |
| [`mcp_e2e.py`](mcp_e2e.py) | Scripted MCP client proof: initialize, tools/list, read call, .san write refusal, unknown-tool refusal, owner-approved write. | `python3 examples/mcp_e2e.py` |
| [`two_machines.py`](two_machines.py) | Two asymmetric machines: handshake, gossip, call, then HTTP; probes for federation routing where present. | `python3 examples/two_machines.py` |

## Generated clients

All generated clients/renderings come from the shared sample manifest
[`typescript/sample.hum`](typescript/sample.hum) (read, write `.san`,
and channel `.chan` tools). Generation is deterministic, so
regenerating and diffing is a drift check; each subdirectory README
gives the exact regeneration command.

| Example | What it shows | Check |
| --- | --- | --- |
| [`typescript/`](typescript/README.md) | Typed client over the dependency-free runtime in `sdk/typescript/hum.ts`; `Promise` calls plus `for await` streaming. Needs a live peer serving `POST /hum` and `POST /hum/stream` to run against. | `npx tsc --strict --target es2022 --module nodenext --moduleResolution nodenext --noEmit sdk/typescript/hum.ts examples/typescript/client.ts` |
| [`go/`](go/README.md) | Generated Go client skeleton (standard library only); you implement the `Transport` interface. | `cd examples/go && go mod init humexample && go vet ./... && go build ./...` |
| [`rust/`](rust/README.md) | Generated Rust client skeleton; you implement the `HumTransport` trait. There is no bundled `Cargo.toml` — add `client.rs` to a crate depending on `serde` (derive) and `serde_json`, per its README. | `cargo check` in that crate |
| [`c/`](c/README.md) | Generated header-only C11 client skeleton (standard library only); you supply transport function pointers, args serialise to JSON, results return as JSON text. | `gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only -x c examples/c/client.h` |
| [`cpp/`](cpp/README.md) | Generated header-only C++17 client skeleton (standard library only); you supply transport `std::function`s, args serialise to JSON, results return as JSON text. The canonical binary codec is `sdk/cpp/hum_binary.hpp`. | `g++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only -x c++ examples/cpp/client.hpp` |
| [`php/`](php/README.md) | Generated PHP 8 client skeleton (no dependencies); you supply transport callables, args serialise with `json_encode`. **Golden-output tested only** — no PHP interpreter on the build host, no execution claim. | Regenerate and diff (drift check); see its README |
| [`ruby/`](ruby/README.md) | Generated Ruby 3 client skeleton (standard library only); you supply transport callables, typed Args classes validate before sending. Binary codec in `sdk/ruby/hum_binary.rb`. **Golden/structure tested only** — no Ruby interpreter on the build host, no execution claim. | Regenerate and diff (drift check); see its README |
| [`solidity/`](solidity/README.md) | Generated Solidity contract interface + abstract spine-adapter contract (owner-approved write gate, fail-closed capability hook, audit events) with ABI JSON. **Golden/structure tested only** — no solc on the build host, no compile/deployment claim. | Regenerate and diff (drift check); see its README |
| [`move/`](move/README.md) | Generated Aptos-style Move module + spine resource/adapter (owner-approved write gate, fail-closed capability hook, audit events); no Sui claim. **Golden/structure tested only** — no Move toolchain on the build host, no compile/deployment claim. | Regenerate and diff (drift check); see its README |
| [`vyper/`](vyper/README.md) | Generated Vyper contract + spine adapter (internal hooks fail closed; no inheritance). **Golden/structure tested only** — no Vyper compiler on the build host, no compile/deployment claim. | Regenerate and diff (drift check); see its README |
| [`cairo/`](cairo/README.md) | Generated Starknet Cairo interface trait + contract module spine adapter. **Golden/structure tested only** — no Cairo toolchain on the build host, no compile/deployment claim. | Regenerate and diff (drift check); see its README |
| [`cosmwasm/`](cosmwasm/README.md) | Generated CosmWasm Rust entry points + spine adapter (funds rejected, owner-approved write gate, fail-closed capability hook, audit events). **Golden/structure tested only** — no CosmWasm toolchain/deps on the build host, no compile/deployment claim. | Regenerate and diff (drift check); see its README |
| [`html/`](html/README.md) | Declarative manifest rendering: `<hum-machine>`/`<hum-tool>`/`<hum-param>` custom elements plus a static docs page. Not a client; calls no tools. | Regenerate and diff (drift check); see `docs/HTML.md` |

## Compiled native binaries

A manifest can also compile straight to a native client binary with a
real envelope transport (see the README's "Compile a manifest to a
native binary" section):

```sh
hum compile examples/typescript/sample.hum --lang go   -o hum-client
hum compile examples/typescript/sample.hum --lang rust -o hum-client
./hum-client --list
```
