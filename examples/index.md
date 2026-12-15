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
| [`two_machines.py`](two_machines.py) | Two asymmetric machines: handshake, gossip, call, then HTTP; probes for federation routing where present. | `python3 examples/two_machines.py` |

## Generated clients

All three clients are generated from the shared sample manifest
[`typescript/sample.hum`](typescript/sample.hum) (read, write `.san`,
and channel `.chan` tools). Generation is deterministic, so
regenerating and diffing is a drift check; each subdirectory README
gives the exact regeneration command.

| Example | What it shows | Check |
| --- | --- | --- |
| [`typescript/`](typescript/README.md) | Typed client over the dependency-free runtime in `sdk/typescript/hum.ts`; `Promise` calls plus `for await` streaming. Needs a live peer serving `POST /hum` and `POST /hum/stream` to run against. | `npx tsc --strict --target es2022 --module nodenext --moduleResolution nodenext --noEmit sdk/typescript/hum.ts examples/typescript/client.ts` |
| [`go/`](go/README.md) | Generated Go client skeleton (standard library only); you implement the `Transport` interface. | `cd examples/go && go mod init humexample && go vet ./... && go build ./...` |
| [`rust/`](rust/README.md) | Generated Rust client skeleton; you implement the `HumTransport` trait. There is no bundled `Cargo.toml` — add `client.rs` to a crate depending on `serde` (derive) and `serde_json`, per its README. | `cargo check` in that crate |

## Compiled native binaries

A manifest can also compile straight to a native client binary with a
real envelope transport (see the README's "Compile a manifest to a
native binary" section):

```sh
hum compile examples/typescript/sample.hum --lang go   -o hum-client
hum compile examples/typescript/sample.hum --lang rust -o hum-client
./hum-client --list
```
