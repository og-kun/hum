// Compile HumGate.sol with solc and run gate decisions on a local
// EVM (@ethereumjs/vm). No network, no deploy, no mainnet.
// Setup: npm i -D solc@0.8.26 ethers@6 @ethereumjs/vm @ethereumjs/evm
//        @ethereumjs/statemanager @ethereumjs/common @ethereumjs/util
// Run:   node contracts/test_humgate.mjs
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import solc from "solc";
import { ethers } from "ethers";
import { createVM } from "@ethereumjs/vm";
import { Address, hexToBytes, bytesToHex } from "@ethereumjs/util";

const root = process.env.HUM_ROOT ||
  path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const src = fs.readFileSync(path.join(root, "contracts/HumGate.sol"), "utf8");
const out = JSON.parse(solc.compile(JSON.stringify({
  language: "Solidity",
  sources: { "HumGate.sol": { content: src } },
  settings: { viaIR: true, optimizer: { enabled: true, runs: 200 },
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } } },
})));
const errs = (out.errors || []).filter(e => e.severity === "error");
if (errs.length) { console.error(errs.map(e => e.formattedMessage).join("\n")); process.exit(1); }
const c = out.contracts["HumGate.sol"].HumGate;
const iface = new ethers.Interface(c.abi);
const H = s => ethers.keccak256(ethers.toUtf8Bytes(s));
const V = {
  missing: [0, 0, false, ethers.ZeroHash, 0],
  num: n => [1, n, false, ethers.ZeroHash, 0],
  bool: b => [2, 0, b, ethers.ZeroHash, 0],
  str: s => [3, 0, false, H(s), s.length],
};
const P = (name, kind, req, def) =>
  [H(name), kind, req, !!def, def || V.missing];

const vm = await createVM();
const owner = new Address(hexToBytes("0x1111111111111111111111111111111111111111"));
await vm.stateManager.putAccount(owner, undefined);
let contract;
async function call(fn, args, deploy = false) {
  const data = deploy ? undefined : hexToBytes(iface.encodeFunctionData(fn, args));
  const res = await vm.evm.runCall({
    caller: owner, gasLimit: 30_000_000n,
    ...(deploy ? { data: hexToBytes("0x" + c.evm.bytecode.object) }
               : { to: contract, data }),
  });
  if (res.execResult.exceptionError)
    throw new Error(`${fn}: ${res.execResult.exceptionError.error}`);
  if (deploy) { contract = res.createdAddress; return; }
  const decoded = iface.decodeFunctionResult(fn, bytesToHex(res.execResult.returnValue));
  return decoded;
}
await call(null, null, true);

// move_value(account, amount) .san [guard amount<=state.balance, guard amount>0]
await call("registerTool", [H("move_value"), 1, H("policy-move"),
  [P("account", 3, true), P("amount", 1, true)],
  [[1, false, 3, 1, 0, V.missing, []],          // amount <= state[0]
   [1, false, 6, 0, 0, V.num(0), []]],          // amount > 0
  [], false, false, [], ethers.ZeroHash]);
// write_note(title, body, mode) .san [guard mode==live, cap body<=65536]
await call("registerTool", [H("write_note"), 1, H("policy-write"),
  [P("title", 3, true), P("body", 3, true), P("mode", 3, true)],
  [[2, false, 1, 0, 0, V.str("live"), []]],
  [[0, 1, 65536, []]], true, true, [], H("log_skip")]);
// get_note(id) .kun [cap id<=64] | err(not_found|locked) on_err log_skip
await call("registerTool", [H("get_note"), 0, H("policy-get"),
  [P("id", 3, true)], [], [[0, 0, 64, []]],
  true, false, [H("not_found"), H("locked")], H("log_skip")]);
// pick(mode, level) .kun [cap mode in live|draft, guard level in 1|2|3]
await call("registerTool", [H("pick"), 0, H("policy-pick"),
  [P("mode", 3, true), P("level", 1, true)],
  [[1, false, 7, 0, 0, V.missing, [V.num(1), V.num(2), V.num(3)]]],
  [[1, 0, 0, [V.str("live"), V.str("draft")]]],
  false, false, [], ethers.ZeroHash]);

let pass = 0, total = 0;
async function expect(name, tool, values, state, argsHash, err, want) {
  total++;
  const [ok, code] = await call("gate",
    [H(tool), values, state, H(argsHash), err ? H(err) : ethers.ZeroHash]);
  const got = code === "err" ? `err:${err}` : code;
  if (got === want && ok === (want === "ok")) pass++;
  else console.error(`FAIL ${name}: got [${ok},${got}] want ${want}`);
}
const S = [V.num(100)]; // state.balance
await expect("unknown", "nope", [], [], "a1", null, "unknown_tool");
await expect("bad-type", "move_value", [V.str("a"), V.str("50")], S, "a2", null, "bad_args");
await expect("guard-state", "move_value", [V.str("a"), V.num(150)], S, "a3", null, "guard_failed");
await expect("guard-no-state", "move_value", [V.str("a"), V.num(50)], [], "a4", null, "guard_failed");
await expect("approval", "move_value", [V.str("a"), V.num(50)], S, "a5", null, "approval_required");
await call("approve", [H("move_value"), H("a5")]);
await expect("approved", "move_value", [V.str("a"), V.num(50)], S, "a5", null, "ok");
await expect("approval-single-use", "move_value", [V.str("a"), V.num(50)], S, "a5", null, "approval_required");
await expect("mode-guard", "write_note", [V.str("t"), V.str("b"), V.str("draft")], [], "b1", null, "guard_failed");
await expect("cap-body", "write_note", [V.str("t"), V.str("x".repeat(70000)), V.str("live")], [], "b2", null, "cap_exceeded");
await call("approve", [H("write_note"), H("b3")]);
await expect("any-err", "write_note", [V.str("t"), V.str("b"), V.str("live")], [], "b3", "anything", "err:anything");
await expect("declared-err", "get_note", [V.str("a")], [], "c1", "not_found", "err:not_found");
await expect("undeclared-err", "get_note", [V.str("a")], [], "c2", "boom", "undeclared_error");
await expect("cap-id", "get_note", [V.str("x".repeat(65))], [], "c3", null, "cap_exceeded");
await expect("allow-ok", "pick", [V.str("live"), V.num(2)], [], "d1", null, "ok");
await expect("allow-cap", "pick", [V.str("test"), V.num(2)], [], "d2", null, "cap_exceeded");
await expect("allow-guard", "pick", [V.str("live"), V.num(9)], [], "d3", null, "guard_failed");

const seq = await call("auditSeq", []);
console.log(`solidity: ${pass}/${total} gate decisions ok, auditSeq=${seq[0]}`);
if (pass !== total) process.exit(1);
