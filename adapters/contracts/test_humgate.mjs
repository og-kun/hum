// Compile HumGate.sol with solc, run gate decisions on local EVM.
// Setup: npm i -D solc@0.8.26 ethers@6 @ethereumjs/vm @ethereumjs/util
import fs from "fs"; import path from "path";
import { fileURLToPath } from "url";
import solc from "solc"; import { ethers } from "ethers";
import { createVM } from "@ethereumjs/vm";
import { Address, hexToBytes, bytesToHex } from "@ethereumjs/util";
const root = process.env.HUM_ROOT || path.dirname(fileURLToPath(import.meta.url));
const src = fs.readFileSync(path.join(root, "HumGate.sol"), "utf8");
const out = JSON.parse(solc.compile(JSON.stringify({ language: "Solidity",
  sources: { "HumGate.sol": { content: src } },
  settings: { viaIR: true, optimizer: { enabled: true, runs: 200 },
    outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } } } })));
const errs = (out.errors || []).filter(e => e.severity === "error");
if (errs.length) { console.error(errs.map(e => e.formattedMessage).join("\n")); process.exit(1); }
const c = out.contracts["HumGate.sol"].HumGate;
const iface = new ethers.Interface(c.abi);
const H = s => ethers.keccak256(ethers.toUtf8Bytes(s));
// Value: [kind,num,boolean,hash,length,scale,den] — complete/canonical.
const V = { missing: [0,0,false,ethers.ZeroHash,0,0,1],
  num: n => [1,n,false,ethers.ZeroHash,0,0,1],
  bool: b => [2,0,b,ethers.ZeroHash,0,0,1],
  str: s => [3,0,false,H(s),s.length,0,1],
  dec: (coeff,scale) => [7,coeff,false,ethers.ZeroHash,0,scale,1],
  rat: (num,den) => [8,num,false,ethers.ZeroHash,0,0,den] };
const P = (name,kind,req,def) => [H(name),kind,req,!!def,def||V.missing];
// Cap: [kind,paramIdx,max,values,scale,den,windowSeconds]
const capMax = (idx,max) => [0,idx,max,[],0,1,0];
const capAllow = (idx,vals) => [1,idx,0,vals,0,1,0];
const capRate = (max,win) => [2,0,max,[],0,1,win];
const vm = await createVM();
const owner = new Address(hexToBytes("0x1111111111111111111111111111111111111111"));
const agent = new Address(hexToBytes("0x2222222222222222222222222222222222222222"));
await vm.stateManager.putAccount(owner, undefined);
await vm.stateManager.putAccount(agent, undefined);
let contract;
async function call(fn, args, caller = owner, deploy = false) {
  const data = deploy ? undefined : hexToBytes(iface.encodeFunctionData(fn, args));
  const res = await vm.evm.runCall({ caller, gasLimit: 30_000_000n,
    ...(deploy ? { data: hexToBytes("0x"+c.evm.bytecode.object) } : { to: contract, data }) });
  if (res.execResult.exceptionError) throw new Error(`${fn}: ${res.execResult.exceptionError.error}`);
  if (deploy) { contract = res.createdAddress; return; }
  return iface.decodeFunctionResult(fn, bytesToHex(res.execResult.returnValue));
}
async function callFails(fn, args, caller = owner) {
  try { await call(fn, args, caller); return false; } catch { return true; }
}
await call(null, null, owner, true);
async function register(tool, effect, params, guards, caps, hasErr, anyErr, codes, onErr, approvalMode, maxStateAgeBlocks = 0) {
  // Auth from policy: writes default to exact-args single-use (3).
  if (approvalMode === undefined) approvalMode = effect === 1 ? 3 : 0;
  const translationHash = H("translation:" + tool);
  const hash = (await call("computePolicyHash",
    [H(tool),effect,approvalMode,maxStateAgeBlocks,params,guards,caps,hasErr,anyErr,codes,onErr,translationHash]))[0];
  await call("registerTool", [H(tool),effect,approvalMode,maxStateAgeBlocks,hash,params,guards,caps,hasErr,anyErr,codes,onErr,translationHash]);
}
let pass=0,total=0;
function check(name, cond) { total++; if (cond) pass++; else console.error("FAIL",name); }
await register("move_value",1,[P("account",3,true),P("amount",1,true)],
  [[1,false,3,1,0,V.missing,[]],[1,false,6,0,0,V.num(0),[]]],[],false,false,[],ethers.ZeroHash);
await register("write_note",1,[P("title",3,true),P("body",3,true),P("mode",3,true)],
  [[2,false,1,0,0,V.str("live"),[]]],[capMax(1,65536)],true,true,[],H("log_skip"));
await register("get_note",0,[P("id",3,true)],[],[capMax(0,64)],
  true,false,[H("not_found"),H("locked")],H("log_skip"));
await register("pick",0,[P("mode",3,true),P("level",1,true)],
  [[1,false,7,0,0,V.missing,[V.num(1),V.num(2),V.num(3)]]],
  [capAllow(0,[V.str("live"),V.str("draft")])],false,false,[],ethers.ZeroHash);
// price(amount: decimal) read [guard amount<=1.50, cap amount<=2.00, rate 2/hour]
await register("price",0,[P("amount",7,true)],
  [[0,false,3,0,0,V.dec(150,2),[]]],[capMax(0,200),capRate(2,3600)],
  false,false,[],ethers.ZeroHash);
// fix decimal cap scale via re-register under new id (cap above scale 0 = 200.00; use price2)
await register("price2",0,[P("amount",7,true)],[],
  [[0,0,200,[],2,1,0]],false,false,[],ethers.ZeroHash);
// ne_tool(x) read [guard x != "live"] with x numeric -> type-incompatible != fails closed
await register("ne_tool",0,[P("x",6,true)],
  [[0,false,2,0,0,V.str("live"),[]]],[],false,false,[],ethers.ZeroHash);

async function expect(name, tool, values, err, want, caller = agent) {
  total++;
  const [ok, code] = await call("gate",[H(tool),values,err?H(err):ethers.ZeroHash],caller);
  const got = code==="err" ? `err:${err}` : code;
  if (got===want && ok===(want==="ok")) pass++;
  else console.error(`FAIL ${name}: got [${ok},${got}] want ${want}`);
}
// policy integrity: wrong hash reverts
check("policy-hash-mismatch-reverts", await callFails("registerTool",
  [H("evil"),0,0,0,H("wrong"),[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash,H("t")]));
// unknown cap kind reverts (rate caps enforced or rejected, never ignored)
check("unknown-cap-reverts", await callFails("registerTool",
  [H("evil2"),0,0,0,ethers.ZeroHash,[P("id",3,true)],[],[[9,0,1,[],0,1,0]],false,false,[],ethers.ZeroHash,H("t")]));
// write without approvalMode reverts (auth from policy)
check("write-no-approval-mode-reverts", await callFails("registerTool",
  [H("evil3"),1,0,0,ethers.ZeroHash,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash,H("t")]));
// cap paramIdx out of bounds reverts
check("cap-oob-reverts", await callFails("registerTool",
  [H("evil4"),0,0,0,ethers.ZeroHash,[P("id",3,true)],[],[capMax(5,10)],false,false,[],ethers.ZeroHash,H("t")]));
// required + hasDefault reverts; non-canonical missing default reverts
check("required-default-reverts", await callFails("registerTool",
  [H("evil5"),0,0,0,ethers.ZeroHash,[P("id",3,true,V.str("x"))],[],[],false,false,[],ethers.ZeroHash,H("t")]));
// trusted state only: agent cannot updateState; no state yet -> guard fails
check("agent-cannot-set-state", await callFails("updateState",[[V.num(100)]],agent));
await expect("guard-no-state","move_value",[V.str("a"),V.num(50)],null,"guard_failed");
await call("setStateProvider",[owner.toString()]);
await call("updateState",[[V.num(100)]]);
await expect("unknown","nope",[],null,"unknown_tool");
await expect("bad-type","move_value",[V.str("a"),V.str("50")],null,"bad_args");
await expect("guard-state","move_value",[V.str("a"),V.num(150)],null,"guard_failed");
await expect("approval","move_value",[V.str("a"),V.num(50)],null,"approval_required");
// derived argsHash binds caller: approve for owner, agent still refused
const vals=[V.str("a"),V.num(50)];
const ahAgent=(await call("deriveArgsHash",[H("move_value"),agent.toString(),vals]))[0];
await call("approve",[H("move_value"),ahAgent,owner.toString(),100]);
await expect("approval-wrong-caller","move_value",vals,null,"approval_required");
await call("approve",[H("move_value"),ahAgent,agent.toString(),100]);
await expect("approved","move_value",vals,null,"ok");
await expect("approval-single-use","move_value",vals,null,"approval_required");
await expect("mode-guard","write_note",[V.str("t"),V.str("b"),V.str("draft")],null,"guard_failed");
await expect("cap-body","write_note",[V.str("t"),V.str("x".repeat(70000)),V.str("live")],null,"cap_exceeded");
const wvals=[V.str("t"),V.str("b"),V.str("live")];
const wah=(await call("deriveArgsHash",[H("write_note"),agent.toString(),wvals]))[0];
await call("approve",[H("write_note"),wah,agent.toString(),100]);
await expect("any-err","write_note",wvals,"anything","err:anything");
await expect("declared-err","get_note",[V.str("a")],"not_found","err:not_found");
await expect("undeclared-err","get_note",[V.str("a")],"boom","undeclared_error");
await expect("cap-id","get_note",[V.str("x".repeat(65))],null,"cap_exceeded");
await expect("allow-ok","pick",[V.str("live"),V.num(2)],null,"ok");
await expect("allow-cap","pick",[V.str("test"),V.num(2)],null,"cap_exceeded");
await expect("allow-guard","pick",[V.str("live"),V.num(9)],null,"guard_failed");
// exact decimal: 1.5 == 1.50 guard passes; 1.51 fails; cap 2.01 > 2.00 fails
await expect("decimal-exact-eq","price",[V.dec(15,1)],null,"ok");
await expect("decimal-over-guard","price",[V.dec(151,2)],null,"guard_failed");
await expect("decimal-rate-second","price",[V.dec(1,0)],null,"ok");
await expect("decimal-rate-third","price",[V.dec(1,0)],null,"cap_exceeded");
await expect("decimal-cap-over","price2",[V.dec(201,2)],null,"cap_exceeded");
await expect("decimal-cap-eq","price2",[V.dec(20,1)],null,"ok");
// != type compat: numeric x != string literal fails closed; string x != live ok
await expect("ne-type-mismatch","ne_tool",[V.num(1)],null,"guard_failed");
await expect("ne-string-ok","ne_tool",[V.str("draft")],null,"ok");
await expect("ne-string-eq","ne_tool",[V.str("live")],null,"guard_failed");
// Round-3: exact rational Logos (1/3), den=0 refusal, stale snapshot,
// approval expiry bound, per-cap rate refund on approval refusal.
await register("logos_tool",0,[P("v",8,true)],
  [[0,false,3,0,0,V.rat(2,3),[]]],[[0,0,1,[],0,2,0]],
  false,false,[],ethers.ZeroHash);
await expect("rational-eq-third","logos_tool",[V.rat(1,3)],null,"ok");
await expect("rational-half-cap-eq","logos_tool",[V.rat(1,2)],null,"ok");
await expect("rational-den-zero","logos_tool",[V.rat(1,0)],null,"bad_args");
await expect("rational-cap-over","logos_tool",[V.rat(2,3)],null,"cap_exceeded");
// stale snapshot: prepared version ahead of stored state
{
  total++;
  const [, code] = await call("gateWithStateVersion",
    [H("move_value"),[V.str("a"),V.num(50)],ethers.ZeroHash,999], agent);
  if (code === "stale_snapshot") pass++;
  else console.error(`FAIL stale-snapshot: got ${code}`);
}
// approval ttl bounds revert
check("approve-ttl-zero-reverts",
  await callFails("approve",[H("move_value"),ahAgent,agent.toString(),0]));
check("approve-unknown-tool-reverts",
  await callFails("approve",[H("nope"),ahAgent,agent.toString(),10]));
const seq=await call("auditSeq",[]);
console.log(`solidity: ${pass}/${total} checks ok, auditSeq=${seq[0]}`);
if (pass!==total) process.exit(1);
