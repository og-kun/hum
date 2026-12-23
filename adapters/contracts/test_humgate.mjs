// Compile HumGate.sol with solc, run gate decisions on local EVM.
// Setup: npm i (in this directory; see package.json), then
//        node test_humgate.mjs
// Negative registration tests compute the REAL policyHash first, so
// a revert proves the targeted check fired — not the hash check.
import fs from "fs"; import path from "path";
import { fileURLToPath } from "url";
import solc from "solc"; import { ethers } from "ethers";
import { createVM } from "@ethereumjs/vm";
import { createBlock } from "@ethereumjs/block";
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
  arr: (seed,len) => [4,0,false,H("arr:"+seed),len,0,1],
  obj: (seed,len) => [5,0,false,H("obj:"+seed),len,0,1],
  any: (seed,len) => [6,0,false,H("any:"+seed),len,0,1],
  dec: (coeff,scale) => [7,coeff,false,ethers.ZeroHash,0,scale,1],
  rat: (num,den) => [8,num,false,ethers.ZeroHash,0,0,den] };
const P = (name,kind,req,def) => [H(name),kind,req,!!def,def||V.missing];
// Guard: [paramIdx,sourceState,op,rhsKind,rhsIdx,literal,values]
// ops: 0 truthy 1 eq 2 ne 3 le 4 ge 5 lt 6 gt 7 in
const G = (idx,op,literal,values=[]) => [idx,false,op,0,0,literal,values];
// Cap: [kind,paramIdx,max,values,scale,den,windowSeconds]
const capMax = (idx,max) => [0,idx,max,[],0,1,0];
const capAllow = (idx,vals) => [1,idx,0,vals,0,1,0];
const capRate = (max,win) => [2,0,max,[],0,1,win];
// Registers: 0 .san 1 .kun 2 .chan 3 .hum; effects 0 read 1 write 2 channel
const SAN=0, KUN=1, CHAN=2;
const vm = await createVM();
const owner = new Address(hexToBytes("0x1111111111111111111111111111111111111111"));
const agent = new Address(hexToBytes("0x2222222222222222222222222222222222222222"));
const agent2 = new Address(hexToBytes("0x3333333333333333333333333333333333333333"));
await vm.stateManager.putAccount(owner, undefined);
await vm.stateManager.putAccount(agent, undefined);
await vm.stateManager.putAccount(agent2, undefined);
let contract, lastLogs = [];
// Explicit block context so age/rate/approval expiry are testable;
// tests only ever move it forward.
let blockNumber = 0n, blockTimestamp = 1_700_000_000n;
const currentBlock = () => createBlock({ header: {
  number: blockNumber, timestamp: blockTimestamp, gasLimit: 30_000_000n } });
function revertReason(returnValue) {
  const hex = bytesToHex(returnValue);
  if (hex.startsWith("0x08c379a0")) // Error(string)
    return ethers.AbiCoder.defaultAbiCoder()
      .decode(["string"], "0x" + hex.slice(10))[0];
  if (hex.startsWith("0x4e487b71")) return "panic:" + hex.slice(10);
  return "revert:" + hex;
}
async function call(fn, args, caller = owner, deploy = false) {
  const data = deploy ? undefined : hexToBytes(iface.encodeFunctionData(fn, args));
  const res = await vm.evm.runCall({ caller, gasLimit: 30_000_000n,
    block: currentBlock(),
    ...(deploy ? { data: hexToBytes("0x"+c.evm.bytecode.object) } : { to: contract, data }) });
  lastLogs = res.execResult.logs || [];
  if (res.execResult.exceptionError)
    throw new Error(`${fn} reverted: ${revertReason(res.execResult.returnValue)}`);
  if (deploy) { contract = res.createdAddress; return; }
  return iface.decodeFunctionResult(fn, bytesToHex(res.execResult.returnValue));
}
let pass=0,total=0;
function check(name, cond) { total++; if (cond) pass++; else console.error("FAIL",name); }
// Assert a call reverts AND the reason names the targeted check.
async function expectRevert(name, fn, args, reasonPart, caller = owner) {
  total++;
  try { await call(fn, args, caller); console.error(`FAIL ${name}: did not revert`); }
  catch (e) {
    if (String(e.message).includes(reasonPart)) pass++;
    else console.error(`FAIL ${name}: ${e.message} (want reason ~ ${reasonPart})`);
  }
}
function lastAudit() {
  for (const log of lastLogs) {
    try {
      const parsed = iface.parseLog({ topics: log[1].map(t => bytesToHex(t)),
                                      data: bytesToHex(log[2]) });
      if (parsed && parsed.name === "Audit") return parsed.args;
    } catch { /* not our event */ }
  }
  return null;
}
await call(null, null, owner, true);
// Full registerTool args with the REAL on-chain policyHash.
async function regArgs(tool, effect, params, guards, caps, hasErr, anyErr,
                       codes, onErr, approvalMode, maxStateAgeBlocks = 0,
                       registerKind, stateless) {
  if (registerKind === undefined)
    registerKind = effect === 1 ? SAN : effect === 2 ? CHAN : KUN;
  // Auth from policy: write or .san defaults to exact-args single-use.
  if (approvalMode === undefined)
    approvalMode = (effect === 1 || registerKind === SAN) ? 3 : 0;
  // Tools here declare [stateless] unless they read state (state
  // guard / age bound), mirroring the compiler clause; explicit
  // stateless=false tests cover the snapshot-required path.
  if (stateless === undefined)
    stateless = maxStateAgeBlocks === 0 &&
      !guards.some(g => g[1] || g[3] === 1);
  const translationHash = H("translation:" + tool);
  // ToolHeader: [toolId,effect,registerKind,approvalMode,
  // maxStateAgeBlocks,policyHash,hasErrors,anyError,onErr,
  // translationHash,stateless]
  const header = [H(tool),effect,registerKind,approvalMode,
    maxStateAgeBlocks,ethers.ZeroHash,hasErr,anyErr,onErr,translationHash,
    stateless];
  header[5] = (await call("computePolicyHash",
    [header,params,guards,caps,codes]))[0];
  return [header,params,guards,caps,codes];
}
async function register(...a) { await call("registerTool", await regArgs(...a)); }
// Registration that must revert for the named reason, real hash and all.
async function registerReverts(name, reasonPart, ...a) {
  await expectRevert(name, "registerTool", await regArgs(...a), reasonPart);
}

await register("move_value",1,[P("account",3,true),P("amount",1,true)],
  [[1,false,3,1,0,V.missing,[]],[1,false,6,0,0,V.num(0),[]]],[],false,false,[],ethers.ZeroHash);
await register("write_note",1,[P("title",3,true),P("body",3,true),P("mode",3,true)],
  [G(2,1,V.str("live"))],[capMax(1,65536)],true,true,[],H("log_skip"));
await register("get_note",0,[P("id",3,true)],[],[capMax(0,64)],
  true,false,[H("not_found"),H("locked")],H("log_skip"));
await register("pick",0,[P("mode",3,true),P("level",1,true)],
  [G(1,7,V.missing,[V.num(1),V.num(2),V.num(3)])],
  [capAllow(0,[V.str("live"),V.str("draft")])],false,false,[],ethers.ZeroHash);
// price(amount: decimal) read [guard amount<=1.50, cap amount<=2.00, rate 2/hour]
await register("price",0,[P("amount",7,true)],
  [G(0,3,V.dec(150,2))],[capMax(0,200),capRate(2,3600)],
  false,false,[],ethers.ZeroHash);
await register("price2",0,[P("amount",7,true)],[],
  [[0,0,200,[],2,1,0]],false,false,[],ethers.ZeroHash);
// ne_tool(x) read [guard x != "live"] with x numeric -> type-incompatible != fails closed
await register("ne_tool",0,[P("x",6,true)],
  [G(0,2,V.str("live"))],[],false,false,[],ethers.ZeroHash);
await register("int_tool",0,[P("amount",1,true)],[],[],false,false,[],ethers.ZeroHash);
// aged_tool: maxStateAgeBlocks set; state never written yet -> stale
await register("aged_tool",0,[P("id",3,true)],[],[],false,false,[],
  ethers.ZeroHash,undefined,5);
// identity-kind equality tools
await register("arr_eq",0,[P("items",4,true)],[G(0,1,V.arr("a",2))],[],
  false,false,[],ethers.ZeroHash);
await register("arr_ne",0,[P("items",4,true)],[G(0,2,V.arr("a",2))],[],
  false,false,[],ethers.ZeroHash);
await register("obj_eq",0,[P("cfg",5,true)],[G(0,1,V.obj("o",3))],[],
  false,false,[],ethers.ZeroHash);
await register("any_eq",0,[P("v",6,true)],[G(0,1,V.any("x",4))],[],
  false,false,[],ethers.ZeroHash);
await register("any_ne",0,[P("v",6,true)],[G(0,2,V.any("x",4))],[],
  false,false,[],ethers.ZeroHash);
await register("allow_arr",0,[P("items",4,true)],[],
  [capAllow(0,[V.arr("a",2),V.arr("b",1)])],false,false,[],ethers.ZeroHash);
// string ordering guard: fails closed on-chain (documented divergence)
await register("str_order",0,[P("s",3,true)],[G(0,5,V.str("m"))],[],
  false,false,[],ethers.ZeroHash);
// .san non-write tools: approval required on read AND channel
await register("san_read",0,[P("id",3,true)],[],[],false,false,[],
  ethers.ZeroHash,3,0,SAN);
await register("san_channel",2,[P("id",3,true)],[],[],false,false,[],
  ethers.ZeroHash,1,0,SAN);
// rate + approval refund tool: 1 call/hour, write, single-use approval
await register("rate_write",1,[P("id",3,true)],[],[capRate(1,3600)],
  false,false,[],ethers.ZeroHash);
await register("stale_tool",0,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash);
await register("stale_tool2",0,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash);
await register("stale_tool3",0,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash);

async function expect(name, tool, values, err, want, caller = agent) {
  total++;
  const [ok, code] = err
    ? await call("gateWithErrorCode",[H(tool),values,err],caller)
    : await call("gate",[H(tool),values,ethers.ZeroHash],caller);
  if (code===want && ok===(want==="ok")) pass++;
  else console.error(`FAIL ${name}: got [${ok},${code}] want ${want}`);
}
async function expectVersion(name, tool, values, prepared, want, caller = agent) {
  total++;
  const [ok, code] = await call("gateWithStateVersion",
    [H(tool),values,ethers.ZeroHash,prepared],caller);
  if (code===want && ok===(want==="ok")) pass++;
  else console.error(`FAIL ${name}: got [${ok},${code}] want ${want}`);
}
async function approveFor(tool, values, caller = agent) {
  const ah = (await call("deriveArgsHash",[H(tool),caller.toString(),values]))[0];
  await call("approve",[H(tool),ah,caller.toString(),100]);
  return ah;
}

// --- negative registration: REAL policyHash, asserted reasons ---
{ // deliberate wrong hash: the one test that should hit the hash check
  const args = await regArgs("evil_hash",0,[P("id",3,true)],[],[],
    false,false,[],ethers.ZeroHash);
  args[0][5] = H("wrong"); // header.policyHash
  await expectRevert("policy-hash-mismatch-reverts","registerTool",args,
    "policyHash mismatch");
}
await registerReverts("unknown-cap-reverts","unknown cap kind",
  "evil_cap",0,[P("id",3,true)],[],[[9,0,1,[],0,1,0]],false,false,[],ethers.ZeroHash);
await registerReverts("write-no-approval-mode-reverts","needs approvalMode",
  "evil_write",1,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash,0);
await registerReverts("san-read-no-approval-mode-reverts","needs approvalMode",
  "evil_san",0,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash,0,0,SAN);
await registerReverts("kun-read-approval-mode-reverts","approvalMode only",
  "evil_kun",0,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash,3,0,KUN);
await registerReverts("bad-register-reverts","bad register",
  "evil_reg",0,[P("id",3,true)],[],[],false,false,[],ethers.ZeroHash,0,0,9);
await registerReverts("cap-oob-reverts","cap paramIdx out of bounds",
  "evil_oob",0,[P("id",3,true)],[],[capMax(5,10)],false,false,[],ethers.ZeroHash);
await registerReverts("required-default-reverts","required param cannot carry a default",
  "evil_reqdef",0,[P("id",3,true,V.str("x"))],[],[],false,false,[],ethers.ZeroHash);
await registerReverts("noncanonical-missing-default-reverts","canonical missing",
  "evil_missdef",0,[[H("id"),3,false,false,V.num(0)]],[],[],false,false,[],ethers.ZeroHash);
await registerReverts("cap-scale-and-den-reverts","max cap scale/den bounds",
  "evil_capform",0,[P("amount",7,true)],[],[[0,0,3,[],2,2,0]],false,false,[],ethers.ZeroHash);
await registerReverts("length-cap-scaled-reverts","length cap scale/den",
  "evil_lencap",0,[P("id",3,true)],[],[[0,0,10,[],2,1,0]],false,false,[],ethers.ZeroHash);
await registerReverts("rate-cap-too-big-reverts","rate cap needs",
  "evil_rate",0,[P("id",3,true)],[],[capRate(10001,3600)],false,false,[],ethers.ZeroHash);
await registerReverts("noncanonical-object-default-reverts","non-canonical string/array/object/any",
  "evil_objdef",0,[[H("v"),6,false,true,[5,1,false,H("o"),1,0,1]]],[],[],
  false,false,[],ethers.ZeroHash);
await registerReverts("noncanonical-any-guard-reverts","non-canonical string/array/object/any",
  "evil_anyguard",0,[P("v",6,true)],[G(0,1,[6,0,true,H("x"),1,0,1])],[],
  false,false,[],ethers.ZeroHash);
await registerReverts("zero-hash-string-guard-reverts","non-canonical string/array/object/any",
  "evil_zerohash",0,[P("s",3,true)],[G(0,1,[3,0,false,ethers.ZeroHash,1,0,1])],[],
  false,false,[],ethers.ZeroHash);

// --- state: trusted-only, never-set staleness, type before stale ---
await expectRevert("agent-cannot-set-state","updateState",[[V.num(100)]],
  "state provider only",agent);
await expect("aged-never-set-stale","aged_tool",[V.str("a")],null,"stale_snapshot");
await expect("aged-bad-type-before-stale","aged_tool",[V.num(1)],null,"bad_args");
await expect("unversioned-state-write-stale","move_value",[V.str("a"),V.num(50)],null,"stale_snapshot");
await expectVersion("guard-no-state","move_value",[V.str("a"),V.num(50)],0,"guard_failed");
await call("setStateProvider",[owner.toString()]);
await call("updateState",[[V.num(100)]]); // stateVersion = 1
await expectVersion("aged-within-age-ok","aged_tool",[V.str("a")],1,"ok");
await expect("unknown","nope",[],null,"unknown_tool");
await expect("bad-type","move_value",[V.str("a"),V.str("50")],null,"bad_args");
await expectVersion("guard-state","move_value",[V.str("a"),V.num(150)],1,"guard_failed");
await expectVersion("approval","move_value",[V.str("a"),V.num(50)],1,"approval_required");
// derived argsHash binds caller: approve for owner, agent still refused
const vals=[V.str("a"),V.num(50)];
const ahAgent=(await call("deriveArgsHash",[H("move_value"),agent.toString(),vals]))[0];
await call("approve",[H("move_value"),ahAgent,owner.toString(),100]);
await expectVersion("approval-wrong-caller","move_value",vals,1,"approval_required");
await call("approve",[H("move_value"),ahAgent,agent.toString(),100]);
await expectVersion("approved","move_value",vals,1,"ok");
await call("updateState",[[V.num(100)]]); // stateVersion = 2
await expectVersion("approval-single-use","move_value",vals,2,"approval_required");
await expect("mode-guard","write_note",[V.str("t"),V.str("b"),V.str("draft")],null,"guard_failed");
await expect("cap-body","write_note",[V.str("t"),V.str("x".repeat(70000)),V.str("live")],null,"cap_exceeded");
const wvals=[V.str("t"),V.str("b"),V.str("live")];
await approveFor("write_note",wvals);
await expect("any-err","write_note",wvals,"anything","err:anything");
await expect("declared-err","get_note",[V.str("a")],"not_found","err:not_found");
{ const a = lastAudit();
  check("audit-err-code", a && a.code === "err:not_found"
    && a.eventKind === "error" && a.errorCodeHash === H("not_found")); }
{ // legacy hash entry point: returns "err", code hash in audit
  total++;
  const [ok, code] = await call("gate",[H("get_note"),[V.str("a")],H("locked")],agent);
  const a = lastAudit();
  if (!ok && code === "err" && a && a.code === "err"
      && a.errorCodeHash === H("locked")) pass++;
  else console.error(`FAIL legacy-err-hash: got [${ok},${code}] audit=${a && a.code}`);
}
await expect("undeclared-err","get_note",[V.str("a")],"boom","undeclared_error");
{ const a = lastAudit();
  check("audit-undeclared-code-hash", a && a.code === "undeclared_error"
    && a.eventKind === "refused" && a.errorCodeHash === H("boom")); }
await expect("overlong-err-code","get_note",[V.str("a")],"x".repeat(65),"bad_args");
await expect("cap-id","get_note",[V.str("x".repeat(65))],null,"cap_exceeded");
await expect("allow-ok","pick",[V.str("live"),V.num(2)],null,"ok");
await expect("allow-cap","pick",[V.str("test"),V.num(2)],null,"cap_exceeded");
await expect("allow-length-mismatch","pick",
  [[3,0,false,H("live"),5,0,1],V.num(2)],null,"cap_exceeded");
await expect("allow-guard","pick",[V.str("live"),V.num(9)],null,"guard_failed");
// exact decimal: 1.5 == 1.50 guard passes; 1.51 fails; cap 2.01 > 2.00 fails
await expect("decimal-exact-eq","price",[V.dec(15,1)],null,"ok");
await expect("decimal-over-guard","price",[V.dec(151,2)],null,"guard_failed");
await expect("decimal-rate-second","price",[V.dec(1,0)],null,"ok");
await expect("decimal-rate-third","price",[V.dec(1,0)],null,"cap_exceeded");
// per-caller budget: agent exhausted price, agent2 has its own
await expect("rate-per-caller-other-ok","price",[V.dec(1,0)],null,"ok",agent2);
await expect("rate-per-caller-still-capped","price",[V.dec(1,0)],null,"cap_exceeded");
await expect("decimal-cap-over","price2",[V.dec(201,2)],null,"cap_exceeded");
await expect("decimal-cap-eq","price2",[V.dec(20,1)],null,"ok");
// != type compat: numeric x != string literal fails closed; string x != live ok
await expect("ne-type-mismatch","ne_tool",[V.num(1)],null,"guard_failed");
await expect("ne-string-ok","ne_tool",[V.str("draft")],null,"ok");
await expect("ne-string-eq","ne_tool",[V.str("live")],null,"guard_failed");
await expect("ne-string-length-mismatch","ne_tool",
  [[3,0,false,H("live"),5,0,1]],null,"ok");
// integer param: non-integral decimal/rational bad_args, integral ok
await expect("int-rational-nonintegral","int_tool",[V.rat(3,2)],null,"bad_args");
await expect("int-decimal-nonintegral","int_tool",[V.dec(15,1)],null,"bad_args");
await expect("int-rational-integral","int_tool",[V.rat(4,2)],null,"ok");
await expect("int-decimal-integral","int_tool",[V.dec(20,1)],null,"ok");
await expect("int-decimal-negative-scale","int_tool",[V.dec(2,-1)],null,"ok");
await expect("int-number","int_tool",[V.num(7)],null,"ok");
// identity-kind strictEq: identical (hash,length) passes ==, fails !=
await expect("arr-eq-identical","arr_eq",[V.arr("a",2)],null,"ok");
await expect("arr-eq-different","arr_eq",[V.arr("b",2)],null,"guard_failed");
await expect("arr-eq-length-mismatch","arr_eq",[V.arr("a",3)],null,"guard_failed");
await expect("arr-ne-identical","arr_ne",[V.arr("a",2)],null,"guard_failed");
await expect("arr-ne-different","arr_ne",[V.arr("b",2)],null,"ok");
await expect("obj-eq-identical","obj_eq",[V.obj("o",3)],null,"ok");
await expect("obj-eq-different","obj_eq",[V.obj("p",3)],null,"guard_failed");
await expect("any-eq-identical","any_eq",[V.any("x",4)],null,"ok");
await expect("any-eq-cross-kind","any_eq",[V.obj("x",4)],null,"guard_failed");
await expect("any-ne-identical","any_ne",[V.any("x",4)],null,"guard_failed");
await expect("any-ne-different","any_ne",[V.any("y",4)],null,"ok");
await expect("allow-arr-identical","allow_arr",[V.arr("b",1)],null,"ok");
await expect("allow-arr-different","allow_arr",[V.arr("c",1)],null,"cap_exceeded");
// non-canonical gate args are bad_args for every kind
await expect("noncanonical-any-arg","any_eq",
  [[6,1,false,H("any:x"),4,0,1]],null,"bad_args");
await expect("zero-hash-object-arg","obj_eq",
  [[5,0,false,ethers.ZeroHash,3,0,1]],null,"bad_args");
await expect("noncanonical-string-arg","get_note",
  [[3,1,false,H("a"),1,0,1]],null,"bad_args");
await expect("noncanonical-bool-arg","ne_tool",
  [[2,1,true,ethers.ZeroHash,0,0,1]],null,"bad_args");
// string ordering fails closed even when lexicographically true
await expect("string-ordering-fails-closed","str_order",[V.str("a")],null,"guard_failed");
// .san read/channel approval flow
await expect("san-read-approval","san_read",[V.str("a")],null,"approval_required");
await approveFor("san_read",[V.str("a")]);
await expect("san-read-approved","san_read",[V.str("a")],null,"ok");
await expect("san-read-single-use","san_read",[V.str("a")],null,"approval_required");
await expect("san-channel-approval","san_channel",[V.str("a")],null,"approval_required");
await approveFor("san_channel",[V.str("a")]);
await expect("san-channel-approved","san_channel",[V.str("a")],null,"ok");
await expect("san-channel-each-time-consumes","san_channel",[V.str("a")],null,"approval_required");
// rate refund: approval refusal refunds the reserved slot
await expect("rate-refund-approval-first","rate_write",[V.str("a")],null,"approval_required");
await approveFor("rate_write",[V.str("a")]);
await expect("rate-refund-slot-reused","rate_write",[V.str("a")],null,"ok");
await approveFor("rate_write",[V.str("a")]);
await expect("rate-slot-kept-after-ok","rate_write",[V.str("a")],null,"cap_exceeded");
// exact rational Logos (1/3), den=0 refusal
await register("logos_tool",0,[P("v",8,true)],
  [G(0,3,V.rat(2,3))],[[0,0,1,[],0,2,0]],
  false,false,[],ethers.ZeroHash);
await expect("rational-eq-third","logos_tool",[V.rat(1,3)],null,"ok");
await expect("rational-half-cap-eq","logos_tool",[V.rat(1,2)],null,"ok");
await expect("rational-den-zero","logos_tool",[V.rat(1,0)],null,"bad_args");
await expect("rational-cap-over","logos_tool",[V.rat(2,3)],null,"cap_exceeded");
// stale snapshot: exact-current; reads verify but never consume
await expectVersion("stale-old-version","stale_tool",[V.str("a")],0,"stale_snapshot");
await expectVersion("stale-future-version","stale_tool",[V.str("a")],999,"stale_snapshot");
await expectVersion("stale-exact-current","stale_tool",[V.str("a")],2,"ok");
await expectVersion("stale-read-does-not-consume","stale_tool",[V.str("a")],2,"ok");
await expectVersion("stale-other-read-same-version","stale_tool2",[V.str("a")],2,"ok");
await expectVersion("stale-bad-type-first","stale_tool3",[V.num(1)],999,"bad_args");
await expectVersion("stale-not-consumed-by-bad-args","stale_tool3",[V.str("a")],2,"ok");
// guard/approval refusals do not consume the prepared version
await expectVersion("stale-guard-refusal","move_value",
  [V.str("a"),V.num(150)],2,"guard_failed");
await expectVersion("stale-approval-refusal","move_value",vals,2,"approval_required");
await approveFor("move_value",vals);
await expectVersion("stale-retry-after-approval","move_value",vals,2,"ok");
await expectVersion("stale-consumed-after-run","move_value",vals,2,"stale_snapshot");
// domain consumption: version 2 is spent for EVERY tool, not just
// move_value — a second state-dependent tool cannot spend it too
await register("move_value2",1,[P("amount",1,true)],
  [[0,false,3,1,0,V.missing,[]]],[],false,false,[],ethers.ZeroHash);
await approveFor("move_value2",[V.num(10)]);
await expectVersion("domain-consumed-other-tool","move_value2",
  [V.num(10)],2,"stale_snapshot");
// ...but a versioned read still verifies exact-current at v2
await expectVersion("domain-read-after-spend","stale_tool",[V.str("a")],2,"ok");
// approval bound to state version: approve at v2, provider bumps
// to v3, the approval is dead even though args/caller/TTL are fine
await call("updateState",[[V.num(100)]]); // stateVersion = 3
await expectVersion("approval-died-with-version","move_value2",
  [V.num(10)],3,"approval_required");
await approveFor("move_value2",[V.num(10)]); // bound to v3 now
await expectVersion("approval-rebound-current","move_value2",
  [V.num(10)],3,"ok");
// approveAtStateVersion: pre-approve v4; unusable at v3, live at v4
{ const ah = (await call("deriveArgsHash",
    [H("move_value"),agent.toString(),vals]))[0];
  await call("approveAtStateVersion",[H("move_value"),ah,agent.toString(),100,4]);
  await expectVersion("approval-future-version-not-yet","move_value",
    vals,3,"stale_snapshot"); // v3 already spent domain-wide
  await call("updateState",[[V.num(100)]]); // stateVersion = 4
  await expectVersion("approval-future-version-live","move_value",vals,4,"ok");
  await call("updateState",[[V.num(100)]]); // back to a fresh version
  // NOTE: this bump makes stateVersion 5; later sections that
  // assumed 3/4 are adjusted below (aged-fresh uses 6).
}
await expectVersion("stale-superseded-version","stale_tool",[V.str("a")],2,"stale_snapshot");
await expectVersion("stale-new-current","stale_tool",[V.str("a")],5,"ok");
// approval ttl / unknown tool revert with reasons
await expectRevert("approve-ttl-zero-reverts","approve",
  [H("move_value"),ahAgent,agent.toString(),0],"approval ttl bounds");
await expectRevert("approve-unknown-tool-reverts","approve",
  [H("nope"),ahAgent,agent.toString(),10],"unknown tool");
await expectRevert("approve-no-approval-tool-reverts","approve",
  [H("get_note"),ahAgent,agent.toString(),10],"tool needs no approval");
// --- block/time expiry: state age, rate window, approval ttl ---
blockNumber = 6n; // state last written at block 0, maxStateAgeBlocks=5
await expect("aged-expired-stale","aged_tool",[V.str("a")],null,"stale_snapshot");
await call("updateState",[[V.num(100)]]); // fresh at block 6
await expectVersion("aged-fresh-again","aged_tool",[V.str("a")],6,"ok");
blockNumber = 7n; blockTimestamp += 3601n; // rate_write hit aged out
await approveFor("rate_write",[V.str("a")]);
await expect("rate-window-expired","rate_write",[V.str("a")],null,"ok");
await approveFor("rate_write",[V.str("a")]);
await expect("rate-window-live-again","rate_write",[V.str("a")],null,"cap_exceeded");
blockTimestamp += 3600n; // boundary hit expires (hit+window == now)
await approveFor("rate_write",[V.str("a")]);
await expect("rate-boundary-expires","rate_write",[V.str("a")],null,"ok");
{ // approval ttl is in blocks: approve ttl=2 at block 7, use at 10
  const ah = (await call("deriveArgsHash",
    [H("san_read"),agent.toString(),[V.str("a")]]))[0];
  await call("approve",[H("san_read"),ah,agent.toString(),2]);
  blockNumber = 10n;
  await expect("approval-expired-by-block","san_read",[V.str("a")],null,
    "approval_required");
}
// --- round-5: absent capped param, canonical registration,
// numeric cross-kind defaults, state-age underflow ---
await register("opt_cap",0,[P("id",3,true),P("limit",1,false)],[],
  [capMax(1,10)],false,false,[],ethers.ZeroHash);
await expect("absent-capped-param","opt_cap",[V.str("a"),V.missing],null,"cap_exceeded");
await expect("capped-param-present-ok","opt_cap",[V.str("a"),V.num(5)],null,"ok");
await expect("capped-param-over","opt_cap",[V.str("a"),V.num(11)],null,"cap_exceeded");
await register("opt_allow",0,[P("mode",3,false)],[],
  [capAllow(0,[V.str("live")])],false,false,[],ethers.ZeroHash);
await expect("absent-allowlist-param","opt_allow",[V.missing],null,"cap_exceeded");
await expect("allowlist-param-present-ok","opt_allow",[V.str("live")],null,"ok");
// defaults validate like supplied args: numeric kinds cross
await register("dec_def",0,[P("amount",7,false,V.num(2))],
  [G(0,3,V.dec(25,1))],[],false,false,[],ethers.ZeroHash);
await expect("decimal-param-integer-default","dec_def",[V.missing],null,"ok");
await register("int_def",0,[P("n",1,false,V.dec(20,1))],[],[],
  false,false,[],ethers.ZeroHash);
await expect("integer-param-integral-decimal-default","int_def",[V.missing],null,"ok");
await registerReverts("integer-default-nonintegral-reverts","default must match",
  "evil_intdef",0,[P("n",1,false,V.dec(15,1))],[],[],false,false,[],ethers.ZeroHash);
await registerReverts("duplicate-param-name-reverts","duplicate param",
  "evil_dupparam",0,[P("id",3,true),P("id",3,true)],[],[],false,false,[],ethers.ZeroHash);
await registerReverts("zero-param-name-reverts","param nameHash",
  "evil_zeroparam",0,[[ethers.ZeroHash,3,true,false,V.missing]],[],[],
  false,false,[],ethers.ZeroHash);
await registerReverts("anyerr-without-errors-reverts","canonical errors header",
  "evil_anyerr",0,[P("id",3,true)],[],[],false,true,[],ethers.ZeroHash);
await registerReverts("onerr-without-errors-reverts","canonical errors header",
  "evil_onerr",0,[P("id",3,true)],[],[],false,false,[],H("log_skip"));
await registerReverts("codes-without-errors-reverts","canonical errors header",
  "evil_codes",0,[P("id",3,true)],[],[],false,false,[H("boom")],ethers.ZeroHash);
await registerReverts("bare-err-with-codes-reverts","bare err",
  "evil_barecodes",0,[P("id",3,true)],[],[],true,true,[H("boom")],ethers.ZeroHash);
await registerReverts("zero-error-code-reverts","error code hash",
  "evil_zerocode",0,[P("id",3,true)],[],[],true,false,[ethers.ZeroHash],ethers.ZeroHash);
await registerReverts("truthy-guard-literal-reverts","truthy/in guard takes no right side",
  "evil_truthy",0,[P("flag",2,true)],[[0,false,0,0,0,V.bool(true),[]]],[],
  false,false,[],ethers.ZeroHash);
await registerReverts("in-guard-state-rhs-reverts","truthy/in guard takes no right side",
  "evil_inrhs",0,[P("n",1,true)],[[0,false,7,1,0,V.missing,[V.num(1)]]],[],
  false,false,[],ethers.ZeroHash);
await registerReverts("literal-guard-rhsidx-reverts","literal guard rhsIdx",
  "evil_rhsidx",0,[P("n",1,true)],[[0,false,1,0,3,V.num(1),[]]],[],
  false,false,[],ethers.ZeroHash);
await registerReverts("state-guard-literal-reverts","state/args guard literal",
  "evil_statelit",0,[P("n",1,true)],[[0,false,3,1,0,V.num(1),[]]],[],
  false,false,[],ethers.ZeroHash);
await registerReverts("state-rhs-idx-oob-reverts","rhs state idx bound",
  "evil_stateidx",0,[P("n",1,true)],[[0,false,3,1,200,V.missing,[]]],[],
  false,false,[],ethers.ZeroHash);
{ // toolId zero: header check fires before the policyHash check
  const args = await regArgs("evil_zerotool",0,[P("id",3,true)],[],[],
    false,false,[],ethers.ZeroHash);
  args[0][0] = ethers.ZeroHash;
  await expectRevert("zero-tool-id-reverts","registerTool",args,
    "toolId required");
}
// stateBlock (6) ahead of block.number: structured stale, no panic
blockNumber = 5n;
await expect("aged-stateblock-ahead-stale","aged_tool",[V.str("a")],null,"stale_snapshot");
blockNumber = 10n;
// --- round-7: stateless registration + plain-entry refusal,
// per-caller rate budget on a write, approval version binding
// for stateless tools ---
await registerReverts("stateless-state-guard-reverts",
  "stateless tool cannot guard on state",
  "evil_stateless_guard",1,[P("amount",1,true)],
  [[0,false,3,1,0,V.missing,[]]],[],false,false,[],ethers.ZeroHash,
  undefined,0,undefined,true);
await registerReverts("stateless-age-reverts",
  "stateless tool cannot bound state age",
  "evil_stateless_age",0,[P("id",3,true)],[],[],false,false,[],
  ethers.ZeroHash,undefined,5,undefined,true);
// non-stateless write with NO state guard still needs the
// versioned entry (Python definition), plain gate refuses stale
await register("plain_write",1,[P("id",3,true)],[],[],false,false,[],
  ethers.ZeroHash,undefined,0,undefined,false);
await approveFor("plain_write",[V.str("a")]);
await expect("nonstateless-plain-write-stale","plain_write",
  [V.str("a")],null,"stale_snapshot");
{ const v = Number((await call("stateVersion",[]))[0]);
  await expectVersion("nonstateless-versioned-write-ok","plain_write",
    [V.str("a")],v,"ok");
  // domain spent: even a fresh approval cannot re-spend version v
  await approveFor("plain_write",[V.str("a")]);
  await expectVersion("nonstateless-domain-spent","plain_write",
    [V.str("a")],v,"stale_snapshot");
  await call("updateState",[[V.num(100)]]); // fresh version
}
// stateless approval also dies with the version it was bound to
await approveFor("san_read",[V.str("a")]);
await call("updateState",[[V.num(100)]]);
await expect("stateless-approval-died-with-version","san_read",
  [V.str("a")],null,"approval_required");
await approveFor("san_read",[V.str("a")]);
await expect("stateless-approval-rebound","san_read",[V.str("a")],null,"ok");
// per-caller write budget: agent capped on rate_write (window
// moved on above, so first spend a fresh slot), agent2 unaffected
blockTimestamp += 3601n;
await approveFor("rate_write",[V.str("a")]);
await expect("rate-write-agent-ok","rate_write",[V.str("a")],null,"ok");
await approveFor("rate_write",[V.str("a")]);
await expect("rate-write-agent-capped","rate_write",[V.str("a")],null,"cap_exceeded");
await approveFor("rate_write",[V.str("a")],agent2);
await expect("rate-write-agent2-own-budget","rate_write",[V.str("a")],null,"ok",agent2);
// exact-args (reusable) approval: reusable within its bound
// version, dead after a state bump
await register("reuse_tool",1,[P("id",3,true)],[],[],false,false,[],
  ethers.ZeroHash,2);
await approveFor("reuse_tool",[V.str("a")]);
await expect("exact-args-reuse-1","reuse_tool",[V.str("a")],null,"ok");
await expect("exact-args-reuse-2","reuse_tool",[V.str("a")],null,"ok");
await call("updateState",[[V.num(100)]]);
await expect("exact-args-died-with-version","reuse_tool",
  [V.str("a")],null,"approval_required");
const seq=await call("auditSeq",[]);
console.log(`solidity: ${pass}/${total} checks ok, auditSeq=${seq[0]}`);
if (pass!==total) process.exit(1);
