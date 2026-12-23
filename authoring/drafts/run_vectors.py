"""Run TOCTOU/concurrency vectors against reference gate+locks."""
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from hum_errors import MonotonicClock
from hum_toctou import TwoPhaseGate, LockManager

def check(tool, args, state):
    if not state or args["amount"] > state.get("balance", -1): return "guard_failed"
    if args["amount"] <= 0: return "guard_failed"
    return None

def run(v):
    kind, clock = v["kind"], MonotonicClock()
    gate = TwoPhaseGate(check, clock=clock, ttl_ns=1_000_000_000)
    args = {"amount": v.get("amount", 50)}
    if kind == "toctou":
        tok, code = gate.prepare("move", args, {"balance": v["balance_prepare"]})
        if tok is None: return code, False
        ran = []
        ok, out = gate.commit(tok, "move", args, {"balance": v["balance_commit"]},
                              lambda: ran.append(1) or "done")
        return ("ok" if ok else out), bool(ran)
    if kind in ("replay", "replay_after_fail", "args_mismatch", "manifest_mismatch",
                "expiry", "wall_jump", "wall_jump_back"):
        tok, _ = gate.prepare("move", args, {"balance": 100}, manifest_hash="m1")
        ran = []
        if kind == "replay":
            gate.commit(tok, "move", args, {"balance": 100}, lambda: ran.append(1))
            ok, out = gate.commit(tok, "move", args, {"balance": 100}, lambda: ran.append(1))
            return out, len(ran) > 1
        if kind == "replay_after_fail":
            gate.commit(tok, "move", args, {"balance": 1}, lambda: ran.append(1))
            ok, out = gate.commit(tok, "move", args, {"balance": 100}, lambda: ran.append(1))
            return out, bool(ran)
        if kind == "args_mismatch":
            ok, out = gate.commit(tok, "move", {"amount": 51}, {"balance": 100}, lambda: ran.append(1), manifest_hash="m1")
            return out, bool(ran)
        if kind == "manifest_mismatch":
            ok, out = gate.commit(tok, "move", args, {"balance": 100}, lambda: ran.append(1), manifest_hash="m2")
            return out, bool(ran)
        if kind == "expiry": clock.advance(1_000_000_001)
        if kind == "wall_jump": clock.wall_jump(10**15)
        if kind == "wall_jump_back":
            clock.advance(1_000_000_001); clock.wall_jump(-10**15)
        ok, out = gate.commit(tok, "move", args, {"balance": 100}, lambda: ran.append(1), manifest_hash="m1")
        return ("ok" if ok else out), bool(ran)
    lm = LockManager(clock=clock, ttl_ns=1_000_000_000)
    if kind == "lock_open":
        lm.open("a"); return lm.open("b")[0], None
    if kind == "lock_kick":
        lm.open("a"); lm.open("b"); return lm.kick("b", "a"), None
    if kind == "lock_cascade":
        lm.open("a"); lm.open("b"); lm.open("c")
        return "all_closed" if lm.close("a") == {"a", "b", "c"} and lm.owner is None else "fail", None
    if kind == "lock_stale":
        lm.open("a"); clock.advance(1_000_000_001); return lm.open("b")[0], None
    if kind == "lock_wall":
        lm.open("a"); clock.wall_jump(10**15); return lm.open("b")[0], None
    if kind == "lock_heartbeat":
        lm.open("a"); clock.advance(900_000_000); lm.heartbeat("a")
        clock.advance(900_000_000); return lm.open("b")[0], None
    if kind == "lock_sub_close":
        lm.open("a"); lm.open("b"); lm.close("b")
        return "owner_kept" if lm.owner == "a" else "fail", None
    raise ValueError(kind)

def main():
    data = json.loads((pathlib.Path(__file__).parent / "vectors/toctou-concurrency.json").read_text())
    fails = []
    for v in data["vectors"]:
        got, ran = run(v)
        if got != v["expected"] or ("ran" in v and ran != v["ran"]):
            fails.append(f"{v['id']}: got {got} ran={ran}, want {v['expected']} ran={v.get('ran')}")
    print(f"toctou/concurrency: {len(data['vectors'])-len(fails)}/{len(data['vectors'])}")
    for f in fails: print("FAIL", f)
    return 1 if fails else 0

if __name__ == "__main__":
    raise SystemExit(main())
