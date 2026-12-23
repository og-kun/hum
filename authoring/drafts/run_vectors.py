"""Run TOCTOU/concurrency vectors against reference gate+locks.
Auth is policy-derived: "move" is a write in the gate policy and
prepare carries an owner grant minted by an OwnerAuthority — the
vectors themselves (19) are unchanged.
(c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT."""
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import humc
from hum_error_registry import MonotonicClock
from hum_toctou import TwoPhaseGate, LockManager, LocalAssertedTransport
_LegacyGate = TwoPhaseGate
def TwoPhaseGate(check, *a, **kw):
    kw.setdefault('transport_verify', LocalAssertedTransport())
    kw.setdefault('allow_asserted_state_version', True)
    kw.setdefault('rate_state', humc.RateCounter())
    return _LegacyGate(check, *a, **kw)

DOC = humc.compile_source(
    "owner alice\nowner approval exact-args single-use\n"
    ".san move(amount: integer) -> boolean { move } [stateless]\n")
AUTH = humc.OwnerAuthority("alice")

def check(tool, args, state):
    if not state or args["amount"] > state.get("quota", -1): return "guard_failed"
    if args["amount"] <= 0: return "guard_failed"
    return None

def run(v):
    kind, clock = v["kind"], MonotonicClock()
    gate = TwoPhaseGate(check, clock=clock, ttl_ns=1_000_000_000,
                        policy=DOC, authority=AUTH)
    args = {"amount": v.get("amount", 50)}
    if kind == "toctou":
        tok, code = gate.prepare("move", args, {"quota": v["quota_prepare"]},
                                 approval=AUTH.issue(DOC, "move", args, "alice"))
        if tok is None: return code, False
        ran = []
        ok, out = gate.commit(tok, "move", args, {"quota": v["quota_commit"]},
                              lambda: ran.append(1) or "done")
        return ("ok" if ok else out), bool(ran)
    if kind in ("replay", "replay_after_fail", "args_mismatch", "manifest_mismatch",
                "expiry", "wall_jump", "wall_jump_back"):
        tok, _ = gate.prepare("move", args, {"quota": 100}, manifest_hash=gate.manifest_hash,
                              approval=AUTH.issue(DOC, "move", args, "alice"))
        ran = []
        if kind == "replay":
            gate.commit(tok, "move", args, {"quota": 100}, lambda: ran.append(1))
            ok, out = gate.commit(tok, "move", args, {"quota": 100}, lambda: ran.append(1))
            return out, len(ran) > 1
        if kind == "replay_after_fail":
            gate.commit(tok, "move", args, {"quota": 1}, lambda: ran.append(1))
            ok, out = gate.commit(tok, "move", args, {"quota": 100}, lambda: ran.append(1))
            return ("ok" if ok else out), bool(ran)
        if kind == "args_mismatch":
            ok, out = gate.commit(tok, "move", {"amount": 51}, {"quota": 100}, lambda: ran.append(1), manifest_hash=gate.manifest_hash)
            return out, bool(ran)
        if kind == "manifest_mismatch":
            ok, out = gate.commit(tok, "move", args, {"quota": 100}, lambda: ran.append(1), manifest_hash="m2")
            return out, bool(ran)
        if kind == "expiry": clock.advance(1_000_000_001)
        if kind == "wall_jump": clock.wall_jump(10**15)
        if kind == "wall_jump_back":
            clock.advance(1_000_000_001); clock.wall_jump(-10**15)
        ok, out = gate.commit(tok, "move", args, {"quota": 100}, lambda: ran.append(1), manifest_hash=gate.manifest_hash)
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
    data = json.loads((pathlib.Path(__file__).resolve().parent / "vectors/toctou-concurrency.json").read_text())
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
