#!/usr/bin/env python3
"""Build conformance/vectors.json from compiled .hum examples and
verify every expected code against the Python authoring simulator."""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "authoring"))
import humc

ROOT = Path(__file__).resolve().parent.parent
EX = Path(__file__).resolve().parents[2] / "authoring/examples"

docs = {}
for name in ("guard", "errors", "one-write"):
    docs[name] = humc.compile_source((EX / f"{name}.hum").read_text())
docs["allow"] = humc.compile_source(
    "agent a base 9\nowner approval exact-args single-use\n"
    ".kun pick(mode: string, level: integer) -> object { pick } "
    "[cap mode in live|draft, cap level<=10, guard level in 1|2|3]\n")

# doc, tool, args, approved, outcome_error, state, expected
C = [
 ("guard","nope",{},False,None,None,"unknown_tool"),
 ("guard","get_note",{"id":"a"},False,None,None,"guard_failed"),
 ("guard","get_note",{"id":"a","unlocked":True},False,None,None,"ok"),
 ("guard","get_note",{"id":"a","unlocked":1},False,None,None,"bad_args"),
 ("guard","get_note",{"unlocked":True},False,None,None,"bad_args"),
 ("guard","get_note",{"id":"a","unlocked":True,"balance":999},False,None,None,"bad_args"),
 ("guard","write_note",{"title":"t","body":"b","mode":"draft"},True,None,None,"guard_failed"),
 ("guard","write_note",{"title":"t","body":"b","mode":"live"},False,None,None,"approval_required"),
 ("guard","write_note",{"title":"t","body":"b","mode":"live"},True,None,None,"ok"),
 ("guard","write_note",{"title":"t","body":"x"*70000,"mode":"live"},True,None,None,"cap_exceeded"),
 ("guard","move_value",{"account":"a","amount":50},True,None,{"balance":100},"ok"),
 ("guard","move_value",{"account":"a","amount":150},True,None,{"balance":100},"guard_failed"),
 ("guard","move_value",{"account":"a","amount":50},True,None,None,"guard_failed"),
 ("guard","move_value",{"account":"a","amount":0},True,None,{"balance":100},"guard_failed"),
 ("guard","move_value",{"account":"a","amount":"50"},True,None,{"balance":100},"bad_args"),
 ("errors","get_note",{"id":"a"},False,"not_found",None,"err:not_found"),
 ("errors","get_note",{"id":"a"},False,"boom",None,"undeclared_error"),
 ("errors","get_note",{"id":"x"*65},False,"not_found",None,"cap_exceeded"),
 ("errors","write_note",{"title":"t","body":"b"},False,"anything",None,"approval_required"),
 ("errors","write_note",{"title":"t","body":"b"},True,"anything",None,"err:anything"),
 ("errors","log_skip",{"reason":"r"},False,None,None,"ok"),
 ("one-write","list_notes",{},False,None,None,"ok"),
 ("one-write","list_notes",{"limit":101},False,None,None,"cap_exceeded"),
 ("one-write","write_note",{"title":"t","body":"b"},True,None,None,"ok"),
 ("allow","pick",{"mode":"live","level":2},False,None,None,"ok"),
 ("allow","pick",{"mode":"test","level":2},False,None,None,"cap_exceeded"),
 ("allow","pick",{"mode":"live","level":9},False,None,None,"guard_failed"),
 ("allow","pick",{"mode":"live","level":True},False,None,None,"bad_args"),
]
cases = []
for i, (doc, tool, args, approved, err, state, expected) in enumerate(C):
    audit = humc.AuditLog()
    ok, code, _ = humc.simulate_call(
        docs[doc], tool, dict(args), approved, audit,
        outcome={"error": err} if err else None, state=state)
    assert code == expected, (i, code, expected)
    cases.append({"name": f"case-{i:02d}-{tool}-{expected}", "doc": doc,
                  "tool": tool, "args": args, "approved": approved,
                  "outcome_error": err, "state": state,
                  "expected_ok": ok, "expected_code": code})
out = {"docs": docs, "cases": cases}
(ROOT / "conformance/vectors.json").write_text(json.dumps(out, indent=1) + "\n")
print(f"{len(cases)} vectors verified against Python simulator")
