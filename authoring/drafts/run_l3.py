#!/usr/bin/env python3
"""L3 decision-vector reference runner.

Any language claiming L3 must reproduce, natively, for every vector:
ok, code, audit event, ran flag and on_err routing — plus a hash-chained
audit entry per decision with args hashed, never stored.
"""
import hashlib, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import humc  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

def run(path=ROOT / "conformance" / "l3-decisions.json"):
    doc = json.loads(pathlib.Path(path).read_text())
    manifests = {k: humc.compile_source(v) for k, v in doc["manifests"].items()}
    failures = []
    for vec in doc["vectors"]:
        audit = humc.AuditLog()
        # Vector "approved": true means the owner approved: the
        # harness mints a real grant via OwnerAuthority. The gate
        # itself never sees a caller boolean.
        manifest = manifests[vec["manifest"]]
        authority = grant = None
        if vec.get("approved"):
            authority = humc.OwnerAuthority(manifest.get("owner") or "owner")
            try:
                grant = authority.issue(manifest, vec["tool"], vec["args"],
                                        authority.owner_id)
            except ValueError:
                grant = None  # unissuable (bad args): gate decides
        ok, code, _msg = humc.simulate_call(
            manifest, vec["tool"], vec["args"], audit,
            approval=grant, authority=authority,
            outcome=vec.get("outcome"), state=vec.get("state"))
        exp = vec["expected"]
        got = {"ok": ok, "code": code}
        if len(audit.entries) != 1:
            failures.append((vec["id"], f"audit entries {len(audit.entries)} != 1")); continue
        entry = audit.entries[0]
        got["audit_event"] = entry["event"]
        detail = entry["detail"]
        if "ran" in exp: got["ran"] = detail.get("ran")
        if "on_err" in exp: got["on_err"] = detail.get("on_err")
        # audit invariants: hash chain genesis + args hashed not stored
        blob = humc._canon_json({k: entry[k] for k in ("seq", "event", "tool", "detail", "prev")}).encode()
        if hashlib.sha256(blob).hexdigest() != entry["hash"]:
            failures.append((vec["id"], "audit hash mismatch")); continue
        if entry["prev"] != "0" * 64:
            failures.append((vec["id"], "audit prev not genesis")); continue
        if any(isinstance(v, (dict, list)) for v in detail.values()):
            failures.append((vec["id"], "audit detail stores structured args")); continue
        if got != exp:
            failures.append((vec["id"], f"expected {exp} got {got}"))
    return len(doc["vectors"]), failures

if __name__ == "__main__":
    n, failures = run(sys.argv[1] if len(sys.argv) > 1 else ROOT / "conformance" / "l3-decisions.json")
    for vid, why in failures: print(f"FAIL {vid}: {why}")
    print(f"L3 decision vectors: {n - len(failures)}/{n} pass")
    raise SystemExit(1 if failures else 0)
