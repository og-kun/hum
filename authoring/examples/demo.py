#!/usr/bin/env python3
"""reviewer demo, run: the one-line diff, the refused publish,
the audit line showing what did not run. Demo data only.

© 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE. MIT License.
"""
import difflib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from humc import (AuditLog, OwnerAuthority, compile_source,
                  diff_manifests, simulate_call)

HERE = os.path.dirname(__file__)
v1_src = open(os.path.join(HERE, "newsletter-v1.hum")).read()
v2_src = open(os.path.join(HERE, "newsletter-v2.hum")).read()

print("=== 1. The source diff (what changed) ===")
for line in difflib.unified_diff(v1_src.splitlines(), v2_src.splitlines(),
                                 "newsletter-v1.hum", "newsletter-v2.hum",
                                 lineterm=""):
    print(line)

v1, v2 = compile_source(v1_src), compile_source(v2_src)
print("\n=== 2. The privilege diff (what it means) ===")
summary, details, _ = diff_manifests(v1, v2)
print(summary)
for d in details:
    print(" ", d)

args = {"subject": "Demo issue 1", "body": "Hello, demo subscribers."}
audit = AuditLog()
print("\n=== 3. Publish attempt against v1 (tool not registered) ===")
ok, code, msg = simulate_call(v1, "publish_newsletter", args,
                              audit=audit)
print(f"{'OK' if ok else 'REFUSED'} [{code}] {msg}")

print("\n=== 4. Publish attempt against v2, no owner approval ===")
ok, code, msg = simulate_call(v2, "publish_newsletter", args,
                              audit=audit, state={}, state_version=1)
print(f"{'OK' if ok else 'REFUSED'} [{code}] {msg}")

print("\n=== 5. Same call with owner approval (simulation) ===")
auth = OwnerAuthority(v2.get("owner") or "owner")
grant = auth.issue(v2, "publish_newsletter", args, auth.owner_id)
ok, code, msg = simulate_call(v2, "publish_newsletter", args,
                              audit=audit, approval=grant,
                              authority=auth, state={}, state_version=1)
print(f"{'OK' if ok else 'REFUSED'} [{code}] {msg}")

print("\n=== 6. Audit ledger (hash-chained; args hashed, never stored) ===")
for e in audit.entries:
    print(json.dumps(e, sort_keys=True))
