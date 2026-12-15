"""Hum v0.1 demo: emerge definitions from original code, wrap, call.

Run from the repository root:  python3 examples/demo.py
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from hum import Hum, render_manifest

# Original code, untouched. Hum reads its verbiage + rhythm.
def fetch_signal(channel: str, limit: int = 10):
    """Fetch recent signal."""
    return [f"{channel}:{i}" for i in range(limit)]

def send_relay(to: str, message: str):
    """Send a relay to comrads."""
    return f"relayed to {to}"

hum = Hum(approver=lambda tool, args: print(
    f"  [approval] {tool.name} {args} -> yes (demo)") or True)

fetch = hum.register(fetch_signal)
send = hum.register(send_relay)

print("== emerged .hum manifest ==")
print(render_manifest(list(hum.tools.values())), end="")
print("== calls through the harness ==")
print(fetch("ante", "3"))            # dynamic coercion str -> int
print(send("comrads", "by us, for us"))
print("== history ledger ==")
for h in hum.history:
    print(h["kind"], h["name"])
