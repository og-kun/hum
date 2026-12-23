"""Serve a .hum machine as an MCP server over stdio (v3.1).

Run from the repository root:  python3 examples/mcp_server.py
An MCP host spawns this process and speaks newline-delimited
JSON-RPC on stdin/stdout; stdout is protocol-only.

Tools:
  fetch_signal  (.kun read)   -- runs for any MCP client
  send_relay    (.san write)  -- owner approval required; without
                                 --approve-writes it fails closed
  subscribe_feed (.chan)      -- channel, collected bounded

The approver is the owner's policy, supplied by whoever launches
the server -- never by the MCP client. `--approve-writes` is the
owner saying yes in advance to every write; a real deployment
would pass a narrow policy callback instead (see
examples/approval_flow.py). `--ledger PATH` keeps the hash-chained
audit ledger on disk.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hum import Hum  # noqa: E402
from hum_mcp import serve_mcp_stdio  # noqa: E402

SENT = []


def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal from a channel."""
    return [f"{channel}:{i}" for i in range(limit)]


def send_relay(to: str, message: str):
    """Send a relay message to a comrad."""
    SENT.append((to, message))
    return {"relayed_to": to, "message": message}


async def subscribe_feed(topic: str):
    """Subscribe to a topic feed (channel)."""
    for i in range(3):
        yield {"topic": topic, "item": i}


def build_harness(approve_writes=False, ledger_path=None):
    hum = Hum(
        approver=(lambda tool, args: True) if approve_writes
        else None,
        ledger_path=ledger_path)
    hum.register(fetch_signal)
    hum.register(send_relay)
    hum.register_channel(subscribe_feed)
    return hum


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Serve the example .hum machine over MCP "
                    "stdio. Stdout is JSON-RPC only.")
    parser.add_argument("--approve-writes", action="store_true",
                        help="owner pre-approval for .san writes "
                             "(default: writes fail closed)")
    parser.add_argument("--ledger", default=None,
                        help="audit ledger path (JSONL, "
                             "hash-chained)")
    args = parser.parse_args(argv)
    hum = build_harness(approve_writes=args.approve_writes,
                        ledger_path=args.ledger)
    return serve_mcp_stdio(hum, name="hum-example")


if __name__ == "__main__":
    raise SystemExit(main())
