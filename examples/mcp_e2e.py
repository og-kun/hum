"""Scripted MCP client: end-to-end proof of the .hum MCP server.

Run from the repository root:  python3 examples/mcp_e2e.py

Spawns examples/mcp_server.py as a subprocess (exactly how an MCP
host launches it), speaks newline-delimited JSON-RPC 2.0, and
asserts the whole story:

  1. tools/list before initialize is refused (lifecycle).
  2. initialize negotiates the protocol version; serverInfo and
     the tools capability come back.
  3. tools/list carries inputSchema, annotations, and the lossless
     _meta hum extension (register/effect survive the trip).
  4. A .kun read call runs and returns content.
  5. A .san write call without owner approval is refused
     (isError, code approval_required) and does not run.
  6. An unknown tool is a JSON-RPC protocol error (-32602,
     code unknown_tool) with a hint.
  7. A second server launched by the owner with --approve-writes
     runs the same write: approval is the owner's, never the
     client's.
  8. ping answers; the process exits cleanly on EOF.

Exit code 0 means every assertion held.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
SERVER = os.path.join(os.path.dirname(__file__), "mcp_server.py")


class McpClient:
    """Minimal scripted MCP client over a subprocess's stdio."""

    def __init__(self, extra_args=()):
        self.proc = subprocess.Popen(
            [sys.executable, SERVER, *extra_args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, cwd=ROOT)
        self._id = 0

    def request(self, method, params=None):
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError(
                f"server closed stdout on {method}; stderr: "
                f"{self.proc.stderr.read()}")
        return json.loads(line)

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def initialize(self):
        reply = self.request("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "hum-mcp-e2e",
                           "version": "3.7.0"}})
        assert reply["result"]["protocolVersion"] == "2025-06-18", \
            reply
        assert reply["result"]["serverInfo"]["name"] == \
            "hum-example", reply
        self.notify("notifications/initialized")
        return reply

    def close(self):
        self.proc.stdin.close()
        rc = self.proc.wait(timeout=30)
        assert rc == 0, f"server exit {rc}: " \
                        f"{self.proc.stderr.read()}"


def main():
    # -- server without owner approval: writes fail closed --------
    client = McpClient()
    early = client.request("tools/list")
    assert early["error"]["code"] == -32600, early
    print("1. tools/list before initialize refused (-32600)")

    client.initialize()
    print("2. initialize negotiated 2025-06-18")

    listing = client.request("tools/list")["result"]["tools"]
    by_name = {t["name"]: t for t in listing}
    assert set(by_name) == {"fetch_signal", "send_relay",
                            "subscribe_feed"}, by_name
    relay = by_name["send_relay"]
    assert relay["annotations"]["destructiveHint"] is True, relay
    assert relay["_meta"]["og.hum/tool"]["register"] == ".san", \
        relay
    assert relay["_meta"]["og.hum/tool"]["effect"] == "write", \
        relay
    print("3. tools/list: schemas, annotations, _meta register "
          "(.san/write) intact")

    read = client.request("tools/call", {
        "name": "fetch_signal",
        "arguments": {"channel": "ante", "limit": 2}})["result"]
    assert read["isError"] is False, read
    assert json.loads(read["content"][0]["text"]) == \
        ["ante:0", "ante:1"], read
    print("4. .kun read ran: ['ante:0', 'ante:1']")

    write = client.request("tools/call", {
        "name": "send_relay",
        "arguments": {"to": "ops", "message": "hello"}})["result"]
    assert write["isError"] is True, write
    assert write["structuredContent"]["code"] == \
        "approval_required", write
    print("5. .san write refused without owner approval "
          "(approval_required, did not run)")

    unknown = client.request("tools/call", {
        "name": "fetch_signl", "arguments": {}})
    assert unknown["error"]["code"] == -32602, unknown
    assert unknown["error"]["data"]["code"] == "unknown_tool", \
        unknown
    assert "fetch_signal" in unknown["error"]["data"]["hint"], \
        unknown
    print("6. unknown tool refused (-32602 unknown_tool, "
          "hint names fetch_signal)")

    channel = client.request("tools/call", {
        "name": "subscribe_feed",
        "arguments": {"topic": "signals"}})["result"]
    assert channel["isError"] is False, channel
    items = json.loads(channel["content"][0]["text"])
    assert [i["item"] for i in items] == [0, 1, 2], items
    print("7. .chan channel collected bounded: 3 items")

    assert client.request("ping")["result"] == {}
    client.close()
    print("8. ping answered; server exited cleanly on EOF")

    # -- owner-approved server: the same write runs ---------------
    client = McpClient(extra_args=("--approve-writes",))
    client.initialize()
    write = client.request("tools/call", {
        "name": "send_relay",
        "arguments": {"to": "ops", "message": "hello"}})["result"]
    assert write["isError"] is False, write
    assert write["structuredContent"] == {
        "relayed_to": "ops", "message": "hello"}, write
    client.close()
    print("9. with owner --approve-writes the .san write ran")

    print("mcp e2e: all assertions held")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
