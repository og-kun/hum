"""TypeScript SDK end-to-end against a live Python Machine (v1.0).

Runs the dependency-free sdk/typescript/hum.ts under Node's type
stripping (Node >= 22.6 / 24) against serve_machine: handshake via
fetch, a .kun call, and a .chan NDJSON stream. Skips when node is
absent or too old to strip types.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from hum import Machine, serve_machine

ROOT = Path(__file__).parent
SDK = ROOT / "sdk" / "typescript" / "hum.ts"


def echo_text(text: str) -> str:
    """Echo text back."""
    return f"echo:{text}"


def count_feed(topic: str):
    """Yield two feed items."""
    yield {"topic": topic, "n": 1}
    yield {"topic": topic, "n": 2}


class TestTypeScriptE2E(unittest.TestCase):
    def test_ts_client_against_live_machine(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        machine = Machine("ts-e2e-server")
        machine.register_tool(echo_text)
        machine.register_tool(count_feed)
        server, port = serve_machine(machine)
        try:
            script = f"""
import {{ HumClient }} from {json.dumps(str(SDK))};
const base = "http://127.0.0.1:{port}";
const hs = await (await fetch(base + "/hum/handshake")).json();
console.log("handshake:" + hs.machine + ":" + hs.tools.join(","));
const client = new HumClient(base, {{ name: "ts-e2e" }});
const result = await client.call("echo_text", {{ text: "hello-hum" }});
console.log("call:" + result);
for await (const item of client.stream(
    "count_feed", {{ topic: "signals" }}, {{ register: ".chan" }})) {{
  console.log("stream:" + JSON.stringify(item));
}}
"""
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "e2e.mts")
                Path(path).write_text(script, encoding="utf-8")
                proc = subprocess.run(
                    [node, path], capture_output=True, text=True,
                    timeout=60)
            if proc.returncode != 0 and (
                    "strip" in proc.stderr or "Unknown file extension"
                    in proc.stderr or "ERR_UNKNOWN_FILE_EXTENSION"
                    in proc.stderr):
                self.skipTest("node cannot strip TypeScript types")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("handshake:ts-e2e-server:", proc.stdout)
            self.assertIn("echo_text", proc.stdout)
            self.assertIn("call:echo:hello-hum", proc.stdout)
            self.assertIn('stream:{"topic":"signals","n":1}',
                          proc.stdout)
            self.assertIn('stream:{"topic":"signals","n":2}',
                          proc.stdout)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
