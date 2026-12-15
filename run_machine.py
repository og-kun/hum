#!/usr/bin/env python3
"""Run a Hum Machine: python3 run_machine.py <name> <bind_ip> <port>"""
import sys
from hum import Machine, serve_machine, web_fetch


def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal from a channel."""
    return [f"{channel}:{i}" for i in range(limit)]


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else "machine"
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 8909
    m = Machine(name, base=9)
    m.register_tool(fetch_signal)
    m.register_tool(web_fetch)
    server, actual = serve_machine(m, host=host, port=port)
    print(f"hum machine {name} listening on {host}:{actual}",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
