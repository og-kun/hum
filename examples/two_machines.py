"""Two machines talking .hum: handshake, gossip, call, then HTTP.

Run from the repository root:  python3 examples/two_machines.py

Everything here uses the v0.4 API (Machine, register_tool, handshake,
call_peer, gossip_definitions, serve_machine, call_remote), so it runs
today. Where v0.5 adds federation routing -- register_peer / directory /
route_call, envelope hops/max_hops loop prevention, metrics() -- the
example probes for it with getattr and reports what it found instead of
assuming a signature. See docs/FEDERATION.md for the full picture.

The two machines are deliberately asymmetric: machine-a owns a read
tool, machine-b owns a different one, and they run at different bases.
Neither surrenders its substrate; the receiving machine always runs a
tool under its own harness (validation, sentinel, approval, audit).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hum import (HumError, Machine, call_remote, remote_handshake,
                 serve_machine)


# --- machine-a: owns fetch_signal -------------------------------------------
def fetch_signal(channel: str, limit: int = 3):
    """Fetch recent signal from a channel."""
    return [f"{channel}:{i}" for i in range(limit)]


# --- machine-b: owns get_status ---------------------------------------------
def get_status(component: str):
    """Get the status of one component."""
    return {"component": component, "status": "ok"}


def show_reply(label, reply):
    """Print the stable fields of a reply envelope (not ts/nonce)."""
    if "result" in reply:
        print(f"{label}: result={reply['result']!r} from={reply['from']}")
    else:
        print(f"{label}: error={reply.get('error')!r} "
              f"code={reply.get('code')!r} from={reply.get('from')}")


def main():
    machine_a = Machine("machine-a", base=9)
    machine_a.register_tool(fetch_signal)

    machine_b = Machine("machine-b", base=16)
    machine_b.register_tool(get_status)

    # 1. Gossip first, while the definitions are still news: they
    #    travel as manifest *data*. machine-b learns that fetch_signal
    #    exists and what it looks like; it does not receive a callable
    #    and cannot run machine-a's code locally. On v0.5 the adopted
    #    definitions land in known_definitions and the peer's manifest
    #    hash is remembered, so a later change shows up as drift.
    print("== gossip ==")
    learned = machine_b.gossip_definitions(machine_a)
    for line in learned if isinstance(learned, list) else [learned]:
        print(f"machine-b learned: {line}")

    # 2. Handshake: mutual discovery. Each side records the other's
    #    name, base, tools, channels and identity; they agree on the
    #    base-9 commons regardless of their native bases. (On v0.5
    #    this also registers each machine in the other's directory.)
    print("== handshake ==")
    hs = machine_b.handshake(machine_a)
    print(f"self: {hs['self']['machine']} base={hs['self']['base']} "
          f"tools={hs['self']['tools']}")
    print(f"peer: {hs['peer']['machine']} base={hs['peer']['base']} "
          f"tools={hs['peer']['tools']}")
    print(f"shared_base: {hs['shared_base']}")

    # Negotiation answers "what can we actually do together?" before a
    # model plans calls to tools that do not exist on either side.
    plan = machine_b.negotiate(machine_a)
    print(f"negotiate: shared={plan['shared_tools']} "
          f"missing_here={plan['missing_here']} "
          f"missing_there={plan['missing_there']}")

    # 3. In-process call: machine-b asks, machine-a executes under its
    #    own harness. Note limit arrives as the string "2" and is
    #    coerced losslessly to int by the receiver's validation layer.
    print("== call_peer (in-process) ==")
    reply = machine_b.call_peer(machine_a, "fetch_signal",
                                {"channel": "ante", "limit": "2"})
    show_reply("fetch_signal", reply)

    # Unknown tools fail closed with a structured code + hint, never a
    # traceback across the wire.
    reply = machine_b.call_peer(machine_a, "fetch_signals",
                                {"channel": "ante"})
    show_reply("fetch_signals (typo)", reply)
    if reply.get("hint"):
        print(f"  hint: {reply['hint']}")

    # 4. The same conversation over real HTTP. serve_machine binds an
    #    ephemeral loopback port here; on two hosts you would pass the
    #    peer's address instead and nothing else changes.
    print("== HTTP transport ==")
    server, port = serve_machine(machine_a)
    try:
        url = f"http://127.0.0.1:{port}"
        remote = remote_handshake(url)
        print(f"remote handshake: {remote['machine']} "
              f"base={remote['base']} tools={remote['tools']} "
              f"envelope={remote['hum']}")
        reply = call_remote(machine_b, url, "fetch_signal",
                            {"channel": "ante", "limit": 3})
        show_reply("call_remote fetch_signal", reply)
    finally:
        server.shutdown()
        server.server_close()

    # 5. v0.5 federation routing, if present. In v0.4 a caller must hold
    #    a direct reference (or URL) to the machine that owns a tool.
    #    v0.5 adds a peer directory and route_call, so a call can be
    #    forwarded machine-to-machine toward whoever owns the tool,
    #    with envelope hops/max_hops bounding the forwarding so loops
    #    terminate. Probe rather than assume: this example must keep
    #    running on both versions.
    print("== federation routing (v0.5, optional) ==")
    register_peer = getattr(machine_b, "register_peer", None)
    route_call = getattr(machine_b, "route_call", None)
    if callable(register_peer) and callable(route_call):
        # Re-registering a known peer reports drift: True only if its
        # manifest hash changed since last seen.
        record = register_peer(machine_a)
        print(f"register_peer machine-a: tools={record.get('tools')} "
              f"drift={record.get('drift')}")
        for entry in machine_b.directory():
            print(f"directory: {entry['machine']} "
                  f"tools={entry.get('tools')} "
                  f"drift={entry.get('drift')}")
        # No machine reference needed: routing finds the owner.
        reply = route_call("fetch_signal",
                           {"channel": "ante", "limit": 2})
        show_reply("route_call fetch_signal", reply)
        # Hop budget zero: forwarding is refused before it starts,
        # as a structured error reply (older builds may raise).
        try:
            reply = route_call("fetch_signal", {"channel": "ante"},
                               max_hops=0)
            show_reply("route_call max_hops=0", reply)
        except HumError as e:
            print(f"route_call max_hops=0: code={e.code!r} -- {e}")
    else:
        print("not in this build: direct call_peer/call_remote only")

    metrics = getattr(machine_b, "metrics", None)
    if callable(metrics):
        m = metrics()
        keys = ("calls", "errors", "approval_denied", "quarantines",
                "peers", "known_definitions", "routed_calls")
        print("machine-b metrics:",
              {k: m[k] for k in keys if k in m})
    else:
        kinds = [h["kind"] for h in machine_b.hum.history]
        print(f"machine-b history (pre-metrics): {kinds}")


if __name__ == "__main__":
    main()
