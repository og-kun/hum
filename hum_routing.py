"""Bundle routing + transport binding for .hum (v2.2).

Closes the checklist §5 gap: the v1.2 bundle layer had store-carry-
forward, custody, fragmentation and anti-entropy, but carriage was
the operator's problem — no routing protocol, no transport binding.

This module adds, stdlib-only:

- ``RouteTable``: contact graph (nodes, weighted links) + static
  overrides. ``decide(destination)`` runs Dijkstra and returns an
  explainable decision dict {next_hop, path, cost, reason} or None
  (no route: bundle stays stored — DTN, not an error).
- ``BundleNode``: a BundleStore plus peers {name: base_url} and a
  RouteTable. ``forward_next()`` picks the highest-priority
  forwardable bundle, routes it, sends it over real HTTP, and
  applies the custody ack that comes back. Custody over the wire
  uses the existing signed-ack rule: an unsigned/forged ack never
  releases custody (apply_custody_ack, untrusted path).
- ``serve_bundle_node(node)``: HTTP binding.
    POST /hum/bundle          one bundle in, status dict out
                              (custody_ack included when accepted)
    GET  /hum/bundle/summary  anti-entropy summary
    POST /hum/bundle/sync     {summary} -> {summary, bundles:[...]}
                              bundles the requester lacks
  Bounded concurrency, body caps, fail-closed errors, same posture
  as serve_machine.
- ``sync_with_url(node, url)``: anti-entropy over the wire both
  directions (pull missing, push missing), custody NOT transferred
  by sync (same rule as BundleStore.sync_with).

Routing never overrides custody/approval: a routed bundle is data;
delivery still hands the payload to the destination owner.
"""
from __future__ import annotations

import copy
import heapq
import json
import threading
import urllib.request
import urllib.error

try:
    from hum import HumError, _canonical
    from hum_bundle import BundleStore, BundleError, validate_bundle, \
        bundle_size, is_expired
except ImportError:  # pragma: no cover
    from .hum import HumError, _canonical
    from .hum_bundle import BundleStore, BundleError, validate_bundle, \
        bundle_size, is_expired

MAX_PEERS = 1024
MAX_LINKS = 16384
MAX_URL_CHARS = 2048
MAX_SYNC_BUNDLES = 1000
MAX_BODY_BYTES = 2_200_000


class RoutingError(HumError):
    code = "routing_error"


def _check_name(name):
    if not isinstance(name, str) or not name or len(name) > 128:
        raise RoutingError("node name invalid", code="bad_route")
    return name


class RouteTable:
    """Contact graph + static overrides, Dijkstra decisions."""

    def __init__(self, node):
        self.node = _check_name(node)
        self.links = {}    # (a,b) sorted tuple -> cost (float>0)
        self.static = {}   # destination -> next_hop

    def add_link(self, a, b, cost=1.0):
        _check_name(a); _check_name(b)
        if a == b:
            raise RoutingError("self link", code="bad_route")
        if not isinstance(cost, (int, float)) or isinstance(cost, bool) \
                or not (0 < cost < 1e9):
            raise RoutingError("link cost invalid", code="bad_route")
        if len(self.links) >= MAX_LINKS:
            raise RoutingError("link cap", code="too_many_routes")
        self.links[tuple(sorted((a, b)))] = float(cost)

    def remove_link(self, a, b):
        self.links.pop(tuple(sorted((a, b))), None)

    def add_static(self, destination, next_hop):
        self.static[_check_name(destination)] = _check_name(next_hop)

    def decide(self, destination):
        """Explainable routing decision or None (store and wait)."""
        _check_name(destination)
        if destination == self.node:
            return {"next_hop": self.node, "path": [self.node],
                    "cost": 0.0, "reason": "local"}
        if destination in self.static:
            nh = self.static[destination]
            return {"next_hop": nh, "path": [self.node, nh, destination],
                    "cost": None, "reason": "static"}
        adj = {}
        for (a, b), c in self.links.items():
            adj.setdefault(a, []).append((b, c))
            adj.setdefault(b, []).append((a, c))
        dist = {self.node: 0.0}
        prev = {}
        pq = [(0.0, self.node)]
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist.get(u, float("inf")):
                continue
            if u == destination:
                break
            for v, c in sorted(adj.get(u, [])):
                nd = d + c
                if nd < dist.get(v, float("inf")):
                    dist[v] = nd; prev[v] = u
                    heapq.heappush(pq, (nd, v))
        if destination not in dist:
            return None
        path = [destination]
        while path[-1] != self.node:
            path.append(prev[path[-1]])
        path.reverse()
        return {"next_hop": path[1], "path": path,
                "cost": dist[destination], "reason": "dijkstra"}


def _post_json(url, obj, timeout=10):
    body = _canonical(obj)
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(MAX_BODY_BYTES + 1)
    except urllib.error.HTTPError as e:
        raw = e.read(MAX_BODY_BYTES + 1)
        try:
            err = json.loads(raw or b"{}")
        except ValueError:
            err = {}
        raise RoutingError(err.get("error", f"HTTP {e.code}"),
                           code=err.get("code", "transport_error"))
    except (urllib.error.URLError, OSError) as e:
        raise RoutingError(f"transport unreachable: {e}",
                           code="transport_unreachable")
    if len(raw) > MAX_BODY_BYTES:
        raise RoutingError("reply too large", code="too_large")
    return json.loads(raw or b"{}")


def _get_json(url, timeout=10):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            raw = r.read(MAX_BODY_BYTES + 1)
    except (urllib.error.URLError, OSError) as e:
        raise RoutingError(f"transport unreachable: {e}",
                           code="transport_unreachable")
    if len(raw) > MAX_BODY_BYTES:
        raise RoutingError("reply too large", code="too_large")
    return json.loads(raw or b"{}")


class BundleNode:
    """BundleStore + peers + routing + HTTP carriage."""

    def __init__(self, store: BundleStore):
        self.store = store
        self.node = store.node
        self.routes = RouteTable(self.node)
        self.peers = {}  # name -> base url
        self.opportunistic = False  # DTN: hand to any peer if no route

    def add_peer(self, name, url, cost=1.0):
        _check_name(name)
        if name == self.node:
            raise RoutingError("cannot peer with self", code="bad_route")
        if not isinstance(url, str) or len(url) > MAX_URL_CHARS \
                or not url.startswith(("http://", "https://")):
            raise RoutingError("peer url invalid", code="bad_route")
        if len(self.peers) >= MAX_PEERS and name not in self.peers:
            raise RoutingError("peer cap", code="too_many_routes")
        self.peers[name] = url.rstrip("/")
        self.routes.add_link(self.node, name, cost)

    def send_bundle(self, peer_name, bundle, timeout=10):
        url = self.peers.get(peer_name)
        if url is None:
            raise RoutingError(f"unknown peer {peer_name}",
                               code="unknown_peer")
        validate_bundle(bundle)
        return _post_json(url + "/hum/bundle", bundle, timeout)

    def forward_next(self, timeout=10):
        """Route + send one bundle. No route / peer down: bundle
        stays stored (DTN), status says so, nothing is dropped."""
        nxt = self.store.next_forward()
        if nxt is None:
            return {"status": "nothing_to_forward"}
        decision = self.routes.decide(nxt["destination"])
        if (decision is None or decision["next_hop"] not in self.peers) \
                and self.opportunistic and self.peers:
            nh = sorted(self.peers)[0]
            decision = {"next_hop": nh, "path": [self.node, nh],
                        "cost": None, "reason": "opportunistic"}
        if decision is None or decision["next_hop"] not in self.peers:
            return {"status": "no_route", "bundle_id": nxt["bundle_id"],
                    "destination": nxt["destination"],
                    "decision": decision}
        wire = copy.deepcopy(nxt)
        if wire["destination"] != decision["next_hop"]:
            if wire["hops_remaining"] <= 0:
                return {"status": "expired", "bundle_id": nxt["bundle_id"],
                        "code": "hop_limit"}
            wire["hops_remaining"] -= 1
        try:
            result = self.send_bundle(decision["next_hop"], wire, timeout)
        except RoutingError as e:
            return {"status": "transport_unreachable",
                    "bundle_id": nxt["bundle_id"],
                    "next_hop": decision["next_hop"], "code": e.code}
        result = dict(result)
        result["decision"] = decision
        ack = result.get("custody_ack")
        if ack is not None and nxt["custody"]:
            # Wire ack: untrusted path, signature must verify.
            applied = self.store.apply_custody_ack(ack)
            result["custody"] = ("transferred"
                                 if applied["status"] == "released"
                                 else "retained_untrusted_ack")
        elif nxt["custody"] and result.get("status") == "refused":
            result["custody"] = "retained"
        return result

    def sync_with_url(self, peer_name, timeout=10):
        """Anti-entropy over HTTP: pull what we lack, push what
        they lack. Custody not transferred by sync."""
        url = self.peers.get(peer_name)
        if url is None:
            raise RoutingError(f"unknown peer {peer_name}",
                               code="unknown_peer")
        mine = self.store.summary()
        reply = _post_json(url + "/hum/bundle/sync",
                           {"summary": mine}, timeout)
        received = 0
        for bundle in reply.get("bundles", [])[:MAX_SYNC_BUNDLES]:
            r = self.store.receive(bundle, accept_custody=False) \
                if bundle.get("custody") else self.store.receive(bundle)
            if r["status"] == "refused" and bundle.get("custody"):
                r = self.store.put(bundle)
            if r["status"] in ("stored", "delivered"):
                received += 1
        theirs = reply.get("summary", {})
        sent = 0
        for bid in mine["bundles"]:
            if bid in theirs.get("bundles", []) \
                    or bid in theirs.get("delivered", []):
                continue
            bundle = self.store.get(bid)
            if bundle is None:
                continue
            wire = copy.deepcopy(bundle)
            if wire["destination"] != peer_name:
                if wire["hops_remaining"] <= 0:
                    continue
                wire["hops_remaining"] -= 1
            r = self.send_bundle(peer_name, wire, timeout)
            if r.get("status") in ("stored", "delivered"):
                sent += 1
        return {"sent": sent, "received": received, "peer": peer_name}


def serve_bundle_node(node: BundleNode, host="127.0.0.1", port=0,
                      ssl_context=None):
    """HTTP transport binding. Returns (server, port)."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    slots = threading.BoundedSemaphore(64)
    store = node.store

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30

        def log_message(self, *a):
            pass

        def _send(self, obj, code=200):
            body = json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not slots.acquire(blocking=False):
                return self._send({"error": "busy",
                                   "code": "too_many_connections"}, 503)
            try:
                if self.path == "/hum/bundle/summary":
                    self._send(store.summary())
                else:
                    self._send({"error": "not found"}, 404)
            finally:
                slots.release()

        def do_POST(self):
            if not slots.acquire(blocking=False):
                return self._send({"error": "busy",
                                   "code": "too_many_connections"}, 503)
            try:
                if self.path not in ("/hum/bundle", "/hum/bundle/sync"):
                    return self._send({"error": "not found"}, 404)
                lengths = self.headers.get_all("Content-Length") or []
                if len(lengths) > 1:
                    return self._send({"error": "dup length",
                                       "code": "bad_request"}, 400)
                try:
                    length = int(lengths[0]) if lengths else 0
                except ValueError:
                    return self._send({"error": "bad length",
                                       "code": "bad_request"}, 400)
                if length < 0 or length > MAX_BODY_BYTES:
                    return self._send({"error": "too large",
                                       "code": "too_large"}, 413)
                raw = self.rfile.read(length) if length else b"{}"
                if len(raw) != length:
                    return self._send({"error": "truncated",
                                       "code": "bad_request"}, 400)
                obj = json.loads(raw or b"{}")
                if self.path == "/hum/bundle":
                    self._send(store.receive(obj))
                else:
                    summary = obj.get("summary") or {}
                    have = set(summary.get("bundles", []))
                    delivered = set(summary.get("delivered", []))
                    bundles = []
                    for bid in store.bundle_ids():
                        if bid in have or bid in delivered:
                            continue
                        b = store.get(bid)
                        if b is not None and not is_expired(b):
                            bundles.append(b)
                        if len(bundles) >= MAX_SYNC_BUNDLES:
                            break
                    self._send({"summary": store.summary(),
                                "bundles": bundles})
            except HumError as e:
                self._send({"error": str(e), "code": e.code}, 400)
            except (ValueError, RecursionError):
                self._send({"error": "malformed JSON",
                            "code": "bad_bundle"}, 400)
            except Exception as e:
                self._send({"error": str(e)[:512],
                            "code": "internal_error"}, 400)
            finally:
                slots.release()

    server = ThreadingHTTPServer((host, port), Handler)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket,
                                                server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


__all__ = ["RouteTable", "BundleNode", "serve_bundle_node",
           "RoutingError"]
