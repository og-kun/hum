"""v2.2 bundle routing + transport binding tests."""
import unittest

from hum_bundle import BundleStore, BundleError
from hum_identity import MachineIdentity
from hum_routing import BundleNode, RouteTable, serve_bundle_node, \
    RoutingError

ENV = {"hum": "0.2", "from": "a", "tool": "ping", "args": {}}


def node(name, identity=None):
    return BundleNode(BundleStore(name, identity=identity))


class RouteTableTest(unittest.TestCase):
    def test_dijkstra_cheapest_path(self):
        rt = RouteTable("a")
        rt.add_link("a", "b", 5); rt.add_link("a", "c", 1)
        rt.add_link("c", "b", 1); rt.add_link("b", "d", 1)
        d = rt.decide("d")
        self.assertEqual(d["path"], ["a", "c", "b", "d"])
        self.assertEqual(d["next_hop"], "c")
        self.assertEqual(d["cost"], 3.0)

    def test_no_route_and_local_and_static(self):
        rt = RouteTable("a")
        self.assertIsNone(rt.decide("nowhere"))
        self.assertEqual(rt.decide("a")["reason"], "local")
        rt.add_static("x", "y")
        self.assertEqual(rt.decide("x")["next_hop"], "y")

    def test_bad_inputs(self):
        rt = RouteTable("a")
        with self.assertRaises(RoutingError):
            rt.add_link("a", "a")
        with self.assertRaises(RoutingError):
            rt.add_link("a", "b", -1)


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.shutdown()

    def serve(self, n):
        srv, port = serve_bundle_node(n)
        self.servers.append(srv)
        return f"http://127.0.0.1:{port}"

    def test_three_node_routed_delivery(self):
        a, b, c = node("a"), node("b"), node("c")
        a.add_peer("b", self.serve(b))
        b.add_peer("c", self.serve(c))
        a.routes.add_link("b", "c", 1)
        bundle = a.store.create("c", ENV)
        r = a.forward_next()
        self.assertEqual(r["status"], "stored")
        self.assertEqual(r["decision"]["path"], ["a", "b", "c"])
        r2 = b.forward_next()
        self.assertEqual(r2["status"], "delivered")
        self.assertEqual(r2["payload"], ENV)

    def test_custody_transfer_over_wire(self):
        ia = MachineIdentity.generate("a")
        ib = MachineIdentity.generate("b")
        a, b = node("a", ia), node("b", ib)
        a.add_peer("b", self.serve(b))
        a.opportunistic = True
        bundle = a.store.create("z", ENV, custody=True)
        self.assertIn(bundle["bundle_id"], a.store)
        r = a.forward_next()
        self.assertEqual(r.get("custody"), "transferred")
        self.assertNotIn(bundle["bundle_id"], a.store)
        self.assertIn(bundle["bundle_id"], b.store)

    def test_no_route_retains_bundle(self):
        a = node("a")
        bundle = a.store.create("far", ENV, custody=True)
        r = a.forward_next()
        self.assertEqual(r["status"], "no_route")
        self.assertIn(bundle["bundle_id"], a.store)

    def test_peer_down_retains_bundle(self):
        a = node("a")
        a.add_peer("b", "http://127.0.0.1:1")
        bundle = a.store.create("b", ENV)
        r = a.forward_next(timeout=2)
        self.assertEqual(r["status"], "transport_unreachable")
        self.assertIn(bundle["bundle_id"], a.store)

    def test_sync_over_wire(self):
        a, b = node("a"), node("b")
        a.add_peer("b", self.serve(b))
        a.store.create("c", ENV)
        b.store.create("d", ENV)
        r = a.sync_with_url("b")
        self.assertEqual((r["sent"], r["received"]), (1, 1))
        self.assertEqual(len(a.store), 2)
        self.assertEqual(len(b.store), 2)
        r2 = a.sync_with_url("b")
        self.assertEqual((r2["sent"], r2["received"]), (0, 0))

    def test_tampered_bundle_refused_over_wire(self):
        a, b = node("a"), node("b")
        a.add_peer("b", self.serve(b))
        bundle = a.store.create("c", ENV)
        bundle["destination"] = "evil"
        with self.assertRaises(BundleError):
            a.send_bundle("b", bundle)


if __name__ == "__main__":
    unittest.main()
