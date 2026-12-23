# Round-7 closure tests: execution-boundary authenticity.
# (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
import humc
import policy_translation as PT
from hum_toctou import SnapshotStore, TwoPhaseGate, LocalAssertedTransport

SRC = """
agent test base 9
owner alice
owner approval exact-args single-use
.san move_value(amount: integer) { write } [guard amount<=state.balance]
.san get_secret(id: string) -> object { read } [effect read]
.san frobnicate(x: integer) -> object { frobnicate } [effect write]
.san ping_note(body: string) { write } [stateless, effect write]
"""

class Round7(unittest.TestCase):
    def setUp(self):
        self.doc = humc.compile_source(SRC)
        self.auth = humc.OwnerAuthority("alice")

    def test_unknown_verb_gated_write(self):
        tool = [t for t in self.doc["tools"]
                if t["name"] == "frobnicate"][0]
        self.assertEqual(tool["effect"], "write")
        pol = self.doc["policy"]["frobnicate"]
        self.assertEqual(pol["effect_override"]["declared"], "write")

    def test_san_read_requires_approval(self):
        ok, code, _ = humc.simulate_call(
            self.doc, "get_secret", {"id": "a"}, humc.AuditLog(),
            state={}, state_version=1)
        self.assertFalse(ok)
        self.assertEqual(code, "approval_required")

    def test_simulate_stale_snapshot_refused_grant_unspent(self):
        args = {"amount": 10}
        grant = self.auth.issue(self.doc, "move_value", args, "alice")
        ok, code, _ = humc.simulate_call(
            self.doc, "move_value", args, humc.AuditLog(),
            approval=grant, authority=self.auth)
        self.assertEqual((ok, code), (False, "stale_snapshot"))
        ok, code, _ = humc.simulate_call(
            self.doc, "move_value", args, humc.AuditLog(),
            approval=grant, authority=self.auth,
            state={"balance": 100}, state_version=1)
        self.assertTrue(ok, code)

    def test_stateless_needs_no_snapshot(self):
        args = {"body": "hi"}
        grant = self.auth.issue(self.doc, "ping_note", args, "alice")
        ok, code, _ = humc.simulate_call(
            self.doc, "ping_note", args, humc.AuditLog(),
            approval=grant, authority=self.auth)
        self.assertTrue(ok, code)

    def test_snapshot_store_cas_domain_single_use(self):
        store = SnapshotStore()
        snap = store.issue({"balance": 100})
        self.assertTrue(store.verify(snap))
        self.assertTrue(store.cas(snap))
        self.assertFalse(store.cas(snap))  # spent domain-wide
        forged = type(snap)(snap.store_id, snap.version + 1,
                            snap.state_hash, snap.observed_ns,
                            snap.state, snap._mac)
        self.assertFalse(store.verify(forged))

    def test_translation_commits_stateless(self):
        st = PT.translate(self.doc, "ping_note")
        self.assertTrue(st["stateless"])
        sol = PT.translate_solidity(self.doc, "ping_note",
                                    state_index={},
                                    max_state_age_blocks=0)
        self.assertTrue(sol["header"]["stateless"])
        self.assertTrue(PT.verify_solidity(
            self.doc, "ping_note", sol, state_index={},
            max_state_age_blocks=0))

    def test_cli_defaults_fail_closed(self):
        import os, tempfile
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "x.hum")
            pathlib.Path(path).write_text(SRC)
            # No --audit: refuse before running anything.
            self.assertNotEqual(humc.main(
                ["call", path, "ping_note",
                 "--args", '{"body":"hi"}']), 0)
            # --approve-as without explicit transport: refuse.
            self.assertNotEqual(humc.main(
                ["call", path, "ping_note", "--audit", "ephemeral",
                 "--approve-as", "alice",
                 "--args", '{"body":"hi"}']), 0)

if __name__ == "__main__":
    unittest.main()
