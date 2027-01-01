import copy, os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
import hum_vault_pq as pq
from hum_vault import AuditLog, VaultError, approval_token, seal_vault
from hum_crypto import EncryptionKeypair

@unittest.skipUnless(pq.PQ_AVAILABLE,
                     "vetted ML-KEM lib absent — fail-closed tests only")
class T(unittest.TestCase):
    def setUp(self):
        self.kps = [pq.HybridKeypair.generate(n)
                    for n in ("node-a", "node-b", "node-c")]
        self.recs = [k.public_record() for k in self.kps]
        self.secret = b"owner-secret-test"
        self.audit = AuditLog()
    def seal(self):
        return pq.seal_vault_pq(b"sealed forever, post-quantum",
                                self.recs, 2, owner="owner",
                                audit=self.audit)
    def tok(self, v): return approval_token(v["manifest"], self.secret)

    def test_hybrid_payload_roundtrip(self):
        s = pq.hybrid_seal(self.recs[0], b"share-bytes", aad=b"mh")
        self.assertEqual(self.kps[0].open(s, aad=b"mh"), b"share-bytes")
        with self.assertRaises(VaultError):  # wrong AAD
            self.kps[0].open(s, aad=b"other")
    def test_wrong_identity_refused(self):
        s = pq.hybrid_seal(self.recs[0], b"x")
        with self.assertRaises(VaultError):
            self.kps[1].open(s)
    def test_tamper_mlkem_ct_fails(self):
        s = pq.hybrid_seal(self.recs[0], b"x")
        bad = copy.deepcopy(s)
        c = bad["mlkem1024_ct"]
        bad["mlkem1024_ct"] = ("A" if c[10] != "A" else "B") + c[1:] \
            if False else c[:10] + ("A" if c[10] != "A" else "B") + c[11:]
        with self.assertRaises(VaultError):
            self.kps[0].open(bad)
    def test_tamper_x25519_leg_fails(self):
        s = pq.hybrid_seal(self.recs[0], b"x")
        bad = copy.deepcopy(s)
        c = bad["x25519_eph_pub"]
        bad["x25519_eph_pub"] = ("A" if c[0] != "A" else "B") + c[1:]
        with self.assertRaises(Exception):
            self.kps[0].open(bad)
    def test_v1_record_downgrade_refused(self):
        v1rec = EncryptionKeypair.generate("node-a").public_record()
        with self.assertRaises(VaultError):
            pq.hybrid_seal(v1rec, b"x")
        with self.assertRaises(VaultError):
            pq.seal_vault_pq(b"x", [v1rec], 1, owner="owner")
    def test_vault_roundtrip_k_of_n(self):
        v = self.seal()
        self.assertEqual(v["manifest"]["v"], 2)
        pt = pq.open_vault_pq(v, self.kps, self.secret, self.tok(v),
                              audit=self.audit)
        self.assertEqual(pt, b"sealed forever, post-quantum")
    def test_no_approval_no_open_and_single_use(self):
        v = self.seal()
        with self.assertRaises(VaultError):
            pq.open_vault_pq(v, self.kps, self.secret, "bogus")
        pq.open_vault_pq(v, self.kps, self.secret, self.tok(v),
                         audit=self.audit)
        with self.assertRaises(VaultError):
            pq.open_vault_pq(v, self.kps, self.secret, self.tok(v),
                             audit=self.audit)
    def test_threshold_true_any_k_opens(self):
        v = self.seal()
        pt = pq.open_vault_pq(v, self.kps[:2], self.secret, self.tok(v))
        self.assertEqual(pt, b"sealed forever, post-quantum")
        with self.assertRaises(VaultError):
            pq.open_vault_pq(v, self.kps[:1], self.secret, self.tok(v))
    def test_v1_vault_refused_by_pq_open(self):
        v1kps = [EncryptionKeypair.generate(n)
                 for n in ("node-a", "node-b", "node-c")]
        v1 = seal_vault(b"old", [k.public_record() for k in v1kps], 2,
                        owner="owner")
        with self.assertRaises(VaultError):
            pq.open_vault_pq(v1, self.kps, self.secret,
                             approval_token(v1["manifest"], self.secret))
    def test_reseal_v1_to_v2(self):
        v1kps = [EncryptionKeypair.generate(n)
                 for n in ("node-a", "node-b", "node-c")]
        v1 = seal_vault(b"harvest me not",
                        [k.public_record() for k in v1kps], 2,
                        owner="owner", audit=self.audit)
        v2 = pq.reseal_vault(
            v1, old_keypairs=v1kps, owner_secret=self.secret,
            token=approval_token(v1["manifest"], self.secret),
            new_recipients=self.recs, k=2, owner="owner",
            audit=self.audit)
        self.assertEqual(v2["manifest"]["v"], 2)
        pt = pq.open_vault_pq(v2, self.kps, self.secret, self.tok(v2),
                              audit=self.audit)
        self.assertEqual(pt, b"harvest me not")
        events = [e["event"] for e in self.audit.entries]
        self.assertIn("vault.reseal", events)
        self.audit.verify()

class FailClosed(unittest.TestCase):
    def test_missing_lib_fails_closed_no_downgrade(self):
        orig = pq.PQ_AVAILABLE
        pq.PQ_AVAILABLE = False
        try:
            with self.assertRaises(VaultError):
                pq.HybridKeypair.generate("node-a")
            with self.assertRaises(VaultError):
                pq.seal_vault_pq(b"x", [], 1, owner="owner")
            with self.assertRaises(VaultError):
                pq.open_vault_pq({}, [], b"s", "t")
        finally:
            pq.PQ_AVAILABLE = orig

if __name__ == "__main__":
    unittest.main(verbosity=2)
