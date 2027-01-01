import copy, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
from hum_vault import (AuditLog, VaultError, approval_token, open_vault,
                       seal_vault, shamir_join, shamir_split)
from hum_crypto import EncryptionKeypair

class T(unittest.TestCase):
    def setUp(self):
        self.kps = [EncryptionKeypair.generate(n)
                    for n in ("node-a", "node-b", "node-c")]
        self.recs = [k.public_record() for k in self.kps]
        self.secret = b"owner-secret-test"
        self.audit = AuditLog()
    def seal(self, **kw):
        return seal_vault(b"sealed forever", self.recs, 2,
                          owner="owner", audit=self.audit, **kw)
    def tok(self, v): return approval_token(v["manifest"], self.secret)
    def test_shamir(self):
        s = shamir_split(b"\x01"*32, 2, 3)
        self.assertEqual(shamir_join(s[:2]), b"\x01"*32)
        self.assertEqual(shamir_join([s[0], s[2]]), b"\x01"*32)
        self.assertNotEqual(shamir_join(s[:1]), b"\x01"*32)
    def test_roundtrip_k_of_n(self):
        v = self.seal()
        pt = open_vault(v, self.kps, self.secret, self.tok(v),
                        audit=self.audit)
        self.assertEqual(pt, b"sealed forever")
    def test_no_approval_no_open(self):
        v = self.seal()
        with self.assertRaises(VaultError):
            open_vault(v, self.kps, self.secret, "bogus")
    def test_single_use_approval(self):
        v = self.seal(); t = self.tok(v)
        open_vault(v, self.kps, self.secret, t, audit=self.audit)
        with self.assertRaises(VaultError):
            open_vault(v, self.kps, self.secret, t, audit=self.audit)
    def test_tamper_manifest_fails(self):
        v = self.seal(); v["manifest"]["k"] = 1
        with self.assertRaises(VaultError):
            open_vault(v, self.kps, self.secret, self.tok(v))
    def test_tamper_ciphertext_fails(self):
        v = self.seal()
        bad = copy.deepcopy(v)
        s = bad["layers"][-1]["sealed"]["ciphertext"]
        bad["layers"][-1]["sealed"]["ciphertext"] = \
            ("A" if s[0] != "A" else "B") + s[1:]
        with self.assertRaises(Exception):
            open_vault(bad, self.kps, self.secret, self.tok(v))
    def test_threshold_true_any_k_opens(self):
        v = self.seal()  # k=2 of 3: losing one node is survivable
        pt = open_vault(v, self.kps[:2], self.secret, self.tok(v))
        self.assertEqual(pt, b"sealed forever")
        with self.assertRaises(VaultError):  # below k fails closed
            open_vault(v, self.kps[:1], self.secret, self.tok(v))
    def test_passphrase_layer(self):
        v = self.seal(passphrase="correct horse")
        with self.assertRaises(VaultError):
            open_vault(v, self.kps, self.secret, self.tok(v),
                       passphrase="wrong")
        pt = open_vault(v, self.kps, self.secret, self.tok(v),
                        passphrase="correct horse", audit=self.audit)
        self.assertEqual(pt, b"sealed forever")
    def test_audit_chain(self):
        v = self.seal()
        open_vault(v, self.kps, self.secret, self.tok(v), audit=self.audit)
        self.audit.verify()
        self.audit.entries[0]["detail"]["k"] = 99
        with self.assertRaises(VaultError): self.audit.verify()
    def test_bare_blob_refused(self):
        with self.assertRaises(VaultError):
            open_vault({"ct": "x"}, self.kps, self.secret, "x")

if __name__ == "__main__":
    unittest.main(verbosity=2)
