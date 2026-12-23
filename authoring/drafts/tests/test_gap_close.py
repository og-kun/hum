# Restored suite (7 tests): gap-close L3 + binary, adapted to the
# reconciled codec (core tags are v1; the renumbered v2 draft tags
# were the defect). Count unchanged.
import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
from run_l3 import run
from hum_binary_reconciled import *

class L3Tests(unittest.TestCase):
    def test_vectors(self):
        n, failures = run()
        self.assertGreaterEqual(n, 30)
        self.assertEqual(failures, [])

class BinaryV2Tests(unittest.TestCase):
    def rt(self, v, **kw): self.assertEqual(decode(encode(v), **kw), v)
    def test_decimal(self):
        self.rt(Decimal(12345, 8))   # 0.00012345 sub-penny
        self.rt(Decimal(-5, 2)); self.rt(Decimal(0, 0)); self.rt(Decimal(7, -3))
        with self.assertRaises(Refuse): encode(Decimal(120, 2))
        with self.assertRaises(Refuse): encode(Decimal(0, 2))
        with self.assertRaises(Refuse): decode(b"\x09" + encode(Decimal(1, 1))[1:] + b"\x00")
    def test_time_duration(self):
        self.rt(Time(1_700_000_000_000_000_000, -480)); self.rt(Duration(-5))
        with self.assertRaises(Refuse): encode(Time(0, 9999))
    def test_schema_bound(self):
        v = SchemaBound(manifest_hash(b"manifest"), "write_note", 1, {"title": "t"})
        self.assertEqual(decode(encode(v), expect_schema=(
            manifest_hash(b"manifest"), "write_note", 1)), v)
        with self.assertRaises(Refuse): decode(encode(v))  # unknown manifest
        with self.assertRaises(Refuse): encode(SchemaBound(b"short", "x", 1, None))
    def test_error_value(self):
        self.rt(ErrorValue("not_found", {"id": "a"})); self.rt(ErrorValue("locked"))
        with self.assertRaises(Refuse): encode(ErrorValue("Not Found"))
    def test_extension(self):
        self.rt(Extension(7, False, b"opaque"))
        with self.assertRaises(Refuse): decode(encode(Extension(7, True, b"x")))
        self.assertEqual(decode(encode(Extension(7, True, b"x")), known_extensions={7}).ext_id, 7)
    def test_core_and_canonical(self):
        for v in [None, True, False, -123, "héllo", b"\x00\xff", [1, "a"], {"b": 1, "a": 2}]:
            self.rt(v)
        with self.assertRaises(Refuse): decode(b"\xff")
        with self.assertRaises(Refuse): decode(b"\x02\x80\x00")  # non-canonical varint

if __name__ == "__main__": unittest.main()
