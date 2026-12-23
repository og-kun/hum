# Round-5 adversarial audit: binary/decimal/error-registry drafts.
# Binary v2 remains DRAFT. One value = one byte string, fail-closed.
# (c) 2026 Zachary Scott Nelson (O.G. Interwebs) / ANTE — MIT.
import pathlib
import random
import sys
import tracemalloc
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))
import hum_binary_reconciled as B
import hum_binary_v2 as V2
import hum_decimal as D
import hum_errors as E
import hum_frame as F
from hum_error_registry import REGISTRY, BY_ID, code_for_id, lookup


class LegacyV2CodecIsNotASecondWireFormat(unittest.TestCase):
    def test_v2_module_is_reconciled_codec(self):
        # The renumbered-tag draft silently transplanted values into
        # the reconciled codec: [] -> b"", {} -> [], b"" -> "".
        self.assertIs(V2.Decimal, B.Decimal)
        self.assertIs(V2.SchemaBound, B.SchemaBound)
        self.assertIs(V2.Refuse, B.Refuse)
        for v in ([], {}, b"", "", True, False, 1, [1], {"a": 1}):
            self.assertEqual(V2.encode(v), B.encode(v), repr(v))
            self.assertEqual(B.decode(V2.encode(v)), v)
            self.assertEqual(V2.decode(B.encode(v)), v)

    def test_v2_adversarial_inputs_refuse_structured(self):
        for fn in (
                lambda: V2.decode(b"\x07\x01" * 5000 + b"\x00"),
                lambda: V2.encode(1 << 500),
                lambda: V2.encode({1: "a"}),
                lambda: V2.encode(V2.Decimal(True, 0)),
                lambda: V2.encode(V2.Decimal(1.5, 0)),
                lambda: V2.encode("\ud800"),
                lambda: V2.decode(b"\x05\x01\xff"),
                lambda: V2.decode("abc"),
                lambda: V2.encode(V2.Extension(1, "yes", b"")),
                lambda: V2.encode(V2.SchemaBound(b"\x00" * 32, "", 0,
                                                  None)),
        ):
            with self.assertRaises(B.Refuse):
                fn()

    def test_v2_schema_bound_needs_expectation(self):
        bound = V2.SchemaBound(b"\x01" * 32, "tool", 1, 5)
        with self.assertRaises(B.Refuse):
            V2.decode(V2.encode(bound))
        self.assertEqual(
            V2.decode(V2.encode(bound),
                      expect_schema=(b"\x01" * 32, "tool", 1)), bound)


class EncodeCapsCannotBeBypassed(unittest.TestCase):
    def test_no_private_cap_parameters(self):
        big = b"x" * B.MAX_SIZE
        with self.assertRaises(TypeError):
            B.encode([big, big], _depth=1)
        with self.assertRaises(TypeError):
            B.encode([1] * 5, _counter=[-10 ** 9])

    def test_oversize_refuses_without_materializing_it(self):
        chunk = b"x" * 1_000_000
        tracemalloc.start()
        try:
            with self.assertRaises(B.Refuse) as e:
                B.encode([chunk] * 100)  # 100 MiB if joined first
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(e.exception.code, "binary_too_large")
        self.assertLess(peak, 60 * 1024 * 1024)
        # Same for many huge dict keys: refuse while copying keys,
        # not after holding every key's bytes.
        huge_keys = {("k%03d" % i) + "x" * 1_000_000: None
                     for i in range(100)}
        tracemalloc.start()
        try:
            with self.assertRaises(B.Refuse):
                B.encode(huge_keys)
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 60 * 1024 * 1024)

    def test_exact_value_types_only(self):
        class S(str):
            def encode(self, *a, **k):
                return b"evil"
        class L(list):
            pass
        class I(int):
            pass
        class Fl(float):
            pass
        for bad in (S("a"), L([1]), I(3), Fl(1.5), {S("k"): 1},
                    B.Decimal(I(1), 0), B.Time(I(0), 0)):
            with self.assertRaises(B.Refuse, msg=repr(bad)):
                B.encode(bad)


class SchemaAndExtensionRules(unittest.TestCase):
    def test_tool_name_grammar(self):
        for tool in ("a b", "a\nb", "a\x00b", "../x", "Tool", "9tool",
                     "tool-name", "t" * 257):
            bound = B.SchemaBound(b"\x00" * 32, tool, 1, None)
            with self.assertRaises(B.Refuse, msg=repr(tool)):
                B.encode(bound)
            self.assertFalse(
                B.verify_schema_bound(bound, b"\x00" * 32, tool, 1))
        # Hand-built wire bytes with a control-char tool refuse too.
        raw = b"\x0c" + b"\x00" * 32 + b"\x03a\nb\x01\x00"
        with self.assertRaises(B.Refuse):
            B.decode(raw, known_schemas=[(b"\x00" * 32, "a\nb", 1)])

    def test_private_extension_never_critical(self):
        # Draft rule: private/experimental ids >= 0x8000 are never
        # critical in public peers, even if a caller claims to know
        # the id.
        with self.assertRaises(B.Refuse):
            B.encode(B.Extension(0x8000, True, b"x"))
        raw = b"\x0e" + B._varint(0x8000) + b"\x01\x01x"
        with self.assertRaises(B.Refuse) as e:
            B.decode(raw, known_extensions={0x8000})
        self.assertEqual(e.exception.code,
                         "unknown_critical_extension")
        # Non-critical private extension stays opaque-preserved.
        v = B.Extension(0x8000, False, b"x")
        self.assertEqual(B.decode(B.encode(v)), v)


class DecimalExactness(unittest.TestCase):
    def test_literal_ascii_no_whitespace(self):
        for bad in ("١.٥", "１２", " 1.5 ", "\t1.5\n", "1d٢:half_even"):
            with self.assertRaises(B.Refuse, msg=repr(bad)):
                D.parse_literal(bad)
        self.assertEqual(D.parse_literal("1.50"), B.Decimal(15, 1))

    def test_noncanonical_operands_arithmetic_exact(self):
        # Hand-built non-canonical Decimals must not false-refuse or
        # silently change value: arithmetic normalizes first.
        self.assertEqual(D.mul(B.Decimal(100, 30), B.Decimal(1, 1)),
                         B.Decimal(1, 29))
        self.assertEqual(D.normalize(B.Decimal(10 ** 10, -20)),
                         B.Decimal(1, -30))
        self.assertEqual(
            D.mul(B.Decimal(10 ** 10, -20), B.Decimal(1, 30)),
            B.Decimal(1, 0))
        self.assertEqual(D.assign(B.Decimal(0, 5), 2), B.Decimal(0, 0))
        self.assertEqual(D.add(B.Decimal(100, 2), B.Decimal(0, 5)),
                         B.Decimal(1, 0))

    def test_exact_decimal_fields(self):
        class I(int):
            pass
        with self.assertRaises(B.Refuse):
            D.add(B.Decimal(I(1), 0), B.Decimal(1, 0))


class FrameDiscipline(unittest.TestCase):
    def test_flags_exact_int_zero_only(self):
        for bad in (False, 0.0, "", None, "0"):
            with self.assertRaises(F.FrameRefuse, msg=repr(bad)):
                F.frame(1, flags=bad)
        with self.assertRaises(F.FrameRefuse):
            F.frame(1, flags=1)
        self.assertEqual(F.unframe(F.frame(1, flags=0))[2], 1)

    def test_signing_bytes_schema_bound_with_expectation(self):
        bound = B.SchemaBound(b"\x01" * 32, "tool", 1, 5)
        framed = F.frame(bound)
        with self.assertRaises(F.FrameRefuse):
            F.signing_bytes(framed)  # unknown manifest: fail closed
        self.assertEqual(
            F.signing_bytes(
                framed, expect_schema=(b"\x01" * 32, "tool", 1)),
            B.signing_bytes(bound, version=2))

    def test_bare_and_framed_defect_codes_agree(self):
        with self.assertRaises(F.FrameRefuse) as e:
            F.unframe(B.encode("hello")[:-1])  # bare truncated
        self.assertEqual(e.exception.code, "frame_truncated")
        with self.assertRaises(F.FrameRefuse) as e:
            F.unframe(B"HUMB\x02")  # header only
        self.assertEqual(e.exception.code, "frame_truncated")


class ErrorRegistryStability(unittest.TestCase):
    def test_binary_codes_registered_append_only(self):
        for code in ("bad_binary_frame", "binary_bad_tag",
                     "binary_bad_utf8", "binary_float",
                     "binary_int_range", "binary_noncanonical",
                     "binary_too_deep", "binary_too_large",
                     "binary_trailing", "binary_truncated",
                     "binary_type"):
            entry = lookup(code)
            self.assertGreaterEqual(entry["id"], 31, code)
            self.assertEqual(code_for_id(entry["id"]), code)
        ids = [v[0] for v in REGISTRY.values()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(sorted(ids), list(range(len(ids))))
        # Pre-existing ids never renumber.
        self.assertEqual(lookup("ok")["id"], 0)
        self.assertEqual(lookup("malformed_cap")["id"], 30)

    def test_registry_immutable_and_type_strict(self):
        with self.assertRaises(TypeError):
            REGISTRY["evil"] = (999, "error", False, "frame")
        with self.assertRaises(TypeError):
            BY_ID[999] = "evil"

        class S(str):
            pass
        with self.assertRaises(ValueError):
            lookup(S("ok"))

    def test_shim_exports_no_import_pollution(self):
        self.assertFalse(hasattr(E, "math"))
        self.assertFalse(hasattr(E, "threading"))
        self.assertTrue(hasattr(E, "ERROR_CODES"))
        self.assertEqual(E.lookup("binary_bad_tag")["code"],
                         "binary_bad_tag")


class MutationFuzz(unittest.TestCase):
    def test_mutations_refuse_or_reencode_identical(self):
        vals = [None, True, 1, -5, 1.5, "héllo", b"\x00\xff",
                [1, "a", [B.Decimal(15, 1)]],
                {"b": 1, "a": [True, None]},
                B.Time(123, -60), B.Duration(-9),
                B.ErrorValue("bad_args", {"x": 1}),
                B.Extension(7, False, b"zz"),
                B.SchemaBound(b"\x02" * 32, "tool", 3,
                              {"amount": B.Decimal(101, 2)})]
        rng = random.Random(20261223)
        for v in vals:
            data = B.encode(v)
            for _ in range(400):
                m = bytearray(data)
                for _ in range(rng.randint(1, 3)):
                    op = rng.randrange(3)
                    if op == 0 and m:
                        m[rng.randrange(len(m))] = rng.randrange(256)
                    elif op == 1 and m:
                        del m[rng.randrange(len(m))]
                    else:
                        m.insert(rng.randrange(len(m) + 1),
                                 rng.randrange(256))
                try:
                    out = B.decode(
                        bytes(m), known_extensions={7},
                        known_schemas=[(b"\x02" * 32, "tool", 3)])
                except B.Refuse:
                    continue
                self.assertEqual(B.encode(out), bytes(m))


if __name__ == "__main__":
    unittest.main()
