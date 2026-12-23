"""Tests for the codegen IR (hum_ir) and the C target (checklist §8).

Golden hashes pin the pre-IR generator output: the IR refactor must
not change TypeScript/Rust/Go output for the sample manifest, the
empty client, or the compound-types manifest. One deliberate
exception, pinned separately below: TypeScript nested-union types
(``(string|integer)[]``) now map precisely from the IR tree instead
of degrading through the old string-splitting mapper.

The C target compile-verifies with gcc/clang when present
(-std=c11 -Wall -Wextra -Werror) and runs a smoke binary against a
stub transport: wire name/register exact, args JSON escaped,
channel items delivered, NULL required string fails closed.
"""

import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from hum import Param, ToolDef, parse_manifest
from hum_codegen import (
    c_type, generate_c, generate_go, generate_rust,
    generate_typescript, main as codegen_main, ts_type)
from hum_ir import (
    IR_VERSION, build_ir, ir_dumps, ir_from_dict, ir_loads,
    ir_to_dict, manifest_to_ir, parse_type)

ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "examples" / "typescript" / "sample.hum"


def _sha(source):
    return hashlib.sha256(source.encode()).hexdigest()


def _types_tools():
    return [
        ToolDef(
            name="complex", language="hum", register=".kun",
            effect="read",
            params=[Param("a", "string|integer"),
                    Param("b", "array<array<float>>"),
                    Param("c", "(string|integer)[]"),
                    Param("d", "comrads"),
                    Param("e", "boolean", required=False),
                    Param("f", "dict", required=False, default={}),
                    Param("g", "void")],
            returns="string|boolean",
            doc="Complex * / doc\nsecond line"),
        ToolDef(
            name="weird-name", language="hum", register=".chan",
            effect="channel",
            params=[Param("x-y", "int"), Param("type", "string"),
                    Param("2fa", "boolean", required=False)],
            returns="any"),
        ToolDef(name="ping", language="hum", register=".hum",
                effect="read", returns="string"),
    ]


# Pre-IR golden output hashes (captured before the refactor).
GOLDENS = {
    "basic:ts": "fd9f084adcc9a2f02aae622ec267a4214763e1c071331295814e0641291debd0",
    "basic:rust": "9a72d14492b59cf6d4cb9618cd31dc87030127fdec582b0a170b152bd0ed5b73",
    "basic:go": "afa33c1784dafc150ad9e14508c9fd825ad34adc3678c1a2fa02064a31d48350",
    "types:rust": "6676fe2fec45ce6beb36eff348c9d02d3b1c0bcacf1841d71ec0fc77811d00ff",
    "types:go": "6280a1e752e60c4f719dbdafb221a21e34dd6f4e370aa1853da997ae67baa37c",
    "empty:ts": "276d70d84fd08771a90feb3de1534d8c3cd92325a62abf882d902ba40c7cc0bd",
    "empty:rust": "ba6fd65063616ef8b90f25945748da82b6ec5a1e21cc4eef69ab61ee3b8b04eb",
    "empty:go": "788db76faa3caf52da7da3ac96fe55bf63e2c4f808bc67af2a173c4cc5c1e5e8",
}


class TestIRTypeGrammar(unittest.TestCase):
    def test_scalar_array_union_trees(self):
        self.assertEqual(parse_type("string").kind, "scalar")
        self.assertEqual(parse_type("String").name, "string")
        arr = parse_type("array<array<float>>")
        self.assertEqual(arr.kind, "array")
        self.assertEqual(arr.element.kind, "array")
        self.assertEqual(arr.element.element.name, "float")
        self.assertEqual(parse_type("integer[][]").element.element.name,
                         "integer")
        union = parse_type("string|integer[]")
        self.assertEqual(union.kind, "union")
        self.assertEqual([m.kind for m in union.members],
                         ["scalar", "array"])
        nested = parse_type("(string|integer)[]")
        self.assertEqual(nested.kind, "array")
        self.assertEqual(nested.element.kind, "union")
        generic = parse_type("array<string|integer>")
        self.assertEqual(generic.element.kind, "union")
        self.assertEqual(parse_type("(string)").name, "string")
        self.assertEqual(parse_type("").name, "")
        self.assertEqual(parse_type("comrads").name, "comrads")
        self.assertEqual(parse_type("string|integer").raw,
                         "string|integer")

    def test_depth_bound(self):
        with self.assertRaises(ValueError):
            parse_type("array<" * 40 + "string" + ">" * 40)


class TestBuildIR(unittest.TestCase):
    def test_channel_derivation_and_wire_exactness(self):
        client = manifest_to_ir(SAMPLE.read_text())
        by_name = {t.name: t for t in client.tools}
        self.assertTrue(by_name["subscribe_feed"].channel)
        self.assertFalse(by_name["fetch_url"].channel)
        self.assertEqual(by_name["write_note"].register, ".san")
        self.assertEqual(client.ir_version, IR_VERSION)

    def test_duplicates_rejected_once_in_ir(self):
        dup = [ToolDef(name="x", language="hum"),
               ToolDef(name="x", language="hum")]
        with self.assertRaises(ValueError):
            build_ir(dup)
        dup_param = [ToolDef(
            name="x", language="hum",
            params=[Param("a"), Param("a")])]
        with self.assertRaises(ValueError):
            build_ir(dup_param)

    def test_json_round_trip_deterministic(self):
        client = build_ir(_types_tools(), client_name="SampleClient")
        text = ir_dumps(client)
        self.assertEqual(text, ir_dumps(client))
        restored = ir_loads(text)
        self.assertEqual(ir_to_dict(restored), ir_to_dict(client))
        # Emitters accept the restored IR and agree with ToolDef input.
        self.assertEqual(generate_go(restored),
                         generate_go(_types_tools(),
                                     client_name="SampleClient"))
        with self.assertRaises(ValueError):
            ir_from_dict({"ir_version": "hum-ir/999", "tools": []})

    def test_ir_client_name_mismatch_rejected(self):
        client = build_ir([], client_name="Alpha")
        with self.assertRaises(ValueError):
            generate_go(client, client_name="Beta")


class TestGoldenNoRegression(unittest.TestCase):
    def test_goldens(self):
        basic = parse_manifest(SAMPLE.read_text())
        cases = {"basic": basic, "types": _types_tools(), "empty": []}
        gens = {"ts": generate_typescript, "rust": generate_rust,
                "go": generate_go}
        for case, tools in cases.items():
            for lang, gen in gens.items():
                key = f"{case}:{lang}"
                if key in GOLDENS:
                    self.assertEqual(_sha(gen(tools)), GOLDENS[key], key)
                # IR input and ToolDef input generate identically.
                self.assertEqual(gen(build_ir(tools)), gen(tools), key)

    def test_ts_nested_union_precision_is_the_one_change(self):
        # Pre-IR string splitting degraded this to
        # "unknown | Array<unknown>"; the IR tree maps it exactly.
        self.assertEqual(ts_type("(string|integer)[]"),
                         "Array<string | number>")
        self.assertEqual(ts_type("array<string|integer>"),
                         "Array<string | number>")


class TestCTypeMapping(unittest.TestCase):
    def test_scalars_and_catchall(self):
        self.assertEqual(c_type("string"), "const char *")
        self.assertEqual(c_type("integer"), "int64_t")
        self.assertEqual(c_type("number"), "double")
        self.assertEqual(c_type("boolean"), "bool")
        for catchall in ("array", "object", "any", "comrads",
                         "string|integer", "string[]", "void", ""):
            self.assertEqual(c_type(catchall), "const char *", catchall)


class TestCGeneration(unittest.TestCase):
    def test_shape_and_wire_exactness(self):
        source = generate_c(parse_manifest(SAMPLE.read_text()))
        self.assertIn("#ifndef HUM_CLIENT_H", source)
        self.assertIn("hum_client_fetch_url", source)
        self.assertIn("hum_client_stream_subscribe_feed", source)
        self.assertIn('"fetch_url", ".kun"', source)
        self.assertIn('"write_note", ".san"', source)
        self.assertIn('"subscribe_feed", ".chan"', source)
        self.assertEqual(source, generate_c(
            parse_manifest(SAMPLE.read_text())))  # deterministic

    def test_optional_and_keyword_fields(self):
        tools = [ToolDef(
            name="probe", language="hum", register=".kun",
            effect="read",
            params=[Param("register", "string"),
                    Param("limit", "integer", required=False),
                    Param("ratio", "number", required=False),
                    Param("payload", "object", required=False)],
            returns="boolean")]
        source = generate_c(tools)
        self.assertIn("const char * register_;", source)
        self.assertIn("const int64_t * limit;", source)
        self.assertIn("const double * ratio;", source)
        self.assertIn("if (args->limit != NULL)", source)

    def test_collisions_and_bad_client(self):
        tools = [ToolDef(name="read-signal", language="hum"),
                 ToolDef(name="read_signal", language="hum")]
        with self.assertRaises(ValueError):
            generate_c(tools)
        with self.assertRaises(ValueError):
            generate_c([], client_name="!!!")
        with self.assertRaises(ValueError):
            generate_c([], client_name="register")

    def test_cli_lang_c(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "client.h"
            rc = codegen_main([str(SAMPLE), "--lang", "c",
                               "-o", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("hum_client_fetch_url", out.read_text())

    def test_example_drift(self):
        example = ROOT / "examples" / "c" / "client.h"
        if not example.exists():
            self.skipTest("examples/c/client.h not generated yet")
        expected = generate_c(parse_manifest(SAMPLE.read_text()),
                              client_name="SampleClient")
        self.assertEqual(example.read_text(), expected)


_SMOKE_C = r"""
#include "client.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
static char seen_tool[128], seen_reg[32], seen_args[8192];
static int call(void *ctx, const char *tool, const char *reg,
                const char *args, char *out, size_t cap, size_t *len) {
    (void)ctx;
    snprintf(seen_tool, sizeof seen_tool, "%s", tool);
    snprintf(seen_reg, sizeof seen_reg, "%s", reg);
    snprintf(seen_args, sizeof seen_args, "%s", args);
    const char *r = "{\"ok\":true}";
    if (strlen(r) + 1 > cap) return 9;
    memcpy(out, r, strlen(r) + 1); *len = strlen(r);
    return 0;
}
static int items;
static int item(void *ctx, const char *j, size_t n) {
    (void)ctx; (void)j; (void)n; items++; return 0;
}
static int stream(void *ctx, const char *tool, const char *reg,
                  const char *args, hum_client_item_fn fn, void *ictx) {
    (void)ctx;
    snprintf(seen_tool, sizeof seen_tool, "%s", tool);
    snprintf(seen_reg, sizeof seen_reg, "%s", reg);
    snprintf(seen_args, sizeof seen_args, "%s", args);
    if (fn(ictx, "1", 1)) return 5;
    if (fn(ictx, "2", 1)) return 5;
    return 0;
}
int main(void) {
    hum_client c = {0, call, stream};
    char out[256]; size_t len = 0;
    hum_client_fetch_url_args a = {"https://x.test/?q=\"hi\"\n", 1.5};
    assert(hum_client_fetch_url(&c, &a, out, sizeof out, &len) == 0);
    assert(strcmp(seen_tool, "fetch_url") == 0);
    assert(strcmp(seen_reg, ".kun") == 0);
    assert(strcmp(seen_args,
        "{\"url\":\"https://x.test/?q=\\\"hi\\\"\\n\","
        "\"timeout\":1.5}") == 0);
    assert(strcmp(out, "{\"ok\":true}") == 0 && len == strlen(out));
    hum_client_write_note_args w = {"t", "b"};
    assert(hum_client_write_note(&c, &w, out, sizeof out, &len) == 0);
    assert(strcmp(seen_reg, ".san") == 0);
    hum_client_subscribe_feed_args s = {"news"};
    assert(hum_client_stream_subscribe_feed(&c, &s, item, NULL) == 0);
    assert(items == 2 && strcmp(seen_reg, ".chan") == 0);
    hum_client_fetch_url_args bad = {NULL, 1.0};
    assert(hum_client_fetch_url(&c, &bad, out, sizeof out, &len)
           == HUM_CLIENT_ERR_INVALID);
    hum_client_fetch_url_args nan_args = {"u", NAN};
    assert(hum_client_fetch_url(&c, &nan_args, out, sizeof out, &len)
           == HUM_CLIENT_ERR_INVALID);
    printf("C SMOKE OK\n");
    return 0;
}
"""


class TestCCompileVerify(unittest.TestCase):
    def test_compile_and_smoke(self):
        compiler = shutil.which("gcc") or shutil.which("clang") \
            or shutil.which("cc")
        if not compiler:
            self.skipTest("no C compiler on PATH")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "client.h").write_text(
                generate_c(parse_manifest(SAMPLE.read_text())))
            (tmp / "main.c").write_text(_SMOKE_C)
            exe = tmp / "smoke"
            build = subprocess.run(
                [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-o", str(exe), str(tmp / "main.c"), "-lm"],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(exe)], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("C SMOKE OK", run.stdout)

    def test_empty_and_types_compile(self):
        compiler = shutil.which("gcc") or shutil.which("clang") \
            or shutil.which("cc")
        if not compiler:
            self.skipTest("no C compiler on PATH")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, tools in (("empty", []),
                                ("types", _types_tools())):
                header = tmp / f"{name}.h"
                header.write_text(generate_c(tools))
                unit = tmp / f"{name}.c"
                unit.write_text(f'#include "{name}.h"\nint main(void)'
                                " { return 0; }\n")
                build = subprocess.run(
                    [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                     "-fsyntax-only", str(unit)],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(build.returncode, 0,
                                 f"{name}: {build.stderr}")


if __name__ == "__main__":
    unittest.main()
