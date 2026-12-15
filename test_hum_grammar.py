"""Tests for hum_grammar and grammar/hum.gbnf.

No llama.cpp binary is assumed or invoked: nothing here proves a
given llama.cpp build accepts these grammars. What is proven:
validate_gbnf() finds both grammars structurally clean, and a small
matcher over the parsed grammar (below) accepts the calls/manifests
it should and rejects wrong tools, wrong types, missing required
arguments, and wrong registers. Test against your llama.cpp build
before relying on it -- see docs/GBNF.md.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from hum import Param, ToolDef, parse_manifest
from hum_grammar import _parse_gbnf, generate_gbnf, main, validate_gbnf

HERE = Path(__file__).resolve().parent
STATIC = HERE / "grammar" / "hum.gbnf"

MANIFEST = """\
.kun fetch_url(url: string, timeout: number) -> string { fetch a page }
.san write_file(path: string, content: string) -> boolean { write file }
.chan subscribe_feed(topic: string) -> object { subscribe }
"""

# Hand-built tools: optional params (incl. interleaved), every type,
# a no-param tool, and a domain type name.
TOOLS = [
    ToolDef(name="fetch_url", language="hum", register=".kun",
            params=[Param("url", "string"),
                    Param("timeout", "number", required=False)],
            returns="string", doc="fetch a page"),
    ToolDef(name="search", language="hum", register=".kun",
            params=[Param("query", "string"),
                    Param("limit", "integer", required=False),
                    Param("exact", "boolean", required=True)],
            returns="array"),
    ToolDef(name="write_file", language="hum", register=".san",
            params=[Param("path", "string"), Param("content", "string")],
            returns="boolean"),
    ToolDef(name="configure", language="hum", register=".hum",
            params=[Param("options", "object"), Param("tags", "array"),
                    Param("payload", "comrads")],
            returns="any"),
    ToolDef(name="ping", language="hum", register=".chan",
            params=[], returns="any"),
]


def accepts(grammar_text, sample):
    """Match sample against the grammar's root rule.

    A tiny set-of-positions matcher over hum_grammar's parsed form.
    It assumes no left recursion and no repetition of a nullable
    element, both true of the grammars generated/shipped here; it is
    a test oracle, not a general GBNF engine.
    """
    rules, problems = _parse_gbnf(grammar_text)
    assert not problems, problems
    memo, active = {}, set()

    def match_rule(name, pos):
        key = (name, pos)
        if key in memo:
            return memo[key]
        if key in active:  # left-recursion cut; see docstring
            return set()
        active.add(key)
        out = set()
        for alt in rules[name]:
            out |= match_seq(alt, pos)
        active.discard(key)
        memo[key] = out
        return out

    def match_seq(seq, pos):
        positions = {pos}
        for element in seq:
            nxt = set()
            for p in positions:
                nxt |= match_element(element, p)
            positions = nxt
            if not positions:
                break
        return positions

    def match_element(element, pos):
        kind = element[0]
        if kind == "lit":
            lit = element[1]
            return {pos + len(lit)} if sample.startswith(lit, pos) else set()
        if kind == "class":
            if pos >= len(sample):
                return set()
            _, negated, ranges = element
            inside = any(lo <= ord(sample[pos]) <= hi
                         for lo, hi in ranges)
            return {pos + 1} if inside != negated else set()
        if kind == "ref":
            return match_rule(element[1], pos)
        if kind == "group":
            out = set()
            for alt in element[1]:
                out |= match_seq(alt, pos)
            return out
        if kind == "rep":
            _, inner, lo, hi = element
            out = {pos} if lo == 0 else set()
            frontier, count = {pos}, 0
            while frontier and (hi is None or count < hi):
                nxt = set()
                for p in frontier:
                    nxt |= {q for q in match_element(inner, p) if q > p}
                count += 1
                if count >= lo:
                    out |= nxt
                frontier = nxt
            return out
        raise AssertionError(f"unknown element {element!r}")

    return len(sample) in match_rule("root", 0)


class TestStaticGrammar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = STATIC.read_text(encoding="utf-8")

    def test_validates_clean(self):
        self.assertEqual(validate_gbnf(self.text), [])

    def test_root_covers_manifest_and_envelope(self):
        self.assertIn("root ::= ws (manifest | envelope) ws", self.text)
        for rule in ("register", "name", "params", "type", "returns",
                     "doc-body", "json-string", "json-number",
                     "json-boolean", "json-null", "json-array",
                     "json-object", "ws"):
            self.assertIn(f"\n{rule} ::=", self.text, rule)
        for register in (".san", ".kun", ".chan", ".hum"):
            self.assertIn(f'"{register}"', self.text)

    def test_accepts_manifest_and_envelope(self):
        self.assertTrue(accepts(self.text, MANIFEST))
        self.assertTrue(accepts(
            self.text,
            '{"hum":"0.2","from":"machine-a","tool":"fetch_url",'
            '"args":{"url":"https://example.com"},"register":".kun",'
            '"base":9}'))
        # Extra envelope fields and nested args are allowed statically.
        self.assertTrue(accepts(
            self.text,
            '{"hum": "0.1", "from": "m", "tool": "anything", '
            '"args": {"a": [1, true, null, {"b": "c"}]}, '
            '"register": ".san", "base": 36, "cell": 80, "ts": 1.5}'))

    def test_rejects_bad_register_and_shape(self):
        self.assertFalse(accepts(
            self.text, ".xyz fetch_url(url: string) -> string\n"))
        self.assertFalse(accepts(
            self.text,
            '{"hum":"0.2","from":"m","tool":"fetch_url","args":{},'
            '"register":".xyz","base":9}'))
        self.assertFalse(accepts(  # base out of 2..36
            self.text,
            '{"hum":"0.2","from":"m","tool":"t","args":{},'
            '"register":".kun","base":99}'))
        self.assertFalse(accepts(self.text, "fetch_url(url: string)\n"))
        self.assertFalse(accepts(self.text, ""))


class TestGeneratedCall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = generate_gbnf(TOOLS, mode="call")

    def test_validates_clean_all_modes(self):
        for mode in ("call", "manifest", "both"):
            self.assertEqual(
                validate_gbnf(generate_gbnf(TOOLS, mode=mode)), [], mode)
        self.assertEqual(
            validate_gbnf(generate_gbnf(parse_manifest(MANIFEST))), [])

    def test_tool_names_are_exact_literals(self):
        for tool in TOOLS:
            self.assertIn(f'\\"{tool.name}\\"', self.text)
        # No generic tool-name string rule to hallucinate into.
        self.assertNotIn("tool-field", self.text)

    def test_register_bound_to_tool(self):
        write = [ln for ln in self.text.splitlines()
                 if ln.startswith("call-2-write-file")][0]
        self.assertIn('\\".san\\"', write)
        self.assertNotIn('\\".kun\\"', write)

    def test_type_rules_referenced_per_param(self):
        expect = {
            "pair-0-0-url": "json-string",
            "pair-0-1-timeout": "json-number",
            "pair-1-1-limit": "json-integer",
            "pair-1-2-exact": "json-boolean",
            "pair-3-0-options": "json-object",
            "pair-3-1-tags": "json-array",
            "pair-3-2-payload": "json-value",  # domain type -> any
        }
        for rule, value_rule in expect.items():
            line = [ln for ln in self.text.splitlines()
                    if ln.startswith(rule + " ::=")][0]
            self.assertTrue(line.endswith(value_rule), line)

    def test_required_vs_optional_encoding(self):
        # Required url: start-0 has no skip branch.
        start0 = [ln for ln in self.text.splitlines()
                  if ln.startswith("args-0-fetch-url-start-0 ::=")][0]
        self.assertNotIn("|", start0)
        # Optional timeout: sep-1 alternates emit with skip.
        sep1 = [ln for ln in self.text.splitlines()
                if ln.startswith("args-0-fetch-url-sep-1 ::=")][0]
        self.assertIn('("," ws pair-0-1-timeout', sep1)
        self.assertIn("| args-0-fetch-url-sep-2)", sep1)

    def test_accepts_valid_calls(self):
        ok = [
            '{"hum":"0.2","from":"machine-a","tool":"fetch_url",'
            '"args":{"url":"https://example.com","timeout":2.5},'
            '"register":".kun","base":9}',
            # optional timeout omitted
            '{"hum":"0.2","from":"machine-a","tool":"fetch_url",'
            '"args":{"url":"https://example.com"},'
            '"register":".kun","base":9}',
            # interleaved optional limit omitted, required exact kept
            '{"hum":"0.2","from":"m","tool":"search",'
            '"args":{"query":"hum","exact":true},'
            '"register":".kun","base":2}',
            '{"hum":"0.2","from":"m","tool":"search",'
            '"args":{"query":"hum","limit":3,"exact":false},'
            '"register":".kun","base":36}',
            '{"hum":"0.2","from":"m","tool":"ping","args":{},'
            '"register":".chan","base":9}',
            '{"hum":"0.2","from":"m","tool":"configure",'
            '"args":{"options":{"a":1},"tags":["x"],"payload":null},'
            '"register":".hum","base":9}',
        ]
        for sample in ok:
            self.assertTrue(accepts(self.text, sample), sample)

    def test_rejects_invalid_calls(self):
        bad = [
            # unknown tool
            '{"hum":"0.2","from":"m","tool":"fetch_signl",'
            '"args":{"url":"x"},"register":".kun","base":9}',
            # missing required url
            '{"hum":"0.2","from":"m","tool":"fetch_url",'
            '"args":{"timeout":1},"register":".kun","base":9}',
            # wrong type: timeout as string (receiver would coerce;
            # the grammar is deliberately stricter)
            '{"hum":"0.2","from":"m","tool":"fetch_url",'
            '"args":{"url":"x","timeout":"5"},'
            '"register":".kun","base":9}',
            # wrong type: integer limit as float
            '{"hum":"0.2","from":"m","tool":"search",'
            '"args":{"query":"q","limit":1.5,"exact":true},'
            '"register":".kun","base":9}',
            # extra argument
            '{"hum":"0.2","from":"m","tool":"ping",'
            '"args":{"extra":1},"register":".chan","base":9}',
            # right tool, wrong register (write tool as .kun)
            '{"hum":"0.2","from":"m","tool":"write_file",'
            '"args":{"path":"p","content":"c"},'
            '"register":".kun","base":9}',
            # another tool's args under this tool's name
            '{"hum":"0.2","from":"m","tool":"fetch_url",'
            '"args":{"path":"p","content":"c"},'
            '"register":".kun","base":9}',
            # trailing comma / truncated output
            '{"hum":"0.2","from":"m","tool":"ping","args":{},'
            '"register":".chan","base":9,}',
            '{"hum":"0.2","from":"m","tool":"pin',
        ]
        for sample in bad:
            self.assertFalse(accepts(self.text, sample), sample)


class TestGeneratedManifestAndBoth(unittest.TestCase):
    def test_manifest_mode(self):
        text = generate_gbnf(TOOLS, mode="manifest")
        self.assertIn("root ::= ws manifest ws", text)
        self.assertTrue(accepts(
            text,
            ".kun fetch_url(url: string, timeout: number) -> string "
            "{ fetch a page }\n"
            ".san write_file(path: string, content: string) "
            "-> boolean { write file }\n"))
        self.assertTrue(accepts(text, ".chan ping\n"))
        self.assertTrue(accepts(text, ".chan ping() -> any { alive }\n"))
        for bad in (
                ".kun fetch_url(url: integer, timeout: number) "
                "-> string\n",                    # wrong param type
                ".san fetch_url(url: string, timeout: number) "
                "-> string\n",                    # wrong register
                ".kun fetch_signl(url: string) -> string\n",  # unknown
                ".kun fetch_url(url: string) -> string\n",    # dropped
                # a declared param
                ):
            self.assertFalse(accepts(text, bad), bad)

    def test_both_mode_root_alternates(self):
        text = generate_gbnf(TOOLS, mode="both")
        self.assertIn("root ::= ws (manifest | envelope) ws", text)
        self.assertTrue(accepts(text, ".chan ping { alive }\n"))
        self.assertTrue(accepts(
            text,
            '{"hum":"0.2","from":"m","tool":"ping","args":{},'
            '"register":".chan","base":9}'))

    def test_similar_names_get_distinct_rules(self):
        tools = [ToolDef(name="fetch_url", language="hum"),
                 ToolDef(name="fetch-url", language="hum")]
        text = generate_gbnf(tools)
        self.assertEqual(validate_gbnf(text), [])
        self.assertIn("call-0-fetch-url", text)
        self.assertIn("call-1-fetch-url", text)


class TestValidate(unittest.TestCase):
    def test_clean_minimal(self):
        self.assertEqual(validate_gbnf('root ::= "x" [0-9]*\n'), [])

    def test_catches_dangling_ref(self):
        problems = validate_gbnf("root ::= missing-rule\n")
        self.assertTrue(any("undefined rule 'missing-rule'" in p
                            for p in problems), problems)

    def test_catches_duplicate(self):
        problems = validate_gbnf('root ::= "x"\nroot ::= "y"\n')
        self.assertTrue(any("duplicate rule 'root'" in p
                            for p in problems), problems)

    def test_catches_missing_root(self):
        problems = validate_gbnf('foo ::= "x"\n')
        self.assertTrue(any("missing root" in p for p in problems),
                        problems)

    def test_catches_unbalanced(self):
        for text in ('root ::= "x\n',          # unterminated literal
                     'root ::= ("x"\n',        # unbalanced (
                     'root ::= "x")\n',        # unbalanced )
                     "root ::= [a-\n"):        # unterminated class
            self.assertTrue(validate_gbnf(text), text)

    def test_catches_other_mistakes(self):
        cases = {
            "root ::= | \"x\"\n": "empty alternative",
            "root_name ::= \"x\"\n": "contains '_'",
            "root ::= \"x\" **\n": "double repetition",
            "root ::= \"x\"{3,2}\n": "min greater than max",
            "": "empty",
        }
        for text, needle in cases.items():
            problems = validate_gbnf(text)
            self.assertTrue(any(needle in p for p in problems),
                            (text, problems))


class TestGenerateErrors(unittest.TestCase):
    def test_bad_inputs_raise(self):
        with self.assertRaises(ValueError):
            generate_gbnf([])
        with self.assertRaises(ValueError):
            generate_gbnf(TOOLS, mode="sideways")
        with self.assertRaises(ValueError):
            generate_gbnf([TOOLS[0], TOOLS[0]])
        with self.assertRaises(ValueError):
            generate_gbnf([ToolDef(name="x", language="hum",
                                   register=".xyz")])
        with self.assertRaises(ValueError):
            generate_gbnf([ToolDef(
                name="x", language="hum",
                params=[Param("a"), Param("a")])])


class TestCLI(unittest.TestCase):
    def test_generate_and_check_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "tools.hum"
            out = Path(tmp) / "tools.gbnf"
            manifest.write_text(MANIFEST, encoding="utf-8")
            self.assertEqual(
                main([str(manifest), "--mode", "both", "-o", str(out)]),
                0)
            self.assertEqual(
                validate_gbnf(out.read_text(encoding="utf-8")), [])
            self.assertEqual(main(["--check", str(out)]), 0)
            self.assertEqual(main(["--check", str(STATIC)]), 0)

            bad = Path(tmp) / "bad.gbnf"
            bad.write_text("root ::= nowhere\n", encoding="utf-8")
            self.assertEqual(main(["--check", str(bad)]), 1)
            self.assertEqual(
                main([str(Path(tmp) / "missing.hum")]), 2)

    def test_module_invocation_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "tools.hum"
            manifest.write_text(MANIFEST, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "hum_grammar", str(manifest)],
                cwd=HERE, capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(validate_gbnf(proc.stdout), [])
            self.assertIn('\\".san\\"', proc.stdout)


if __name__ == "__main__":
    unittest.main()
