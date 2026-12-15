"""GBNF grammars for .hum: constrained decoding for llama.cpp.

A manifest already says exactly which tools exist, what their
arguments are called, and what types those arguments take. This
module turns that declaration into a GBNF grammar (the llama.cpp
dialect) so a local model can only emit:

  mode="call"     one envelope JSON call naming one of the given
                  tools, with that tool's required arguments present,
                  optional arguments optional, and each argument a
                  JSON value of its declared type. The register in
                  the envelope is fixed to the tool's own register.
  mode="manifest" manifest lines, each line one of the given tools
                  with its declared register, params, and return type
                  (doc body stays free text).
  mode="both"     either of the above.

The static, tool-agnostic grammar lives in grammar/hum.gbnf.
Usage with llama-cli / llama-server is documented in docs/GBNF.md.

What this guarantees is shape, not meaning. A grammar-conforming call
can still name a real tool with nonsense argument values, and it
carries no authority: the receiving machine still validates the
envelope, coerces types, and requires approval for write (.san)
tools. Constrained decoding is a seatbelt for syntax; the approval
spine stays server-side.

Honest limits of the generated grammar:
  * Envelope field order and argument order are fixed to the declared
    order. The receiver accepts any order; the grammar emits one.
  * No extra envelope fields (cell, identity, ts, nonce, sig): the
    sending machine adds those after generation, and a model should
    never invent a signature.
  * Stricter than the harness coercion: an integer argument must be a
    JSON integer, not the string "42" and not null, even though the
    receiver would coerce/accept those.
  * Domain type names (anything outside string/integer/number/
    boolean/array/object/any) constrain as any JSON value, matching
    how the harness treats unknown type verbiage.
  * Manifest mode cannot enforce "each tool exactly once": lines may
    repeat or omit tools. Compare the parsed result if that matters.
  * Truncated generation is a valid prefix, not a valid call. Check
    the finish reason before trusting the output.

Stdlib only. No llama.cpp binary is assumed or invoked here;
validate_gbnf() is a structural check (defined/referenced rules,
duplicates, balance), not a substitute for llama.cpp's own parser.
"""
from __future__ import annotations

import argparse
import json
import re
import sys

try:
    from hum import ENVELOPE_VERSION, REGISTERS, parse_manifest
    from hum_limits import (
        MAX_GRAMMAR_CHARS, MAX_GRAMMAR_PROBLEMS, MAX_MANIFEST_TOOLS,
        MAX_NAME_CHARS, MAX_PARAMS_PER_TOOL, MAX_TYPE_CHARS,
        read_capped)
except ImportError:  # pragma: no cover
    from .hum import ENVELOPE_VERSION, REGISTERS, parse_manifest
    from .hum_limits import (
        MAX_GRAMMAR_CHARS, MAX_GRAMMAR_PROBLEMS, MAX_MANIFEST_TOOLS,
        MAX_NAME_CHARS, MAX_PARAMS_PER_TOOL, MAX_TYPE_CHARS,
        read_capped)

__all__ = ["generate_gbnf", "validate_gbnf", "main"]

_MODES = ("call", "manifest", "both")

# Declared .hum type -> JSON value rule. Unknown/domain types fall
# back to json-value (any), as they do in hum._coerce.
_TYPE_RULES = {
    "string": "json-string",
    "integer": "json-integer",
    "number": "json-number",
    "boolean": "json-boolean",
    "array": "json-array",
    "object": "json-object",
    "any": "json-value",
}

_WS_RULE = 'ws ::= [ \\t\\n\\r]*'
_SP_RULE = 'sp ::= [ \\t]+'
_NL_RULE = 'nl ::= "\\r"? "\\n"'
_DOC_RULE = 'doc-body ::= "{" [^}\\n]* "}"'
_BASE_RULE = 'base ::= [2-9] | [12] [0-9] | "3" [0-6]'

_JSON_RULES = """\
json-value ::= json-object | json-array | json-string | json-number | json-boolean | json-null
json-object ::= "{" ws (json-member (ws "," ws json-member)*)? ws "}"
json-member ::= json-string ws ":" ws json-value
json-array ::= "[" ws (json-value (ws "," ws json-value)*)? ws "]"
json-string ::= "\\"" json-char* "\\""
json-char ::= [^"\\\\\\x00-\\x1f] | "\\\\" (["\\\\/bfnrt] | "u" hex hex hex hex)
hex ::= [0-9a-fA-F]
json-number ::= "-"? ("0" | [1-9] [0-9]*) ("." [0-9]+)? ([eE] [+-]? [0-9]+)?
json-integer ::= "-"? ("0" | [1-9] [0-9]*)
json-boolean ::= "true" | "false"
json-null ::= "null\""""


# --------------------------------------------------------------------------
# Literal escaping
# --------------------------------------------------------------------------

def _escape_literal(text: str) -> str:
    """A GBNF literal (including its quotes) matching exactly text."""
    out = []
    for ch in text:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\x%02x" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _json_string_literal(text: str) -> str:
    """A GBNF literal matching the JSON string encoding of text,
    quotes included: _json_string_literal("fetch_url") is the GBNF
    literal for  "fetch_url"  as it appears in envelope JSON."""
    return _escape_literal(json.dumps(text, ensure_ascii=False))


def _fragment(name: str) -> str:
    """Rule-name-safe fragment of a tool/param name. llama.cpp rule
    names allow letters, digits, and hyphens -- no underscores -- so
    everything else becomes a hyphen. Callers also embed an index, so
    names that sanitize alike (fetch_url / fetch-url) still get
    distinct rules."""
    frag = re.sub(r"[^A-Za-z0-9-]", "-", name).strip("-")
    return frag or "tool"


# --------------------------------------------------------------------------
# Generation
# --------------------------------------------------------------------------

def _check_tools(tools) -> list:
    if tools is None or isinstance(tools, (str, bytes, dict)):
        raise ValueError("generate_gbnf needs a list of tools")
    try:
        tools = list(tools)
    except TypeError:
        raise ValueError("generate_gbnf needs a list of tools") from None
    if not tools:
        raise ValueError("generate_gbnf needs at least one tool")
    if len(tools) > MAX_MANIFEST_TOOLS:
        raise ValueError("too many tools for one grammar")
    seen = set()
    for tool in tools:
        name = getattr(tool, "name", None)
        if not isinstance(name, str) or len(name) > MAX_NAME_CHARS \
                or not re.fullmatch(r"[\w.-]+", name, re.ASCII):
            raise ValueError(f"tool with missing/invalid name: {tool!r}")
        if name in seen:
            raise ValueError(f"duplicate tool name: {name!r}")
        seen.add(name)
        register = getattr(tool, "register", None)
        if register not in REGISTERS:
            raise ValueError(
                f"tool {name!r} has unknown register {register!r} "
                f"(expected one of {', '.join(REGISTERS)})")
        returns = getattr(tool, "returns", "any")
        if not isinstance(returns, str) or not returns \
                or len(returns) > MAX_TYPE_CHARS:
            raise ValueError(f"tool {name!r} has invalid returns")
        try:
            raw_params = getattr(tool, "params", [])
            if isinstance(raw_params, (str, bytes, dict)) \
                    or len(raw_params) > MAX_PARAMS_PER_TOOL:
                raise ValueError(
                    f"tool {name!r} has too many params")
            params = list(raw_params)
            param_names = [p.name for p in params]
            param_types = [p.type for p in params]
        except (TypeError, AttributeError):
            raise ValueError(
                f"tool {name!r} has malformed params") from None
        if any(not isinstance(x, str) or not x
               or len(x) > MAX_TYPE_CHARS for x in param_types):
            raise ValueError(f"tool {name!r} has invalid param type")
        if any(not isinstance(p, str)
               or not re.fullmatch(r"[A-Za-z_]\w*", p, re.ASCII)
               for p in param_names):
            raise ValueError(f"tool {name!r} has a param with no name")
        if len(set(param_names)) != len(param_names):
            raise ValueError(f"tool {name!r} has duplicate param names")
    return tools


def _call_rules(tools) -> list:
    """Envelope rules: one alternative per tool, so the tool name,
    its argument shape, and its register are bound together -- a
    model cannot pair one tool's name with another's arguments."""
    lines = ["envelope ::= " + " | ".join(
        f"call-{i}-{_fragment(t.name)}" for i, t in enumerate(tools))]
    for i, tool in enumerate(tools):
        frag = _fragment(tool.name)
        params = list(getattr(tool, "params", []))
        args_rule = f"args-{i}-{frag}"
        lines.append(
            f"call-{i}-{frag} ::= "
            f'"{{" ws {_json_string_literal("hum")} ws ":" ws '
            f'{_json_string_literal(ENVELOPE_VERSION)} ws "," ws '
            f'{_json_string_literal("from")} ws ":" ws json-string ws "," ws '
            f'{_json_string_literal("tool")} ws ":" ws '
            f'{_json_string_literal(tool.name)} ws "," ws '
            f'{_json_string_literal("args")} ws ":" ws {args_rule} ws "," ws '
            f'{_json_string_literal("register")} ws ":" ws '
            f'{_json_string_literal(tool.register)} ws "," ws '
            f'{_json_string_literal("base")} ws ":" ws base ws "}}"')
        if not params:
            lines.append(f'{args_rule} ::= "{{" ws "}}"')
            continue
        lines.append(f'{args_rule} ::= "{{" ws {args_rule}-start-0 ws "}}"')
        # Suffix rules encode required-vs-optional with correct commas
        # even when optional params are interleaved with required
        # ones. start-N: nothing emitted yet for params N.., so the
        # next pair takes no leading comma. sep-N: at least one pair
        # emitted, so the next pair is owed a comma. An optional
        # param alternates "emit it" with "skip to the next suffix";
        # a required param has no skip branch.
        for j, param in enumerate(params):
            pair = f"pair-{i}-{j}-{_fragment(param.name)}"
            value_rule = _TYPE_RULES.get(
                getattr(param, "type", "any"), "json-value")
            lines.append(
                f"{pair} ::= {_json_string_literal(param.name)} "
                f"ws \":\" ws {value_rule}")
            # start-j is only reachable if param j-1 could be skipped
            # (or j == 0); don't emit dead rules.
            if j == 0 or not getattr(params[j - 1], "required", True):
                if getattr(param, "required", True):
                    lines.append(
                        f"{args_rule}-start-{j} ::= {pair} "
                        f"{args_rule}-sep-{j + 1}")
                else:
                    lines.append(
                        f"{args_rule}-start-{j} ::= "
                        f"({pair} {args_rule}-sep-{j + 1} | "
                        f"{args_rule}-start-{j + 1})")
            if j >= 1:
                if getattr(param, "required", True):
                    lines.append(
                        f'{args_rule}-sep-{j} ::= "," ws {pair} '
                        f"{args_rule}-sep-{j + 1}")
                else:
                    lines.append(
                        f"{args_rule}-sep-{j} ::= "
                        f'("," ws {pair} {args_rule}-sep-{j + 1} | '
                        f"{args_rule}-sep-{j + 1})")
        if not getattr(params[-1], "required", True):
            lines.append(f"{args_rule}-start-{len(params)} ::= ws")
        lines.append(f"{args_rule}-sep-{len(params)} ::= ws")
    return lines


def _manifest_rules(tools) -> list:
    """Manifest rules: each line is exactly one declared tool --
    its register, name, typed params, and return type -- with only
    spacing and the doc body left free."""
    lines = [
        "manifest ::= manifest-line (nl manifest-line)* nl?",
        "manifest-line ::= " + " | ".join(
            f"line-{i}-{_fragment(t.name)}" for i, t in enumerate(tools)),
    ]
    for i, tool in enumerate(tools):
        frag = _fragment(tool.name)
        params = list(getattr(tool, "params", []))
        lines.append(
            f"line-{i}-{frag} ::= {_escape_literal(tool.register)} sp "
            f"{_escape_literal(tool.name)} manifest-params-{i}-{frag} "
            f"manifest-returns-{i}-{frag} (sp doc-body)?")
        if params:
            pieces = []
            for param in params:
                ptype = getattr(param, "type", "any") or "any"
                if ptype == "any":
                    pieces.append(
                        f"{_escape_literal(param.name)} "
                        f'(sp? ":" sp? "any")?')
                else:
                    pieces.append(
                        f'{_escape_literal(param.name)} sp? ":" sp? '
                        f"{_escape_literal(ptype)}")
            # Pieces are a fixed sequence, not a repetition.
            body = ' sp? "," sp? '.join(pieces)
            lines.append(
                f'manifest-params-{i}-{frag} ::= sp? "(" sp? {body} sp? ")"')
        else:
            lines.append(
                f'manifest-params-{i}-{frag} ::= (sp? "(" sp? ")")?')
        returns = getattr(tool, "returns", "any") or "any"
        if returns == "any":
            lines.append(
                f'manifest-returns-{i}-{frag} ::= (sp "->" sp "any")?')
        else:
            lines.append(
                f'manifest-returns-{i}-{frag} ::= sp "->" sp '
                f"{_escape_literal(returns)}")
    return lines


def generate_gbnf(tools, mode: str = "call") -> str:
    """Generate a tool-specific GBNF grammar from ToolDefs.

    tools: list[ToolDef] (anything with name/register/params/returns,
    params having name/type/required, works). mode is "call",
    "manifest", or "both". Raises ValueError on an empty tool list,
    duplicate tool/param names, an unknown register, or a bad mode --
    a grammar that silently drops a tool would be worse than none.
    """
    if mode not in _MODES:
        raise ValueError(
            f"unknown mode {mode!r} (expected one of {', '.join(_MODES)})")
    tools = _check_tools(tools)

    lines = [
        "# Generated by hum_grammar from a .hum manifest -- do not edit",
        "# by hand; regenerate when the manifest changes.",
        f"# mode: {mode}; tools: {', '.join(t.name for t in tools)}",
        "# Shape only: the receiver still validates, coerces, and",
        "# approves. See docs/GBNF.md.",
        "",
    ]
    if mode == "call":
        lines.append("root ::= ws envelope ws")
    elif mode == "manifest":
        lines.append("root ::= ws manifest ws")
    else:
        lines.append("root ::= ws (manifest | envelope) ws")
    lines.append("")
    if mode in ("manifest", "both"):
        lines += _manifest_rules(tools)
        lines.append("")
    if mode in ("call", "both"):
        lines += _call_rules(tools)
        lines.append("")
    # Shared tail. A mode may not reference every shared rule (e.g.
    # json-integer with no integer param); unused rules are harmless
    # in GBNF and keep generated files diff-stable.
    if mode in ("call", "both"):
        lines += [_BASE_RULE, _JSON_RULES]
    if mode in ("manifest", "both"):
        lines += [_DOC_RULE, _SP_RULE, _NL_RULE]
    lines.append(_WS_RULE)
    text = "\n".join(lines) + "\n"
    problems = validate_gbnf(text)
    if problems:  # pragma: no cover - generation bug, fail loud
        raise ValueError(
            "generated grammar failed validation: " + "; ".join(problems))
    return text


# --------------------------------------------------------------------------
# Validation (structural; not a llama.cpp parser)
# --------------------------------------------------------------------------
#
# Parsed form, also used by the tests' matcher:
#   rules: dict[name, alternatives]
#   alternatives: list[sequence]; sequence: list[element]
#   element: ("lit", str) | ("class", negated, ((lo, hi), ...))
#          | ("ref", name) | ("group", alternatives)
#          | ("rep", element, min, max_or_None)

_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}
_CLASS_ESCAPES = dict(_ESCAPES, **{"]": "]", "[": "[", "-": "-",
                                   "^": "^"})


def _decode_escape(text, i, in_class, problems, line):
    """text[i] is a backslash. Return (char, next_index)."""
    if i + 1 >= len(text):
        problems.append(f"line {line}: trailing backslash")
        return "\\", i + 1
    esc = text[i + 1]
    table = _CLASS_ESCAPES if in_class else _ESCAPES
    if esc in table:
        return table[esc], i + 2
    if esc in ("x", "u", "U"):
        width = {"x": 2, "u": 4, "U": 8}[esc]
        digits = text[i + 2:i + 2 + width]
        if len(digits) == width and all(
                c in "0123456789abcdefABCDEF" for c in digits):
            return chr(int(digits, 16)), i + 2 + width
        problems.append(
            f"line {line}: \\{esc} needs {width} hex digits")
        return esc, i + 2
    problems.append(f"line {line}: unknown escape \\{esc}")
    return esc, i + 2


def _scan_class(text, i, problems, line):
    """Scan a [...] class starting at i. Return (token, next_index)."""
    j = i + 1
    negated = j < len(text) and text[j] == "^"
    if negated:
        j += 1
    ranges = []
    while True:
        if j >= len(text) or text[j] == "\n":
            problems.append(f"line {line}: unterminated character class")
            break
        if text[j] == "]":
            j += 1
            break
        if text[j] == "\\":
            lo, j = _decode_escape(text, j, True, problems, line)
        else:
            lo, j = text[j], j + 1
        # A range only if '-' is followed by something other than ']'.
        if (j + 1 < len(text) and text[j] == "-"
                and text[j + 1] not in "]\n"):
            j += 1
            if text[j] == "\\":
                hi, j = _decode_escape(text, j, True, problems, line)
            else:
                hi, j = text[j], j + 1
            if ord(lo) > ord(hi):
                problems.append(
                    f"line {line}: character range {lo!r}-{hi!r} "
                    "is reversed")
            ranges.append((ord(lo), ord(hi)))
        else:
            ranges.append((ord(lo), ord(lo)))
    if not ranges:
        problems.append(f"line {line}: empty character class")
    return ("class", (negated, tuple(ranges)), line), j


def _scan(text):
    """Tokenize GBNF. Tokens are (kind, value, line)."""
    tokens, problems = [], []
    i, line, n = 0, 1, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch in " \t\r":
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == '"':
            start, i, chars = line, i + 1, []
            while True:
                if i >= n:
                    problems.append(
                        f"line {start}: unterminated literal")
                    break
                if text[i] == '"':
                    i += 1
                    break
                if text[i] == "\n":
                    problems.append(
                        f"line {start}: raw newline in literal "
                        "(use \\n)")
                    line += 1
                    chars.append("\n")
                    i += 1
                elif text[i] == "\\":
                    decoded, i = _decode_escape(
                        text, i, False, problems, start)
                    chars.append(decoded)
                else:
                    chars.append(text[i])
                    i += 1
            tokens.append(("lit", "".join(chars), start))
        elif ch == "[":
            token, i = _scan_class(text, i, problems, line)
            tokens.append(token)
        elif ch == ":":
            if text.startswith("::=", i):
                tokens.append(("assign", "::=", line))
                i += 3
            else:
                problems.append(
                    f"line {line}: expected '::=' after rule name")
                i += 1
        elif ch in "|()*+?":
            kind = {"|": "pipe", "(": "lparen", ")": "rparen",
                    "*": "star", "+": "plus", "?": "quest"}[ch]
            tokens.append((kind, ch, line))
            i += 1
        elif ch == "{":
            m = re.match(r"\{(\d+)(,(\d*))?\}", text[i:])
            if not m:
                problems.append(
                    f"line {line}: malformed repetition "
                    "(expected {m}, {m,}, or {m,n})")
                i += 1
            else:
                lo = int(m.group(1))
                hi = lo if m.group(2) is None else (
                    int(m.group(3)) if m.group(3) else None)
                if hi is not None and lo > hi:
                    problems.append(
                        f"line {line}: repetition {{{lo},{hi}}} "
                        "has min greater than max")
                tokens.append(("reprange", (lo, hi), line))
                i += m.end()
        elif ch.isalnum() or ch in "_-":
            j = i
            while j < n and (text[j].isalnum() or text[j] in "_-"):
                j += 1
            name = text[i:j]
            if "_" in name:
                problems.append(
                    f"line {line}: rule name {name!r} contains '_'; "
                    "llama.cpp rule names allow letters, digits, "
                    "and hyphens")
            tokens.append(("name", name, line))
            i = j
        else:
            problems.append(
                f"line {line}: unexpected character {ch!r}")
            i += 1
    return tokens, problems


class _Parser:
    def __init__(self, tokens, problems):
        self.tokens = tokens
        self.problems = problems
        self.i = 0

    def peek(self, ahead=0):
        j = self.i + ahead
        return self.tokens[j] if j < len(self.tokens) else (None, None, 0)

    def at_rule_start(self):
        return (self.peek()[0] == "name"
                and self.peek(1)[0] == "assign")

    def parse_alternatives(self, top_level, rule_name):
        alternatives, current = [], []
        while True:
            kind, value, line = self.peek()
            if kind is None:
                if not top_level:
                    self.problems.append(
                        f"rule {rule_name!r}: unbalanced '(' "
                        "(missing ')')")
                break
            if kind == "rparen":
                if top_level:
                    self.problems.append(
                        f"line {line}: unbalanced ')' in rule "
                        f"{rule_name!r}")
                    self.i += 1
                    continue
                break
            if top_level and self.at_rule_start():
                break
            if kind == "pipe":
                if not current:
                    self.problems.append(
                        f"line {line}: empty alternative in rule "
                        f"{rule_name!r} (use ? or * instead)")
                alternatives.append(current)
                current = []
                self.i += 1
                continue
            if kind in ("star", "plus", "quest", "reprange"):
                self.problems.append(
                    f"line {line}: repetition {value!r} with no "
                    f"preceding element in rule {rule_name!r}")
                self.i += 1
                continue
            if kind == "assign":
                self.problems.append(
                    f"line {line}: unexpected '::=' in rule "
                    f"{rule_name!r}")
                self.i += 1
                continue
            element = self.parse_element(rule_name)
            # Optional repetition suffix.
            kind2, value2, line2 = self.peek()
            if kind2 in ("star", "plus", "quest", "reprange"):
                self.i += 1
                lo, hi = {"star": (0, None), "plus": (1, None),
                          "quest": (0, 1)}.get(kind2, value2)
                element = ("rep", element, lo, hi)
                kind3, value3, line3 = self.peek()
                if kind3 in ("star", "plus", "quest", "reprange"):
                    self.problems.append(
                        f"line {line3}: double repetition in rule "
                        f"{rule_name!r}")
                    self.i += 1
            current.append(element)
        if not current and alternatives:
            self.problems.append(
                f"rule {rule_name!r}: empty alternative at end "
                "(use ? or * instead)")
        alternatives.append(current)
        return alternatives

    def parse_element(self, rule_name):
        kind, value, line = self.peek()
        self.i += 1
        if kind == "lit":
            return ("lit", value)
        if kind == "class":
            negated, ranges = value
            return ("class", negated, ranges)
        if kind == "name":
            return ("ref", value)
        # kind == "lparen"
        alternatives = self.parse_alternatives(False, rule_name)
        if self.peek()[0] == "rparen":
            self.i += 1
        if alternatives == [[]]:
            self.problems.append(
                f"line {line}: empty group '()' in rule {rule_name!r}")
        return ("group", alternatives)


def _parse_gbnf(text):
    """Parse GBNF into (rules, problems). Internal: the tests use the
    parsed form to match sample strings against a grammar, since no
    llama.cpp binary is assumed."""
    tokens, problems = _scan(text)
    parser = _Parser(tokens, problems)
    rules = {}
    while parser.i < len(tokens):
        kind, name, line = parser.peek()
        if not parser.at_rule_start():
            problems.append(
                f"line {line}: expected a rule definition "
                f"(name ::= ...), found {name!r}")
            # Resync at the next plausible rule start.
            parser.i += 1
            while (parser.i < len(tokens)
                   and not parser.at_rule_start()):
                parser.i += 1
            continue
        parser.i += 2  # name, ::=
        alternatives = parser.parse_alternatives(True, name)
        if alternatives == [[]]:
            problems.append(f"rule {name!r} has an empty body")
        if name in rules:
            problems.append(f"duplicate rule {name!r} (line {line})")
        else:
            rules[name] = alternatives
    return rules, problems


def _refs_in(alternatives):
    refs = set()
    for sequence in alternatives:
        for element in sequence:
            if element[0] == "ref":
                refs.add(element[1])
            elif element[0] == "group":
                refs |= _refs_in(element[1])
            elif element[0] == "rep":
                refs |= _refs_in([[element[1]]])
    return refs


def validate_gbnf(text: str) -> list:
    """Structural check of GBNF text. Returns a list of problems;
    an empty list means the grammar is well-formed as far as this
    check can tell: every referenced rule is defined, root exists,
    no duplicate rules, balanced quotes/classes/parens, no empty
    alternatives, valid escapes and repetitions.

    Deliberately stricter than llama.cpp in two places: rule names
    with underscores and empty alternatives are flagged, because
    both are usually mistakes and llama.cpp rejects the first.
    This does not run llama.cpp's parser and cannot prove a given
    llama.cpp build accepts the grammar -- test with your build.
    """
    if not isinstance(text, str) or not text.strip():
        return ["grammar is empty"]
    if len(text) > MAX_GRAMMAR_CHARS:
        return ["grammar too large"]
    try:
        rules, problems = _parse_gbnf(text)
        refs = {name: _refs_in(alts) for name, alts in rules.items()}
    except (RecursionError, ValueError, OverflowError) as e:
        return [f"grammar unparseable: {type(e).__name__}"]
    if not rules:
        problems.append("no rules defined")
    if "root" not in rules:
        problems.append("missing root rule")
    for name in sorted(rules):
        for ref in sorted(refs[name]):
            if ref not in rules:
                problems.append(
                    f"rule {name!r} references undefined rule {ref!r}")
            if len(problems) >= MAX_GRAMMAR_PROBLEMS:
                problems.append("further problems truncated")
                return problems[:MAX_GRAMMAR_PROBLEMS + 1]
    return problems[:MAX_GRAMMAR_PROBLEMS + 1]


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="hum_grammar",
        description="Generate a tool-specific GBNF grammar from a "
                    ".hum manifest, or check a grammar file.")
    parser.add_argument(
        "manifest", nargs="?", metavar="MANIFEST.hum",
        help="manifest to generate from (not needed with --check)")
    parser.add_argument(
        "--mode", choices=_MODES, default="call",
        help="call: envelope JSON calls only (default); "
             "manifest: manifest lines only; both: either")
    parser.add_argument(
        "-o", "--output", metavar="OUT.gbnf",
        help="write the grammar here instead of stdout")
    parser.add_argument(
        "--check", metavar="FILE",
        help="validate an existing grammar file and exit")
    args = parser.parse_args(argv)

    if args.check:
        try:
            text = read_capped(args.check, MAX_GRAMMAR_CHARS)
        except (OSError, ValueError) as exc:
            print(f"hum_grammar: cannot read {args.check}: {exc}",
                  file=sys.stderr)
            return 2
        problems = validate_gbnf(text)
        if problems:
            for problem in problems:
                print(f"{args.check}: {problem}", file=sys.stderr)
            return 1
        print(f"{args.check}: OK")
        return 0

    if not args.manifest:
        parser.error("MANIFEST.hum is required unless --check is given")
    try:
        tools = parse_manifest(
            read_capped(args.manifest, MAX_GRAMMAR_CHARS))
        grammar = generate_gbnf(tools, mode=args.mode)
    except (OSError, ValueError) as exc:
        print(f"hum_grammar: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # hum.HumError and friends
        print(f"hum_grammar: {exc}", file=sys.stderr)
        return 2
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(grammar)
        except OSError as exc:
            print(f"hum_grammar: cannot write {args.output}: {exc}",
                  file=sys.stderr)
            return 2
    else:
        sys.stdout.write(grammar)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
