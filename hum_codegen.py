"""Generate a typed client from Hum tool definitions.

Pipeline: manifest -> ToolDef list -> codegen IR (``hum_ir``) ->
per-language emitter (this module). Every emitter consumes the IR
(``IRClient``/``IRTool``/``IRType`` tree); none re-parses manifest
text or type strings. ``generate_*`` accept either a ToolDef list
(lowered via ``hum_ir.build_ir``) or a ready ``IRClient``.

The manifest is data; this module turns that data into a typed client
(one method per tool). TypeScript (the default) generates a camelCase
client class over the dependency-free runtime in
``sdk/typescript/hum.ts``. Rust, Go, C, C++, PHP, and Ruby generate
skeleton clients over a caller-supplied transport
trait/interface/function pointers/``std::function``/callable
(no networking is emitted): Rust needs only ``serde`` (derive) and
``serde_json``; Go, C, C++, PHP, and Ruby are standard library only
(C: a header-only C11 client, C++: a header-only C++17 client,
both serialising args to JSON for the caller's transport; PHP 8:
typed args classes serialised with ``json_encode``; Ruby 3: typed
args classes serialised with ``JSON.generate`` after recursive
JSON-safety validation). Solidity generates a contract interface
plus an abstract spine-adapter contract (owner-approved write
gate, fail-closed capability hook, audit events; no value-transfer
surface) and its ABI JSON. Move (Aptos-style module), Vyper
(contract), and Cairo (Starknet interface + contract module)
generate spine adapters in each execution model: a .san write
records a pending request, execution requires recorded owner
approval plus a capability check, the capability hook defaults
to false, every call emits an audit event, and no value-transfer
surface is generated. HTML is a
declarative rendering surface, not a client: custom-element markup
plus a static documentation page, with every manifest string
escaped and no tool-calling runtime. Channel tools (effect
``channel`` or register ``.chan``) become streaming methods
(``AsyncGenerator`` in TypeScript, ``stream_*`` in Rust/C/C++,
``Stream*`` in Go, ``stream*`` in PHP, ``stream_*`` with a block in
Ruby; Solidity channel tools record an on-chain subscription);
every other tool becomes a
plain call method. The wire tool name and register are emitted
exactly as declared.

Usage:
    python3 -m hum_codegen MANIFEST.hum [-o OUT]
                           [--lang {typescript,rust,go,c,cpp,php,
                                     ruby,solidity,solidity-abi,
                                     move,vyper,cairo,cosmwasm,
                                     html,html-fragment}]
                           [--client Name] [--import-path PATH]
                           [--package NAME]

Stdlib only. Generation is deterministic (no timestamps), so a checked
-in generated file can be drift-checked by regenerating and comparing.
"""

import argparse
import hashlib
import html as _html
import json
import re
import sys

try:
    from hum import HumError, parse_manifest
    from hum_ir import IRClient, IRType, build_ir, parse_type
    from hum_limits import (
        MAX_MANIFEST_CHARS, MAX_NAME_CHARS, MAX_TYPE_CHARS, read_capped)
except ImportError:  # pragma: no cover
    from .hum import HumError, parse_manifest
    from .hum_ir import IRClient, IRType, build_ir, parse_type
    from .hum_limits import (
        MAX_MANIFEST_CHARS, MAX_NAME_CHARS, MAX_TYPE_CHARS, read_capped)


def _lower(tools, client_name="HumClient"):
    """ToolDef list or IRClient -> (IR tools tuple, client name).

    Bounds and duplicates are enforced once, in hum_ir.build_ir.
    An IRClient carries its own name: it wins over the default, and
    an explicit disagreeing name is an error (in build_ir)."""
    client = build_ir(tools, client_name=client_name)
    return client.tools, client.name

__all__ = [
    "generate_typescript", "ts_type",
    "generate_rust", "rust_type",
    "generate_go", "go_type",
    "generate_c", "c_type",
    "generate_cpp", "cpp_type",
    "generate_php", "php_type",
    "generate_ruby", "ruby_type",
    "generate_solidity", "generate_solidity_abi", "solidity_type",
    "generate_move", "move_type",
    "generate_vyper", "vyper_type",
    "generate_cairo", "cairo_type",
    "generate_cosmwasm", "cosmwasm_type",
    "generate_html", "generate_html_components",
    "generate_html_script",
    "main",
]

# Names the generated file imports from the runtime. The base class is
# aliased so a generated client may itself be named "HumClient".
_RESERVED_TYPE_NAMES = {"HumBaseClient", "HumBaseClientOptions"}

# Method names that would override HumClient / Object behaviour.
_RESERVED_METHODS = {
    "constructor", "call", "stream",
    "toString", "toLocaleString", "valueOf", "hasOwnProperty",
    "isPrototypeOf", "propertyIsEnumerable",
    "__proto__", "__defineGetter__", "__defineSetter__",
    "__lookupGetter__", "__lookupSetter__",
}

_TS_RESERVED = {
    "break", "case", "catch", "class", "const", "continue", "debugger",
    "default", "delete", "do", "else", "enum", "export", "extends",
    "false", "finally", "for", "function", "if", "import", "in",
    "instanceof", "new", "null", "return", "super", "switch", "this",
    "throw", "true", "try", "typeof", "var", "void", "while", "with",
    "yield", "let", "static", "implements", "interface", "package",
    "private", "protected", "public", "abstract", "boolean", "byte",
    "char", "double", "final", "float", "goto", "int", "long",
    "native", "short", "synchronized", "transient", "volatile",
    "type", "namespace", "declare", "readonly", "async", "await", "of",
}

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*\Z")
_WORD = re.compile(r"[A-Za-z0-9]+")

_TYPE_MAP = {
    "string": "string", "str": "string",
    "integer": "number", "int": "number",
    "number": "number", "float": "number", "double": "number",
    "boolean": "boolean", "bool": "boolean",
    "array": "unknown[]", "list": "unknown[]",
    "object": "Record<string, unknown>",
    "dict": "Record<string, unknown>",
    "map": "Record<string, unknown>",
    "any": "unknown", "unknown": "unknown", "": "unknown",
    "null": "null", "none": "null",
    "void": "void", "undefined": "undefined",
}


def _as_ir_type(type_name) -> IRType:
    if isinstance(type_name, IRType):
        return type_name
    return parse_type(type_name)


def ts_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a TypeScript type.

    Known scalars map directly; ``array`` is ``unknown[]`` and
    ``object`` is ``Record<string, unknown>`` (never ``any``).
    Arrays and unions map member-wise from the IR tree -- including
    unions nested inside ``array<...>``/parentheses, which the old
    string-splitting mapper degraded to ``unknown``. Unknown domain
    verbiage (``comrads``, ``evolve``) degrades honestly to
    ``unknown`` rather than inventing a shape.
    """
    node = _as_ir_type(type_name)
    if node.kind == "union":
        parts = []
        for member in node.members:
            mapped = ts_type(member)
            if mapped not in parts:
                parts.append(mapped)
        return " | ".join(parts)
    if node.kind == "array":
        return f"Array<{ts_type(node.element)}>"
    return _TYPE_MAP.get(node.name, "unknown")


def _words(name: str) -> list:
    return _WORD.findall(name or "")


def _pascal(name: str) -> str:
    words = _words(name)
    if not words:
        raise ValueError(f"tool name has no usable identifier: {name!r}")
    out = "".join(w[:1].upper() + w[1:] for w in words)
    if out[0].isdigit():
        out = "_" + out
    return out


def _camel(name: str) -> str:
    pascal = _pascal(name)
    if pascal.startswith("_"):
        return pascal
    return pascal[:1].lower() + pascal[1:]


def _property(name: str) -> str:
    """Property name for an Args interface, quoted when not a plain
    identifier so the wire name survives exactly."""
    if _IDENT.match(name) and name not in _TS_RESERVED:
        return name
    return json.dumps(name)


def _jsdoc(lines, indent="") -> list:
    """Render doc lines as a JSDoc block, neutralising ``*/``."""
    cleaned = []
    for line in lines:
        for part in str(line).splitlines() or [""]:
            cleaned.append(part.replace("*/", "* /").rstrip())
    if len(cleaned) == 1:
        return [f"{indent}/** {cleaned[0]} */"]
    out = [f"{indent}/**"]
    out += [f"{indent} * {line}" if line else f"{indent} *" for line in cleaned]
    out.append(f"{indent} */")
    return out


def _default_comment(default) -> str:
    try:
        rendered = json.dumps(default, sort_keys=True)
    except (TypeError, ValueError):
        rendered = repr(default)
    if len(rendered) > 80:
        rendered = rendered[:77] + "..."
    return f"Default: {rendered}."


def _is_channel(tool) -> bool:
    # The IR derives this once (effect channel or register .chan);
    # emitters never re-derive it.
    return bool(getattr(tool, "channel",
                        tool.effect == "channel"
                        or tool.register == ".chan"))


def generate_typescript(tools, client_name="HumClient",
                        import_path="./hum") -> str:
    """Return TypeScript source for a typed client over ``tools``.

    ``tools`` is a list of ToolDef (e.g. from ``parse_manifest``).
    Raises ValueError on an unusable client name, duplicate tools, or
    any name collision after camelCase/PascalCase conversion -- a
    silently shadowed method would call the wrong tool.
    """
    tools, client_name = _lower(tools, client_name)
    if not _IDENT.match(client_name or "") or client_name in _TS_RESERVED:
        raise ValueError(f"invalid TypeScript client name: {client_name!r}")
    if client_name in _RESERVED_TYPE_NAMES:
        raise ValueError(
            f"client name {client_name!r} collides with the runtime import")
    if not isinstance(import_path, str) or not import_path.strip():
        raise ValueError("import_path must be a non-empty string")

    seen_tools = {}
    seen_methods = {}
    seen_types = {client_name: "the client class"}
    for name in _RESERVED_TYPE_NAMES:
        seen_types[name] = "the runtime import"

    prepared = []
    for tool in tools:
        if tool.name in seen_tools:
            raise ValueError(f"duplicate tool name: {tool.name!r}")
        seen_tools[tool.name] = tool
        method = _camel(tool.name)
        if method in _RESERVED_METHODS:
            raise ValueError(
                f"tool {tool.name!r} would generate method {method!r}, "
                "which collides with HumClient/Object behaviour")
        if method in seen_methods:
            raise ValueError(
                f"tools {seen_methods[method]!r} and {tool.name!r} both "
                f"generate method {method!r}")
        seen_methods[method] = tool.name
        pascal = _pascal(tool.name)
        for type_name in (f"{pascal}Args", f"{pascal}Result"):
            if type_name in seen_types:
                raise ValueError(
                    f"tool {tool.name!r} generates type {type_name!r}, "
                    f"which collides with {seen_types[type_name]}")
            seen_types[type_name] = f"tool {tool.name!r}"
        param_names = [p.name for p in tool.params]
        if len(set(param_names)) != len(param_names):
            raise ValueError(
                f"tool {tool.name!r} declares a parameter twice: "
                f"{param_names!r}")
        prepared.append((tool, method, pascal))

    lines = [
        "// Generated by hum_codegen from a .hum manifest. Do not edit;",
        "// regenerate instead so the client cannot drift from the tools.",
        "",
        "import {",
        "  HumClient as HumBaseClient,",
        "  type HumClientOptions as HumBaseClientOptions,",
        f"}} from {json.dumps(import_path)};",
        "",
    ]

    for tool, _method, pascal in prepared:
        doc = (tool.doc or "").strip()
        header = f"Arguments for `{tool.name}` ({tool.register}, {tool.effect})."
        lines += _jsdoc([header] + ([doc] if doc else []))
        if tool.params:
            lines.append(f"export interface {pascal}Args {{")
            for param in tool.params:
                if param.default is not None:
                    lines += _jsdoc([_default_comment(param.default)],
                                     indent="  ")
                optional = "" if param.required else "?"
                lines.append(
                    f"  {_property(param.name)}{optional}: "
                    f"{ts_type(param.type)};")
            lines.append("}")
        else:
            lines.append(f"export type {pascal}Args = Record<string, never>;")
        lines.append("")
        lines += _jsdoc([
            f"Result of `{tool.name}`"
            + (" (one streamed item)." if _is_channel(tool) else ".")])
        lines.append(
            f"export type {pascal}Result = {ts_type(tool.returns)};")
        lines.append("")

    lines += _jsdoc([
        f"Typed Hum client with one method per declared tool.",
        "Channel tools stream as AsyncGenerator; the rest return Promise.",
    ])
    lines.append(f"export class {client_name} extends HumBaseClient {{")
    lines.append(
        "  constructor(baseUrl: string, "
        "options: HumBaseClientOptions = {}) {")
    lines.append("    super(baseUrl, options);")
    lines.append("  }")

    for tool, method, pascal in prepared:
        doc = (tool.doc or "").strip()
        header = (f"`{tool.name}` ({tool.register}, {tool.effect})"
                  + (" -- streamed." if _is_channel(tool) else "."))
        lines.append("")
        lines += _jsdoc([header] + ([doc] if doc else []), indent="  ")
        has_required = any(p.required for p in tool.params)
        if not tool.params:
            signature_args = ""
            call_args = "{}"
        elif has_required:
            signature_args = f"args: {pascal}Args"
            call_args = "args"
        else:
            signature_args = f"args: {pascal}Args = {{}}"
            call_args = "args"
        register = json.dumps(tool.register)
        tool_literal = json.dumps(tool.name)
        if _is_channel(tool):
            lines.append(
                f"  {method}({signature_args}): "
                f"AsyncGenerator<{pascal}Result> {{")
            lines.append(
                f"    return this.stream<{pascal}Result, {pascal}Args>("
                f"{tool_literal}, {call_args}, "
                f"{{ register: {register} }});")
        else:
            lines.append(
                f"  {method}({signature_args}): "
                f"Promise<{pascal}Result> {{")
            lines.append(
                f"    return this.call<{pascal}Result, {pascal}Args>("
                f"{tool_literal}, {call_args}, "
                f"{{ register: {register} }});")
        lines.append("  }")

    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Rust and Go skeleton clients
#
# Unlike TypeScript there is no bundled runtime for these languages
# yet: the generated code defines a transport trait/interface the
# caller implements (one envelope out, one reply back; channel items
# collected into a Vec/slice). Args structs, result aliases, wire tool
# names, and registers are generated exactly as declared, with the
# same collision discipline as the TypeScript generator.
# ---------------------------------------------------------------------------

_RUST_KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "crate",
    "dyn", "else", "enum", "extern", "false", "fn", "for", "if",
    "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "Self", "static", "struct",
    "super", "trait", "true", "type", "unsafe", "use", "where",
    "while",
    # Reserved keywords: not usable as identifiers either.
    "abstract", "become", "box", "do", "final", "macro", "override",
    "priv", "try", "typeof", "unsized", "virtual", "yield",
}

# Names the generated Rust file defines or relies on unqualified.
_RUST_RESERVED_TYPES = {
    "HumTransport", "HumError", "HumResult", "Serialize",
    "String", "Vec", "Option", "Result", "Box",
}

# Method names that would collide with the generated constructor.
_RUST_RESERVED_METHODS = {"new"}

_GO_KEYWORDS = {
    "break", "case", "chan", "const", "continue", "default", "defer",
    "else", "fallthrough", "for", "func", "go", "goto", "if",
    "import", "interface", "map", "package", "range", "return",
    "select", "struct", "switch", "type", "var",
}

_RUST_TYPE_MAP = {
    "string": "String", "str": "String",
    "integer": "i64", "int": "i64",
    "number": "f64", "float": "f64", "double": "f64",
    "boolean": "bool", "bool": "bool",
    "array": "Vec<serde_json::Value>", "list": "Vec<serde_json::Value>",
    "object": "serde_json::Map<String, serde_json::Value>",
    "dict": "serde_json::Map<String, serde_json::Value>",
    "map": "serde_json::Map<String, serde_json::Value>",
    "any": "serde_json::Value", "unknown": "serde_json::Value",
    "": "serde_json::Value",
    "null": "()", "none": "()", "void": "()", "undefined": "()",
}

_GO_TYPE_MAP = {
    "string": "string", "str": "string",
    "integer": "int64", "int": "int64",
    "number": "float64", "float": "float64", "double": "float64",
    "boolean": "bool", "bool": "bool",
    "array": "[]any", "list": "[]any",
    "object": "map[string]any", "dict": "map[string]any",
    "map": "map[string]any",
    "any": "any", "unknown": "any", "": "any",
    "null": "any", "none": "any", "void": "any", "undefined": "any",
}

# Go optional fields of these types become pointers, so "absent" is
# distinguishable from a zero value; slices/maps/any use nil instead.
_GO_SCALARS = {"string", "int64", "float64", "bool"}


def _mapped_type(type_name, type_map, array_fmt, union_type) -> str:
    node = _as_ir_type(type_name)
    if node.kind == "union":
        return union_type
    if node.kind == "array":
        return array_fmt.format(
            inner=_mapped_type(node.element, type_map, array_fmt,
                               union_type))
    return type_map.get(node.name, union_type)


def rust_type(type_name) -> str:
    """Map a Hum type name to a Rust type.

    Known scalars map directly; ``array`` is ``Vec<serde_json::Value>``
    and ``object`` is ``serde_json::Map<String, serde_json::Value>``.
    ``T[]`` / ``array<T>`` recurse. Unions and unknown domain verbiage
    degrade honestly to ``serde_json::Value`` rather than inventing a
    shape; the generator notes that in a doc comment.
    """
    return _mapped_type(type_name, _RUST_TYPE_MAP, "Vec<{inner}>",
                        "serde_json::Value")


def go_type(type_name) -> str:
    """Map a Hum type name to a Go type.

    Known scalars map directly; ``array`` is ``[]any`` and ``object``
    is ``map[string]any``. ``T[]`` / ``array<T>`` recurse. Unions,
    null/void, and unknown domain verbiage degrade honestly to ``any``
    rather than inventing a shape; the generator notes that in a doc
    comment.
    """
    return _mapped_type(type_name, _GO_TYPE_MAP, "[]{inner}", "any")


def _has_top_level_union(name: str) -> bool:
    depth = 0
    for ch in name:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            return True
    return False


def _type_note(type_name, mapped_to, type_map):
    """Doc note when a Hum type degraded to the catch-all, else None.

    Deliberately keyed on the IR node's raw declared text with the
    pre-IR rules, so Rust/Go output stays byte-identical across the
    IR refactor (golden-pinned in test_hum_ir_codegen.py)."""
    node = _as_ir_type(type_name)
    name = node.raw.strip()
    shown = name.replace("`", "'")
    if _has_top_level_union(name.strip("()")):
        return f"Hum union type `{shown}` maps to `{mapped_to}`."
    if (name and name.lower() not in type_map
            and not name.endswith("[]")
            and not re.fullmatch(r"(?:array|list)<.+>", name,
                                 flags=re.IGNORECASE)):
        return f"Hum type `{shown}` maps to `{mapped_to}`."
    return None


def _snake(name: str) -> str:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name or "")
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", spaced)
    words = _words(spaced)
    if not words:
        raise ValueError(f"tool name has no usable identifier: {name!r}")
    out = "_".join(w.lower() for w in words)
    if out[0].isdigit():
        out = "_" + out
    return out


def _typed_pascal(name: str, digit_prefix: str) -> str:
    """PascalCase for Rust/Go type and method names; a leading digit
    gets a word prefix instead of TypeScript's underscore, so Go names
    stay exported."""
    pascal = _pascal(name)
    if pascal.startswith("_"):
        return digit_prefix + pascal[1:]
    return pascal


def _quoted(value: str) -> str:
    """Double-quoted string literal valid in both Rust and Go."""
    out = ['"']
    for ch in str(value):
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
            out.append(f"\\u{{{ord(ch):x}}}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _go_quoted(value: str) -> str:
    # Go spells unicode escapes \uXXXX, Rust \u{XXXX}; only control
    # characters differ, so reuse _quoted and rewrite those escapes.
    return re.sub(r"\\u\{([0-9a-f]+)\}",
                  lambda m: "\\u%04x" % int(m.group(1), 16),
                  _quoted(value))


def _line_doc(lines, prefix, indent="") -> list:
    """Render doc lines as ``///`` (Rust) or ``//`` (Go) comments.
    Every physical line gets the prefix, so doc text or a tool name
    containing a newline cannot break out into code."""
    out = []
    for line in lines:
        for part in str(line).splitlines() or [""]:
            part = part.rstrip()
            out.append(f"{indent}{prefix} {part}" if part
                       else f"{indent}{prefix}")
    return out


def _prepare_typed(tools, *, client_name, reserved_types, method_of,
                   pascal_of, field_of, reserved_methods=frozenset()):
    """Collision-checked preparation shared by the Rust/Go generators.

    Returns [(tool, method, pascal, [(param, field), ...]), ...] in
    declaration order. Raises ValueError on duplicate tools, method
    or type collisions after name conversion, reserved method names,
    duplicate parameters, and field collisions within one tool -- a
    silently shadowed method or field would call/send the wrong thing.
    """
    seen_tools = {}
    seen_methods = {}
    seen_types = {client_name: "the client type"}
    for name in reserved_types:
        seen_types.setdefault(name, "a generated name")
    prepared = []
    for tool in tools:
        if tool.name in seen_tools:
            raise ValueError(f"duplicate tool name: {tool.name!r}")
        seen_tools[tool.name] = tool
        method = method_of(tool)
        if method in reserved_methods:
            raise ValueError(
                f"tool {tool.name!r} would generate method {method!r}, "
                "which collides with the generated client")
        if method in seen_methods:
            raise ValueError(
                f"tools {seen_methods[method]!r} and {tool.name!r} both "
                f"generate method {method!r}")
        seen_methods[method] = tool.name
        pascal = pascal_of(tool.name)
        for type_name in (f"{pascal}Args", f"{pascal}Result"):
            if type_name in seen_types:
                raise ValueError(
                    f"tool {tool.name!r} generates type {type_name!r}, "
                    f"which collides with {seen_types[type_name]}")
            seen_types[type_name] = f"tool {tool.name!r}"
        param_names = [p.name for p in tool.params]
        if len(set(param_names)) != len(param_names):
            raise ValueError(
                f"tool {tool.name!r} declares a parameter twice: "
                f"{param_names!r}")
        fields = []
        seen_fields = {}
        for index, param in enumerate(tool.params):
            field = field_of(param, index)
            if field in seen_fields:
                raise ValueError(
                    f"tool {tool.name!r} parameters "
                    f"{seen_fields[field]!r} and {param.name!r} both "
                    f"generate field {field!r}")
            seen_fields[field] = param.name
            fields.append((param, field))
        prepared.append((tool, method, pascal, fields))
    return prepared


_RUST_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_RUST_SNAKE = re.compile(r"[a-z_][a-z0-9_]*\Z")


def _rust_field(param, index) -> str:
    if _RUST_SNAKE.match(param.name) and param.name not in _RUST_KEYWORDS \
            and param.name != "_":
        return param.name
    try:
        field = _snake(param.name)
    except ValueError:
        return f"field_{index + 1}"
    if field in _RUST_KEYWORDS or field == "_":
        field += "_"
    return field


def _rust_method(tool) -> str:
    method = _snake(tool.name)
    if _is_channel(tool):
        method = f"stream_{method}"
    if method in _RUST_KEYWORDS:
        method += "_"
    return method


def generate_rust(tools, client_name="HumClient") -> str:
    """Return Rust source for a skeleton typed client over ``tools``.

    The caller implements ``HumTransport`` (one envelope out, one
    reply back; channel items collected into a ``Vec``). The only
    external crates are ``serde`` (derive) and ``serde_json``.
    Raises ValueError on an unusable client name, duplicate tools,
    or any name collision after snake_case/PascalCase conversion.
    """
    tools, client_name = _lower(tools, client_name)
    if not _RUST_IDENT.match(client_name or "") \
            or client_name in _RUST_KEYWORDS:
        raise ValueError(f"invalid Rust client name: {client_name!r}")
    if client_name in _RUST_RESERVED_TYPES:
        raise ValueError(
            f"client name {client_name!r} collides with a generated name")
    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types=_RUST_RESERVED_TYPES,
        method_of=_rust_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_rust_field,
        reserved_methods=_RUST_RESERVED_METHODS)

    lines = [
        "// Generated by hum_codegen from a .hum manifest. Do not edit;",
        "// regenerate instead so the client cannot drift from the tools.",
        "//",
        "// Skeleton client: you supply the transport (see HumTransport);",
        "// this file contains no networking. The only external crates are",
        "// serde (with the derive feature) and serde_json:",
        "//",
        "//     [dependencies]",
        '//     serde = { version = "1", features = ["derive"] }',
        '//     serde_json = "1"',
        "",
    ]
    if prepared:
        lines += ["use serde::Serialize;", ""]

    lines += _line_doc(
        ["Error returned by a Hum transport or by result conversion."],
        "///")
    lines += [
        "#[derive(Debug, Clone, PartialEq, Eq)]",
        "pub struct HumError {",
        "    pub message: String,",
        "    pub code: Option<String>,",
        "    pub hint: Option<String>,",
        "}",
        "",
        "impl HumError {",
        "    pub fn new(message: impl Into<String>) -> Self {",
        "        Self {",
        "            message: message.into(),",
        "            code: None,",
        "            hint: None,",
        "        }",
        "    }",
        "}",
        "",
        "impl std::fmt::Display for HumError {",
        "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) "
        "-> std::fmt::Result {",
        "        match &self.code {",
        '            Some(code) => write!(f, "{} ({})", '
        "self.message, code),",
        '            None => write!(f, "{}", self.message),',
        "        }",
        "    }",
        "}",
        "",
        "impl std::error::Error for HumError {}",
        "",
        "impl From<serde_json::Error> for HumError {",
        "    fn from(err: serde_json::Error) -> Self {",
        "        Self::new(err.to_string())",
        "    }",
        "}",
        "",
    ]
    lines += _line_doc(["Convenience alias for transport results."], "///")
    lines += ["pub type HumResult<T> = Result<T, HumError>;", ""]
    lines += _line_doc([
        "Transport supplied by the caller: send one Hum envelope for",
        "`tool` under `register` with JSON `args`, return the reply's",
        "result value. `stream` is the channel form; this skeleton",
        "collects the streamed items into a Vec -- wrap your own",
        "transport in an iterator or async stream if you need one.",
    ], "///")
    lines += [
        "pub trait HumTransport {",
        "    fn call(&self, tool: &str, register: &str, "
        "args: serde_json::Value)",
        "        -> Result<serde_json::Value, HumError>;",
        "    fn stream(&self, tool: &str, register: &str, "
        "args: serde_json::Value)",
        "        -> Result<Vec<serde_json::Value>, HumError>;",
        "}",
        "",
    ]

    for tool, _method, pascal, fields in prepared:
        doc = (tool.doc or "").strip()
        header = (f"Arguments for `{tool.name}` "
                  f"({tool.register}, {tool.effect}).")
        lines += _line_doc([header] + ([doc] if doc else []), "///")
        lines.append(
            "#[derive(Debug, Clone, Default, PartialEq, Serialize)]")
        if not fields:
            lines.append(f"pub struct {pascal}Args {{}}")
        else:
            lines.append(f"pub struct {pascal}Args {{")
            for param, field in fields:
                if param.default is not None:
                    lines += _line_doc(
                        [_default_comment(param.default)], "///",
                        indent="    ")
                note = _type_note(param.type, "serde_json::Value",
                                  _RUST_TYPE_MAP)
                if note:
                    lines += _line_doc([note], "///", indent="    ")
                serde_opts = []
                if field != param.name:
                    serde_opts.append(f"rename = {_quoted(param.name)}")
                if not param.required:
                    serde_opts.append(
                        'skip_serializing_if = "Option::is_none"')
                if serde_opts:
                    lines.append(
                        f"    #[serde({', '.join(serde_opts)})]")
                field_type = rust_type(param.type)
                if not param.required:
                    field_type = f"Option<{field_type}>"
                lines.append(f"    pub {field}: {field_type},")
            lines.append("}")
        lines.append("")
        result_doc = [
            f"Result of `{tool.name}`"
            + (" (one streamed item)." if _is_channel(tool) else ".")]
        note = _type_note(tool.returns, "serde_json::Value",
                          _RUST_TYPE_MAP)
        if note:
            result_doc.append(note)
        lines += _line_doc(result_doc, "///")
        lines.append(f"pub type {pascal}Result = {rust_type(tool.returns)};")
        lines.append("")

    lines += _line_doc([
        "Typed Hum client with one method per declared tool.",
        "Channel tools are `stream_*` methods returning every item;",
        "the rest return a single result.",
    ], "///")
    lines += [
        f"pub struct {client_name}<T: HumTransport> {{",
        "    transport: T,",
        "}",
        "",
        f"impl<T: HumTransport> {client_name}<T> {{",
        "    pub fn new(transport: T) -> Self {",
        "        Self { transport }",
        "    }",
    ]
    for tool, method, pascal, fields in prepared:
        doc = (tool.doc or "").strip()
        header = (f"`{tool.name}` ({tool.register}, {tool.effect})"
                  + (" -- streamed." if _is_channel(tool) else "."))
        lines.append("")
        lines += _line_doc([header] + ([doc] if doc else []), "///",
                           indent="    ")
        if fields:
            signature = f"pub fn {method}(&self, args: {pascal}Args)"
            args_expr = "&args"
        else:
            signature = f"pub fn {method}(&self)"
            args_expr = f"&({pascal}Args {{}})"
        tool_literal = _quoted(tool.name)
        register_literal = _quoted(tool.register)
        if _is_channel(tool):
            lines.append(f"    {signature}")
            lines.append(
                f"        -> Result<Vec<{pascal}Result>, HumError> {{")
            lines.append(
                f"        let values = self.transport.stream("
                f"{tool_literal}, {register_literal},")
            lines.append(
                f"            serde_json::to_value({args_expr})?)?;")
            lines.append(
                "        Ok(values.into_iter()"
                ".map(serde_json::from_value)")
            lines.append(
                "            .collect::<Result<Vec<_>, _>>()?)")
        else:
            lines.append(f"    {signature}")
            lines.append(
                f"        -> Result<{pascal}Result, HumError> {{")
            lines.append(
                f"        let value = self.transport.call("
                f"{tool_literal}, {register_literal},")
            lines.append(
                f"            serde_json::to_value({args_expr})?)?;")
            lines.append("        Ok(serde_json::from_value(value)?)")
        lines.append("    }")
    lines += ["}", ""]
    return "\n".join(lines)


_GO_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def _go_field(param, index) -> str:
    try:
        return _typed_pascal(param.name, "Field")
    except ValueError:
        return f"Field{index + 1}"


def _go_method(tool) -> str:
    method = _typed_pascal(tool.name, "Tool")
    if _is_channel(tool):
        method = f"Stream{method}"
    return method


def _go_json_tag(param) -> str:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "`"
           for ch in param.name):
        raise ValueError(
            f"parameter name {param.name!r} cannot be a Go json tag")
    name = param.name.replace("\\", "\\\\").replace('"', '\\"')
    if not param.required:
        name += ",omitempty"
    return f'`json:"{name}"`'


def generate_go(tools, client_name="HumClient",
                package="humclient") -> str:
    """Return Go source for a skeleton typed client over ``tools``.

    The caller implements ``Transport`` (one envelope out, one reply
    back; channel items collected into a slice). Standard library
    only; the sole import is ``fmt`` for result type errors, omitted
    when there are no tools. ``client_name`` must be exported
    (PascalCase). Raises ValueError on an unusable client or package
    name, duplicate tools, or any name collision after PascalCase
    conversion.
    """
    tools, client_name = _lower(tools, client_name)
    if not _GO_IDENT.match(client_name or "") \
            or client_name in _GO_KEYWORDS \
            or not client_name[:1].isupper():
        raise ValueError(
            f"invalid Go client name (must be exported): {client_name!r}")
    if client_name == "Transport":
        raise ValueError(
            f"client name {client_name!r} collides with a generated name")
    if not _GO_IDENT.match(package or "") or package in _GO_KEYWORDS:
        raise ValueError(f"invalid Go package name: {package!r}")
    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types={"Transport", f"New{client_name}"},
        method_of=_go_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_go_field)
    # Validate json tags up front so a bad name fails before output.
    for _tool, _method, _pascal_name, fields in prepared:
        for param, _field in fields:
            _go_json_tag(param)

    lines = [
        "// Generated by hum_codegen from a .hum manifest. Do not edit;",
        "// regenerate instead so the client cannot drift from the tools.",
        "//",
        "// Skeleton client: you supply the Transport; this file contains",
        "// no networking. Standard library only. Transport.Call and",
        "// Transport.Stream must return values already of the declared Go",
        "// result types (for example, decode JSON numbers into the",
        "// declared int64/float64); a mismatched dynamic type is",
        "// returned as an error instead of panicking.",
        f"package {package}",
        "",
    ]
    # fmt is only used by result type assertions; omit the import
    # when every result is `any` so it is never unused.
    if any(go_type(tool.returns) != "any"
           for tool, _m, _p, _f in prepared):
        lines += ['import "fmt"', ""]
    lines += _line_doc([
        "Transport is supplied by the caller: send one Hum envelope",
        "for tool under register with args, return the reply's result",
        "value. Stream is the channel form; this skeleton collects",
        "the streamed items into a slice.",
    ], "//")
    lines += [
        "type Transport interface {",
        "\tCall(tool, register string, args any) (any, error)",
        "\tStream(tool, register string, args any) ([]any, error)",
        "}",
        "",
    ]

    for tool, _method, pascal, fields in prepared:
        doc = (tool.doc or "").strip()
        header = (f"Arguments for `{tool.name}` "
                  f"({tool.register}, {tool.effect}).")
        doc_lines = [header] + ([doc] if doc else [])
        for param, field in fields:
            if param.default is not None:
                doc_lines.append(
                    f"Field {field}: {_default_comment(param.default)}")
            note = _type_note(param.type, "any", _GO_TYPE_MAP)
            if note:
                doc_lines.append(f"Field {field}: {note}")
        lines += _line_doc(doc_lines, "//")
        if not fields:
            lines.append(f"type {pascal}Args struct{{}}")
        else:
            rows = []
            for param, field in fields:
                field_type = go_type(param.type)
                if not param.required and field_type in _GO_SCALARS:
                    field_type = "*" + field_type
                rows.append((field, field_type, _go_json_tag(param)))
            name_width = max(len(row[0]) for row in rows)
            type_width = max(len(row[1]) for row in rows)
            lines.append(f"type {pascal}Args struct {{")
            for field, field_type, tag in rows:
                lines.append(
                    f"\t{field:<{name_width}} "
                    f"{field_type:<{type_width}} {tag}")
            lines.append("}")
        lines.append("")
        result_doc = [
            f"Result of `{tool.name}`"
            + (" (one streamed item)." if _is_channel(tool) else ".")]
        note = _type_note(tool.returns, "any", _GO_TYPE_MAP)
        if note:
            result_doc.append(note)
        lines += _line_doc(result_doc, "//")
        lines.append(f"type {pascal}Result = {go_type(tool.returns)}")
        lines.append("")

    lines += _line_doc([
        f"{client_name} is a typed Hum client with one method per",
        "declared tool. Channel tools are Stream* methods returning",
        "every item; the rest return a single result.",
    ], "//")
    lines += [
        f"type {client_name} struct {{",
        "\ttransport Transport",
        "}",
        "",
    ]
    lines += _line_doc(
        [f"New{client_name} returns a client over transport."], "//")
    lines += [
        f"func New{client_name}(transport Transport) *{client_name} {{",
        f"\treturn &{client_name}{{transport: transport}}",
        "}",
    ]
    for tool, method, pascal, fields in prepared:
        doc = (tool.doc or "").strip()
        header = (f"{method} calls `{tool.name}` "
                  f"({tool.register}, {tool.effect})"
                  + (" and returns every streamed item."
                     if _is_channel(tool) else "."))
        lines.append("")
        lines += _line_doc([header] + ([doc] if doc else []), "//")
        if fields:
            signature = f"args {pascal}Args"
            args_expr = "args"
        else:
            signature = ""
            args_expr = f"{pascal}Args{{}}"
        tool_literal = _go_quoted(tool.name)
        register_literal = _go_quoted(tool.register)
        result_type = go_type(tool.returns)
        if _is_channel(tool):
            lines.append(
                f"func (c *{client_name}) {method}({signature}) "
                f"([]{pascal}Result, error) {{")
            lines.append(
                f"\titems, err := c.transport.Stream({tool_literal}, "
                f"{register_literal}, {args_expr})")
            lines += [
                "\tif err != nil {",
                "\t\treturn nil, err",
                "\t}",
                f"\tout := make([]{pascal}Result, 0, len(items))",
                "\tfor _, item := range items {",
            ]
            if result_type == "any":
                lines.append("\t\tout = append(out, item)")
            else:
                lines += [
                    f"\t\ttyped, ok := item.({pascal}Result)",
                    "\t\tif !ok {",
                    "\t\t\treturn nil, fmt.Errorf("
                    '"hum: unexpected item type %T for tool %q", '
                    f"item, {tool_literal})",
                    "\t\t}",
                    "\t\tout = append(out, typed)",
                ]
            lines += ["\t}", "\treturn out, nil", "}"]
        else:
            lines.append(
                f"func (c *{client_name}) {method}({signature}) "
                f"({pascal}Result, error) {{")
            lines.append(
                f"\tresult, err := c.transport.Call({tool_literal}, "
                f"{register_literal}, {args_expr})")
            lines += [
                "\tif err != nil {",
                f"\t\tvar zero {pascal}Result",
                "\t\treturn zero, err",
                "\t}",
            ]
            if result_type == "any":
                lines.append("\treturn result, nil")
            else:
                lines += [
                    f"\ttyped, ok := result.({pascal}Result)",
                    "\tif !ok {",
                    f"\t\tvar zero {pascal}Result",
                    "\t\treturn zero, fmt.Errorf("
                    '"hum: unexpected result type %T for tool %q", '
                    f"result, {tool_literal})",
                    "\t}",
                    "\treturn typed, nil",
                ]
            lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# C skeleton client (fourth target)
#
# Why C: it is the only candidate whose toolchain is already in the
# workspace (gcc/clang; no Zig), it reaches every machine class the
# checklist cares about (embedded, firmware, future/unknown systems
# with nothing but a C compiler), and a header-only C11 client has
# zero dependencies -- matching Go's stdlib-only property. Zig would
# be pleasant but adding a target whose compiler cannot run here
# would repeat the unverified-target mistake; C compile-verifies
# today under -Wall -Wextra -Werror, plus a runtime smoke test.
#
# Shape: caller supplies transport function pointers. Generated
# methods serialise typed args to JSON (escaping included, bounded
# stack buffer, fail-closed on overflow / NULL required string /
# non-finite number) and hand tool + register + args JSON to the
# transport, which writes the result JSON into a caller buffer.
# Results stay JSON text: C has no standard JSON value type, and
# inventing one would be a bigger, dishonest surface. Channel tools
# take an item callback; the transport invokes it per streamed item.
# Array/object/union/unknown/domain types are `const char *` fields
# holding JSON text (NULL serialises as null), noted in doc comments
# exactly like the Rust/Go catch-all degradation.
# ---------------------------------------------------------------------------

_C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default",
    "do", "double", "else", "enum", "extern", "float", "for",
    "goto", "if", "inline", "int", "long", "register", "restrict",
    "return", "short", "signed", "sizeof", "static", "struct",
    "switch", "typedef", "union", "unsigned", "void", "volatile",
    "while", "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex",
    "_Generic", "_Imaginary", "_Noreturn", "_Static_assert",
    "_Thread_local", "bool", "true", "false",
}

_C_TYPE_MAP = {
    "string": "const char *", "str": "const char *",
    "integer": "int64_t", "int": "int64_t",
    "number": "double", "float": "double", "double": "double",
    "boolean": "bool", "bool": "bool",
}

# Scalar C types whose optional form is a pointer (NULL = absent).
_C_OPTIONAL_POINTER = {"int64_t", "double", "bool"}

_C_JSON_TEXT = "const char *"  # field holds JSON text, NULL = null


def c_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a C field type.

    Known scalars map directly (``const char *`` / ``int64_t`` /
    ``double`` / ``bool``). Arrays, objects, unions, null/void, and
    unknown domain verbiage map to ``const char *`` holding JSON
    text -- the honest C catch-all, since C has no JSON value type.
    """
    node = _as_ir_type(type_name)
    if node.kind == "scalar":
        return _C_TYPE_MAP.get(node.name, _C_JSON_TEXT)
    return _C_JSON_TEXT


def _c_field(param, index) -> str:
    try:
        field = _snake(param.name)
    except ValueError:
        return f"field_{index + 1}"
    if field in _C_KEYWORDS:
        field += "_"
    return field


def _c_prefix(client_name) -> str:
    try:
        prefix = _snake(client_name)
    except ValueError:
        raise ValueError(
            f"invalid C client name: {client_name!r}") from None
    if prefix in _C_KEYWORDS or not re.fullmatch(
            r"[a-z_][a-z0-9_]*", prefix):
        raise ValueError(f"invalid C client name: {client_name!r}")
    return prefix


def _c_string_literal(value) -> str:
    out = ['"']
    for ch in str(value):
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
            out.append("\\%03o" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def generate_c(tools, client_name="HumClient") -> str:
    """Return C11 header source for a skeleton typed client.

    Header-only, standard library only. The caller fills the client
    struct with transport function pointers; generated methods
    serialise args to JSON and fail closed (negative status) on
    buffer overflow, NULL required strings, and non-finite numbers
    rather than emitting invalid JSON. Raises ValueError on an
    unusable client name, duplicate tools, or name collisions after
    snake_case conversion.
    """
    tools, client_name = _lower(tools, client_name)
    prefix = _c_prefix(client_name)
    upper = prefix.upper()

    def method_of(tool):
        method = _snake(tool.name)
        if _is_channel(tool):
            method = f"stream_{method}"
        return f"{prefix}_{method}"

    prepared = _prepare_typed(
        tools, client_name=prefix,
        reserved_types=set(),
        method_of=method_of,
        pascal_of=lambda name: _snake(name),
        field_of=_c_field)
    reserved = {prefix, f"{prefix}_call_fn", f"{prefix}_stream_fn",
                f"{prefix}_item_fn", f"{prefix}_status"}
    for tool, _m, snake, _f in prepared:
        if f"{prefix}_{snake}_args" in reserved:
            raise ValueError(
                f"tool {tool.name!r} generates a colliding C type")

    lines = [
        "/* Generated by hum_codegen from a .hum manifest. Do not edit;",
        " * regenerate instead so the client cannot drift from the tools.",
        " *",
        " * Skeleton client: you supply the transport function pointers;",
        " * this header contains no networking. C11, standard library",
        " * only. Args are typed structs serialised to JSON here;",
        " * results come back as JSON text in a caller buffer (C has",
        " * no standard JSON value type). Array/object/union/unknown",
        " * fields are const char * holding JSON text (NULL = null).",
        " * Optional scalar fields are pointers: NULL means absent.",
        " * Methods return 0 on success, the transport's nonzero",
        " * status unchanged, or a negative generated-client status:",
        f" * {upper}_ERR_BUFFER / {upper}_ERR_INVALID. Nothing is",
        " * sent when serialisation fails (fail closed). */",
        f"#ifndef {upper}_H",
        f"#define {upper}_H",
        "",
        "#include <stdbool.h>",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#include <inttypes.h>",
        "#include <math.h>",
        "#include <stdio.h>",
        "#include <string.h>",
        "",
        f"#define {upper}_ERR_BUFFER (-2)",
        f"#define {upper}_ERR_INVALID (-3)",
        f"#ifndef {upper}_ARGS_CAP",
        f"#define {upper}_ARGS_CAP 4096",
        "#endif",
        "",
        "/* Transport supplied by the caller: send one Hum envelope",
        " * for tool under register with args_json, write the reply's",
        " * result JSON (NUL-terminated) into out[0..out_cap), set",
        " * *out_len to its length excluding the NUL, return 0. */",
        f"typedef int (*{prefix}_call_fn)(void *ctx, const char *tool,",
        "    const char *register_name, const char *args_json,",
        "    char *out, size_t out_cap, size_t *out_len);",
        "",
        "/* One streamed channel item, as JSON text. Return 0 to",
        " * continue, nonzero to stop the stream. */",
        f"typedef int (*{prefix}_item_fn)(void *ctx,",
        "    const char *item_json, size_t item_len);",
        "",
        "/* Channel transport: like call, but invoke item_fn once",
        " * per streamed item instead of writing one result. */",
        f"typedef int (*{prefix}_stream_fn)(void *ctx, const char *tool,",
        "    const char *register_name, const char *args_json,",
        f"    {prefix}_item_fn item_fn, void *item_ctx);",
        "",
        f"typedef struct {prefix} {{",
        "    void *ctx;",
        f"    {prefix}_call_fn call;",
        f"    {prefix}_stream_fn stream;",
        f"}} {prefix};",
        "",
        "/* --- JSON serialisation helpers (generated, bounded) --- */",
        f"static inline int {prefix}__append(char *buf, size_t cap,",
        "    size_t *len, const char *text, size_t text_len) {",
        "    if (*len + text_len + 1 > cap) return "
        f"{upper}_ERR_BUFFER;",
        "    memcpy(buf + *len, text, text_len);",
        "    *len += text_len;",
        "    buf[*len] = '\\0';",
        "    return 0;",
        "}",
        f"static inline int {prefix}__append_cstr(char *buf, size_t cap,",
        "    size_t *len, const char *text) {",
        f"    return {prefix}__append(buf, cap, len, text, strlen(text));",
        "}",
        f"static inline int {prefix}__append_json_string(char *buf,",
        "    size_t cap, size_t *len, const char *value) {",
        "    int rc;",
        f"    rc = {prefix}__append_cstr(buf, cap, len, \"\\\"\");",
        "    if (rc != 0) return rc;",
        "    for (const unsigned char *p =",
        "             (const unsigned char *)value; *p; p++) {",
        "        char esc[8];",
        "        const char *piece = NULL;",
        "        switch (*p) {",
        "        case '\"': piece = \"\\\\\\\"\"; break;",
        "        case '\\\\': piece = \"\\\\\\\\\"; break;",
        "        case '\\b': piece = \"\\\\b\"; break;",
        "        case '\\f': piece = \"\\\\f\"; break;",
        "        case '\\n': piece = \"\\\\n\"; break;",
        "        case '\\r': piece = \"\\\\r\"; break;",
        "        case '\\t': piece = \"\\\\t\"; break;",
        "        default:",
        "            if (*p < 0x20) {",
        "                snprintf(esc, sizeof esc, \"\\\\u%04x\", *p);",
        "                piece = esc;",
        "            }",
        "            break;",
        "        }",
        "        if (piece != NULL) {",
        f"            rc = {prefix}__append_cstr(buf, cap, len, piece);",
        "        } else {",
        f"            rc = {prefix}__append(buf, cap, len,",
        "                (const char *)p, 1);",
        "        }",
        "        if (rc != 0) return rc;",
        "    }",
        f"    return {prefix}__append_cstr(buf, cap, len, \"\\\"\");",
        "}",
        "",
    ]

    for tool, method, snake, fields in prepared:
        args_type = f"{prefix}_{snake}_args"
        doc = (tool.doc or "").strip()
        header = (f"Arguments for `{tool.name}` "
                  f"({tool.register}, {tool.effect}).")
        doc_lines = [header] + ([doc] if doc else [])
        for param, field in fields:
            if param.default is not None:
                doc_lines.append(
                    f"Field {field}: {_default_comment(param.default)}")
            note = _type_note(param.type, "JSON text (const char *)",
                              _C_TYPE_MAP)
            if note:
                doc_lines.append(f"Field {field}: {note}")
            if not param.required:
                doc_lines.append(
                    f"Field {field}: optional, NULL means absent.")
        lines += ["/* " + doc_lines[0]]
        lines += [" * " + line for line in doc_lines[1:]]
        lines.append(" */")
        if not fields:
            lines.append(f"typedef struct {args_type} {{ int unused; }} "
                         f"{args_type};")
        else:
            lines.append(f"typedef struct {args_type} {{")
            for param, field in fields:
                field_type = c_type(param.type)
                if not param.required \
                        and field_type in _C_OPTIONAL_POINTER:
                    field_type = f"const {field_type} *"
                lines.append(f"    {field_type} {field};")
            lines.append(f"}} {args_type};")
        lines.append("")

        lines.append(
            f"static inline int {method}__args_json("
            + (f"const {args_type} *args, " if fields else "")
            + "char *buf, size_t cap, size_t *len) {")
        lines.append("    int rc;")
        lines.append("    *len = 0;")
        lines.append("    if (cap > 0) buf[0] = '\\0';")
        if fields:
            lines.append("    if (args == NULL) return "
                         f"{upper}_ERR_INVALID;")
        lines.append(
            f"    rc = {prefix}__append_cstr(buf, cap, len, \"{{\");")
        lines.append("    if (rc != 0) return rc;")
        if fields:
            lines.append("    int first = 1;")
        for param, field in fields:
            node = param.type
            field_type = c_type(node)
            is_string = node.kind == "scalar" \
                and node.name in ("string", "str")
            is_json_text = field_type == _C_JSON_TEXT and not is_string
            key = _c_string_literal(json.dumps(param.name) + ":")
            lines.append("    {")
            if not param.required:
                lines.append(f"        if (args->{field} != NULL) {{")
                indent = "            "
            else:
                indent = "        "
            lines.append(f"{indent}if (!first) {{")
            lines.append(
                f"{indent}    rc = {prefix}__append_cstr("
                "buf, cap, len, \",\");")
            lines.append(f"{indent}    if (rc != 0) return rc;")
            lines.append(f"{indent}}}")
            lines.append(f"{indent}first = 0;")
            lines.append(
                f"{indent}rc = {prefix}__append_cstr(buf, cap, len, "
                f"{key});")
            lines.append(f"{indent}if (rc != 0) return rc;")
            value = f"args->{field}"
            if not param.required \
                    and field_type in _C_OPTIONAL_POINTER:
                value = f"(*args->{field})"
            if is_string:
                if param.required:
                    lines.append(
                        f"{indent}if ({value} == NULL) return "
                        f"{upper}_ERR_INVALID;")
                lines.append(
                    f"{indent}rc = {prefix}__append_json_string("
                    f"buf, cap, len, {value});")
            elif is_json_text:
                lines.append(
                    f"{indent}rc = {prefix}__append_cstr(buf, cap, len,")
                lines.append(
                    f"{indent}    {value} != NULL ? {value} : \"null\");")
            elif field_type == "int64_t":
                lines.append(f"{indent}char num[32];")
                lines.append(
                    f"{indent}snprintf(num, sizeof num, "
                    f"\"%\" PRId64, {value});")
                lines.append(
                    f"{indent}rc = {prefix}__append_cstr("
                    "buf, cap, len, num);")
            elif field_type == "double":
                lines.append(
                    f"{indent}if (!isfinite({value})) return "
                    f"{upper}_ERR_INVALID;")
                lines.append(f"{indent}char num[40];")
                lines.append(
                    f"{indent}snprintf(num, sizeof num, \"%.17g\", "
                    f"{value});")
                lines.append(
                    f"{indent}rc = {prefix}__append_cstr("
                    "buf, cap, len, num);")
            elif field_type == "bool":
                lines.append(
                    f"{indent}rc = {prefix}__append_cstr(buf, cap, len,")
                lines.append(
                    f"{indent}    {value} ? \"true\" : \"false\");")
            lines.append(f"{indent}if (rc != 0) return rc;")
            if not param.required:
                lines.append("        }")
            lines.append("    }")
        lines.append(
            f"    return {prefix}__append_cstr(buf, cap, len, \"}}\");")
        lines.append("}")
        lines.append("")

        method_doc = [
            f"`{tool.name}` ({tool.register}, {tool.effect})"
            + (" -- streamed, one item_fn call per item."
               if _is_channel(tool)
               else " -- result JSON written to out.")]
        if doc:
            method_doc.append(doc)
        lines += ["/* " + method_doc[0]]
        lines += [" * " + line for line in method_doc[1:]]
        lines.append(" */")
        tool_literal = _c_string_literal(tool.name)
        register_literal = _c_string_literal(tool.register)
        if _is_channel(tool):
            lines.append(
                f"static inline int {method}(const {prefix} *client"
                + (f", const {args_type} *args" if fields else "")
                + f", {prefix}_item_fn item_fn, void *item_ctx) {{")
            lines += [
                "    char args_json[" + f"{upper}_ARGS_CAP];",
                "    size_t args_len = 0;",
                "    int rc;",
                "    if (client == NULL || client->stream == NULL ||",
                "        item_fn == NULL) return "
                f"{upper}_ERR_INVALID;",
                f"    rc = {method}__args_json("
                + ("args, " if fields else "")
                + "args_json, sizeof args_json, &args_len);",
                "    if (rc != 0) return rc;",
                "    (void)args_len;",
                "    return client->stream(client->ctx, "
                f"{tool_literal}, {register_literal}, args_json,",
                "        item_fn, item_ctx);",
                "}",
                "",
            ]
        else:
            lines.append(
                f"static inline int {method}(const {prefix} *client"
                + (f", const {args_type} *args" if fields else "")
                + ", char *out, size_t out_cap, size_t *out_len) {")
            lines += [
                "    char args_json[" + f"{upper}_ARGS_CAP];",
                "    size_t args_len = 0;",
                "    int rc;",
                "    if (client == NULL || client->call == NULL ||",
                "        out == NULL || out_cap == 0 || out_len == NULL)",
                f"        return {upper}_ERR_INVALID;",
                f"    rc = {method}__args_json("
                + ("args, " if fields else "")
                + "args_json, sizeof args_json, &args_len);",
                "    if (rc != 0) return rc;",
                "    (void)args_len;",
                "    return client->call(client->ctx, "
                f"{tool_literal}, {register_literal}, args_json,",
                "        out, out_cap, out_len);",
                "}",
                "",
            ]

    lines.append(f"#endif /* {upper}_H */")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# C++ skeleton client (v2.6 poly-verbiage expansion)
#
# Header-only C++17, standard library only, mirroring the C target's
# semantics with C++ types: the caller supplies transport
# std::functions; generated methods serialise typed args structs to
# JSON (escaping included, bounded by a byte cap, fail-closed on
# overflow and non-finite numbers) and hand tool + register + args
# JSON to the transport, which fills the result JSON string. Channel
# tools take an item callback invoked once per streamed item.
# Known scalars are std::string / std::int64_t / double / bool,
# array<T> is std::vector<T> recursively, optional fields are
# std::optional<T> (nullopt means absent). Object/union/unknown/
# domain types are JsonText -- an optional JSON-text string, nullopt
# serialising as null -- the honest catch-all, since C++17 has no
# standard JSON value type. The canonical binary codec lives in
# sdk/cpp/hum_binary.hpp and is conformance-run byte-for-byte.
# ---------------------------------------------------------------------------

_CPP_KEYWORDS = {
    "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand",
    "bitor", "bool", "break", "case", "catch", "char", "char8_t",
    "char16_t", "char32_t", "class", "compl", "concept", "const",
    "consteval", "constexpr", "constinit", "continue", "co_await",
    "co_return", "co_yield", "decltype", "default", "delete", "do",
    "double", "dynamic_cast", "else", "enum", "explicit", "export",
    "extern", "false", "float", "for", "friend", "goto", "if",
    "inline", "int", "long", "mutable", "namespace", "new",
    "noexcept", "not", "not_eq", "nullptr", "operator", "or",
    "or_eq", "private", "protected", "public", "reflexpr",
    "register", "reinterpret_cast", "requires", "return", "short",
    "signed", "sizeof", "static", "static_assert", "static_cast",
    "struct", "switch", "synchronized", "template", "this",
    "thread_local", "throw", "true", "try", "typedef", "typeid",
    "typename", "union", "unsigned", "using", "virtual", "void",
    "volatile", "wchar_t", "while", "xor", "xor_eq",
}

_CPP_TYPE_MAP = {
    "string": "std::string", "str": "std::string",
    "integer": "std::int64_t", "int": "std::int64_t",
    "number": "double", "float": "double", "double": "double",
    "boolean": "bool", "bool": "bool",
}

_CPP_JSON_TEXT = "JsonText"  # generated struct holding JSON text


def cpp_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a C++ field type.

    Known scalars map directly; ``array<T>`` / ``T[]`` recurse into
    ``std::vector<T>``. Objects, unions, null/void, and unknown
    domain verbiage map to ``JsonText`` (a generated struct wrapping
    an optional JSON-text string) -- the honest C++17 catch-all,
    since the standard library has no JSON value type.
    """
    node = _as_ir_type(type_name)
    if node.kind == "array":
        return f"std::vector<{cpp_type(node.element)}>"
    if node.kind == "union":
        return _CPP_JSON_TEXT
    return _CPP_TYPE_MAP.get(node.name, _CPP_JSON_TEXT)


def _cpp_field(param, index) -> str:
    try:
        field = _snake(param.name)
    except ValueError:
        return f"field_{index + 1}"
    if field in _CPP_KEYWORDS:
        field += "_"
    return field



def _contains_catchall(node, type_map) -> bool:
    if node.kind == "union":
        return True
    if node.kind == "array":
        return _contains_catchall(node.element, type_map)
    return node.name not in type_map


def _cpp_type_note(type_name):
    """Degradation note naming the actual mapped C++ type, so an
    array of unions notes std::vector<JsonText>, not JsonText."""
    node = _as_ir_type(type_name)
    if not _contains_catchall(node, _CPP_TYPE_MAP):
        return None
    shown = node.raw.strip().replace("`", "'")
    return f"Hum type `{shown}` maps to `{cpp_type(node)}`."


def generate_cpp(tools, client_name="HumClient") -> str:
    """Return C++17 header source for a skeleton typed client.

    Header-only, standard library only. The caller constructs the
    client with transport ``std::function``s; generated methods
    serialise args to JSON and fail closed (negative status,
    nothing sent) on args-cap overflow and non-finite numbers
    rather than emitting invalid JSON. Results come back as JSON
    text in a caller string. Raises ValueError on an unusable
    client name, duplicate tools, or name collisions after
    snake_case/PascalCase conversion.
    """
    tools, client_name = _lower(tools, client_name)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", client_name or "") \
            or client_name in _CPP_KEYWORDS \
            or client_name == _CPP_JSON_TEXT:
        raise ValueError(f"invalid C++ client name: {client_name!r}")
    namespace = _snake(client_name)
    if namespace in _CPP_KEYWORDS:
        namespace += "_hum"
    guard = namespace.upper() + "_HPP"

    def method_of(tool):
        method = _snake(tool.name)
        if _is_channel(tool):
            method = f"stream_{method}"
        if method in _CPP_KEYWORDS:
            method += "_"
        return method

    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types={_CPP_JSON_TEXT},
        method_of=method_of,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_cpp_field)

    lines = [
        "// Generated by hum_codegen from a .hum manifest. Do not edit;",
        "// regenerate instead so the client cannot drift from the tools.",
        "//",
        "// Skeleton client: you supply the transport std::functions;",
        "// this header contains no networking. C++17, standard library",
        "// only. Args are typed structs serialised to JSON here;",
        "// results come back as JSON text (C++17 has no standard JSON",
        "// value type). Array fields are std::vector; object/union/",
        "// unknown fields are JsonText holding JSON text (nullopt =",
        "// null; the text must be valid JSON, as in the C target).",
        "// Optional fields are std::optional: nullopt means absent.",
        "// Methods return 0 on success, the transport's nonzero status",
        "// unchanged, or a negative generated-client status:",
        "// kErrBuffer / kErrInvalid. Nothing is sent when",
        "// serialisation fails (fail closed).",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        "#include <cmath>",
        "#include <cstddef>",
        "#include <cstdint>",
        "#include <cstdio>",
        "#include <functional>",
        "#include <optional>",
        "#include <string>",
        "#include <utility>",
        "#include <vector>",
        "",
        f"namespace {namespace} {{",
        "",
        "inline constexpr int kErrBuffer = -2;",
        "inline constexpr int kErrInvalid = -3;",
        "inline constexpr std::size_t kMaxArgsBytes = 1048576;",
        "",
        "// JSON text for object/union/unknown-typed fields.",
        "// nullopt serialises as null.",
        "struct JsonText {",
        "    std::optional<std::string> text;",
        "};",
        "",
        "namespace detail {",
        "",
        "inline int append_checked(std::string& out,",
        "                          const std::string& piece) {",
        "    if (out.size() > kMaxArgsBytes ||",
        "        piece.size() > kMaxArgsBytes - out.size()) {",
        "        return kErrBuffer;",
        "    }",
        "    out += piece;",
        "    return 0;",
        "}",
        "",
        "inline int append_json_string(std::string& out,",
        "                              const std::string& value) {",
        "    int rc = append_checked(out, \"\\\"\");",
        "    if (rc != 0) return rc;",
        "    for (unsigned char c : value) {",
        "        const char* piece = nullptr;",
        "        char esc[8];",
        "        switch (c) {",
        "        case '\"': piece = \"\\\\\\\"\"; break;",
        "        case '\\\\': piece = \"\\\\\\\\\"; break;",
        "        case '\\b': piece = \"\\\\b\"; break;",
        "        case '\\f': piece = \"\\\\f\"; break;",
        "        case '\\n': piece = \"\\\\n\"; break;",
        "        case '\\r': piece = \"\\\\r\"; break;",
        "        case '\\t': piece = \"\\\\t\"; break;",
        "        default:",
        "            if (c < 0x20) {",
        "                std::snprintf(esc, sizeof esc,",
        "                              \"\\\\u%04x\", c);",
        "                piece = esc;",
        "            }",
        "            break;",
        "        }",
        "        if (piece != nullptr) {",
        "            rc = append_checked(out, piece);",
        "        } else {",
        "            rc = append_checked(",
        "                out, std::string(1, static_cast<char>(c)));",
        "        }",
        "        if (rc != 0) return rc;",
        "    }",
        "    return append_checked(out, \"\\\"\");",
        "}",
        "",
        "inline int append_json_value(std::string& out,",
        "                             const std::string& value) {",
        "    return append_json_string(out, value);",
        "}",
        "inline int append_json_value(std::string& out,",
        "                             std::int64_t value) {",
        "    return append_checked(out, std::to_string(value));",
        "}",
        "inline int append_json_value(std::string& out, double value) {",
        "    if (!std::isfinite(value)) return kErrInvalid;",
        "    char num[40];",
        "    std::snprintf(num, sizeof num, \"%.17g\", value);",
        "    return append_checked(out, num);",
        "}",
        "inline int append_json_value(std::string& out, bool value) {",
        "    return append_checked(out, value ? \"true\" : \"false\");",
        "}",
        "inline int append_json_value(std::string& out,",
        "                             const JsonText& value) {",
        "    if (!value.text.has_value()) {",
        "        return append_checked(out, \"null\");",
        "    }",
        "    return append_checked(out, *value.text);",
        "}",
        "template <typename T>",
        "int append_json_value(std::string& out,",
        "                      const std::vector<T>& value) {",
        "    int rc = append_checked(out, \"[\");",
        "    if (rc != 0) return rc;",
        "    bool first = true;",
        "    for (const auto& item : value) {",
        "        if (!first) {",
        "            rc = append_checked(out, \",\");",
        "            if (rc != 0) return rc;",
        "        }",
        "        first = false;",
        "        rc = append_json_value(out, item);",
        "        if (rc != 0) return rc;",
        "    }",
        "    return append_checked(out, \"]\");",
        "}",
        "",
        "}  // namespace detail",
        "",
        f"class {client_name} {{",
        "public:",
        "    // One streamed channel item, as JSON text. Return 0 to",
        "    // continue, nonzero to stop the stream.",
        "    using ItemFn =",
        "        std::function<int(const std::string& item_json)>;",
        "    // Transport supplied by the caller: send one Hum envelope",
        "    // for tool under register_name with args_json, fill",
        "    // result_json with the reply's result JSON, return 0.",
        "    using CallFn = std::function<int(",
        "        const std::string& tool,",
        "        const std::string& register_name,",
        "        const std::string& args_json,",
        "        std::string& result_json)>;",
        "    // Channel transport: like CallFn, but invoke item_fn",
        "    // once per streamed item instead of one result.",
        "    using StreamFn = std::function<int(",
        "        const std::string& tool,",
        "        const std::string& register_name,",
        "        const std::string& args_json, ItemFn item_fn)>;",
        "",
        f"    explicit {client_name}(CallFn call,",
        "                             StreamFn stream = nullptr)",
        "        : call_(std::move(call)),",
        "          stream_(std::move(stream)) {}",
        "",
    ]

    serializers = []
    for tool, method, pascal, fields in prepared:
        args_type = f"{pascal}Args"
        doc = (tool.doc or "").strip()
        header = (f"Arguments for `{tool.name}` "
                  f"({tool.register}, {tool.effect}) "
                  f"-> {tool.returns.raw or 'any'}.")
        doc_lines = [header] + ([doc] if doc else [])
        for param, field in fields:
            if param.default is not None:
                doc_lines.append(
                    f"Field {field}: {_default_comment(param.default)}")
            note = _cpp_type_note(param.type)
            if note:
                doc_lines.append(f"Field {field}: {note}")
            if not param.required:
                doc_lines.append(
                    f"Field {field}: optional, nullopt means absent.")
        lines += _line_doc(doc_lines, "//", indent="    ")
        if not fields:
            lines.append(f"    struct {args_type} {{}};")
        else:
            lines.append(f"    struct {args_type} {{")
            for param, field in fields:
                field_type = cpp_type(param.type)
                if not param.required:
                    field_type = f"std::optional<{field_type}>"
                lines.append(f"        {field_type} {field};")
            lines.append("    };")
        lines.append("")

        method_doc = [
            f"`{tool.name}` ({tool.register}, {tool.effect})"
            + (" -- streamed, one item_fn call per item."
               if _is_channel(tool)
               else " -- result JSON written to result_json.")]
        if doc:
            method_doc.append(doc)
        lines += _line_doc(method_doc, "//", indent="    ")
        tool_literal = _c_string_literal(tool.name)
        register_literal = _c_string_literal(tool.register)
        if _is_channel(tool):
            lines += [
                f"    int {method}(const {args_type}& args,",
                "                   ItemFn item_fn) const {",
                "        if (!stream_ || !item_fn) return kErrInvalid;",
                "        std::string args_json;",
                f"        int rc = append_{method}_args(args, args_json);",
                "        if (rc != 0) return rc;",
                f"        return stream_({tool_literal},",
                f"                       {register_literal}, args_json,",
                "                       std::move(item_fn));",
                "    }",
                "",
            ]
        else:
            lines += [
                f"    int {method}(const {args_type}& args,",
                "                   std::string& result_json) const {",
                "        if (!call_) return kErrInvalid;",
                "        std::string args_json;",
                f"        int rc = append_{method}_args(args, args_json);",
                "        if (rc != 0) return rc;",
                f"        return call_({tool_literal},",
                f"                     {register_literal}, args_json,",
                "                     result_json);",
                "    }",
                "",
            ]

        ser = [
            f"    static int append_{method}_args(",
            f"        const {args_type}& args, std::string& out) {{",
        ]
        if not fields:
            ser.append("        (void)args;")
        ser += [
            "        int rc = detail::append_checked(out, \"{\");",
            "        if (rc != 0) return rc;",
        ]
        if fields:
            ser.append("        bool first = true;")
        for param, field in fields:
            key = _c_string_literal(json.dumps(param.name) + ":")
            value = f"args.{field}" if param.required \
                else f"*args.{field}"
            indent = "            "
            ser.append("        {")
            if not param.required:
                ser.append(f"            if (args.{field}.has_value()) {{")
                indent = "                "
            ser += [
                f"{indent}if (!first) {{",
                f"{indent}    rc = detail::append_checked(out, \",\");",
                f"{indent}    if (rc != 0) return rc;",
                f"{indent}}}",
                f"{indent}first = false;",
                f"{indent}rc = detail::append_checked(out, {key});",
                f"{indent}if (rc != 0) return rc;",
                f"{indent}rc = detail::append_json_value(out, {value});",
                f"{indent}if (rc != 0) return rc;",
            ]
            if not param.required:
                ser.append("            }")
            ser.append("        }")
        ser += [
            "        return detail::append_checked(out, \"}\");",
            "    }",
            "",
        ]
        serializers += ser

    lines += [
        "private:",
        "    CallFn call_;",
        "    StreamFn stream_;",
        "",
    ]
    lines += serializers
    lines += [
        "};",
        "",
        f"}}  // namespace {namespace}",
        "",
        f"#endif  // {guard}",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# PHP skeleton client (v2.6 poly-verbiage expansion)
#
# PHP 8, no dependencies. Typed args classes (promoted properties)
# plus a client over caller-supplied callables; args serialise with
# json_encode (JSON_THROW_ON_ERROR, so non-finite numbers and
# invalid UTF-8 fail closed before anything is sent) under a byte
# cap. Object fields are PHP arrays cast to object at the top
# level; unions/unknown/domain types are mixed, encoded as-is --
# PHP has a native JSON-able value model, so no JSON-text catch-all
# is needed. Optional fields are nullable, null meaning absent.
#
# Verification level, stated plainly: this tree's build host has no
# PHP interpreter, so the PHP target is golden-output tested only.
# Nothing here claims execution verification; the conformance
# runner lists php unavailable-with-reason. See docs/CODEGEN-IR.md.
# ---------------------------------------------------------------------------

_PHP_KEYWORDS = {
    "abstract", "and", "array", "as", "break", "callable", "case",
    "catch", "class", "clone", "const", "continue", "declare",
    "default", "do", "echo", "else", "elseif", "empty", "enddeclare",
    "endfor", "endforeach", "endif", "endswitch", "endwhile",
    "enum", "eval", "exit", "extends", "final", "finally", "fn",
    "for", "foreach", "function", "global", "goto", "if",
    "implements", "include", "include_once", "instanceof",
    "insteadof", "interface", "isset", "list", "match", "namespace",
    "new", "or", "print", "private", "protected", "public",
    "readonly", "require", "require_once", "return", "static",
    "switch", "throw", "trait", "try", "unset", "use", "var",
    "while", "xor", "yield", "yield_from", "int", "float", "bool",
    "string", "true", "false", "null", "void", "iterable", "object",
    "mixed", "resource", "numeric", "parent", "self",
}

_PHP_TYPE_MAP = {
    "string": "string", "str": "string",
    "integer": "int", "int": "int",
    "number": "float", "float": "float", "double": "float",
    "boolean": "bool", "bool": "bool",
    "array": "array", "list": "array",
    "object": "array", "dict": "array", "map": "array",
    "any": "mixed", "unknown": "mixed", "": "mixed",
    "null": "mixed", "none": "mixed", "void": "mixed",
    "undefined": "mixed",
}

_PHP_DOC_TYPE_MAP = {
    "string": "string", "str": "string",
    "integer": "int", "int": "int",
    "number": "float", "float": "float", "double": "float",
    "boolean": "bool", "bool": "bool",
    "array": "list<mixed>", "list": "list<mixed>",
    "object": "array<string, mixed>",
    "dict": "array<string, mixed>", "map": "array<string, mixed>",
    "any": "mixed", "unknown": "mixed", "": "mixed",
    "null": "null", "none": "null", "void": "mixed",
    "undefined": "mixed",
}

_PHP_SUPERGLOBALS = {
    "this", "GLOBALS", "_GET", "_POST", "_FILES", "_COOKIE",
    "_SESSION", "_REQUEST", "_ENV", "_SERVER",
}


def php_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a PHP 8 type.

    Known scalars map directly; arrays and objects are ``array``
    (the element/value shape lives in the docblock type). Unions
    and unknown domain verbiage degrade honestly to ``mixed``,
    encoded as-is by ``json_encode``.
    """
    node = _as_ir_type(type_name)
    if node.kind == "array":
        return "array"
    if node.kind == "union":
        return "mixed"
    return _PHP_TYPE_MAP.get(node.name, "mixed")


def _php_doc_type(type_name) -> str:
    node = _as_ir_type(type_name)
    if node.kind == "array":
        return f"list<{_php_doc_type(node.element)}>"
    if node.kind == "union":
        parts = []
        for member in node.members:
            mapped = _php_doc_type(member)
            if mapped not in parts:
                parts.append(mapped)
        return "|".join(parts)
    return _PHP_DOC_TYPE_MAP.get(node.name, "mixed")


def _php_field(param, index) -> str:
    try:
        field = _camel(param.name)
    except ValueError:
        return f"field{index + 1}"
    if field in _PHP_SUPERGLOBALS:
        field += "_"
    return field


def _php_string_literal(value) -> str:
    """Double-quoted PHP string literal; manifest text stays data."""
    out = ['"']
    for ch in str(value):
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "$":
            out.append("\\$")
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
    out.append('"')
    return "".join(out)


def _php_docblock(lines, indent=""):
    cleaned = []
    for line in lines:
        for part in str(line).splitlines() or [""]:
            cleaned.append(part.replace("*/", "* /").rstrip())
    out = [f"{indent}/**"]
    out += [f"{indent} * {line}" if line else f"{indent} *"
            for line in cleaned]
    out.append(f"{indent} */")
    return out


def generate_php(tools, client_name="HumClient") -> str:
    """Return PHP 8 source for a skeleton typed client.

    No dependencies, no networking: the caller constructs the
    client with transport callables (tool, register, args JSON)
    returning the result JSON string; channel tools additionally
    take an item callable invoked per streamed item. Args
    serialisation fails closed (exception, nothing sent) on
    non-finite numbers, invalid UTF-8, and args-cap overflow.
    Raises ValueError on an unusable client name, duplicate
    tools, or name collisions after camelCase/PascalCase
    conversion. Golden-tested only -- see the section comment
    above for the honest verification level.
    """
    tools, client_name = _lower(tools, client_name)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", client_name or "") \
            or client_name.lower() in _PHP_KEYWORDS:
        raise ValueError(f"invalid PHP client name: {client_name!r}")

    def method_of(tool):
        if _is_channel(tool):
            return "stream" + _typed_pascal(tool.name, "Tool")
        return _camel(tool.name)

    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types=set(),
        method_of=method_of,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_php_field,
        reserved_methods={"__construct", "encodeArgs"})
    # PHP class and method names are case-insensitive, so exact-match
    # collision checks are not enough: FetchUrlArgs/fetchurlargs or
    # fetchUrl/fetchURL would silently shadow in PHP.
    seen_classes = {client_name.lower(): "the client class"}
    seen_methods = {}
    for tool, method, pascal, _fields in prepared:
        args_class = f"{pascal}Args"
        if args_class.lower() in seen_classes:
            raise ValueError(
                f"tool {tool.name!r} generates PHP class "
                f"{args_class!r}, which collides case-insensitively "
                f"with {seen_classes[args_class.lower()]}")
        seen_classes[args_class.lower()] = f"tool {tool.name!r}"
        if method.lower() in seen_methods:
            raise ValueError(
                f"tools {seen_methods[method.lower()]!r} and "
                f"{tool.name!r} both generate PHP method {method!r} "
                "(PHP method names are case-insensitive)")
        seen_methods[method.lower()] = tool.name

    lines = [
        "<?php",
        "",
        "declare(strict_types=1);",
        "",
        "// Generated by hum_codegen from a .hum manifest. Do not edit;",
        "// regenerate instead so the client cannot drift from the tools.",
        "//",
        "// Skeleton client: you supply the transport callables; this",
        "// file contains no networking. PHP 8, no dependencies. Args",
        "// are typed classes serialised with json_encode; results come",
        "// back as JSON text. Object fields are arrays (cast to object",
        "// when encoding); union/unknown fields are mixed, encoded",
        "// as-is. Optional fields are nullable: null means absent.",
        "// Serialisation fails closed -- exception, nothing sent -- on",
        "// non-finite numbers, invalid UTF-8, and args-cap overflow.",
        "",
    ]

    for tool, method, pascal, fields in prepared:
        args_type = f"{pascal}Args"
        doc = (tool.doc or "").strip()
        doc_lines = [
            f"Arguments for `{tool.name}` "
            f"({tool.register}, {tool.effect}) "
            f"-> {tool.returns.raw or 'any'}."]
        if doc:
            doc_lines.append(doc)
        for param, field in fields:
            if param.default is not None:
                doc_lines.append(
                    f"Field ${field}: "
                    f"{_default_comment(param.default)}")
            note = None if param.type.kind == "array" else \
                _type_note(param.type, "mixed", _PHP_TYPE_MAP)
            if note:
                doc_lines.append(f"Field ${field}: {note}")
            if not param.required:
                doc_lines.append(
                    f"Field ${field}: optional, null means absent.")
        lines += _php_docblock(doc_lines)
        lines.append(f"final class {args_type}")
        lines.append("{")
        if not fields:
            lines.append("    public function __construct()")
            lines.append("    {")
            lines.append("    }")
        else:
            param_docs = []
            for param, field in fields:
                doc_type = _php_doc_type(param.type)
                if not param.required and doc_type != "mixed" \
                        and "null" not in doc_type.split("|"):
                    doc_type += "|null"
                param_docs.append(
                    f"@param {doc_type} ${field} "
                    f"wire name {param.name!r}")
            lines += _php_docblock(param_docs, indent="    ")
            lines.append("    public function __construct(")
            for index, (param, field) in enumerate(fields):
                field_type = php_type(param.type)
                if not param.required and field_type != "mixed":
                    field_type = "?" + field_type
                comma = "," if index < len(fields) - 1 else ""
                lines.append(
                    f"        public {field_type} ${field}{comma}")
            lines.append("    ) {")
            lines.append("    }")
        lines.append("}")
        lines.append("")

    lines += _php_docblock([
        "Typed .hum client over caller-supplied transport callables.",
        "Writes (.san) are approved by the receiving machine under",
        "its own harness layers; this client only sends declared",
        "envelopes and grants no authority by itself.",
    ])
    lines += [
        f"final class {client_name}",
        "{",
        "    private const MAX_ARGS_BYTES = 1048576;",
        "",
        "    /** @var null|callable(string, string, string): string */",
        "    private $callTransport;",
        "",
        "    /**",
        "     * @var null|callable(string, string, string,",
        "     *      callable(string): int): void",
        "     */",
        "    private $streamTransport;",
        "",
        "    public function __construct(",
        "        ?callable $callTransport,",
        "        ?callable $streamTransport = null",
        "    ) {",
        "        $this->callTransport = $callTransport;",
        "        $this->streamTransport = $streamTransport;",
        "    }",
        "",
    ]

    for tool, method, pascal, fields in prepared:
        args_type = f"{pascal}Args"
        doc = (tool.doc or "").strip()
        method_doc = [
            f"`{tool.name}` ({tool.register}, {tool.effect})"
            + (" -- streamed, one $onItem call per item."
               if _is_channel(tool)
               else " -- returns the result JSON text.")]
        if doc:
            method_doc.append(doc)
        lines += _php_docblock(method_doc, indent="    ")
        tool_literal = _php_string_literal(tool.name)
        register_literal = _php_string_literal(tool.register)

        def payload_lines(indent="        "):
            out = [f"{indent}$payload = [];"]
            for param, field in fields:
                value = f"$args->{field}"
                if param.type.kind == "scalar" and param.type.name in (
                        "object", "dict", "map"):
                    value = f"(object) {value}"
                assign = (f"$payload[{_php_string_literal(param.name)}]"
                          f" = {value};")
                if param.required:
                    out.append(f"{indent}{assign}")
                else:
                    out.append(
                        f"{indent}if ($args->{field} !== null) {{")
                    out.append(f"{indent}    {assign}")
                    out.append(f"{indent}}}")
            return out

        if _is_channel(tool):
            lines += [
                f"    public function {method}(",
                f"        {args_type} $args,",
                "        callable $onItem",
                "    ): void {",
                "        if ($this->streamTransport === null) {",
                "            throw new LogicException(",
                f"                {_php_string_literal('no stream transport configured for ' + tool.name)});",
                "        }",
            ]
            lines += payload_lines()
            lines += [
                "        $wrapped = static function (mixed $item)",
                "            use ($onItem): int {",
                "            if (!is_string($item)) {",
                "                throw new UnexpectedValueException(",
                '                    "channel item is not JSON text");',
                "            }",
                "            $rc = $onItem($item);",
                "            return is_int($rc) ? $rc : 0;",
                "        };",
                "        ($this->streamTransport)(",
                f"            {tool_literal}, {register_literal},",
                "            $this->encodeArgs($payload), $wrapped);",
                "    }",
                "",
            ]
        else:
            lines += [
                f"    public function {method}(",
                f"        {args_type} $args",
                "    ): string {",
                "        if ($this->callTransport === null) {",
                "            throw new LogicException(",
                f"                {_php_string_literal('no call transport configured for ' + tool.name)});",
                "        }",
            ]
            lines += payload_lines()
            lines += [
                "        $result = ($this->callTransport)(",
                f"            {tool_literal}, {register_literal},",
                "            $this->encodeArgs($payload));",
                "        if (!is_string($result)) {",
                "            throw new UnexpectedValueException(",
                '                "transport result is not JSON text");',
                "        }",
                "        return $result;",
                "    }",
                "",
            ]

    lines += [
        "    /**",
        "     * Serialise args to JSON, failing closed: non-finite",
        "     * numbers, invalid UTF-8, and over-cap payloads throw",
        "     * before anything is sent.",
        "     *",
        "     * @param array<string, mixed> $payload",
        "     */",
        "    private function encodeArgs(array $payload): string",
        "    {",
        "        try {",
        "            $json = json_encode(",
        "                (object) $payload,",
        "                JSON_UNESCAPED_SLASHES",
        "                    | JSON_UNESCAPED_UNICODE",
        "                    | JSON_THROW_ON_ERROR);",
        "        } catch (JsonException $e) {",
        "            throw new InvalidArgumentException(",
        '                "arguments are not JSON-encodable: "',
        "                    . $e->getMessage(),",
        "                0,",
        "                $e);",
        "        }",
        "        if (strlen($json) > self::MAX_ARGS_BYTES) {",
        "            throw new LengthException(",
        '                "arguments exceed the args byte cap");',
        "        }",
        "        return $json;",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Ruby skeleton client (v3.5 language-expansion tier)
#
# Ruby 3, standard library only (json). Typed Args classes nested in
# the client class (keyword initializer, per-field type checks that
# raise before anything is sent) plus a client over caller-supplied
# transport callables; args serialise with JSON.generate under a
# byte cap after a recursive JSON-safety validation (symbols and
# other non-JSON values are refused, never coerced; non-finite
# numbers and invalid UTF-8 fail closed). Optional fields are nil,
# nil meaning absent. Channel tools take a block.
#
# Verification level, stated plainly: this tree's build host has no
# Ruby interpreter, so the Ruby target is golden/structure tested
# only. Nothing here claims execution verification; the conformance
# runner lists ruby unavailable-with-reason (and executes the
# sdk/ruby binary codec against the binary vectors when a Ruby
# interpreter is present). See docs/LANGUAGES.md.
# ---------------------------------------------------------------------------

_RUBY_KEYWORDS = {
    "alias", "and", "begin", "BEGIN", "break", "case", "class",
    "def", "defined?", "do", "else", "elsif", "end", "END",
    "ensure", "false", "for", "if", "in", "module", "next", "nil",
    "not", "or", "redo", "rescue", "retry", "return", "self",
    "super", "then", "true", "undef", "unless", "until", "when",
    "while", "yield", "__FILE__", "__LINE__", "__ENCODING__",
}

# Method/field names that would override Object/Kernel behaviour in
# the generated client or Args classes; suffixed with "_" instead
# of silently shadowing.
_RUBY_RESERVED = _RUBY_KEYWORDS | {
    "initialize", "class", "freeze", "frozen?", "send",
    "public_send", "method", "methods", "object_id", "respond_to?",
    "instance_eval", "instance_exec", "extend", "dup", "clone",
    "hash", "eql?", "equal?", "itself", "tap", "then", "display",
    "enum_for", "to_enum", "define_singleton_method",
    "singleton_class", "private_methods", "protected_methods",
    "public_methods", "instance_variables",
    "instance_variable_get", "instance_variable_set",
    "instance_variable_defined?", "remove_instance_variable",
    "is_a?", "kind_of?", "instance_of?", "nil?", "encode_args",
    "to_payload", "attr_reader", "attr_accessor", "attr_writer",
    "private", "protected", "public", "raise", "loop", "proc",
    "lambda", "require", "puts", "print", "p", "format", "sprintf",
}

_RUBY_RESERVED_CONSTANTS = {
    "JSON", "String", "Integer", "Float", "Array", "Hash",
    "Object", "StandardError", "ArgumentError", "TypeError",
    "Encoding", "Kernel", "Module", "Class", "Numeric",
    "TrueClass", "FalseClass", "NilClass", "Symbol", "Proc",
    "BasicObject", "Comparable", "Enumerable", "Exception",
    "RuntimeError", "IO", "File", "Dir", "Time", "Random",
}

_RUBY_TYPE_MAP = {
    "string": "String", "str": "String",
    "integer": "Integer", "int": "Integer",
    "number": "Float", "float": "Float", "double": "Float",
    "boolean": "Boolean", "bool": "Boolean",
    "array": "Array", "list": "Array",
    "object": "Hash", "dict": "Hash", "map": "Hash",
    "any": "Object", "unknown": "Object", "": "Object",
    "null": "NilClass", "none": "NilClass", "void": "NilClass",
    "undefined": "NilClass",
}


def ruby_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a Ruby type name.

    Known scalars map directly (``Boolean`` is TrueClass/FalseClass;
    a ``number`` field accepts Integer or finite Float). Arrays map
    as ``Array<element>``; unions join member types; unknown domain
    verbiage degrades honestly to ``Object`` (any JSON-safe value,
    validated before sending).
    """
    node = _as_ir_type(type_name)
    if node.kind == "array":
        return f"Array<{ruby_type(node.element)}>"
    if node.kind == "union":
        parts = []
        for member in node.members:
            mapped = ruby_type(member)
            if mapped not in parts:
                parts.append(mapped)
        return " | ".join(parts)
    return _RUBY_TYPE_MAP.get(node.name, "Object")


def _ruby_field(param, index) -> str:
    try:
        field = _snake(param.name)
    except ValueError:
        return f"field_{index + 1}"
    if field in _RUBY_RESERVED:
        field += "_"
    return field


def _ruby_method(tool) -> str:
    method = _snake(tool.name)
    if _is_channel(tool):
        method = f"stream_{method}"
    if method in _RUBY_RESERVED:
        method += "_"
    return method


def _ruby_string_literal(value) -> str:
    """Double-quoted Ruby string literal; manifest text stays data.

    Escapes quotes, backslashes, interpolation (``#{``/``#@``/``#$``)
    and control characters, so a hostile tool name cannot break out
    of the literal into code.
    """
    out = ['"']
    text = str(value)
    for index, ch in enumerate(text):
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "#" and index + 1 < len(text) \
                and text[index + 1] in "{@$":
            out.append("\\#")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _ruby_comment(lines, indent="") -> list:
    """Render doc lines as ``#`` comments, one prefix per physical
    line, so doc text cannot break out into code."""
    return _line_doc(lines, "#", indent)


def _ruby_check_expr(client_name, node, name, value_expr, depth=0):
    """Ruby expression validating ``value_expr`` against an IRType,
    returning the (possibly element-mapped) value or raising."""
    helper = f"{client_name}."
    shown = _ruby_string_literal(name)
    if node.kind == "array":
        item = f"item{depth}"
        inner = _ruby_check_expr(client_name, node.element,
                                 name + "[]", item, depth + 1)
        return (f"{helper}check_array!({shown}, {value_expr}) "
                f"{{ |{item}| {inner} }}")
    if node.kind == "union":
        checkers = []
        for member in node.members:
            inner = _ruby_check_expr(client_name, member, name,
                                     "candidate", depth + 1)
            checkers.append(f"->(candidate) {{ {inner} }}")
        return (f"{helper}check_union!({shown}, {value_expr}, "
                f"[{', '.join(checkers)}])")
    scalar = {
        "string": "check_string!", "str": "check_string!",
        "integer": "check_integer!", "int": "check_integer!",
        "number": "check_number!", "float": "check_number!",
        "double": "check_number!",
        "boolean": "check_boolean!", "bool": "check_boolean!",
        "array": "check_array!", "list": "check_array!",
        "object": "check_object!", "dict": "check_object!",
        "map": "check_object!",
        "null": "check_nil!", "none": "check_nil!",
        "void": "check_nil!", "undefined": "check_nil!",
    }.get(node.name)
    if scalar is None:
        # any/unknown/domain verbiage: any JSON-safe value.
        return f"{helper}check_json_value!({shown}, {value_expr})"
    return f"{helper}{scalar}({shown}, {value_expr})"


_RUBY_HELPERS = [
    "  # Validation helpers. Every check raises before anything",
    "  # is sent: serialisation fails closed, never coerces.",
    "  class << self",
    "    def check_string!(name, value)",
    "      unless value.is_a?(String)",
    '        raise TypeError, "#{name} must be a String"',
    "      end",
    "      unless [Encoding::UTF_8, Encoding::US_ASCII]",
    "               .include?(value.encoding) &&",
    "             value.valid_encoding?",
    "        raise ArgumentError,",
    '              "#{name} must be valid UTF-8 text"',
    "      end",
    "      value",
    "    end",
    "",
    "    def check_integer!(name, value)",
    "      unless value.is_a?(Integer)",
    '        raise TypeError, "#{name} must be an Integer"',
    "      end",
    "      value",
    "    end",
    "",
    "    def check_number!(name, value)",
    "      unless value.is_a?(Integer) || value.is_a?(Float)",
    '        raise TypeError, "#{name} must be a number"',
    "      end",
    "      if value.is_a?(Float) && !value.finite?",
    "        raise ArgumentError,",
    '              "#{name} must be a finite number"',
    "      end",
    "      value",
    "    end",
    "",
    "    def check_boolean!(name, value)",
    "      unless value == true || value == false",
    '        raise TypeError, "#{name} must be true or false"',
    "      end",
    "      value",
    "    end",
    "",
    "    def check_nil!(name, value)",
    "      unless value.nil?",
    '        raise TypeError, "#{name} must be nil"',
    "      end",
    "      value",
    "    end",
    "",
    "    def check_array!(name, value)",
    "      unless value.is_a?(Array)",
    '        raise TypeError, "#{name} must be an Array"',
    "      end",
    "      return value unless block_given?",
    "",
    "      value.map { |item| yield(item) }",
    "    end",
    "",
    "    def check_object!(name, value)",
    "      unless value.is_a?(Hash)",
    '        raise TypeError, "#{name} must be a Hash"',
    "      end",
    "      check_json_value!(name, value)",
    "    end",
    "",
    "    def check_union!(name, value, checkers)",
    "      checkers.each do |checker|",
    "        begin",
    "          return checker.call(value)",
    "        rescue TypeError, ArgumentError",
    "          next",
    "        end",
    "      end",
    '      raise TypeError, "#{name} matches no union member"',
    "    end",
    "",
    "    # Recursive JSON-safety validation: only nil, true,",
    "    # false, String (valid UTF-8), Integer, finite Float,",
    "    # Array, and Hash with String keys may be sent. Symbols",
    "    # and other Ruby objects are refused, not coerced.",
    "    def check_json_value!(name, value, depth = 0)",
    "      if depth > 64",
    "        raise ArgumentError,",
    '              "#{name} is nested too deeply"',
    "      end",
    "      case value",
    "      when nil, true, false, Integer",
    "        value",
    "      when String",
    "        check_string!(name, value)",
    "      when Float",
    "        check_number!(name, value)",
    "      when Array",
    "        value.each do |item|",
    "          check_json_value!(name, item, depth + 1)",
    "        end",
    "        value",
    "      when Hash",
    "        value.each do |key, item|",
    "          unless key.is_a?(String)",
    "            raise TypeError,",
    '                  "#{name} keys must be Strings"',
    "          end",
    "          check_string!(name, key)",
    "          check_json_value!(name, item, depth + 1)",
    "        end",
    "        value",
    "      else",
    "        raise TypeError,",
    '              "#{name} is not a JSON-safe value"',
    "      end",
    "    end",
    "  end",
]


def generate_ruby(tools, client_name="HumClient") -> str:
    """Return Ruby source for a skeleton typed client.

    No dependencies beyond the standard ``json`` library, no
    networking: the caller constructs the client with transport
    callables (tool, register, args JSON) returning the result
    JSON string; channel tools take a block invoked per streamed
    item. Args classes are nested in the client class, validate
    every field on construction, and serialisation fails closed
    (exception, nothing sent) on type errors, non-JSON-safe
    values, non-finite numbers, invalid UTF-8, and args-cap
    overflow. Raises ValueError on an unusable client name,
    duplicate tools, or name collisions after snake_case/
    PascalCase conversion. Golden/structure tested only -- see
    the section comment above for the honest verification level.
    """
    tools, client_name = _lower(tools, client_name)
    if not re.fullmatch(r"[A-Z][A-Za-z0-9_]*", client_name or "") \
            or client_name in _RUBY_RESERVED_CONSTANTS:
        raise ValueError(f"invalid Ruby client name: {client_name!r}")

    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types=set(),
        method_of=_ruby_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_ruby_field)

    lines = [
        "# frozen_string_literal: true",
        "",
        "# Generated by hum_codegen from a .hum manifest. Do not edit;",
        "# regenerate instead so the client cannot drift from the tools.",
        "#",
        "# Skeleton client: you supply the transport callables; this",
        "# file contains no networking. Ruby 3, standard library only",
        "# (json). Args are typed classes (keyword initializer,",
        "# per-field checks) serialised with JSON.generate; results",
        "# come back as JSON text. Optional fields are nil: nil means",
        "# absent. Serialisation fails closed -- exception, nothing",
        "# sent -- on type errors, non-JSON-safe values (symbols are",
        "# refused, never coerced), non-finite numbers, invalid",
        "# UTF-8, and args-cap overflow.",
        "",
        'require "json"',
        "",
    ]
    lines += _ruby_comment([
        "Typed .hum client over caller-supplied transport callables.",
        "Writes (.san) are approved by the receiving machine under",
        "its own harness layers; this client only sends declared",
        "envelopes and grants no authority by itself.",
    ])
    lines += [
        f"class {client_name}",
        "  MAX_ARGS_BYTES = 1_048_576",
        "",
    ]

    for tool, method, pascal, fields in prepared:
        args_type = f"{pascal}Args"
        doc = (tool.doc or "").strip()
        doc_lines = [
            f"Arguments for `{tool.name}` "
            f"({tool.register}, {tool.effect}) "
            f"-> {tool.returns.raw or 'any'}."]
        if doc:
            doc_lines.append(doc)
        for param, field in fields:
            doc_lines.append(
                f"Field {field}: {ruby_type(param.type)} "
                f"(wire name {param.name!r})")
            if param.default is not None:
                doc_lines.append(
                    f"Field {field}: "
                    f"{_default_comment(param.default)}")
            note = None if param.type.kind == "array" else \
                _type_note(param.type, "Object", _RUBY_TYPE_MAP)
            if note:
                doc_lines.append(f"Field {field}: {note}")
            if not param.required:
                doc_lines.append(
                    f"Field {field}: optional, nil means absent.")
        lines += _ruby_comment(doc_lines, indent="  ")
        lines.append(f"  class {args_type}")
        if fields:
            readers = ", ".join(f":{field}"
                                for _param, field in fields)
            lines.append(f"    attr_reader {readers}")
            lines.append("")
            kwargs = []
            for param, field in fields:
                kwargs.append(field + (":" if param.required
                                       else ": nil"))
            lines.append(
                f"    def initialize({', '.join(kwargs)})")
            for param, field in fields:
                expr = _ruby_check_expr(
                    client_name, param.type, param.name, field)
                if not param.required:
                    expr = f"{field}.nil? ? nil : ({expr})"
                lines.append(f"      @{field} = {expr}")
            lines.append("      freeze")
            lines.append("    end")
        else:
            lines.append("    def initialize")
            lines.append("      freeze")
            lines.append("    end")
        lines += [
            "",
            "    def to_payload",
            "      payload = {}",
        ]
        for param, field in fields:
            assign = (f"payload[{_ruby_string_literal(param.name)}]"
                      f" = @{field}")
            if param.required:
                lines.append(f"      {assign}")
            else:
                lines.append(f"      {assign} unless @{field}.nil?")
        lines += [
            "      payload",
            "    end",
            "  end",
            "",
        ]

    lines += [
        "  def initialize(call_transport: nil,",
        "                 stream_transport: nil)",
        "    unless call_transport.nil? ||",
        "           call_transport.respond_to?(:call)",
        "      raise ArgumentError,",
        '            "call_transport must respond to call"',
        "    end",
        "    unless stream_transport.nil? ||",
        "           stream_transport.respond_to?(:call)",
        "      raise ArgumentError,",
        '            "stream_transport must respond to call"',
        "    end",
        "    @call_transport = call_transport",
        "    @stream_transport = stream_transport",
        "  end",
        "",
    ]

    for tool, method, pascal, fields in prepared:
        args_type = f"{pascal}Args"
        doc = (tool.doc or "").strip()
        method_doc = [
            f"`{tool.name}` ({tool.register}, {tool.effect})"
            + (" -- streamed, one block call per item."
               if _is_channel(tool)
               else " -- returns the result JSON text.")]
        if doc:
            method_doc.append(doc)
        lines += _ruby_comment(method_doc, indent="  ")
        tool_literal = _ruby_string_literal(tool.name)
        register_literal = _ruby_string_literal(tool.register)
        if _is_channel(tool):
            lines += [
                f"  def {method}(args, &on_item)",
                "    if @stream_transport.nil?",
                "      raise ArgumentError,",
                "            " + _ruby_string_literal(
                    "no stream transport configured for "
                    + tool.name),
                "    end",
                "    if on_item.nil?",
                "      raise ArgumentError,",
                '            "stream method requires a block"',
                "    end",
                f"    unless args.is_a?({args_type})",
                "      raise TypeError,",
                f'            "args must be {args_type}"',
                "    end",
                "    item_handler = lambda do |item|",
                "      unless item.is_a?(String)",
                "        raise TypeError,",
                '              "channel item is not JSON text"',
                "      end",
                "      on_item.call(item)",
                "    end",
                f"    @stream_transport.call({tool_literal},",
                f"                           {register_literal},",
                "                           encode_args(args.to_payload),",
                "                           item_handler)",
                "    nil",
                "  end",
                "",
            ]
        else:
            lines += [
                f"  def {method}(args)",
                "    if @call_transport.nil?",
                "      raise ArgumentError,",
                "            " + _ruby_string_literal(
                    "no call transport configured for " + tool.name),
                "    end",
                f"    unless args.is_a?({args_type})",
                "      raise TypeError,",
                f'            "args must be {args_type}"',
                "    end",
                f"    result = @call_transport.call({tool_literal},",
                f"                                  {register_literal},",
                "                                  encode_args(args.to_payload))",
                "    unless result.is_a?(String)",
                "      raise TypeError,",
                '            "transport result is not JSON text"',
                "    end",
                "    result",
                "  end",
                "",
            ]

    lines += _RUBY_HELPERS
    lines += [
        "",
        "  private",
        "",
        "  # Serialise args to JSON, failing closed: non-JSON-safe",
        "  # values, non-finite numbers, invalid UTF-8, and",
        "  # over-cap payloads raise before anything is sent.",
        "  def encode_args(payload)",
        f"    {client_name}.check_json_value!(\"args\", payload)",
        "    begin",
        "      json = JSON.generate(payload)",
        "    rescue JSON::GeneratorError, EncodingError => e",
        "      raise ArgumentError,",
        '            "arguments are not JSON-encodable: " +',
        "            e.message",
        "    end",
        "    if json.bytesize > MAX_ARGS_BYTES",
        "      raise ArgumentError,",
        '            "arguments exceed the args byte cap"',
        "    end",
        "    json",
        "  end",
        "end",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Solidity / EVM target (v3.5 language-expansion tier, first
# blockchain-imperative language)
#
# The emitter produces a contract interface plus an abstract spine
# adapter contract skeleton. The constitutional spine is structural
# on-chain, not advisory:
#
# - A .san write tool function never executes the write. It checks
#   capability, emits an audit event, and records a pending write
#   request (tool id + args hash). Execution is a separate step
#   that requires a prior owner approval recorded on-chain
#   (approveWrite, onlyOwner) plus a fresh capability check; there
#   is no function that executes a write without that approval
#   state, and capability can never substitute for owner approval.
# - Capability checks are a virtual hook whose default is false
#   (fail-closed): a derived contract that does not override it
#   can call nothing.
# - Every tool call and spine transition emits an audit event.
# - Reads execute through an abstract hook the derived contract
#   implements; channels record a subscription (streaming itself
#   is off-chain). No value transfer surface is generated: no
#   function accepts or moves Ether or tokens.
#
# Type degradation is honest: Solidity has no float, object, or
# union type, so number/object/union/unknown fields travel as
# string JSON text with a NatSpec note, never as an invented shape.
#
# Verification level, stated plainly: this tree's build host has
# no solc, so the Solidity target is golden/structure tested only
# and no compile claim is made. The conformance runner lists
# solidity unavailable-with-reason. See docs/LANGUAGES.md.
# ---------------------------------------------------------------------------

_SOLIDITY_KEYWORDS = {
    "abstract", "after", "alias", "anonymous", "apply", "as",
    "assembly", "assert", "at", "bool", "break", "byte", "calldata",
    "case", "catch", "constant", "constructor", "continue",
    "contract", "copyof", "default", "define", "delete", "do",
    "else", "emit", "enum", "error", "event", "external",
    "fallback", "false", "final", "for", "from", "function",
    "global", "hex", "if", "immutable", "import", "in", "indexed",
    "inline", "interface", "internal", "is", "library", "macro",
    "mapping", "match", "memory", "modifier", "mutable", "new",
    "null", "of", "override", "partial", "payable", "pragma",
    "private", "promise", "public", "pure", "receive", "reference",
    "relocatable", "require", "returns", "return", "revert",
    "sealed", "sizeof", "static", "storage", "string", "struct",
    "supports", "switch", "true", "try", "type", "typedef",
    "typeof", "unchecked", "undefined", "unicode", "using",
    "view", "virtual", "while",
}

# Spine function/state names a generated tool method must not
# shadow; suffixed with "Tool" instead.
_SOLIDITY_SPINE_NAMES = {
    "owner", "pendingOwner", "proposeOwner", "acceptOwnership",
    "approveWrite", "rejectWrite", "executeWrite",
    "cancelSubscription", "getWriteRequest", "getSubscription",
}

_SOLIDITY_TYPE_MAP = {
    "string": "string", "str": "string",
    "integer": "int256", "int": "int256", "int256": "int256",
    "uint": "uint256", "uint256": "uint256",
    "boolean": "bool", "bool": "bool",
    "address": "address",
    "bytes": "bytes", "bytes32": "bytes32",
    # No float/object/union on the EVM: JSON text, noted in NatSpec.
    "number": "string", "float": "string", "double": "string",
    "array": "string", "list": "string",
    "object": "string", "dict": "string", "map": "string",
    "any": "string", "unknown": "string", "": "string",
    "null": "void", "none": "void", "void": "void",
    "undefined": "void",
}

_SOLIDITY_NATIVE = {
    "string", "int256", "uint256", "bool", "address", "bytes",
    "bytes32",
}


def _solidity_native_type(node):
    """Native Solidity type for an IRType, or None when the type
    must degrade to JSON text (string)."""
    if node.kind == "array":
        element = _solidity_native_type(node.element)
        if element is None:
            return None
        return element + "[]"
    if node.kind == "union":
        return None
    mapped = _SOLIDITY_TYPE_MAP.get(node.name)
    if mapped in _SOLIDITY_NATIVE and node.name in (
            "string", "str", "integer", "int", "int256", "uint",
            "uint256", "boolean", "bool", "address", "bytes",
            "bytes32"):
        return mapped
    return None


def solidity_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a Solidity type.

    Natively mappable scalars and arrays of them map directly
    (``integer`` -> ``int256``, ``address``/``bytes32``/``uint256``
    pass through). Everything the EVM cannot spell -- floats,
    objects, unions, unknown domain verbiage -- degrades honestly
    to ``string`` carrying JSON text. ``void``/``null`` map to
    ``void`` (no return value).
    """
    node = _as_ir_type(type_name)
    native = _solidity_native_type(node)
    if native is not None:
        return native
    if node.kind == "scalar" and _SOLIDITY_TYPE_MAP.get(
            node.name) == "void":
        return "void"
    return "string"


def _solidity_field(param, index) -> str:
    try:
        field = _camel(param.name)
    except ValueError:
        return f"field{index + 1}"
    if field in _SOLIDITY_KEYWORDS or field in (
            "msg", "block", "tx", "this", "super", "owner",
            "pendingOwner"):
        field += "_"
    return field


def _solidity_method(tool) -> str:
    method = _camel(tool.name)
    if method in _SOLIDITY_KEYWORDS \
            or method in _SOLIDITY_SPINE_NAMES:
        method += "Tool"
    return method


def _solidity_string_literal(value) -> str:
    """Double-quoted Solidity string literal; manifest text stays
    data (quotes, backslashes, and control characters escaped)."""
    out = ['"']
    for ch in str(value):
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
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _solidity_natspec(lines, indent="") -> list:
    """Render doc lines as NatSpec ``///`` comments, one prefix
    per physical line, so doc text cannot break out into code."""
    return _line_doc(lines, "///", indent)


def _solidity_is_write(tool) -> bool:
    return tool.effect == "write" or tool.register == ".san"


def _solidity_param_type(param) -> str:
    mapped = solidity_type(param.type)
    return "string" if mapped == "void" else mapped


def _solidity_return_type(tool) -> str:
    """External return type: write -> request id, channel ->
    subscription id, read -> mapped return (``void`` = none)."""
    if _is_channel(tool) or _solidity_is_write(tool):
        return "bytes32"
    return solidity_type(tool.returns)


def _solidity_data_location(sol_type, external):
    if sol_type in ("string", "bytes") or sol_type.endswith("[]"):
        return " calldata" if external else " memory"
    return ""


def _solidity_params(fields, external=True) -> str:
    parts = []
    for param, field in fields:
        sol_type = _solidity_param_type(param)
        parts.append(
            f"{sol_type}{_solidity_data_location(sol_type, external)}"
            f" {field}")
    return ", ".join(parts)


def _solidity_prepared(tools, client_name):
    return _prepare_typed(
        tools, client_name=client_name,
        reserved_types={f"I{client_name}",
                        f"{client_name}SpineAdapter"},
        method_of=_solidity_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_solidity_field)


def _solidity_tool_doc(tool, fields):
    doc = (tool.doc or "").strip()
    lines = [f"`{tool.name}` ({tool.register}, {tool.effect})."]
    if doc:
        lines.append(doc)
    for param, field in fields:
        lines.append(
            f"@param {field} wire name {param.name!r}, Hum type "
            f"`{param.type.raw or 'any'}`")
        note = _type_note(param.type, "string (JSON text)",
                          {k: v for k, v in
                           _SOLIDITY_TYPE_MAP.items()
                           if k in ("string", "str", "integer",
                                    "int", "int256", "uint",
                                    "uint256", "boolean", "bool",
                                    "address", "bytes",
                                    "bytes32")})
        if note is None and param.type.kind == "array" \
                and _solidity_native_type(param.type) is None:
            note = (f"Hum type `{param.type.raw}` maps to "
                    "`string (JSON text)`.")
        if note is None and param.type.kind == "scalar" \
                and param.type.name in ("number", "float",
                                        "double"):
            note = (f"Hum type `{param.type.raw}` has no EVM "
                    "float spelling; it travels as JSON number "
                    "text in a string.")
        if note:
            lines.append(note)
        if param.default is not None:
            lines.append(
                f"Field {field}: "
                f"{_default_comment(param.default)}")
        if not param.required:
            lines.append(
                f"Field {field}: optional in the manifest; "
                "on-chain the caller passes an explicit value "
                "(empty string / zero / false is the absent "
                "convention; the receiving machine decides).")
    if _solidity_is_write(tool):
        lines.append(
            "Write tool (.san): this function does NOT execute "
            "the write. It records a pending write request and "
            "returns its id; execution requires prior owner "
            "approval via approveWrite plus a capability check "
            "in executeWrite. Capability never substitutes for "
            "owner approval.")
        if _is_channel(tool):
            lines.append(
                "This tool is also a channel: the write gate "
                "wins. A channel that writes stays .san -- the "
                "open channel is never a side door around "
                "approval, so no subscription is recorded here.")
    elif _is_channel(tool):
        lines.append(
            "Channel tool: records a subscription and emits an "
            "audit event; streaming itself is off-chain. Returns "
            "the subscription id.")
    else:
        lines.append(
            "Read tool: capability-checked and audit-logged, "
            "then executed by the derived contract's hook.")
        if _solidity_native_type(tool.returns) is None \
                and solidity_type(tool.returns) != "void":
            lines.append(
                f"@return Hum type `{tool.returns.raw or 'any'}` "
                "maps to `string (JSON text)`.")
    return lines


_SOLIDITY_SPINE = [
    "    address public owner;",
    "    address public pendingOwner;",
    "",
    "    struct WriteRequest {",
    "        address requester;",
    "        bytes32 toolId;",
    "        bytes32 argsHash;",
    "        bool approved;",
    "        bool rejected;",
    "        bool executed;",
    "        bool exists;",
    "    }",
    "",
    "    struct Subscription {",
    "        address subscriber;",
    "        bytes32 toolId;",
    "        bytes32 argsHash;",
    "        bool active;",
    "        bool exists;",
    "    }",
    "",
    "    mapping(bytes32 => WriteRequest) private _writeRequests;",
    "    mapping(bytes32 => Subscription) private _subscriptions;",
    "    uint256 private _writeNonce;",
    "    uint256 private _subscriptionNonce;",
    "",
    "    event AuditCall(address indexed caller,",
    "                    bytes32 indexed toolId,",
    "                    string tool, string register,",
    "                    bytes32 argsHash);",
    "    event WriteRequested(bytes32 indexed requestId,",
    "                         address indexed requester,",
    "                         bytes32 indexed toolId,",
    "                         bytes32 argsHash);",
    "    event WriteApproved(bytes32 indexed requestId,",
    "                        address indexed approver);",
    "    event WriteRejected(bytes32 indexed requestId,",
    "                        address indexed approver);",
    "    event WriteExecuted(bytes32 indexed requestId,",
    "                        address indexed executor,",
    "                        bytes32 indexed toolId,",
    "                        bytes32 argsHash);",
    "    event ChannelSubscribed(bytes32 indexed subscriptionId,",
    "                            address indexed subscriber,",
    "                            bytes32 indexed toolId,",
    "                            bytes32 argsHash);",
    "    event ChannelCancelled(bytes32 indexed subscriptionId,",
    "                           address indexed caller);",
    "    event OwnershipProposed(address indexed currentOwner,",
    "                            address indexed pendingOwner);",
    "    event OwnershipTransferred(address indexed previousOwner,",
    "                               address indexed newOwner);",
    "",
    "    error NotOwner();",
    "    error ZeroOwner();",
    "    error NotPendingOwner();",
    "    error CapabilityDenied(bytes32 toolId);",
    "    error UnknownWriteRequest(bytes32 requestId);",
    "    error WriteNotApproved(bytes32 requestId);",
    "    error WriteAlreadyExecuted(bytes32 requestId);",
    "    error WriteAlreadyRejected(bytes32 requestId);",
    "    error UnknownSubscription(bytes32 subscriptionId);",
    "    error NotSubscriber(bytes32 subscriptionId);",
    "",
    "    modifier onlyOwner() {",
    "        if (msg.sender != owner) revert NotOwner();",
    "        _;",
    "    }",
    "",
    "    constructor(address initialOwner) {",
    "        if (initialOwner == address(0)) revert ZeroOwner();",
    "        owner = initialOwner;",
    "        emit OwnershipTransferred(address(0), initialOwner);",
    "    }",
    "",
    "    /// @notice Two-step ownership transfer, step one.",
    "    function proposeOwner(address newPendingOwner)",
    "        external onlyOwner",
    "    {",
    "        if (newPendingOwner == address(0)) {",
    "            revert ZeroOwner();",
    "        }",
    "        pendingOwner = newPendingOwner;",
    "        emit OwnershipProposed(owner, newPendingOwner);",
    "    }",
    "",
    "    /// @notice Two-step ownership transfer, step two: the",
    "    /// pending owner accepts. Approval authority moves only",
    "    /// on acceptance, never by proposal alone.",
    "    function acceptOwnership() external {",
    "        if (msg.sender != pendingOwner) {",
    "            revert NotPendingOwner();",
    "        }",
    "        address previousOwner = owner;",
    "        owner = msg.sender;",
    "        pendingOwner = address(0);",
    "        emit OwnershipTransferred(previousOwner, msg.sender);",
    "    }",
    "",
    "    /// @notice Capability hook. The default is false:",
    "    /// fail-closed. A derived contract overrides this with",
    "    /// its capability policy; capability can narrow who may",
    "    /// request or execute, but it can never substitute for",
    "    /// owner approval of a write.",
    "    function _checkCapability(address, bytes32, bytes32)",
    "        internal view virtual returns (bool)",
    "    {",
    "        return false;",
    "    }",
    "",
    "    function _requireCapability(bytes32 toolId,",
    "                                bytes32 argsHash) internal view",
    "    {",
    "        if (!_checkCapability(msg.sender, toolId, argsHash)) {",
    "            revert CapabilityDenied(toolId);",
    "        }",
    "    }",
    "",
    "    function _requestWrite(bytes32 toolId, bytes32 argsHash)",
    "        internal returns (bytes32 requestId)",
    "    {",
    "        uint256 nonce = _writeNonce;",
    "        _writeNonce = nonce + 1;",
    "        requestId = keccak256(abi.encode(",
    "            address(this), msg.sender, toolId, argsHash,",
    "            nonce));",
    "        _writeRequests[requestId] = WriteRequest({",
    "            requester: msg.sender,",
    "            toolId: toolId,",
    "            argsHash: argsHash,",
    "            approved: false,",
    "            rejected: false,",
    "            executed: false,",
    "            exists: true",
    "        });",
    "        emit WriteRequested(requestId, msg.sender, toolId,",
    "                            argsHash);",
    "    }",
    "",
    "    function _subscribe(bytes32 toolId, bytes32 argsHash)",
    "        internal returns (bytes32 subscriptionId)",
    "    {",
    "        uint256 nonce = _subscriptionNonce;",
    "        _subscriptionNonce = nonce + 1;",
    "        subscriptionId = keccak256(abi.encode(",
    "            address(this), msg.sender, toolId, argsHash,",
    "            nonce));",
    "        _subscriptions[subscriptionId] = Subscription({",
    "            subscriber: msg.sender,",
    "            toolId: toolId,",
    "            argsHash: argsHash,",
    "            active: true,",
    "            exists: true",
    "        });",
    "        emit ChannelSubscribed(subscriptionId, msg.sender,",
    "                               toolId, argsHash);",
    "    }",
    "",
    "    /// @notice Owner approval of a pending write request.",
    "    /// Only the owner can approve; no capability, role, or",
    "    /// caller relationship substitutes for this step.",
    "    function approveWrite(bytes32 requestId)",
    "        external onlyOwner",
    "    {",
    "        WriteRequest storage request =",
    "            _writeRequests[requestId];",
    "        if (!request.exists) {",
    "            revert UnknownWriteRequest(requestId);",
    "        }",
    "        if (request.rejected) {",
    "            revert WriteAlreadyRejected(requestId);",
    "        }",
    "        if (request.executed) {",
    "            revert WriteAlreadyExecuted(requestId);",
    "        }",
    "        request.approved = true;",
    "        emit WriteApproved(requestId, msg.sender);",
    "    }",
    "",
    "    /// @notice Owner rejection of a pending write request.",
    "    function rejectWrite(bytes32 requestId)",
    "        external onlyOwner",
    "    {",
    "        WriteRequest storage request =",
    "            _writeRequests[requestId];",
    "        if (!request.exists) {",
    "            revert UnknownWriteRequest(requestId);",
    "        }",
    "        if (request.executed) {",
    "            revert WriteAlreadyExecuted(requestId);",
    "        }",
    "        request.rejected = true;",
    "        request.approved = false;",
    "        emit WriteRejected(requestId, msg.sender);",
    "    }",
    "",
    "    /// @notice Execute an owner-approved write. Reverts",
    "    /// unless the request exists, was approved by the owner,",
    "    /// was not rejected or already executed, and the caller",
    "    /// passes the capability check. The executed flag is set",
    "    /// before the derived hook runs (checks-effects-",
    "    /// interactions); a reverting hook rolls it back.",
    "    function executeWrite(bytes32 requestId) external {",
    "        WriteRequest storage request =",
    "            _writeRequests[requestId];",
    "        if (!request.exists) {",
    "            revert UnknownWriteRequest(requestId);",
    "        }",
    "        if (request.rejected) {",
    "            revert WriteAlreadyRejected(requestId);",
    "        }",
    "        if (!request.approved) {",
    "            revert WriteNotApproved(requestId);",
    "        }",
    "        if (request.executed) {",
    "            revert WriteAlreadyExecuted(requestId);",
    "        }",
    "        _requireCapability(request.toolId, request.argsHash);",
    "        request.executed = true;",
    "        _executeApprovedWrite(requestId, request.toolId,",
    "                              request.argsHash);",
    "        emit WriteExecuted(requestId, msg.sender,",
    "                           request.toolId, request.argsHash);",
    "    }",
    "",
    "    /// @notice The derived contract's write execution hook.",
    "    /// Reachable only through executeWrite after owner",
    "    /// approval; there is no other path to it.",
    "    function _executeApprovedWrite(bytes32 requestId,",
    "                                   bytes32 toolId,",
    "                                   bytes32 argsHash)",
    "        internal virtual;",
    "",
    "    /// @notice Cancel a channel subscription (subscriber or",
    "    /// owner).",
    "    function cancelSubscription(bytes32 subscriptionId)",
    "        external",
    "    {",
    "        Subscription storage subscription =",
    "            _subscriptions[subscriptionId];",
    "        if (!subscription.exists) {",
    "            revert UnknownSubscription(subscriptionId);",
    "        }",
    "        if (msg.sender != subscription.subscriber &&",
    "            msg.sender != owner) {",
    "            revert NotSubscriber(subscriptionId);",
    "        }",
    "        subscription.active = false;",
    "        emit ChannelCancelled(subscriptionId, msg.sender);",
    "    }",
    "",
    "    function getWriteRequest(bytes32 requestId)",
    "        external view returns (address requester,",
    "                               bytes32 toolId,",
    "                               bytes32 argsHash,",
    "                               bool approved,",
    "                               bool rejected,",
    "                               bool executed,",
    "                               bool exists)",
    "    {",
    "        WriteRequest storage request =",
    "            _writeRequests[requestId];",
    "        return (request.requester, request.toolId,",
    "                request.argsHash, request.approved,",
    "                request.rejected, request.executed,",
    "                request.exists);",
    "    }",
    "",
    "    function getSubscription(bytes32 subscriptionId)",
    "        external view returns (address subscriber,",
    "                               bytes32 toolId,",
    "                               bytes32 argsHash,",
    "                               bool active,",
    "                               bool exists)",
    "    {",
    "        Subscription storage subscription =",
    "            _subscriptions[subscriptionId];",
    "        return (subscription.subscriber,",
    "                subscription.toolId,",
    "                subscription.argsHash,",
    "                subscription.active,",
    "                subscription.exists);",
    "    }",
]


def generate_solidity(tools, client_name="HumClient") -> str:
    """Return Solidity source: contract interface + spine adapter.

    The interface declares one external function per tool; the
    abstract ``<Client>SpineAdapter`` implements the spine around
    them (owner-approved write gate, fail-closed capability hook,
    audit events) and leaves read/write execution hooks abstract
    for the derived contract. A write function only records a
    pending request; execution requires recorded owner approval.
    No value-transfer surface is generated. Raises ValueError on
    an unusable client name, duplicate tools, or name collisions
    after camelCase conversion. Golden/structure tested only --
    see the section comment above for the honest verification
    level (no solc on the build host, no compile claim).
    """
    tools, client_name = _lower(tools, client_name)
    if not re.fullmatch(r"[A-Z][A-Za-z0-9_]*", client_name or ""):
        raise ValueError(
            f"invalid Solidity client name: {client_name!r}")
    prepared = _solidity_prepared(tools, client_name)
    interface_name = f"I{client_name}"
    adapter_name = f"{client_name}SpineAdapter"

    lines = [
        "// SPDX-License-Identifier: MIT",
        "pragma solidity ^0.8.24;",
        "",
        "// Generated by hum_codegen from a .hum manifest. Do not edit;",
        "// regenerate instead so the contract cannot drift from the",
        "// tools.",
        "//",
        "// Spine adapter skeleton: writes (.san) never execute in",
        "// the tool function. A write records a pending request;",
        "// execution requires prior owner approval recorded",
        "// on-chain (approveWrite, onlyOwner) plus a capability",
        "// check in executeWrite. Capability never substitutes for",
        "// owner approval, and the default capability hook returns",
        "// false (fail-closed). Every call emits an audit event.",
        "// No function here accepts or moves Ether or tokens.",
        "",
    ]
    lines += _solidity_natspec([
        f"Tool interface for `{client_name}`.",
        "Write functions return a pending write request id, not",
        "a result; channel functions return a subscription id.",
    ])
    lines.append(f"interface {interface_name} {{")
    for tool, method, pascal, fields in prepared:
        lines += _solidity_natspec(
            _solidity_tool_doc(tool, fields), indent="    ")
        return_type = _solidity_return_type(tool)
        returns = ""
        if return_type != "void":
            location = _solidity_data_location(return_type,
                                               external=False)
            output_name = (" requestId"
                           if _solidity_is_write(tool)
                           else " subscriptionId"
                           if _is_channel(tool) else "")
            returns = (f" returns ({return_type}{location}"
                       f"{output_name})")
        lines.append(
            f"    function {method}({_solidity_params(fields)})"
            f" external{returns};")
        lines.append("")
    if prepared:
        lines.pop()
    lines += ["}", ""]

    lines += _solidity_natspec([
        f"Spine adapter for `{client_name}`.",
        "Abstract: the derived contract implements the read hooks",
        "and _executeApprovedWrite, and overrides _checkCapability",
        "with its capability policy (default: deny everything).",
        "The write gate, audit events, and ownership live here and",
        "cannot be bypassed by a derived contract: the only path",
        "to _executeApprovedWrite is executeWrite after recorded",
        "owner approval.",
    ])
    lines.append(
        f"abstract contract {adapter_name} is {interface_name} {{")
    lines += _SOLIDITY_SPINE
    for tool, method, pascal, fields in prepared:
        lines.append("")
        lines += _solidity_natspec(
            _solidity_tool_doc(tool, fields), indent="    ")
        return_type = _solidity_return_type(tool)
        returns = ""
        if return_type != "void":
            location = _solidity_data_location(return_type,
                                               external=False)
            output_name = (" requestId"
                           if _solidity_is_write(tool)
                           else " subscriptionId"
                           if _is_channel(tool) else "")
            returns = (f" returns ({return_type}{location}"
                       f"{output_name})")
        lines.append(
            f"    function {method}({_solidity_params(fields)})")
        lines.append(f"        external override{returns}")
        lines.append("    {")
        lines.append(
            "        bytes32 toolId = keccak256(bytes("
            f"{_solidity_string_literal(tool.name)}));")
        if fields:
            encoded = ", ".join(field for _p, field in fields)
            lines.append(
                f"        bytes32 argsHash = keccak256(abi.encode("
                f"{encoded}));")
        else:
            lines.append(
                "        bytes32 argsHash = keccak256(abi.encode("
                "toolId));")
        lines.append(
            "        _requireCapability(toolId, argsHash);")
        lines.append(
            "        emit AuditCall(msg.sender, toolId, "
            f"{_solidity_string_literal(tool.name)}, "
            f"{_solidity_string_literal(tool.register)}, "
            "argsHash);")
        if _solidity_is_write(tool):
            lines.append(
                "        return _requestWrite(toolId, argsHash);")
        elif _is_channel(tool):
            lines.append(
                "        return _subscribe(toolId, argsHash);")
        else:
            call_args = ", ".join(field for _p, field in fields)
            hook = f"_executeRead{pascal}"
            if return_type == "void":
                lines.append(f"        {hook}({call_args});")
            else:
                lines.append(
                    f"        return {hook}({call_args});")
        lines.append("    }")
        if not _solidity_is_write(tool) and not _is_channel(tool):
            lines.append("")
            lines += _solidity_natspec([
                f"Derived-contract read hook for `{tool.name}`.",
                "Reachable only through the capability-checked,",
                "audit-logged tool function above.",
            ], indent="    ")
            hook_returns = ""
            if return_type != "void":
                location = _solidity_data_location(
                    return_type, external=False)
                hook_returns = (f" returns ({return_type}"
                                f"{location})")
            lines.append(
                f"    function _executeRead{pascal}("
                f"{_solidity_params(fields, external=False)})")
            lines.append(
                f"        internal virtual{hook_returns};")
    lines += ["}", ""]
    return "\n".join(lines)


def _abi_input(name, sol_type, indexed=None):
    entry = {"name": name, "type": sol_type}
    if indexed is not None:
        entry["indexed"] = indexed
    return entry


def generate_solidity_abi(tools, client_name="HumClient") -> str:
    """Return the ABI JSON for the generated spine adapter.

    Deterministic (fixed entry order: constructor, events,
    errors, spine functions, then tool functions in declaration
    order; sorted keys, two-space indent). The ABI describes the
    adapter's external surface exactly as ``generate_solidity``
    emits it; a drift test cross-checks names and types.
    """
    tools, client_name = _lower(tools, client_name)
    if not re.fullmatch(r"[A-Z][A-Za-z0-9_]*", client_name or ""):
        raise ValueError(
            f"invalid Solidity client name: {client_name!r}")
    prepared = _solidity_prepared(tools, client_name)

    abi = [{
        "type": "constructor",
        "inputs": [_abi_input("initialOwner", "address")],
        "stateMutability": "nonpayable",
    }]
    events = [
        ("AuditCall", [("caller", "address", True),
                       ("toolId", "bytes32", True),
                       ("tool", "string", False),
                       ("register", "string", False),
                       ("argsHash", "bytes32", False)]),
        ("WriteRequested", [("requestId", "bytes32", True),
                            ("requester", "address", True),
                            ("toolId", "bytes32", True),
                            ("argsHash", "bytes32", False)]),
        ("WriteApproved", [("requestId", "bytes32", True),
                           ("approver", "address", True)]),
        ("WriteRejected", [("requestId", "bytes32", True),
                           ("approver", "address", True)]),
        ("WriteExecuted", [("requestId", "bytes32", True),
                           ("executor", "address", True),
                           ("toolId", "bytes32", True),
                           ("argsHash", "bytes32", False)]),
        ("ChannelSubscribed",
         [("subscriptionId", "bytes32", True),
          ("subscriber", "address", True),
          ("toolId", "bytes32", True),
          ("argsHash", "bytes32", False)]),
        ("ChannelCancelled",
         [("subscriptionId", "bytes32", True),
          ("caller", "address", True)]),
        ("OwnershipProposed",
         [("currentOwner", "address", True),
          ("pendingOwner", "address", True)]),
        ("OwnershipTransferred",
         [("previousOwner", "address", True),
          ("newOwner", "address", True)]),
    ]
    for name, inputs in events:
        abi.append({
            "type": "event", "name": name, "anonymous": False,
            "inputs": [_abi_input(n, t, indexed=i)
                       for n, t, i in inputs],
        })
    errors = [
        ("NotOwner", []), ("ZeroOwner", []),
        ("NotPendingOwner", []),
        ("CapabilityDenied", [("toolId", "bytes32")]),
        ("UnknownWriteRequest", [("requestId", "bytes32")]),
        ("WriteNotApproved", [("requestId", "bytes32")]),
        ("WriteAlreadyExecuted", [("requestId", "bytes32")]),
        ("WriteAlreadyRejected", [("requestId", "bytes32")]),
        ("UnknownSubscription", [("subscriptionId", "bytes32")]),
        ("NotSubscriber", [("subscriptionId", "bytes32")]),
    ]
    for name, inputs in errors:
        abi.append({
            "type": "error", "name": name,
            "inputs": [_abi_input(n, t) for n, t in inputs],
        })

    def function(name, inputs, outputs, mutability="nonpayable"):
        return {
            "type": "function", "name": name,
            "inputs": [_abi_input(n, t) for n, t in inputs],
            "outputs": [_abi_input(n, t) for n, t in outputs],
            "stateMutability": mutability,
        }

    abi += [
        function("owner", [], [("", "address")], "view"),
        function("pendingOwner", [], [("", "address")], "view"),
        function("proposeOwner",
                 [("newPendingOwner", "address")], []),
        function("acceptOwnership", [], []),
        function("approveWrite", [("requestId", "bytes32")], []),
        function("rejectWrite", [("requestId", "bytes32")], []),
        function("executeWrite", [("requestId", "bytes32")], []),
        function("cancelSubscription",
                 [("subscriptionId", "bytes32")], []),
        function("getWriteRequest", [("requestId", "bytes32")],
                 [("requester", "address"),
                  ("toolId", "bytes32"), ("argsHash", "bytes32"),
                  ("approved", "bool"), ("rejected", "bool"),
                  ("executed", "bool"), ("exists", "bool")],
                 "view"),
        function("getSubscription",
                 [("subscriptionId", "bytes32")],
                 [("subscriber", "address"),
                  ("toolId", "bytes32"), ("argsHash", "bytes32"),
                  ("active", "bool"), ("exists", "bool")],
                 "view"),
    ]
    for tool, method, pascal, fields in prepared:
        inputs = [(field, _solidity_param_type(param))
                  for param, field in fields]
        return_type = _solidity_return_type(tool)
        if return_type == "void":
            outputs = []
        elif _solidity_is_write(tool):
            outputs = [("requestId", "bytes32")]
        elif _is_channel(tool):
            outputs = [("subscriptionId", "bytes32")]
        else:
            outputs = [("", return_type)]
        abi.append(function(method, inputs, outputs))
    return json.dumps(abi, indent=2, sort_keys=True,
                      ensure_ascii=False) + "\n"



# ---------------------------------------------------------------------------
# Move / Vyper / Cairo targets (v3.6 blockchain-imperative batch 2)
#
# Same spine-adapter pattern as Solidity (v3.5), adapted to each
# execution model. In every target: a .san write function never
# executes the write -- it checks capability, emits an audit event,
# records a pending request, and returns its id. Execution is a
# separate step requiring prior owner approval recorded in state
# plus a fresh capability check; capability never substitutes for
# owner approval. The capability hook defaults to false
# (fail-closed). Read/channel/write execution hooks are
# operator-implemented and fail closed (abort / assert / panic)
# until implemented. No value-transfer surface is generated.
#
# Move is Aptos-style Move (named address ``hum``, resources,
# tables, #[event]); Sui's object model differs and a Sui port
# must re-derive storage/events/entry points -- no Sui compile
# claim is made. Vyper has no inheritance, so its hooks are
# internal functions in the generated contract that fail closed
# until the operator implements them in place; the gate around
# them is the generated structure. Cairo is Starknet Cairo 2.x
# (interface trait + contract module, storage maps, events).
#
# Verification level, stated plainly: the build host has no Move,
# Vyper, or Cairo toolchain and none was installed, so all three
# targets are golden/structure tested only and no compile or
# deployment claim is made. The conformance runner lists move,
# vyper, and cairo unavailable-with-reason. See docs/LANGUAGES.md.
# ---------------------------------------------------------------------------

_SPINE_SNAKE_NAMES = {
    "initialize", "owner", "pending_owner", "propose_owner",
    "accept_ownership", "approve_write", "reject_write",
    "execute_write", "cancel_subscription", "get_write_request",
    "get_subscription", "check_capability", "require_capability",
    "request_write", "subscribe", "execute_approved_write",
}


def _spine_is_write(tool) -> bool:
    return tool.effect == "write" or tool.register == ".san"


def _snake_field(param, index, keywords, extra=()):
    try:
        field = _snake(param.name)
    except ValueError:
        return f"field_{index + 1}"
    if field in keywords or field in extra:
        field += "_"
    return field


def _snake_method(tool, keywords):
    method = _snake(tool.name)
    if method in keywords or method in _SPINE_SNAKE_NAMES:
        method += "_tool"
    return method


def _chain_tool_doc(tool, fields, *, degraded, native_type,
                    mapped_type, approve, execute):
    """Shared doc lines for the chain targets: wire exactness,
    honest type degradation, and the spine contract per tool."""
    doc = (tool.doc or "").strip()
    lines = [f"`{tool.name}` ({tool.register}, {tool.effect})."]
    if doc:
        lines.append(doc)
    for param, field in fields:
        lines.append(
            f"@param {field} wire name {param.name!r}, Hum type "
            f"`{param.type.raw or 'any'}`")
        if native_type(param.type) is None \
                and mapped_type(param.type) != "void":
            lines.append(
                f"Hum type `{param.type.raw or 'any'}` maps to "
                f"`{degraded}`.")
        if param.default is not None:
            lines.append(
                f"Field {field}: "
                f"{_default_comment(param.default)}")
        if not param.required:
            lines.append(
                f"Field {field}: optional in the manifest; "
                "on-chain the caller passes an explicit value "
                "(empty / zero / false is the absent convention; "
                "the receiving machine decides).")
    if _spine_is_write(tool):
        lines.append(
            "Write tool (.san): this function does NOT execute "
            "the write. It records a pending write request and "
            "returns its id; execution requires prior owner "
            f"approval via {approve} plus a capability check "
            f"in {execute}. Capability never substitutes for "
            "owner approval.")
        if _is_channel(tool):
            lines.append(
                "This tool is also a channel: the write gate "
                "wins. A channel that writes stays .san -- the "
                "open channel is never a side door around "
                "approval, so no subscription is recorded here.")
    elif _is_channel(tool):
        lines.append(
            "Channel tool: records a subscription and emits an "
            "audit event; streaming itself is off-chain. Returns "
            "the subscription id.")
    else:
        lines.append(
            "Read tool: capability-checked and audit-logged, "
            "then executed by the operator-implemented hook.")
        if native_type(tool.returns) is None \
                and mapped_type(tool.returns) != "void":
            lines.append(
                f"@return Hum type `{tool.returns.raw or 'any'}` "
                f"maps to `{degraded}`.")
    return lines


def _validate_chain_client(client_name, lang):
    if not re.fullmatch(r"[A-Z][A-Za-z0-9_]*", client_name or ""):
        raise ValueError(
            f"invalid {lang} client name: {client_name!r}")


# -- Move (Aptos-style) -----------------------------------------------------

_MOVE_KEYWORDS = {
    "abort", "acquire", "as", "break", "const", "continue",
    "copy", "drop", "else", "entry", "enum", "false", "for",
    "friend", "fun", "has", "if", "invariant", "let", "loop",
    "match", "module", "move", "mut", "native", "public",
    "return", "script", "spec", "store", "struct", "true",
    "type", "use", "while",
}

_MOVE_TYPE_MAP = {
    "string": "String", "str": "String",
    # Move integers are unsigned; a signed Hum integer is carried
    # as u64 magnitude (negative values travel as JSON bytes in a
    # vector<u8> field instead -- noted in the doc comment).
    "integer": "u64", "int": "u64", "u64": "u64",
    "u8": "u8", "u16": "u16", "u32": "u32", "u128": "u128",
    "uint": "u256", "uint256": "u256", "u256": "u256",
    "boolean": "bool", "bool": "bool",
    "address": "address",
    "bytes": "vector<u8>", "bytes32": "vector<u8>",
    "number": "vector<u8>", "float": "vector<u8>",
    "double": "vector<u8>", "array": "vector<u8>",
    "list": "vector<u8>", "object": "vector<u8>",
    "dict": "vector<u8>", "map": "vector<u8>",
    "any": "vector<u8>", "unknown": "vector<u8>",
    "": "vector<u8>",
    "null": "void", "none": "void", "void": "void",
    "undefined": "void",
}

_MOVE_NATIVE = {
    "string", "str", "integer", "int", "u8", "u16", "u32",
    "u64", "u128", "uint", "uint256", "u256", "boolean",
    "bool", "address", "bytes", "bytes32",
}


def _move_native_type(node):
    if node.kind == "array":
        element = _move_native_type(node.element)
        if element is None:
            return None
        return f"vector<{element}>"
    if node.kind == "union":
        return None
    if node.name in _MOVE_NATIVE:
        return _MOVE_TYPE_MAP[node.name]
    return None


def move_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a Move type.

    Natively mappable scalars and vectors of them map directly
    (``string`` -> ``String``, ``integer`` -> ``u64`` -- Move
    integers are unsigned, so negative values travel as JSON
    bytes; ``address``/``u256`` pass through). Floats, objects,
    unions, and unknown domain verbiage degrade honestly to
    ``vector<u8>`` carrying JSON text bytes. ``void`` maps to
    ``void`` (no return value).
    """
    node = _as_ir_type(type_name)
    native = _move_native_type(node)
    if native is not None:
        return native
    if node.kind == "scalar" and _MOVE_TYPE_MAP.get(
            node.name) == "void":
        return "void"
    return "vector<u8>"


def _move_field(param, index) -> str:
    return _snake_field(
        param, index, _MOVE_KEYWORDS,
        extra=("caller", "spine", "tool_id", "args_hash",
               "args_bytes", "request_id", "subscription_id",
               "owner", "pending_owner"))


def _move_method(tool) -> str:
    return _snake_method(tool, _MOVE_KEYWORDS)


def _move_bytes_literal(value) -> str:
    """Move byte-string literal ``b"..."``; manifest text stays
    data (non-ASCII/control bytes escaped as \\xNN over UTF-8)."""
    out = ['b"']
    for byte in str(value).encode("utf-8"):
        ch = chr(byte)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= byte < 0x7F:
            out.append(ch)
        else:
            out.append("\\x%02x" % byte)
    out.append('"')
    return "".join(out)


def _move_param_type(param) -> str:
    mapped = move_type(param.type)
    return "vector<u8>" if mapped == "void" else mapped


def _move_return_type(tool) -> str:
    if _spine_is_write(tool) or _is_channel(tool):
        return "u64"
    return move_type(tool.returns)


def _move_params(fields) -> str:
    return ", ".join(
        f"{field}: {_move_param_type(param)}"
        for param, field in fields)


_MOVE_SPINE = [
    "    const E_NOT_OWNER: u64 = 1;",
    "    const E_ZERO_OWNER: u64 = 2;",
    "    const E_NOT_PENDING_OWNER: u64 = 3;",
    "    const E_CAPABILITY_DENIED: u64 = 4;",
    "    const E_UNKNOWN_WRITE_REQUEST: u64 = 5;",
    "    const E_WRITE_NOT_APPROVED: u64 = 6;",
    "    const E_WRITE_ALREADY_EXECUTED: u64 = 7;",
    "    const E_WRITE_ALREADY_REJECTED: u64 = 8;",
    "    const E_UNKNOWN_SUBSCRIPTION: u64 = 9;",
    "    const E_NOT_SUBSCRIBER: u64 = 10;",
    "    const E_ALREADY_INITIALIZED: u64 = 11;",
    "    const E_NOT_INITIALIZED: u64 = 12;",
    "    const E_NOT_IMPLEMENTED: u64 = 13;",
    "",
    "    struct WriteRequest has store {",
    "        requester: address,",
    "        tool_id: vector<u8>,",
    "        args_hash: vector<u8>,",
    "        approved: bool,",
    "        rejected: bool,",
    "        executed: bool,",
    "    }",
    "",
    "    struct Subscription has store {",
    "        subscriber: address,",
    "        tool_id: vector<u8>,",
    "        args_hash: vector<u8>,",
    "        active: bool,",
    "    }",
    "",
    "    /// The spine resource, held at the named address",
    "    /// `hum` (the deploying account in Move.toml). The",
    "    /// owner field is the approval authority; it moves",
    "    /// only by two-step transfer, never by proposal.",
    "    struct Spine has key {",
    "        owner: address,",
    "        pending_owner: address,",
    "        write_requests: Table<u64, WriteRequest>,",
    "        subscriptions: Table<u64, Subscription>,",
    "        next_write_id: u64,",
    "        next_subscription_id: u64,",
    "    }",
    "",
    "    #[event]",
    "    struct AuditCall has drop, store {",
    "        caller: address,",
    "        tool_id: vector<u8>,",
    "        tool: vector<u8>,",
    "        register: vector<u8>,",
    "        args_hash: vector<u8>,",
    "    }",
    "",
    "    #[event]",
    "    struct WriteRequested has drop, store {",
    "        request_id: u64,",
    "        requester: address,",
    "        tool_id: vector<u8>,",
    "        args_hash: vector<u8>,",
    "    }",
    "",
    "    #[event]",
    "    struct WriteApproved has drop, store {",
    "        request_id: u64,",
    "        approver: address,",
    "    }",
    "",
    "    #[event]",
    "    struct WriteRejected has drop, store {",
    "        request_id: u64,",
    "        approver: address,",
    "    }",
    "",
    "    #[event]",
    "    struct WriteExecuted has drop, store {",
    "        request_id: u64,",
    "        executor: address,",
    "        tool_id: vector<u8>,",
    "        args_hash: vector<u8>,",
    "    }",
    "",
    "    #[event]",
    "    struct ChannelSubscribed has drop, store {",
    "        subscription_id: u64,",
    "        subscriber: address,",
    "        tool_id: vector<u8>,",
    "        args_hash: vector<u8>,",
    "    }",
    "",
    "    #[event]",
    "    struct ChannelCancelled has drop, store {",
    "        subscription_id: u64,",
    "        caller: address,",
    "    }",
    "",
    "    #[event]",
    "    struct OwnershipProposed has drop, store {",
    "        current_owner: address,",
    "        pending_owner: address,",
    "    }",
    "",
    "    #[event]",
    "    struct OwnershipTransferred has drop, store {",
    "        previous_owner: address,",
    "        new_owner: address,",
    "    }",
    "",
    "    /// Publish the spine resource. The signer must be",
    "    /// the named address `hum`; that account is the",
    "    /// first owner. Runs once: a second call aborts.",
    "    public entry fun initialize(owner: &signer) {",
    "        let owner_addr = signer::address_of(owner);",
    "        assert!(owner_addr == @hum, E_NOT_OWNER);",
    "        assert!(!exists<Spine>(@hum),",
    "                E_ALREADY_INITIALIZED);",
    "        move_to(owner, Spine {",
    "            owner: owner_addr,",
    "            pending_owner: @0x0,",
    "            write_requests: table::new(),",
    "            subscriptions: table::new(),",
    "            next_write_id: 0,",
    "            next_subscription_id: 0,",
    "        });",
    "        event::emit(OwnershipTransferred {",
    "            previous_owner: @0x0,",
    "            new_owner: owner_addr,",
    "        });",
    "    }",
    "",
    "    public fun owner(): address acquires Spine {",
    "        borrow_global<Spine>(@hum).owner",
    "    }",
    "",
    "    public fun pending_owner(): address acquires Spine {",
    "        borrow_global<Spine>(@hum).pending_owner",
    "    }",
    "",
    "    /// Two-step ownership transfer, step one.",
    "    public entry fun propose_owner(",
    "        owner: &signer, new_pending_owner: address,",
    "    ) acquires Spine {",
    "        let spine = borrow_global_mut<Spine>(@hum);",
    "        assert!(signer::address_of(owner) == spine.owner,",
    "                E_NOT_OWNER);",
    "        assert!(new_pending_owner != @0x0, E_ZERO_OWNER);",
    "        spine.pending_owner = new_pending_owner;",
    "        event::emit(OwnershipProposed {",
    "            current_owner: spine.owner,",
    "            pending_owner: new_pending_owner,",
    "        });",
    "    }",
    "",
    "    /// Two-step ownership transfer, step two: the",
    "    /// pending owner accepts. Approval authority moves",
    "    /// only on acceptance, never by proposal alone.",
    "    public entry fun accept_ownership(",
    "        caller: &signer,",
    "    ) acquires Spine {",
    "        let spine = borrow_global_mut<Spine>(@hum);",
    "        let caller_addr = signer::address_of(caller);",
    "        assert!(spine.pending_owner != @0x0",
    "                && caller_addr == spine.pending_owner,",
    "                E_NOT_PENDING_OWNER);",
    "        let previous_owner = spine.owner;",
    "        spine.owner = caller_addr;",
    "        spine.pending_owner = @0x0;",
    "        event::emit(OwnershipTransferred {",
    "            previous_owner,",
    "            new_owner: caller_addr,",
    "        });",
    "    }",
    "",
    "    /// Capability hook. The default is false:",
    "    /// fail-closed. The operator implements this with",
    "    /// their capability policy; capability can narrow",
    "    /// who may request or execute, but it can never",
    "    /// substitute for owner approval of a write.",
    "    fun check_capability(",
    "        _caller: address, _tool_id: &vector<u8>,",
    "        _args_hash: &vector<u8>,",
    "    ): bool {",
    "        false",
    "    }",
    "",
    "    fun require_capability(",
    "        caller: address, tool_id: &vector<u8>,",
    "        args_hash: &vector<u8>,",
    "    ) {",
    "        assert! check_capability(caller, tool_id,",
    "                                 args_hash),",
    "                E_CAPABILITY_DENIED);",
    "    }",
    "",
    "    fun request_write(",
    "        requester: address, tool_id: vector<u8>,",
    "        args_hash: vector<u8>,",
    "    ): u64 acquires Spine {",
    "        let spine = borrow_global_mut<Spine>(@hum);",
    "        let request_id = spine.next_write_id;",
    "        spine.next_write_id = request_id + 1;",
    "        table::add(&mut spine.write_requests, request_id,",
    "                   WriteRequest {",
    "                       requester,",
    "                       tool_id: copy tool_id,",
    "                       args_hash: copy args_hash,",
    "                       approved: false,",
    "                       rejected: false,",
    "                       executed: false,",
    "                   });",
    "        event::emit(WriteRequested {",
    "            request_id, requester, tool_id, args_hash,",
    "        });",
    "        request_id",
    "    }",
    "",
    "    fun subscribe(",
    "        subscriber: address, tool_id: vector<u8>,",
    "        args_hash: vector<u8>,",
    "    ): u64 acquires Spine {",
    "        let spine = borrow_global_mut<Spine>(@hum);",
    "        let subscription_id = spine.next_subscription_id;",
    "        spine.next_subscription_id = subscription_id + 1;",
    "        table::add(&mut spine.subscriptions,",
    "                   subscription_id, Subscription {",
    "                       subscriber,",
    "                       tool_id: copy tool_id,",
    "                       args_hash: copy args_hash,",
    "                       active: true,",
    "                   });",
    "        event::emit(ChannelSubscribed {",
    "            subscription_id, subscriber, tool_id,",
    "            args_hash,",
    "        });",
    "        subscription_id",
    "    }",
    "",
    "    /// Owner approval of a pending write request. Only",
    "    /// the owner can approve; no capability, role, or",
    "    /// caller relationship substitutes for this step.",
    "    public entry fun approve_write(",
    "        owner: &signer, request_id: u64,",
    "    ) acquires Spine {",
    "        let spine = borrow_global_mut<Spine>(@hum);",
    "        assert!(signer::address_of(owner) == spine.owner,",
    "                E_NOT_OWNER);",
    "        assert!(table::contains(&spine.write_requests,",
    "                                request_id),",
    "                E_UNKNOWN_WRITE_REQUEST);",
    "        let request = table::borrow_mut(",
    "            &mut spine.write_requests, request_id);",
    "        assert!(!request.rejected,",
    "                E_WRITE_ALREADY_REJECTED);",
    "        assert!(!request.executed,",
    "                E_WRITE_ALREADY_EXECUTED);",
    "        request.approved = true;",
    "        event::emit(WriteApproved {",
    "            request_id,",
    "            approver: signer::address_of(owner),",
    "        });",
    "    }",
    "",
    "    /// Owner rejection of a pending write request.",
    "    public entry fun reject_write(",
    "        owner: &signer, request_id: u64,",
    "    ) acquires Spine {",
    "        let spine = borrow_global_mut<Spine>(@hum);",
    "        assert!(signer::address_of(owner) == spine.owner,",
    "                E_NOT_OWNER);",
    "        assert!(table::contains(&spine.write_requests,",
    "                                request_id),",
    "                E_UNKNOWN_WRITE_REQUEST);",
    "        let request = table::borrow_mut(",
    "            &mut spine.write_requests, request_id);",
    "        assert!(!request.executed,",
    "                E_WRITE_ALREADY_EXECUTED);",
    "        request.rejected = true;",
    "        request.approved = false;",
    "        event::emit(WriteRejected {",
    "            request_id,",
    "            approver: signer::address_of(owner),",
    "        });",
    "    }",
    "",
    "    /// Execute an owner-approved write. Aborts unless",
    "    /// the request exists, was approved by the owner,",
    "    /// was not rejected or already executed, and the",
    "    /// caller passes the capability check. The",
    "    /// executed flag is set before the hook runs; an",
    "    /// aborting hook rolls the whole transaction back.",
    "    public entry fun execute_write(",
    "        caller: &signer, request_id: u64,",
    "    ) acquires Spine {",
    "        let caller_addr = signer::address_of(caller);",
    "        let tool_id;",
    "        let args_hash;",
    "        {",
    "            let spine = borrow_global_mut<Spine>(@hum);",
    "            assert!(table::contains(",
    "                        &spine.write_requests,",
    "                        request_id),",
    "                    E_UNKNOWN_WRITE_REQUEST);",
    "            let request = table::borrow_mut(",
    "                &mut spine.write_requests, request_id);",
    "            assert!(!request.rejected,",
    "                    E_WRITE_ALREADY_REJECTED);",
    "            assert!(request.approved,",
    "                    E_WRITE_NOT_APPROVED);",
    "            assert!(!request.executed,",
    "                    E_WRITE_ALREADY_EXECUTED);",
    "            tool_id = copy request.tool_id;",
    "            args_hash = copy request.args_hash;",
    "        };",
    "        require_capability(caller_addr, &tool_id,",
    "                           &args_hash);",
    "        {",
    "            let spine = borrow_global_mut<Spine>(@hum);",
    "            let request = table::borrow_mut(",
    "                &mut spine.write_requests, request_id);",
    "            assert!(request.approved && !request.rejected",
    "                    && !request.executed,",
    "                    E_WRITE_NOT_APPROVED);",
    "            request.executed = true;",
    "        };",
    "        execute_approved_write(request_id, copy tool_id,",
    "                               copy args_hash);",
    "        event::emit(WriteExecuted {",
    "            request_id, executor: caller_addr,",
    "            tool_id, args_hash,",
    "        });",
    "    }",
    "",
    "    /// The operator's write execution hook. Reachable",
    "    /// only through execute_write after owner approval;",
    "    /// there is no other path to it. Fail-closed until",
    "    /// implemented.",
    "    fun execute_approved_write(",
    "        _request_id: u64, _tool_id: vector<u8>,",
    "        _args_hash: vector<u8>,",
    "    ) {",
    "        abort E_NOT_IMPLEMENTED",
    "    }",
    "",
    "    /// Cancel a channel subscription (subscriber or",
    "    /// owner).",
    "    public entry fun cancel_subscription(",
    "        caller: &signer, subscription_id: u64,",
    "    ) acquires Spine {",
    "        let spine = borrow_global_mut<Spine>(@hum);",
    "        let caller_addr = signer::address_of(caller);",
    "        assert!(table::contains(&spine.subscriptions,",
    "                                subscription_id),",
    "                E_UNKNOWN_SUBSCRIPTION);",
    "        let subscription = table::borrow_mut(",
    "            &mut spine.subscriptions, subscription_id);",
    "        assert!(caller_addr == subscription.subscriber",
    "                || caller_addr == spine.owner,",
    "                E_NOT_SUBSCRIBER);",
    "        subscription.active = false;",
    "        event::emit(ChannelCancelled {",
    "            subscription_id, caller: caller_addr,",
    "        });",
    "    }",
    "",
    "    public fun get_write_request(request_id: u64):",
    "        (address, vector<u8>, vector<u8>, bool, bool,",
    "         bool, bool) acquires Spine {",
    "        let spine = borrow_global<Spine>(@hum);",
    "        if (!table::contains(&spine.write_requests,",
    "                             request_id)) {",
    "            return (@0x0, vector::empty(),",
    "                    vector::empty(), false, false,",
    "                    false, false)",
    "        };",
    "        let request = table::borrow(",
    "            &spine.write_requests, request_id);",
    "        (request.requester, copy request.tool_id,",
    "         copy request.args_hash, request.approved,",
    "         request.rejected, request.executed, true)",
    "    }",
    "",
    "    public fun get_subscription(subscription_id: u64):",
    "        (address, vector<u8>, vector<u8>, bool, bool)",
    "        acquires Spine {",
    "        let spine = borrow_global<Spine>(@hum);",
    "        if (!table::contains(&spine.subscriptions,",
    "                             subscription_id)) {",
    "            return (@0x0, vector::empty(),",
    "                    vector::empty(), false, false)",
    "        };",
    "        let subscription = table::borrow(",
    "            &spine.subscriptions, subscription_id);",
    "        (subscription.subscriber,",
    "         copy subscription.tool_id,",
    "         copy subscription.args_hash,",
    "         subscription.active, true)",
    "    }",
]
# Fix the one deliberately split assert macro above.
_MOVE_SPINE = [
    line.replace("assert! check_capability(",
                 "assert!(check_capability(")
    for line in _MOVE_SPINE
]


def generate_move(tools, client_name="HumClient") -> str:
    """Return Aptos-style Move source: module + spine adapter.

    One public function per tool around the constitutional
    spine (owner-approved write gate, fail-closed capability
    hook, audit events). A write function only records a
    pending request and returns its id; execution requires
    recorded owner approval. No value-transfer surface is
    generated. Raises ValueError on an unusable client name,
    duplicate tools, or name collisions after snake_case
    conversion. Golden/structure tested only -- no Move
    toolchain on the build host, no compile claim, and no Sui
    claim (Sui's object model differs; see the header).
    """
    tools, client_name = _lower(tools, client_name)
    _validate_chain_client(client_name, "Move")
    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types={"Spine", "WriteRequest", "Subscription",
                        "AuditCall", "WriteRequested",
                        "WriteApproved", "WriteRejected",
                        "WriteExecuted", "ChannelSubscribed",
                        "ChannelCancelled", "OwnershipProposed",
                        "OwnershipTransferred"},
        method_of=_move_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_move_field)
    module_name = _snake(client_name) + "_spine"
    lines = [
        "// SPDX-License-Identifier: MIT",
        "// Generated by hum_codegen from a .hum manifest. "
        "Do not edit;",
        "// regenerate instead so the module cannot drift "
        "from the",
        "// tools.",
        "//",
        "// Spine adapter skeleton (Aptos-style Move): writes "
        "(.san)",
        "// never execute in the tool function. A write "
        "records a",
        "// pending request; execution requires prior owner "
        "approval",
        "// recorded in state (approve_write, owner-only) "
        "plus a",
        "// capability check in execute_write. Capability "
        "never",
        "// substitutes for owner approval, and the default",
        "// capability hook returns false (fail-closed). "
        "Every call",
        "// emits an audit event. No function here accepts "
        "or moves",
        "// coins or tokens. The named address `hum` must be",
        "// the deploying account in Move.toml. Sui's object",
        "// model differs: a Sui port must re-derive "
        "storage,",
        "// events, and entry points; no Sui compile claim "
        "is made.",
        "",
        f"module hum::{module_name} {{",
        "    use std::hash;",
        "    use std::signer;",
        "    use std::string::String;",
        "    use std::vector;",
        "    use aptos_std::bcs;",
        "    use aptos_std::table::{Self, Table};",
        "    use aptos_framework::event;",
        "",
    ]
    lines += _line_doc([
        f"Spine adapter for `{client_name}`.",
        "Write functions return a pending write request id, "
        "not a result; channel functions return a "
        "subscription id. Entry functions cannot return "
        "values in Move, so tool functions are public "
        "functions callable from scripts and other modules; "
        "the id is also in the audit event.",
    ], "///", indent="    ")
    lines += _MOVE_SPINE
    for tool, method, pascal, fields in prepared:
        lines.append("")
        lines += _line_doc(_chain_tool_doc(
            tool, fields, degraded="vector<u8> (JSON text bytes)",
            native_type=_move_native_type, mapped_type=move_type,
            approve="approve_write", execute="execute_write"),
            "///", indent="    ")
        return_type = _move_return_type(tool)
        params = "caller: &signer"
        if fields:
            params += ", " + _move_params(fields)
        signature = f"    public fun {method}({params})"
        if return_type != "void":
            signature += f": {return_type}"
        lines.append(signature + " acquires Spine {")
        lines.append(
            "        let caller_addr = "
            "signer::address_of(caller);")
        lines.append(
            f"        let tool_id = "
            f"{_move_bytes_literal(tool.name)};")
        lines.append(
            "        let args_bytes = vector::empty<u8>();")
        lines.append(
            "        vector::append(&mut args_bytes, "
            "bcs::to_bytes(&tool_id));")
        for _param, field in fields:
            lines.append(
                f"        vector::append(&mut args_bytes, "
                f"bcs::to_bytes(&{field}));")
        lines.append(
            "        let args_hash = "
            "hash::sha3_256(args_bytes);")
        lines.append(
            "        require_capability(caller_addr, &tool_id, "
            "&args_hash);")
        lines.append("        event::emit(AuditCall {")
        lines.append("            caller: caller_addr,")
        lines.append("            tool_id: copy tool_id,")
        lines.append(
            f"            tool: "
            f"{_move_bytes_literal(tool.name)},")
        lines.append(
            f"            register: "
            f"{_move_bytes_literal(tool.register)},")
        lines.append("            args_hash: copy args_hash,")
        lines.append("        });")
        if _spine_is_write(tool):
            lines.append(
                "        request_write(caller_addr, tool_id, "
                "args_hash)")
        elif _is_channel(tool):
            lines.append(
                "        subscribe(caller_addr, tool_id, "
                "args_hash)")
        else:
            call_args = ", ".join(
                field for _p, field in fields)
            lines.append(
                f"        execute_read_{method}({call_args})")
        lines.append("    }")
        if not _spine_is_write(tool) and not _is_channel(tool):
            lines.append("")
            lines += _line_doc([
                f"Operator read hook for `{tool.name}`.",
                "Reachable only through the capability-checked, "
                "audit-logged tool function above. Fail-closed "
                "until implemented.",
            ], "///", indent="    ")
            hook_params = ", ".join(
                f"_{field}: {_move_param_type(param)}"
                for param, field in fields)
            hook = f"    fun execute_read_{method}({hook_params})"
            if return_type != "void":
                hook += f": {return_type}"
            lines.append(hook + " {")
            lines.append("        abort E_NOT_IMPLEMENTED")
            lines.append("    }")
    lines += ["}", ""]
    return "\n".join(lines)


# -- Vyper (EVM) ------------------------------------------------------------

_VYPER_KEYWORDS = {
    "and", "as", "assert", "async", "await", "break", "class",
    "continue", "def", "del", "elif", "else", "event", "except",
    "False", "finally", "for", "from", "global", "if", "import",
    "in", "interface", "is", "lambda", "log", "nonlocal", "not",
    "None", "or", "pass", "raise", "return", "struct", "True",
    "try", "while", "with", "yield", "self", "msg", "block",
    "tx", "empty", "convert", "keccak256", "abi_encode",
}

_VYPER_TYPE_MAP = {
    "string": "String[1024]", "str": "String[1024]",
    "integer": "int256", "int": "int256", "int256": "int256",
    "uint": "uint256", "uint256": "uint256",
    "boolean": "bool", "bool": "bool",
    "address": "address",
    "bytes": "Bytes[1024]", "bytes32": "bytes32",
    # Vyper strings/bytes are bounded; degraded JSON text gets
    # the larger bound and the bound is part of the type.
    "number": "String[4096]", "float": "String[4096]",
    "double": "String[4096]", "array": "String[4096]",
    "list": "String[4096]", "object": "String[4096]",
    "dict": "String[4096]", "map": "String[4096]",
    "any": "String[4096]", "unknown": "String[4096]",
    "": "String[4096]",
    "null": "void", "none": "void", "void": "void",
    "undefined": "void",
}

_VYPER_NATIVE = {
    "string", "str", "integer", "int", "int256", "uint",
    "uint256", "boolean", "bool", "address", "bytes",
    "bytes32",
}


def _vyper_native_type(node):
    if node.kind == "array":
        # Nested dynamic arrays degrade: Vyper bounds every
        # array, and a nested bound would invent a shape.
        if node.element.kind == "array":
            return None
        element = _vyper_native_type(node.element)
        if element is None:
            return None
        return f"DynArray[{element}, 64]"
    if node.kind == "union":
        return None
    if node.name in _VYPER_NATIVE:
        return _VYPER_TYPE_MAP[node.name]
    return None


def vyper_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a Vyper type.

    Natively mappable scalars map directly (``integer`` ->
    ``int256``, ``address``/``bytes32``/``uint256`` pass
    through, ``string`` -> bounded ``String[1024]``); arrays of
    native scalars are bounded ``DynArray[T, 64]``. Floats,
    objects, unions, nested arrays, and unknown domain
    verbiage degrade honestly to ``String[4096]`` carrying JSON
    text. ``void`` maps to ``void`` (no return value).
    """
    node = _as_ir_type(type_name)
    native = _vyper_native_type(node)
    if native is not None:
        return native
    if node.kind == "scalar" and _VYPER_TYPE_MAP.get(
            node.name) == "void":
        return "void"
    return "String[4096]"


def _vyper_field(param, index) -> str:
    return _snake_field(
        param, index, _VYPER_KEYWORDS,
        extra=("owner", "pending_owner", "tool_id",
               "args_hash", "request_id", "subscription_id"))


def _vyper_method(tool) -> str:
    return _snake_method(tool, _VYPER_KEYWORDS)


def _vyper_string_literal(value) -> str:
    """Double-quoted Vyper string literal; manifest text stays
    data (quotes, backslashes, and non-ASCII/control bytes
    escaped over UTF-8)."""
    out = ['"']
    for byte in str(value).encode("utf-8"):
        ch = chr(byte)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= byte < 0x7F:
            out.append(ch)
        else:
            out.append("\\x%02x" % byte)
    out.append('"')
    return "".join(out)


def _vyper_bytes_literal(value) -> str:
    return "b" + _vyper_string_literal(value)


def _vyper_param_type(param) -> str:
    mapped = vyper_type(param.type)
    return "String[4096]" if mapped == "void" else mapped


def _vyper_return_type(tool) -> str:
    if _spine_is_write(tool) or _is_channel(tool):
        return "bytes32"
    return vyper_type(tool.returns)


def _vyper_params(fields) -> str:
    return ", ".join(
        f"{field}: {_vyper_param_type(param)}"
        for param, field in fields)


_VYPER_SPINE = [
    "struct WriteRequest:",
    "    requester: address",
    "    tool_id: bytes32",
    "    args_hash: bytes32",
    "    approved: bool",
    "    rejected: bool",
    "    executed: bool",
    "    exists: bool",
    "",
    "struct Subscription:",
    "    subscriber: address",
    "    tool_id: bytes32",
    "    args_hash: bytes32",
    "    active: bool",
    "    exists: bool",
    "",
    "event AuditCall:",
    "    caller: address",
    "    tool_id: bytes32",
    "    tool: String[256]",
    "    register: String[16]",
    "    args_hash: bytes32",
    "",
    "event WriteRequested:",
    "    request_id: bytes32",
    "    requester: address",
    "    tool_id: bytes32",
    "    args_hash: bytes32",
    "",
    "event WriteApproved:",
    "    request_id: bytes32",
    "    approver: address",
    "",
    "event WriteRejected:",
    "    request_id: bytes32",
    "    approver: address",
    "",
    "event WriteExecuted:",
    "    request_id: bytes32",
    "    executor: address",
    "    tool_id: bytes32",
    "    args_hash: bytes32",
    "",
    "event ChannelSubscribed:",
    "    subscription_id: bytes32",
    "    subscriber: address",
    "    tool_id: bytes32",
    "    args_hash: bytes32",
    "",
    "event ChannelCancelled:",
    "    subscription_id: bytes32",
    "    caller: address",
    "",
    "event OwnershipProposed:",
    "    current_owner: address",
    "    pending_owner: address",
    "",
    "event OwnershipTransferred:",
    "    previous_owner: address",
    "    new_owner: address",
    "",
    "owner: public(address)",
    "pending_owner: public(address)",
    "write_requests: HashMap[bytes32, WriteRequest]",
    "subscriptions: HashMap[bytes32, Subscription]",
    "write_nonce: uint256",
    "subscription_nonce: uint256",
    "",
    "",
    "@deploy",
    "def __init__(initial_owner: address):",
    "    assert initial_owner != empty(address), "
    "\"zero owner\"",
    "    self.owner = initial_owner",
    "    log OwnershipTransferred(",
    "        previous_owner=empty(address),",
    "        new_owner=initial_owner)",
    "",
    "",
    "@external",
    "def propose_owner(new_pending_owner: address):",
    "    # Two-step ownership transfer, step one.",
    "    assert msg.sender == self.owner, \"not owner\"",
    "    assert new_pending_owner != empty(address), "
    "\"zero owner\"",
    "    self.pending_owner = new_pending_owner",
    "    log OwnershipProposed(current_owner=self.owner,",
    "                          pending_owner=new_pending_owner)",
    "",
    "",
    "@external",
    "def accept_ownership():",
    "    # Step two: the pending owner accepts. Approval",
    "    # authority moves only on acceptance, never by",
    "    # proposal alone.",
    "    assert self.pending_owner != empty(address), "
    "\"no pending owner\"",
    "    assert msg.sender == self.pending_owner, "
    "\"not pending owner\"",
    "    previous_owner: address = self.owner",
    "    self.owner = msg.sender",
    "    self.pending_owner = empty(address)",
    "    log OwnershipTransferred(",
    "        previous_owner=previous_owner,",
    "        new_owner=msg.sender)",
    "",
    "",
    "@internal",
    "@view",
    "def _check_capability(caller: address, tool_id: bytes32,",
    "                      args_hash: bytes32) -> bool:",
    "    # Capability hook. The default is False:",
    "    # fail-closed. The operator implements this with",
    "    # their capability policy; capability can narrow",
    "    # who may request or execute, but it can never",
    "    # substitute for owner approval of a write.",
    "    return False",
    "",
    "",
    "@internal",
    "@view",
    "def _require_capability(tool_id: bytes32,",
    "                        args_hash: bytes32):",
    "    assert self._check_capability(msg.sender, tool_id,",
    "                                  args_hash), \\",
    "        \"capability denied\"",
    "",
    "",
    "@internal",
    "def _request_write(tool_id: bytes32,",
    "                   args_hash: bytes32) -> bytes32:",
    "    nonce: uint256 = self.write_nonce",
    "    self.write_nonce = nonce + 1",
    "    request_id: bytes32 = keccak256(abi_encode(",
    "        self, msg.sender, tool_id, args_hash, nonce))",
    "    self.write_requests[request_id] = WriteRequest(",
    "        requester=msg.sender, tool_id=tool_id,",
    "        args_hash=args_hash, approved=False,",
    "        rejected=False, executed=False, exists=True)",
    "    log WriteRequested(request_id=request_id,",
    "                       requester=msg.sender,",
    "                       tool_id=tool_id,",
    "                       args_hash=args_hash)",
    "    return request_id",
    "",
    "",
    "@internal",
    "def _subscribe(tool_id: bytes32,",
    "               args_hash: bytes32) -> bytes32:",
    "    nonce: uint256 = self.subscription_nonce",
    "    self.subscription_nonce = nonce + 1",
    "    subscription_id: bytes32 = keccak256(abi_encode(",
    "        self, msg.sender, tool_id, args_hash, nonce))",
    "    self.subscriptions[subscription_id] = Subscription(",
    "        subscriber=msg.sender, tool_id=tool_id,",
    "        args_hash=args_hash, active=True, exists=True)",
    "    log ChannelSubscribed(",
    "        subscription_id=subscription_id,",
    "        subscriber=msg.sender, tool_id=tool_id,",
    "        args_hash=args_hash)",
    "    return subscription_id",
    "",
    "",
    "@external",
    "def approve_write(request_id: bytes32):",
    "    # Owner approval of a pending write request. Only",
    "    # the owner can approve; no capability, role, or",
    "    # caller relationship substitutes for this step.",
    "    assert msg.sender == self.owner, \"not owner\"",
    "    request: WriteRequest = "
    "self.write_requests[request_id]",
    "    assert request.exists, \"unknown write request\"",
    "    assert not request.rejected, \"write rejected\"",
    "    assert not request.executed, \"write executed\"",
    "    request.approved = True",
    "    self.write_requests[request_id] = request",
    "    log WriteApproved(request_id=request_id,",
    "                      approver=msg.sender)",
    "",
    "",
    "@external",
    "def reject_write(request_id: bytes32):",
    "    # Owner rejection of a pending write request.",
    "    assert msg.sender == self.owner, \"not owner\"",
    "    request: WriteRequest = "
    "self.write_requests[request_id]",
    "    assert request.exists, \"unknown write request\"",
    "    assert not request.executed, \"write executed\"",
    "    request.rejected = True",
    "    request.approved = False",
    "    self.write_requests[request_id] = request",
    "    log WriteRejected(request_id=request_id,",
    "                      approver=msg.sender)",
    "",
    "",
    "@external",
    "def execute_write(request_id: bytes32):",
    "    # Execute an owner-approved write. Reverts unless",
    "    # the request exists, was approved by the owner,",
    "    # was not rejected or already executed, and the",
    "    # caller passes the capability check. The executed",
    "    # flag is set before the hook runs; a reverting",
    "    # hook rolls it back.",
    "    request: WriteRequest = "
    "self.write_requests[request_id]",
    "    assert request.exists, \"unknown write request\"",
    "    assert not request.rejected, \"write rejected\"",
    "    assert request.approved, \"write not approved\"",
    "    assert not request.executed, \"write executed\"",
    "    self._require_capability(request.tool_id,",
    "                             request.args_hash)",
    "    request.executed = True",
    "    self.write_requests[request_id] = request",
    "    self._execute_approved_write(request_id,",
    "                                 request.tool_id,",
    "                                 request.args_hash)",
    "    log WriteExecuted(request_id=request_id,",
    "                      executor=msg.sender,",
    "                      tool_id=request.tool_id,",
    "                      args_hash=request.args_hash)",
    "",
    "",
    "@internal",
    "def _execute_approved_write(request_id: bytes32,",
    "                            tool_id: bytes32,",
    "                            args_hash: bytes32):",
    "    # The operator's write execution hook. Reachable",
    "    # only through execute_write after owner approval;",
    "    # there is no other path to it. Fail-closed until",
    "    # implemented.",
    "    assert False, \"not implemented: write hook\"",
    "",
    "",
    "@external",
    "def cancel_subscription(subscription_id: bytes32):",
    "    # Cancel a channel subscription (subscriber or",
    "    # owner).",
    "    subscription: Subscription = \\",
    "        self.subscriptions[subscription_id]",
    "    assert subscription.exists, "
    "\"unknown subscription\"",
    "    assert msg.sender == subscription.subscriber or \\",
    "        msg.sender == self.owner, \"not subscriber\"",
    "    subscription.active = False",
    "    self.subscriptions[subscription_id] = subscription",
    "    log ChannelCancelled(",
    "        subscription_id=subscription_id,",
    "        caller=msg.sender)",
    "",
    "",
    "@external",
    "@view",
    "def get_write_request(request_id: bytes32) -> "
    "(address, bytes32, bytes32, bool, bool, bool, bool):",
    "    request: WriteRequest = "
    "self.write_requests[request_id]",
    "    return (request.requester, request.tool_id,",
    "            request.args_hash, request.approved,",
    "            request.rejected, request.executed,",
    "            request.exists)",
    "",
    "",
    "@external",
    "@view",
    "def get_subscription(subscription_id: bytes32) -> "
    "(address, bytes32, bytes32, bool, bool):",
    "    subscription: Subscription = \\",
    "        self.subscriptions[subscription_id]",
    "    return (subscription.subscriber,",
    "            subscription.tool_id,",
    "            subscription.args_hash,",
    "            subscription.active, subscription.exists)",
]


def generate_vyper(tools, client_name="HumClient") -> str:
    """Return Vyper source: contract + spine adapter.

    Vyper has no inheritance, so the adapter is one contract:
    tool functions around the constitutional spine
    (owner-approved write gate, fail-closed capability hook,
    audit events), with internal execution hooks that fail
    closed until the operator implements them in place. A
    write function only records a pending request and returns
    its id; execution requires recorded owner approval. No
    value-transfer surface is generated. Raises ValueError on
    an unusable client name, duplicate tools, or name
    collisions after snake_case conversion. Golden/structure
    tested only -- no Vyper compiler on the build host, no
    compile claim.
    """
    tools, client_name = _lower(tools, client_name)
    _validate_chain_client(client_name, "Vyper")
    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types={"WriteRequest", "Subscription",
                        "AuditCall", "WriteRequested",
                        "WriteApproved", "WriteRejected",
                        "WriteExecuted", "ChannelSubscribed",
                        "ChannelCancelled", "OwnershipProposed",
                        "OwnershipTransferred"},
        method_of=_vyper_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_vyper_field)
    lines = [
        "# pragma version ~=0.4.0",
        "# SPDX-License-Identifier: MIT",
        "# Generated by hum_codegen from a .hum manifest. "
        "Do not edit;",
        "# regenerate instead so the contract cannot drift "
        "from the",
        "# tools.",
        "#",
        f"# Spine adapter skeleton for `{client_name}`: "
        "writes (.san)",
        "# never execute in the tool function. A write "
        "records a",
        "# pending request; execution requires prior owner "
        "approval",
        "# recorded in state (approve_write, owner-only) "
        "plus a",
        "# capability check in execute_write. Capability "
        "never",
        "# substitutes for owner approval, and the default",
        "# capability hook returns False (fail-closed). "
        "Every call",
        "# logs an audit event. No function here accepts or "
        "moves",
        "# Ether or tokens. Vyper has no inheritance: the "
        "internal",
        "# execution hooks fail closed until the operator",
        "# implements them in place, inside the gate.",
        "",
    ]
    lines += _VYPER_SPINE
    for tool, method, pascal, fields in prepared:
        lines += ["", ""]
        lines += _line_doc(_chain_tool_doc(
            tool, fields,
            degraded="String[4096] (JSON text)",
            native_type=_vyper_native_type,
            mapped_type=vyper_type,
            approve="approve_write", execute="execute_write"),
            "#")
        return_type = _vyper_return_type(tool)
        lines.append("@external")
        signature = f"def {method}({_vyper_params(fields)})"
        if return_type != "void":
            signature += f" -> {return_type}"
        lines.append(signature + ":")
        lines.append(
            "    tool_id: bytes32 = keccak256("
            f"{_vyper_bytes_literal(tool.name)})")
        if fields:
            encoded = ", ".join(
                field for _p, field in fields)
            lines.append(
                f"    args_hash: bytes32 = keccak256("
                f"abi_encode({encoded}))")
        else:
            lines.append(
                "    args_hash: bytes32 = keccak256("
                "abi_encode(tool_id))")
        lines.append(
            "    self._require_capability(tool_id, args_hash)")
        lines.append("    log AuditCall(")
        lines.append("        caller=msg.sender,")
        lines.append("        tool_id=tool_id,")
        lines.append(
            f"        tool="
            f"{_vyper_string_literal(tool.name)},")
        lines.append(
            f"        register="
            f"{_vyper_string_literal(tool.register)},")
        lines.append("        args_hash=args_hash)")
        if _spine_is_write(tool):
            lines.append(
                "    return self._request_write(tool_id, "
                "args_hash)")
        elif _is_channel(tool):
            lines.append(
                "    return self._subscribe(tool_id, "
                "args_hash)")
        else:
            call_args = ", ".join(
                field for _p, field in fields)
            prefix = "return " if return_type != "void" else ""
            lines.append(
                f"    {prefix}self._execute_read_{method}"
                f"({call_args})")
        if not _spine_is_write(tool) and not _is_channel(tool):
            lines += ["", ""]
            lines += _line_doc([
                f"Operator read hook for `{tool.name}`.",
                "Reachable only through the capability-checked, "
                "audit-logged tool function above. Fail-closed "
                "until implemented.",
            ], "#")
            lines.append("@internal")
            hook = (f"def _execute_read_{method}"
                    f"({_vyper_params(fields)})")
            if return_type != "void":
                hook += f" -> {return_type}"
            lines.append(hook + ":")
            lines.append(
                "    assert False, "
                "\"not implemented: read hook\"")
            if return_type != "void":
                lines.append(
                    f"    return empty({return_type})")
    lines.append("")
    return "\n".join(lines)


# -- Cairo (Starknet) -------------------------------------------------------

_CAIRO_KEYWORDS = {
    "as", "assert", "break", "const", "continue", "else",
    "enum", "extern", "false", "fn", "for", "if", "impl",
    "in", "let", "loop", "match", "mod", "move", "mut",
    "of", "ref", "return", "self", "Self", "struct", "super",
    "trait", "true", "type", "use", "while",
}

_CAIRO_TYPE_MAP = {
    "string": "ByteArray", "str": "ByteArray",
    "integer": "i128", "int": "i128", "i128": "i128",
    "uint": "u256", "uint256": "u256", "u256": "u256",
    "u64": "u64", "u128": "u128",
    "boolean": "bool", "bool": "bool",
    "address": "ContractAddress",
    "bytes": "Array<u8>", "bytes32": "felt252",
    "felt252": "felt252",
    "number": "ByteArray", "float": "ByteArray",
    "double": "ByteArray", "array": "ByteArray",
    "list": "ByteArray", "object": "ByteArray",
    "dict": "ByteArray", "map": "ByteArray",
    "any": "ByteArray", "unknown": "ByteArray",
    "": "ByteArray",
    "null": "void", "none": "void", "void": "void",
    "undefined": "void",
}

_CAIRO_NATIVE = {
    "string", "str", "integer", "int", "i128", "uint",
    "uint256", "u256", "u64", "u128", "boolean", "bool",
    "address", "bytes", "bytes32", "felt252",
}


def _cairo_native_type(node):
    if node.kind == "array":
        element = _cairo_native_type(node.element)
        if element is None:
            return None
        return f"Array<{element}>"
    if node.kind == "union":
        return None
    if node.name in _CAIRO_NATIVE:
        return _CAIRO_TYPE_MAP[node.name]
    return None


def cairo_type(type_name) -> str:
    """Map a Hum type (declared text or IRType) to a Cairo type.

    Natively mappable scalars and arrays of them map directly
    (``string`` -> ``ByteArray``, ``integer`` -> ``i128``,
    ``address`` -> ``ContractAddress``, ``bytes32`` ->
    ``felt252``). Floats, objects, unions, and unknown domain
    verbiage degrade honestly to ``ByteArray`` carrying JSON
    text. ``void`` maps to ``void`` (no return value).
    """
    node = _as_ir_type(type_name)
    native = _cairo_native_type(node)
    if native is not None:
        return native
    if node.kind == "scalar" and _CAIRO_TYPE_MAP.get(
            node.name) == "void":
        return "void"
    return "ByteArray"


def _cairo_field(param, index) -> str:
    return _snake_field(
        param, index, _CAIRO_KEYWORDS,
        extra=("caller", "owner", "pending_owner", "tool_id",
               "args_hash", "request_id", "subscription_id"))


def _cairo_method(tool) -> str:
    return _snake_method(tool, _CAIRO_KEYWORDS)


def _cairo_string_literal(value) -> str:
    """Double-quoted Cairo ByteArray literal; manifest text
    stays data (quotes, backslashes, and control characters
    escaped; other UTF-8 text passes through)."""
    out = ['"']
    for ch in str(value):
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
    out.append('"')
    return "".join(out)


def _cairo_tool_id(tool_name) -> int:
    """Deterministic felt252 tool id: first 31 bytes of the
    SHA-256 of the wire name (stdlib hashlib in the generator;
    the exact wire name also travels in the audit event)."""
    digest = hashlib.sha256(
        str(tool_name).encode("utf-8")).digest()
    return int.from_bytes(digest[:31], "big")


def _cairo_param_type(param) -> str:
    mapped = cairo_type(param.type)
    return "ByteArray" if mapped == "void" else mapped


def _cairo_return_type(tool) -> str:
    if _spine_is_write(tool) or _is_channel(tool):
        return "u64"
    return cairo_type(tool.returns)


def _cairo_params(fields) -> str:
    return ", ".join(
        f"{field}: {_cairo_param_type(param)}"
        for param, field in fields)


_CAIRO_SPINE_TRAIT = [
    "    fn owner(self: @TContractState) -> ContractAddress;",
    "    fn pending_owner(self: @TContractState)",
    "        -> ContractAddress;",
    "    fn propose_owner(ref self: TContractState,",
    "                     new_pending_owner: ContractAddress);",
    "    fn accept_ownership(ref self: TContractState);",
    "    fn approve_write(ref self: TContractState,",
    "                     request_id: u64);",
    "    fn reject_write(ref self: TContractState,",
    "                    request_id: u64);",
    "    fn execute_write(ref self: TContractState,",
    "                     request_id: u64);",
    "    fn cancel_subscription(ref self: TContractState,",
    "                           subscription_id: u64);",
    "    fn get_write_request(self: @TContractState,",
    "                         request_id: u64)",
    "        -> (ContractAddress, felt252, felt252, bool,",
    "            bool, bool, bool);",
    "    fn get_subscription(self: @TContractState,",
    "                        subscription_id: u64)",
    "        -> (ContractAddress, felt252, felt252, bool,",
    "            bool);",
]

_CAIRO_SPINE = [
    "    use starknet::{ContractAddress, "
    "get_caller_address};",
    "    use starknet::storage::{",
    "        Map, StorageMapReadAccess, "
    "StorageMapWriteAccess,",
    "        StoragePointerReadAccess,",
    "        StoragePointerWriteAccess,",
    "    };",
    "    use core::hash::{HashStateExTrait, "
    "HashStateTrait};",
    "    use core::poseidon::PoseidonTrait;",
    "",
    "    #[derive(Drop, Serde, starknet::Store)]",
    "    struct WriteRequest {",
    "        requester: ContractAddress,",
    "        tool_id: felt252,",
    "        args_hash: felt252,",
    "        approved: bool,",
    "        rejected: bool,",
    "        executed: bool,",
    "        exists: bool,",
    "    }",
    "",
    "    #[derive(Drop, Serde, starknet::Store)]",
    "    struct Subscription {",
    "        subscriber: ContractAddress,",
    "        tool_id: felt252,",
    "        args_hash: felt252,",
    "        active: bool,",
    "        exists: bool,",
    "    }",
    "",
    "    #[storage]",
    "    struct Storage {",
    "        owner: ContractAddress,",
    "        pending_owner: ContractAddress,",
    "        write_requests: Map<u64, WriteRequest>,",
    "        subscriptions: Map<u64, Subscription>,",
    "        next_write_id: u64,",
    "        next_subscription_id: u64,",
    "    }",
    "",
    "    #[event]",
    "    #[derive(Drop, starknet::Event)]",
    "    enum Event {",
    "        AuditCall: AuditCall,",
    "        WriteRequested: WriteRequested,",
    "        WriteApproved: WriteApproved,",
    "        WriteRejected: WriteRejected,",
    "        WriteExecuted: WriteExecuted,",
    "        ChannelSubscribed: ChannelSubscribed,",
    "        ChannelCancelled: ChannelCancelled,",
    "        OwnershipProposed: OwnershipProposed,",
    "        OwnershipTransferred: OwnershipTransferred,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct AuditCall {",
    "        caller: ContractAddress,",
    "        tool_id: felt252,",
    "        tool: ByteArray,",
    "        register: ByteArray,",
    "        args_hash: felt252,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct WriteRequested {",
    "        request_id: u64,",
    "        requester: ContractAddress,",
    "        tool_id: felt252,",
    "        args_hash: felt252,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct WriteApproved {",
    "        request_id: u64,",
    "        approver: ContractAddress,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct WriteRejected {",
    "        request_id: u64,",
    "        approver: ContractAddress,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct WriteExecuted {",
    "        request_id: u64,",
    "        executor: ContractAddress,",
    "        tool_id: felt252,",
    "        args_hash: felt252,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct ChannelSubscribed {",
    "        subscription_id: u64,",
    "        subscriber: ContractAddress,",
    "        tool_id: felt252,",
    "        args_hash: felt252,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct ChannelCancelled {",
    "        subscription_id: u64,",
    "        caller: ContractAddress,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct OwnershipProposed {",
    "        current_owner: ContractAddress,",
    "        pending_owner: ContractAddress,",
    "    }",
    "",
    "    #[derive(Drop, starknet::Event)]",
    "    struct OwnershipTransferred {",
    "        previous_owner: ContractAddress,",
    "        new_owner: ContractAddress,",
    "    }",
    "",
    "    #[constructor]",
    "    fn constructor(ref self: ContractState,",
    "                   initial_owner: ContractAddress) {",
    "        assert(initial_owner.is_non_zero(), "
    "'zero owner');",
    "        self.owner.write(initial_owner);",
    "        self.emit(Event::OwnershipTransferred(",
    "            OwnershipTransferred {",
    "                previous_owner: 0.try_into().unwrap(),",
    "                new_owner: initial_owner,",
    "            }));",
    "    }",
]

_CAIRO_SPINE_IMPL = [
    "        fn owner(self: @ContractState)",
    "            -> ContractAddress {",
    "            self.owner.read()",
    "        }",
    "",
    "        fn pending_owner(self: @ContractState)",
    "            -> ContractAddress {",
    "            self.pending_owner.read()",
    "        }",
    "",
    "        fn propose_owner(ref self: ContractState,",
    "                         new_pending_owner:",
    "                             ContractAddress) {",
    "            // Two-step ownership transfer, step one.",
    "            assert(get_caller_address() "
    "== self.owner.read(),",
    "                   'not owner');",
    "            assert(new_pending_owner.is_non_zero(),",
    "                   'zero owner');",
    "            self.pending_owner.write(new_pending_owner);",
    "            self.emit(Event::OwnershipProposed(",
    "                OwnershipProposed {",
    "                    current_owner: self.owner.read(),",
    "                    pending_owner: new_pending_owner,",
    "                }));",
    "        }",
    "",
    "        fn accept_ownership(ref self: ContractState) {",
    "            // Step two: the pending owner accepts.",
    "            // Approval authority moves only on",
    "            // acceptance, never by proposal alone.",
    "            let caller = get_caller_address();",
    "            assert(self.pending_owner.read()",
    "                       .is_non_zero(),",
    "                   'no pending owner');",
    "            assert(caller == self.pending_owner.read(),",
    "                   'not pending owner');",
    "            let previous_owner = self.owner.read();",
    "            self.owner.write(caller);",
    "            self.pending_owner.write(",
    "                0.try_into().unwrap());",
    "            self.emit(Event::OwnershipTransferred(",
    "                OwnershipTransferred {",
    "                    previous_owner,",
    "                    new_owner: caller,",
    "                }));",
    "        }",
    "",
    "        fn approve_write(ref self: ContractState,",
    "                         request_id: u64) {",
    "            // Owner approval of a pending write",
    "            // request. Only the owner can approve; no",
    "            // capability, role, or caller relationship",
    "            // substitutes for this step.",
    "            assert(get_caller_address() "
    "== self.owner.read(),",
    "                   'not owner');",
    "            let mut request = self.write_requests",
    "                .read(request_id);",
    "            assert(request.exists,",
    "                   'unknown write request');",
    "            assert(!request.rejected, 'write rejected');",
    "            assert(!request.executed, 'write executed');",
    "            request.approved = true;",
    "            self.write_requests.write(request_id,",
    "                                      request);",
    "            self.emit(Event::WriteApproved(",
    "                WriteApproved {",
    "                    request_id,",
    "                    approver: get_caller_address(),",
    "                }));",
    "        }",
    "",
    "        fn reject_write(ref self: ContractState,",
    "                        request_id: u64) {",
    "            // Owner rejection of a pending write",
    "            // request.",
    "            assert(get_caller_address() "
    "== self.owner.read(),",
    "                   'not owner');",
    "            let mut request = self.write_requests",
    "                .read(request_id);",
    "            assert(request.exists,",
    "                   'unknown write request');",
    "            assert(!request.executed, 'write executed');",
    "            request.rejected = true;",
    "            request.approved = false;",
    "            self.write_requests.write(request_id,",
    "                                      request);",
    "            self.emit(Event::WriteRejected(",
    "                WriteRejected {",
    "                    request_id,",
    "                    approver: get_caller_address(),",
    "                }));",
    "        }",
    "",
    "        fn execute_write(ref self: ContractState,",
    "                         request_id: u64) {",
    "            // Execute an owner-approved write. Panics",
    "            // unless the request exists, was approved",
    "            // by the owner, was not rejected or already",
    "            // executed, and the caller passes the",
    "            // capability check. The executed flag is",
    "            // set before the hook runs; a panicking",
    "            // hook reverts the transaction.",
    "            let mut request = self.write_requests",
    "                .read(request_id);",
    "            assert(request.exists,",
    "                   'unknown write request');",
    "            assert(!request.rejected, 'write rejected');",
    "            assert(request.approved,",
    "                   'write not approved');",
    "            assert(!request.executed, 'write executed');",
    "            self.require_capability(",
    "                get_caller_address(), request.tool_id,",
    "                request.args_hash);",
    "            request.executed = true;",
    "            let tool_id = request.tool_id;",
    "            let args_hash = request.args_hash;",
    "            self.write_requests.write(request_id,",
    "                                      request);",
    "            self.execute_approved_write(request_id,",
    "                                        tool_id,",
    "                                        args_hash);",
    "            self.emit(Event::WriteExecuted(",
    "                WriteExecuted {",
    "                    request_id,",
    "                    executor: get_caller_address(),",
    "                    tool_id,",
    "                    args_hash,",
    "                }));",
    "        }",
    "",
    "        fn cancel_subscription(ref self: ContractState,",
    "                               subscription_id: u64) {",
    "            // Cancel a channel subscription",
    "            // (subscriber or owner).",
    "            let caller = get_caller_address();",
    "            let mut subscription = self.subscriptions",
    "                .read(subscription_id);",
    "            assert(subscription.exists,",
    "                   'unknown subscription');",
    "            assert(caller == subscription.subscriber",
    "                       || caller == self.owner.read(),",
    "                   'not subscriber');",
    "            subscription.active = false;",
    "            self.subscriptions.write(subscription_id,",
    "                                     subscription);",
    "            self.emit(Event::ChannelCancelled(",
    "                ChannelCancelled {",
    "                    subscription_id, caller,",
    "                }));",
    "        }",
    "",
    "        fn get_write_request(self: @ContractState,",
    "                             request_id: u64)",
    "            -> (ContractAddress, felt252, felt252,",
    "                bool, bool, bool, bool) {",
    "            let request = self.write_requests",
    "                .read(request_id);",
    "            (request.requester, request.tool_id,",
    "             request.args_hash, request.approved,",
    "             request.rejected, request.executed,",
    "             request.exists)",
    "        }",
    "",
    "        fn get_subscription(self: @ContractState,",
    "                            subscription_id: u64)",
    "            -> (ContractAddress, felt252, felt252,",
    "                bool, bool) {",
    "            let subscription = self.subscriptions",
    "                .read(subscription_id);",
    "            (subscription.subscriber,",
    "             subscription.tool_id,",
    "             subscription.args_hash,",
    "             subscription.active, subscription.exists)",
    "        }",
]

_CAIRO_INTERNAL = [
    "    #[generate_trait]",
    "    impl InternalImpl of InternalTrait {",
    "        /// Capability hook. The default is false:",
    "        /// fail-closed. The operator implements this",
    "        /// with their capability policy; capability",
    "        /// can narrow who may request or execute, but",
    "        /// it can never substitute for owner approval",
    "        /// of a write.",
    "        fn check_capability(self: @ContractState,",
    "                            caller: ContractAddress,",
    "                            tool_id: felt252,",
    "                            args_hash: felt252)",
    "            -> bool {",
    "            false",
    "        }",
    "",
    "        fn require_capability(self: @ContractState,",
    "                              caller: ContractAddress,",
    "                              tool_id: felt252,",
    "                              args_hash: felt252) {",
    "            assert(self.check_capability(caller,",
    "                                         tool_id,",
    "                                         args_hash),",
    "                   'capability denied');",
    "        }",
    "",
    "        fn request_write(ref self: ContractState,",
    "                         requester: ContractAddress,",
    "                         tool_id: felt252,",
    "                         args_hash: felt252) -> u64 {",
    "            let request_id = self.next_write_id.read();",
    "            self.next_write_id.write(request_id + 1);",
    "            self.write_requests.write(request_id,",
    "                WriteRequest {",
    "                    requester, tool_id, args_hash,",
    "                    approved: false, rejected: false,",
    "                    executed: false, exists: true,",
    "                });",
    "            self.emit(Event::WriteRequested(",
    "                WriteRequested {",
    "                    request_id, requester, tool_id,",
    "                    args_hash,",
    "                }));",
    "            request_id",
    "        }",
    "",
    "        fn subscribe(ref self: ContractState,",
    "                     subscriber: ContractAddress,",
    "                     tool_id: felt252,",
    "                     args_hash: felt252) -> u64 {",
    "            let subscription_id = self",
    "                .next_subscription_id.read();",
    "            self.next_subscription_id.write(",
    "                subscription_id + 1);",
    "            self.subscriptions.write(subscription_id,",
    "                Subscription {",
    "                    subscriber, tool_id, args_hash,",
    "                    active: true, exists: true,",
    "                });",
    "            self.emit(Event::ChannelSubscribed(",
    "                ChannelSubscribed {",
    "                    subscription_id, subscriber,",
    "                    tool_id, args_hash,",
    "                }));",
    "            subscription_id",
    "        }",
    "",
    "        /// The operator's write execution hook.",
    "        /// Reachable only through execute_write after",
    "        /// owner approval; there is no other path to",
    "        /// it. Fail-closed until implemented.",
    "        fn execute_approved_write(",
    "            ref self: ContractState, request_id: u64,",
    "            tool_id: felt252, args_hash: felt252) {",
    "            panic!(\"not implemented: write hook\")",
    "        }",
]


def generate_cairo(tools, client_name="HumClient") -> str:
    """Return Starknet Cairo source: interface + spine adapter.

    An interface trait with one function per tool plus the
    spine functions, and a contract module implementing the
    constitutional spine around them (owner-approved write
    gate, fail-closed capability hook, audit events). A write
    function only records a pending request and returns its
    id; execution requires recorded owner approval. No
    value-transfer surface is generated. Raises ValueError on
    an unusable client name, duplicate tools, or name
    collisions after snake_case conversion. Golden/structure
    tested only -- no Cairo toolchain on the build host, no
    compile claim.
    """
    tools, client_name = _lower(tools, client_name)
    _validate_chain_client(client_name, "Cairo")
    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types={f"I{client_name}", "WriteRequest",
                        "Subscription", "Storage", "Event",
                        "AuditCall", "WriteRequested",
                        "WriteApproved", "WriteRejected",
                        "WriteExecuted", "ChannelSubscribed",
                        "ChannelCancelled", "OwnershipProposed",
                        "OwnershipTransferred"},
        method_of=_cairo_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_cairo_field)
    module_name = _snake(client_name) + "_spine"
    lines = [
        "// SPDX-License-Identifier: MIT",
        "// Generated by hum_codegen from a .hum manifest. "
        "Do not edit;",
        "// regenerate instead so the contract cannot drift "
        "from the",
        "// tools.",
        "//",
        "// Spine adapter skeleton (Starknet Cairo): writes "
        "(.san)",
        "// never execute in the tool function. A write "
        "records a",
        "// pending request; execution requires prior owner "
        "approval",
        "// recorded in state (approve_write, owner-only) "
        "plus a",
        "// capability check in execute_write. Capability "
        "never",
        "// substitutes for owner approval, and the default",
        "// capability hook returns false (fail-closed). "
        "Every call",
        "// emits an audit event. No function here accepts "
        "or moves",
        "// tokens or value.",
        "",
        "use starknet::ContractAddress;",
        "",
        "#[starknet::interface]",
    ]
    lines += _line_doc([
        f"Tool interface for `{client_name}`.",
        "Write functions return a pending write request id, "
        "not a result; channel functions return a "
        "subscription id.",
    ], "///")
    lines.append(f"trait I{client_name}<TContractState> {{")
    lines += _CAIRO_SPINE_TRAIT
    for tool, method, pascal, fields in prepared:
        lines += _line_doc(_chain_tool_doc(
            tool, fields, degraded="ByteArray (JSON text)",
            native_type=_cairo_native_type,
            mapped_type=cairo_type,
            approve="approve_write", execute="execute_write"),
            "///", indent="    ")
        return_type = _cairo_return_type(tool)
        params = "ref self: TContractState"
        if fields:
            params += ", " + _cairo_params(fields)
        signature = f"    fn {method}({params})"
        if return_type != "void":
            signature += f" -> {return_type}"
        lines.append(signature + ";")
    lines += ["}", "", "#[starknet::contract]"]
    lines += _line_doc([
        f"Spine adapter for `{client_name}`.",
        "The operator implements the read hooks and "
        "execute_approved_write, and replaces "
        "check_capability with their policy (default: deny "
        "everything). The only path to "
        "execute_approved_write is execute_write after "
        "recorded owner approval.",
    ], "///")
    lines.append(f"mod {module_name} {{")
    lines += _CAIRO_SPINE
    lines += [
        "",
        "    #[abi(embed_v0)]",
        f"    impl {client_name}Impl of "
        f"super::I{client_name}<ContractState> {{",
    ]
    lines += _CAIRO_SPINE_IMPL
    for tool, method, pascal, fields in prepared:
        lines.append("")
        lines += _line_doc(_chain_tool_doc(
            tool, fields, degraded="ByteArray (JSON text)",
            native_type=_cairo_native_type,
            mapped_type=cairo_type,
            approve="approve_write", execute="execute_write"),
            "///", indent="        ")
        return_type = _cairo_return_type(tool)
        params = "ref self: ContractState"
        if fields:
            params += ", " + _cairo_params(fields)
        signature = f"        fn {method}({params})"
        if return_type != "void":
            signature += f" -> {return_type}"
        lines.append(signature + " {")
        lines.append(
            "            let caller = get_caller_address();")
        lines.append(
            f"            let tool_id: felt252 = "
            f"{_cairo_tool_id(tool.name)};")
        hash_expr = ("PoseidonTrait::new()"
                     ".update_with(tool_id)")
        for _param, field in fields:
            hash_expr += f".update_with({field}.clone())"
        hash_expr += ".finalize()"
        lines.append(
            f"            let args_hash: felt252 = {hash_expr};")
        lines.append(
            "            self.require_capability(caller, "
            "tool_id, args_hash);")
        lines.append(
            "            self.emit(Event::AuditCall(AuditCall {")
        lines.append("                caller,")
        lines.append("                tool_id,")
        lines.append(
            f"                tool: "
            f"{_cairo_string_literal(tool.name)},")
        lines.append(
            f"                register: "
            f"{_cairo_string_literal(tool.register)},")
        lines.append("                args_hash,")
        lines.append("            }));")
        if _spine_is_write(tool):
            lines.append(
                "            self.request_write(caller, "
                "tool_id, args_hash)")
        elif _is_channel(tool):
            lines.append(
                "            self.subscribe(caller, tool_id, "
                "args_hash)")
        else:
            call_args = ", ".join(
                field for _p, field in fields)
            lines.append(
                f"            self.execute_read_{method}"
                f"({call_args})")
        lines.append("        }")
    lines += ["    }", ""]
    lines += _CAIRO_INTERNAL
    for tool, method, pascal, fields in prepared:
        if _spine_is_write(tool) or _is_channel(tool):
            continue
        return_type = _cairo_return_type(tool)
        lines.append("")
        lines += _line_doc([
            f"Operator read hook for `{tool.name}`.",
            "Reachable only through the capability-checked, "
            "audit-logged tool function above. Fail-closed "
            "until implemented.",
        ], "///", indent="        ")
        params = "ref self: ContractState"
        if fields:
            params += ", " + ", ".join(
                f"_{field}: {_cairo_param_type(param)}"
                for param, field in fields)
        signature = f"        fn execute_read_{method}({params})"
        if return_type != "void":
            signature += f" -> {return_type}"
        lines.append(signature + " {")
        lines.append(
            "            panic!(\"not implemented: read hook\")")
        lines.append("        }")
    lines += ["    }", "}", ""]
    return "\n".join(lines)



# -- CosmWasm (Rust, v3.7 batch 3) -----------------------------------------
#
# CosmWasm entry points (instantiate / execute / query) with the
# same spine: execute rejects attached funds outright (no value
# surface), .san writes record pending requests, execution needs
# recorded owner approval plus capability, capability defaults to
# false, every execute emits an audit event. Reads run through
# execute (not query) so they can be capability-checked and
# audit-logged; query is getters only. Golden/structure only: no
# CosmWasm toolchain/deps on the build host, no compile claim.

_COSMWASM_KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "crate",
    "dyn", "else", "enum", "extern", "false", "fn", "for", "if",
    "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "Self", "static", "struct",
    "super", "trait", "true", "type", "unsafe", "use", "where",
    "while",
}

_COSMWASM_TYPE_MAP = {
    "string": "String", "str": "String",
    "integer": "i64", "int": "i64", "i64": "i64",
    "u64": "u64", "u32": "u32", "u128": "Uint128",
    "uint": "Uint128", "uint256": "Uint128",
    "boolean": "bool", "bool": "bool",
    "address": "Addr",
    "bytes": "Binary", "bytes32": "Binary",
    "number": "String", "float": "String", "double": "String",
    "object": "String", "dict": "String", "map": "String",
    "any": "String", "unknown": "String", "": "String",
    "void": "()",
}
_COSMWASM_NATIVE = {
    "string", "str", "integer", "int", "i64", "u64", "u32",
    "u128", "uint", "uint256", "boolean", "bool", "address",
    "bytes", "bytes32",
}


def _cosmwasm_native_type(node):
    if node.kind == "array":
        element = _cosmwasm_native_type(node.element)
        return None if element is None else f"Vec<{element}>"
    if node.kind == "union":
        return None
    if node.name in _COSMWASM_NATIVE:
        return _COSMWASM_TYPE_MAP[node.name]
    return None


def cosmwasm_type(type_name) -> str:
    """Map a Hum type to a CosmWasm (Rust) type.

    Scalars map natively (``integer`` -> ``i64``, ``address`` ->
    ``Addr``, ``bytes32`` -> ``Binary``, ``uint256`` ->
    ``Uint128`` -- CosmWasm has no 256-bit int in std, noted in
    docs); floats/objects/unions/unknown degrade to ``String``
    carrying JSON text. ``void`` maps to ``()``.
    """
    node = _as_ir_type(type_name)
    native = _cosmwasm_native_type(node)
    if native is not None:
        return native
    if node.kind == "scalar" and _COSMWASM_TYPE_MAP.get(
            node.name) == "()":
        return "()"
    return "String"


def _cosmwasm_field(param, index) -> str:
    return _snake_field(
        param, index, _COSMWASM_KEYWORDS,
        extra=("caller", "owner", "pending_owner", "tool_id",
               "args_hash", "request_id", "subscription_id",
               "deps", "env", "info", "msg"))


def _cosmwasm_method(tool) -> str:
    return _snake_method(tool, _COSMWASM_KEYWORDS)


def _cosmwasm_param_type(param) -> str:
    mapped = cosmwasm_type(param.type)
    return "String" if mapped == "()" else mapped


def _cosmwasm_return_type(tool) -> str:
    if _spine_is_write(tool) or _is_channel(tool):
        return "u64"
    return cosmwasm_type(tool.returns)


_COSMWASM_SPINE = '''use cosmwasm_std::{
    entry_point, to_json_binary, Addr, Binary, Deps, DepsMut, Env,
    Event, MessageInfo, Response, StdError, StdResult, Uint128,
};
use cw_storage_plus::{Item, Map};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct InstantiateMsg {
    pub owner: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Config {
    pub owner: Addr,
    pub pending_owner: Option<Addr>,
    pub next_write_id: u64,
    pub next_subscription_id: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct WriteRequest {
    pub requester: Addr,
    pub tool_id: String,
    pub args_hash: String,
    pub approved: bool,
    pub rejected: bool,
    pub executed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Subscription {
    pub subscriber: Addr,
    pub tool_id: String,
    pub args_hash: String,
    pub active: bool,
}

pub const CONFIG: Item<Config> = Item::new("config");
pub const WRITE_REQUESTS: Map<u64, WriteRequest> =
    Map::new("write_requests");
pub const SUBSCRIPTIONS: Map<u64, Subscription> =
    Map::new("subscriptions");

#[derive(Debug)]
pub enum ContractError {
    Std(StdError),
    FundsNotAccepted {},
    NotOwner {},
    NoPendingOwner {},
    NotPendingOwner {},
    CapabilityDenied {},
    WriteNotFound {},
    WriteNotApproved {},
    WriteRejected {},
    WriteAlreadyExecuted {},
    SubscriptionNotFound {},
    NotSubscriberOrOwner {},
    NotImplemented { hook: String },
}

impl std::fmt::Display for ContractError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ContractError {}

impl From<StdError> for ContractError {
    fn from(err: StdError) -> Self {
        ContractError::Std(err)
    }
}

pub type ContractResult<T> = Result<T, ContractError>;

/// Capability hook: defaults to false (fail-closed). The operator
/// replaces this with their policy; capability never substitutes
/// for owner approval of a write.
fn check_capability(
    _deps: Deps,
    _caller: &Addr,
    _tool_id: &str,
    _args_hash: &str,
) -> bool {
    false
}

fn require_capability(
    deps: Deps,
    caller: &Addr,
    tool_id: &str,
    args_hash: &str,
) -> ContractResult<()> {
    if check_capability(deps, caller, tool_id, args_hash) {
        Ok(())
    } else {
        Err(ContractError::CapabilityDenied {})
    }
}

fn args_hash(tool_id: &str, args_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool_id.as_bytes());
    hasher.update(args_json.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn audit_event(
    caller: &Addr,
    tool_id: &str,
    tool: &str,
    register: &str,
    hash: &str,
) -> Event {
    Event::new("audit_call")
        .add_attribute("caller", caller.to_string())
        .add_attribute("tool_id", tool_id.to_string())
        .add_attribute("tool", tool.to_string())
        .add_attribute("register", register.to_string())
        .add_attribute("args_hash", hash.to_string())
}

#[entry_point]
pub fn instantiate(
    deps: DepsMut,
    _env: Env,
    info: MessageInfo,
    msg: InstantiateMsg,
) -> ContractResult<Response> {
    if !info.funds.is_empty() {
        return Err(ContractError::FundsNotAccepted {});
    }
    let owner = deps.api.addr_validate(&msg.owner)?;
    let config = Config {
        owner: owner.clone(),
        pending_owner: None,
        next_write_id: 1,
        next_subscription_id: 1,
    };
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::new().add_event(
        Event::new("ownership_transferred")
            .add_attribute("new_owner", owner.to_string()),
    ))
}

fn propose_owner(
    deps: DepsMut,
    info: MessageInfo,
    new_pending_owner: String,
) -> ContractResult<Response> {
    let mut config = CONFIG.load(deps.storage)?;
    if info.sender != config.owner {
        return Err(ContractError::NotOwner {});
    }
    let pending = deps.api.addr_validate(&new_pending_owner)?;
    config.pending_owner = Some(pending.clone());
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::new().add_event(
        Event::new("ownership_proposed")
            .add_attribute("current_owner", config.owner.to_string())
            .add_attribute("pending_owner", pending.to_string()),
    ))
}

fn accept_ownership(
    deps: DepsMut,
    info: MessageInfo,
) -> ContractResult<Response> {
    let mut config = CONFIG.load(deps.storage)?;
    let pending = config
        .pending_owner
        .clone()
        .ok_or(ContractError::NoPendingOwner {})?;
    if info.sender != pending {
        return Err(ContractError::NotPendingOwner {});
    }
    let previous = config.owner.clone();
    config.owner = pending;
    config.pending_owner = None;
    CONFIG.save(deps.storage, &config)?;
    Ok(Response::new().add_event(
        Event::new("ownership_transferred")
            .add_attribute("previous_owner", previous.to_string())
            .add_attribute("new_owner", config.owner.to_string()),
    ))
}

fn approve_write(
    deps: DepsMut,
    info: MessageInfo,
    request_id: u64,
    approve: bool,
) -> ContractResult<Response> {
    let config = CONFIG.load(deps.storage)?;
    if info.sender != config.owner {
        return Err(ContractError::NotOwner {});
    }
    let mut request = WRITE_REQUESTS
        .may_load(deps.storage, request_id)?
        .ok_or(ContractError::WriteNotFound {})?;
    if approve {
        request.approved = true;
    } else {
        request.rejected = true;
    }
    WRITE_REQUESTS.save(deps.storage, request_id, &request)?;
    let name = if approve { "write_approved" } else { "write_rejected" };
    Ok(Response::new().add_event(
        Event::new(name)
            .add_attribute("request_id", request_id.to_string())
            .add_attribute("approver", info.sender.to_string()),
    ))
}

/// Operator hook: the only path here is execute_write after
/// recorded owner approval plus a capability check. Fail-closed
/// until implemented.
fn execute_approved_write(
    _deps: DepsMut,
    _env: Env,
    _info: MessageInfo,
    _request: &WriteRequest,
) -> ContractResult<Response> {
    Err(ContractError::NotImplemented {
        hook: "execute_approved_write".to_string(),
    })
}

fn execute_write(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    request_id: u64,
) -> ContractResult<Response> {
    let mut request = WRITE_REQUESTS
        .may_load(deps.storage, request_id)?
        .ok_or(ContractError::WriteNotFound {})?;
    if request.rejected {
        return Err(ContractError::WriteRejected {});
    }
    if !request.approved {
        return Err(ContractError::WriteNotApproved {});
    }
    if request.executed {
        return Err(ContractError::WriteAlreadyExecuted {});
    }
    require_capability(
        deps.as_ref(),
        &info.sender,
        &request.tool_id,
        &request.args_hash,
    )?;
    request.executed = true;
    WRITE_REQUESTS.save(deps.storage, request_id, &request)?;
    let event = Event::new("write_executed")
        .add_attribute("request_id", request_id.to_string())
        .add_attribute("executor", info.sender.to_string())
        .add_attribute("tool_id", request.tool_id.clone())
        .add_attribute("args_hash", request.args_hash.clone());
    let response = execute_approved_write(deps, env, info, &request)?;
    Ok(response.add_event(event))
}

fn request_write(
    deps: DepsMut,
    caller: Addr,
    tool_id: &str,
    hash: &str,
) -> ContractResult<u64> {
    let mut config = CONFIG.load(deps.storage)?;
    let request_id = config.next_write_id;
    config.next_write_id += 1;
    CONFIG.save(deps.storage, &config)?;
    WRITE_REQUESTS.save(
        deps.storage,
        request_id,
        &WriteRequest {
            requester: caller,
            tool_id: tool_id.to_string(),
            args_hash: hash.to_string(),
            approved: false,
            rejected: false,
            executed: false,
        },
    )?;
    Ok(request_id)
}

fn subscribe(
    deps: DepsMut,
    caller: Addr,
    tool_id: &str,
    hash: &str,
) -> ContractResult<u64> {
    let mut config = CONFIG.load(deps.storage)?;
    let subscription_id = config.next_subscription_id;
    config.next_subscription_id += 1;
    CONFIG.save(deps.storage, &config)?;
    SUBSCRIPTIONS.save(
        deps.storage,
        subscription_id,
        &Subscription {
            subscriber: caller,
            tool_id: tool_id.to_string(),
            args_hash: hash.to_string(),
            active: true,
        },
    )?;
    Ok(subscription_id)
}

fn cancel_subscription(
    deps: DepsMut,
    info: MessageInfo,
    subscription_id: u64,
) -> ContractResult<Response> {
    let config = CONFIG.load(deps.storage)?;
    let mut sub = SUBSCRIPTIONS
        .may_load(deps.storage, subscription_id)?
        .ok_or(ContractError::SubscriptionNotFound {})?;
    if info.sender != sub.subscriber && info.sender != config.owner {
        return Err(ContractError::NotSubscriberOrOwner {});
    }
    sub.active = false;
    SUBSCRIPTIONS.save(deps.storage, subscription_id, &sub)?;
    Ok(Response::new().add_event(
        Event::new("channel_cancelled")
            .add_attribute("subscription_id", subscription_id.to_string())
            .add_attribute("caller", info.sender.to_string()),
    ))
}
'''


def generate_cosmwasm(tools, client_name="HumClient") -> str:
    """Return CosmWasm Rust source: entry points + spine adapter.

    ExecuteMsg carries one variant per tool plus the spine
    variants; QueryMsg is getters only. A write variant only
    records a pending request and returns its id in response
    data; execution requires recorded owner approval. Attached
    funds are rejected. No value-transfer surface is generated.
    Golden/structure tested only -- no CosmWasm toolchain/deps
    on the build host, no compile claim.
    """
    tools, client_name = _lower(tools, client_name)
    _validate_chain_client(client_name, "CosmWasm")
    prepared = _prepare_typed(
        tools, client_name=client_name,
        reserved_types={
            "InstantiateMsg", "ExecuteMsg", "QueryMsg", "Config",
            "WriteRequest", "Subscription", "ContractError",
            "ContractResult"},
        method_of=_cosmwasm_method,
        pascal_of=lambda name: _typed_pascal(name, "Tool"),
        field_of=_cosmwasm_field)
    lines = [
        "// SPDX-License-Identifier: MIT",
        "// Generated by hum_codegen from a .hum manifest. "
        "Do not edit;",
        "// regenerate instead so the contract cannot drift "
        "from the",
        "// tools.",
        "//",
        f"// Spine adapter skeleton (CosmWasm) for "
        f"`{client_name}`: writes",
        "// (.san) never execute in the tool variant. A write "
        "records a",
        "// pending request; execution requires prior owner "
        "approval",
        "// recorded in state (ApproveWrite, owner-only) plus a",
        "// capability check in ExecuteWrite. Capability never",
        "// substitutes for owner approval, and the default",
        "// capability hook returns false (fail-closed). Every "
        "execute",
        "// emits an audit event; attached funds are rejected. "
        "No",
        "// function here accepts or moves tokens or value.",
        "//",
        "// Dependencies: cosmwasm-std, cw-storage-plus, serde, serde_json, "
        "sha2.",
        "",
    ]
    lines += _COSMWASM_SPINE.splitlines()
    lines += ["", "#[derive(Serialize, Deserialize, Clone, "
              "Debug, PartialEq)]",
              "#[serde(rename_all = \"snake_case\")]",
              "pub enum ExecuteMsg {"]
    lines += [
        "    ProposeOwner { new_pending_owner: String },",
        "    AcceptOwnership {},",
        "    ApproveWrite { request_id: u64 },",
        "    RejectWrite { request_id: u64 },",
        "    ExecuteWrite { request_id: u64 },",
        "    CancelSubscription { subscription_id: u64 },",
    ]
    for tool, method, pascal, fields in prepared:
        lines += _line_doc(_chain_tool_doc(
            tool, fields,
            degraded="String (JSON text)",
            native_type=_cosmwasm_native_type,
            mapped_type=cosmwasm_type,
            approve="ApproveWrite", execute="ExecuteWrite"),
            "///", indent="    ")
        if fields:
            inner = ", ".join(
                f"{field}: {_cosmwasm_param_type(param)}"
                for param, field in fields)
            lines.append(f"    {pascal} {{ {inner} }},")
        else:
            lines.append(f"    {pascal} {{}},")
    lines += [
        "}",
        "",
        "#[derive(Serialize, Deserialize, Clone, Debug, "
        "PartialEq)]",
        "#[serde(rename_all = \"snake_case\")]",
        "pub enum QueryMsg {",
        "    Owner {},",
        "    PendingOwner {},",
        "    WriteRequest { request_id: u64 },",
        "    Subscription { subscription_id: u64 },",
        "}",
        "",
        "#[entry_point]",
        "pub fn execute(",
        "    deps: DepsMut,",
        "    env: Env,",
        "    info: MessageInfo,",
        "    msg: ExecuteMsg,",
        ") -> ContractResult<Response> {",
        "    if !info.funds.is_empty() {",
        "        return Err(ContractError::FundsNotAccepted {});",
        "    }",
        "    match msg {",
        "        ExecuteMsg::ProposeOwner { new_pending_owner } =>",
        "            propose_owner(deps, info, new_pending_owner),",
        "        ExecuteMsg::AcceptOwnership {} =>",
        "            accept_ownership(deps, info),",
        "        ExecuteMsg::ApproveWrite { request_id } =>",
        "            approve_write(deps, info, request_id, true),",
        "        ExecuteMsg::RejectWrite { request_id } =>",
        "            approve_write(deps, info, request_id, false),",
        "        ExecuteMsg::ExecuteWrite { request_id } =>",
        "            execute_write(deps, env, info, request_id),",
        "        ExecuteMsg::CancelSubscription { subscription_id } =>",
        "            cancel_subscription(deps, info, subscription_id),",
    ]
    for tool, method, pascal, fields in prepared:
        names = ", ".join(field for _p, field in fields)
        pattern = f"{{ {names} }}" if names else "{}"
        call = f"{method}(deps, env, info"
        if names:
            call += f", {names}"
        call += ")"
        lines.append(f"        ExecuteMsg::{pascal} {pattern} =>")
        lines.append(f"            {call},")
    lines += [
        "    }",
        "}",
        "",
        "#[entry_point]",
        "pub fn query(deps: Deps, _env: Env, msg: QueryMsg)",
        "    -> StdResult<Binary> {",
        "    match msg {",
        "        QueryMsg::Owner {} => {",
        "            to_json_binary(&CONFIG.load(deps.storage)?.owner)",
        "        }",
        "        QueryMsg::PendingOwner {} => to_json_binary(",
        "            &CONFIG.load(deps.storage)?.pending_owner),",
        "        QueryMsg::WriteRequest { request_id } =>",
        "            to_json_binary(&WRITE_REQUESTS.may_load(",
        "                deps.storage, request_id)?),",
        "        QueryMsg::Subscription { subscription_id } =>",
        "            to_json_binary(&SUBSCRIPTIONS.may_load(",
        "                deps.storage, subscription_id)?),",
        "    }",
        "}",
    ]
    for tool, method, pascal, fields in prepared:
        lines.append("")
        lines += _line_doc(_chain_tool_doc(
            tool, fields,
            degraded="String (JSON text)",
            native_type=_cosmwasm_native_type,
            mapped_type=cosmwasm_type,
            approve="ApproveWrite", execute="ExecuteWrite"),
            "///")
        params = "deps: DepsMut, env: Env, info: MessageInfo"
        if fields:
            params += ", " + ", ".join(
                f"{field}: {_cosmwasm_param_type(param)}"
                for param, field in fields)
        lines.append(f"fn {method}({params})")
        lines.append("    -> ContractResult<Response> {")
        lines.append(
            f"    let tool_id = {_quoted(tool.name)};")
        # args JSON: field names only as keys, values via serde;
        # manifest text stays data in quoted literals.
        if fields:
            pairs = ", ".join(
                f"{_quoted(field)}: {field}" for _p, field in fields)
            lines.append(
                "    let args_json = serde_json::json!({"
                + pairs + "}).to_string();")
        else:
            lines.append('    let args_json = "{}".to_string();')
        lines.append(
            "    let hash = args_hash(tool_id, &args_json);")
        lines.append(
            "    require_capability(deps.as_ref(), "
            "&info.sender, tool_id, &hash)?;")
        lines.append(
            "    let audit = audit_event(&info.sender, tool_id,")
        lines.append(
            f"        {_quoted(tool.name)}, "
            f"{_quoted(tool.register)}, &hash);")
        if _spine_is_write(tool):
            lines += [
                "    let request_id = request_write(",
                "        deps, info.sender.clone(), tool_id, "
                "&hash)?;",
                "    Ok(Response::new().add_event(audit)",
                "        .add_event(Event::new(\"write_requested\")",
                "            .add_attribute(\"request_id\",",
                "                request_id.to_string())",
                "            .add_attribute(\"requester\",",
                "                info.sender.to_string())",
                "            .add_attribute(\"tool_id\", "
                "tool_id.to_string())",
                "            .add_attribute(\"args_hash\", "
                "hash.clone()))",
                "        .set_data(to_json_binary(&request_id)?))",
            ]
        elif _is_channel(tool):
            lines += [
                "    let subscription_id = subscribe(",
                "        deps, info.sender.clone(), tool_id, "
                "&hash)?;",
                "    Ok(Response::new().add_event(audit)",
                "        .add_event(Event::new("
                "\"channel_subscribed\")",
                "            .add_attribute(\"subscription_id\",",
                "                subscription_id.to_string())",
                "            .add_attribute(\"subscriber\",",
                "                info.sender.to_string())",
                "            .add_attribute(\"tool_id\", "
                "tool_id.to_string())",
                "            .add_attribute(\"args_hash\", "
                "hash.clone()))",
                "        .set_data(to_json_binary("
                "&subscription_id)?))",
            ]
        else:
            call_args = ", ".join(
                field for _p, field in fields)
            hook = f"execute_read_{method}(deps, env, info"
            if call_args:
                hook += f", {call_args}"
            hook += ")?"
            return_type = _cosmwasm_return_type(tool)
            if return_type == "()":
                lines.append(f"    {hook};")
                lines.append(
                    "    Ok(Response::new().add_event(audit))")
            else:
                lines.append(f"    let result = {hook};")
                lines.append(
                    "    Ok(Response::new().add_event(audit)")
                lines.append(
                    "        .set_data(to_json_binary(&result)?))")
        lines.append("}")
    for tool, method, pascal, fields in prepared:
        if _spine_is_write(tool) or _is_channel(tool):
            continue
        lines.append("")
        lines += _line_doc([
            f"Operator read hook for `{tool.name}`.",
            "Reachable only through the capability-checked, "
            "audit-logged tool function above. Fail-closed "
            "until implemented.",
        ], "///")
        params = "_deps: DepsMut, _env: Env, _info: MessageInfo"
        if fields:
            params += ", " + ", ".join(
                f"_{field}: {_cosmwasm_param_type(param)}"
                for param, field in fields)
        return_type = _cosmwasm_return_type(tool)
        lines.append(f"fn execute_read_{method}({params})")
        lines.append(
            f"    -> ContractResult<{return_type}> {{")
        lines.append(
            "    Err(ContractError::NotImplemented {")
        lines.append(
            f"        hook: {_quoted('execute_read_' + method)}"
            ".to_string(),")
        lines.append("    })")
        lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTML surface (v2.6 poly-verbiage expansion)
#
# A manifest-rendering / web-component layer, not a client: the
# fragment is declarative custom-element markup (<hum-machine>,
# <hum-tool>, <hum-param>) that reads correctly with no JavaScript
# at all, and the full page is a static documentation rendering of
# the same fragment plus a fixed, manifest-independent script that
# defines the elements (progressive enhancement only -- it sets a
# data attribute, never touches innerHTML, and contains no manifest
# data). Every manifest string is escaped for its context
# (attribute or text), so hostile tool names/docs/defaults cannot
# inject markup or script; the negative tests pin that. Rendering
# grants no authority and calls no tools: .san writes still need
# owner approval on the receiving machine.
# ---------------------------------------------------------------------------

_HTML_ELEMENT_SCRIPT = """\
<script>
"use strict";
// Static .hum element definitions: no manifest data, no innerHTML,
// no tool calls. Progressive enhancement only -- the markup below
// is complete and readable without this script.
for (const name of ["hum-machine", "hum-tool", "hum-param"]) {
  if (!customElements.get(name)) {
    customElements.define(name, class extends HTMLElement {
      connectedCallback() { this.dataset.enhanced = "true"; }
    });
  }
}
</script>"""

_HTML_STYLE = """\
<style>
body { font-family: system-ui, sans-serif; margin: 2rem auto;
       max-width: 52rem; padding: 0 1rem; line-height: 1.5; }
hum-machine, hum-tool, hum-param { display: block; }
hum-tool { border: 1px solid #888; border-radius: 0.5rem;
           margin: 1rem 0; padding: 1rem; }
hum-tool::before { content: attr(register) " " attr(name);
                   font-family: ui-monospace, monospace;
                   font-weight: 700; }
hum-param { font-family: ui-monospace, monospace; margin-left: 1rem; }
</style>"""


def _html_attr(value) -> str:
    return _html.escape(str(value), quote=True)


def _html_text(value) -> str:
    return _html.escape(str(value), quote=True)


def generate_html_components(tools, client_name="HumClient") -> str:
    """Return the declarative custom-element fragment for a manifest.

    ``<hum-machine>`` wraps one ``<hum-tool>`` per tool (wire name,
    register, effect, and return type as attributes, doc as escaped
    text), each wrapping one ``<hum-param>`` per parameter. No
    script, no runtime claims; safe to embed in a host page, which
    may define the elements itself (see ``generate_html_script``).
    """
    tools, client_name = _lower(tools, client_name)
    lines = [
        "<!-- Generated by hum_codegen from a .hum manifest. "
        "Do not edit; -->",
        "<!-- regenerate instead. Declarative rendering only: "
        "no tools are called. -->",
        f'<hum-machine name="{_html_attr(client_name)}">',
    ]
    for tool in tools:
        attrs = (
            f' name="{_html_attr(tool.name)}"'
            f' register="{_html_attr(tool.register)}"'
            f' effect="{_html_attr(tool.effect)}"'
            f' returns="{_html_attr(tool.returns.raw or "any")}"')
        if _is_channel(tool):
            attrs += ' data-channel="true"'
        lines.append(f"  <hum-tool{attrs}>")
        doc = (tool.doc or "").strip()
        if doc:
            lines.append(
                f'    <p class="hum-tool-doc">{_html_text(doc)}</p>')
        for param in tool.params:
            pattrs = (
                f' name="{_html_attr(param.name)}"'
                f' type="{_html_attr(param.type.raw or "any")}"')
            if param.required:
                pattrs += " required"
            if param.default is not None:
                rendered = json.dumps(param.default, sort_keys=True)
                pattrs += f' data-default="{_html_attr(rendered)}"'
            label = (f"{param.name}: {param.type.raw or 'any'}"
                     + (" (required)" if param.required
                        else " (optional)"))
            lines.append(
                f"    <hum-param{pattrs}>{_html_text(label)}"
                "</hum-param>")
        lines.append("  </hum-tool>")
    lines.append("</hum-machine>")
    lines.append("")
    return "\n".join(lines)


def generate_html_script() -> str:
    """Return the static custom-element definition script.

    Fixed text with no manifest interpolation: defining the
    elements can never become an injection channel for manifest
    strings. Enhancement only (a data attribute); the markup is
    complete without it.
    """
    return _HTML_ELEMENT_SCRIPT + "\n"


def generate_html(tools, client_name="HumClient", title=None) -> str:
    """Return a static HTML documentation page for a manifest.

    The page embeds the custom-element fragment, a fixed style
    block, and the static element-definition script. Every
    manifest string (client name, title, tool/param names, types,
    docs, defaults) is escaped for its context. The page calls no
    tools and grants no authority; it is documentation rendering
    only.
    """
    client = build_ir(tools, client_name=client_name)
    client_name = client.name
    if title is None:
        title = f"{client_name} -- .hum manifest"
    if not isinstance(title, str) or len(title) > MAX_NAME_CHARS * 4:
        raise ValueError("HTML title out of bounds")
    fragment = generate_html_components(client)
    lines = [
        "<!doctype html>",
        "<!-- Generated by hum_codegen from a .hum manifest. "
        "Do not edit; -->",
        "<!-- regenerate instead. Static documentation: rendering "
        "a manifest -->",
        "<!-- grants no authority and calls no tools; .san writes "
        "still need -->",
        "<!-- owner approval on the receiving machine. -->",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" '
        'content="width=device-width, initial-scale=1">',
        f"<title>{_html_text(title)}</title>",
        _HTML_STYLE,
        "</head>",
        "<body>",
        f"<h1>{_html_text(title)}</h1>",
        "<p>Static documentation rendered from a .hum manifest. "
        "Registers declare intent: <code>.kun</code> fast read, "
        "<code>.san</code> owner-approved write, "
        "<code>.chan</code> channel/stream, <code>.hum</code> "
        "composed. This page calls no tools.</p>",
        fragment.rstrip("\n"),
        _HTML_ELEMENT_SCRIPT,
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="hum_codegen",
        description="Generate a typed TypeScript, Rust, Go, C, C++, "
                    "PHP, or Ruby client, a Solidity, Move, "
                    "Vyper, Cairo, or CosmWasm spine-adapter contract "
                    "(or Solidity ABI JSON), or an HTML "
                    "rendering, from a .hum manifest.")
    parser.add_argument("manifest", help="path to a .hum manifest file")
    parser.add_argument("-o", "--output",
                        help="write the generated client here "
                             "(default: stdout)")
    parser.add_argument("--lang", default="typescript",
                        choices=("typescript", "rust", "go", "c",
                                 "cpp", "php", "ruby", "solidity",
                                 "solidity-abi", "move", "vyper",
                                 "cairo", "cosmwasm", "html",
                                 "html-fragment"),
                        help="generated language (default: typescript)")
    parser.add_argument("--client", default="HumClient",
                        help="generated client name "
                             "(default: HumClient)")
    parser.add_argument("--import-path", default="./hum",
                        help="TypeScript only: module specifier for the "
                             "Hum runtime (default: ./hum)")
    parser.add_argument("--package", default="humclient",
                        help="Go only: generated package name "
                             "(default: humclient)")
    args = parser.parse_args(argv)
    try:
        tools = parse_manifest(
            read_capped(args.manifest, MAX_MANIFEST_CHARS))
        if args.lang == "rust":
            source = generate_rust(tools, client_name=args.client)
        elif args.lang == "c":
            source = generate_c(tools, client_name=args.client)
        elif args.lang == "cpp":
            source = generate_cpp(tools, client_name=args.client)
        elif args.lang == "php":
            source = generate_php(tools, client_name=args.client)
        elif args.lang == "ruby":
            source = generate_ruby(tools, client_name=args.client)
        elif args.lang == "solidity":
            source = generate_solidity(tools,
                                       client_name=args.client)
        elif args.lang == "solidity-abi":
            source = generate_solidity_abi(
                tools, client_name=args.client)
        elif args.lang == "move":
            source = generate_move(tools,
                                   client_name=args.client)
        elif args.lang == "vyper":
            source = generate_vyper(tools,
                                    client_name=args.client)
        elif args.lang == "cairo":
            source = generate_cairo(tools,
                                    client_name=args.client)
        elif args.lang == "cosmwasm":
            source = generate_cosmwasm(tools,
                                       client_name=args.client)
        elif args.lang == "html":
            source = generate_html(tools, client_name=args.client)
        elif args.lang == "html-fragment":
            source = generate_html_components(
                tools, client_name=args.client)
        elif args.lang == "go":
            source = generate_go(tools, client_name=args.client,
                                 package=args.package)
        else:
            source = generate_typescript(
                tools, client_name=args.client,
                import_path=args.import_path)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(source)
        else:
            sys.stdout.write(source)
    except (OSError, ValueError, HumError) as exc:
        print(f"hum_codegen: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
