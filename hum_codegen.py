"""Generate a typed client from Hum tool definitions.

The manifest is data; this module turns that data into a typed client
(one method per tool). TypeScript (the default) generates a camelCase
client class over the dependency-free runtime in
``sdk/typescript/hum.ts``. Rust and Go generate skeleton clients over a
caller-supplied transport trait/interface (no networking is emitted):
Rust needs only ``serde`` (derive) and ``serde_json``; Go is standard
library only. Channel tools (effect ``channel`` or register ``.chan``)
become streaming methods (``AsyncGenerator`` in TypeScript,
``stream_*`` in Rust, ``Stream*`` in Go); every other tool becomes a
plain call method. The wire tool name and register are emitted exactly
as declared.

Usage:
    python3 -m hum_codegen MANIFEST.hum [-o OUT]
                           [--lang {typescript,rust,go}]
                           [--client Name] [--import-path PATH]
                           [--package NAME]

Stdlib only. Generation is deterministic (no timestamps), so a checked
-in generated file can be drift-checked by regenerating and comparing.
"""

import argparse
import json
import re
import sys

try:
    from hum import HumError, parse_manifest
    from hum_limits import (
        MAX_CODEGEN_TOOLS, MAX_MANIFEST_CHARS, MAX_NAME_CHARS,
        MAX_PARAMS_PER_TOOL, MAX_TYPE_CHARS, read_capped)
except ImportError:  # pragma: no cover
    from .hum import HumError, parse_manifest
    from .hum_limits import (
        MAX_CODEGEN_TOOLS, MAX_MANIFEST_CHARS, MAX_NAME_CHARS,
        MAX_PARAMS_PER_TOOL, MAX_TYPE_CHARS, read_capped)


def _check_codegen_bounds(tools, client_name="HumClient"):
    if isinstance(tools, (str, bytes, dict)) or tools is None:
        raise ValueError("tools must be a list of ToolDef")
    try:
        tools = list(tools)
    except TypeError:
        raise ValueError("tools must be a list of ToolDef") from None
    if len(tools) > MAX_CODEGEN_TOOLS:
        raise ValueError("too many tools for one generated client")
    if not isinstance(client_name, str) \
            or len(client_name) > MAX_NAME_CHARS:
        raise ValueError("client name out of bounds")
    for tool in tools:
        name = getattr(tool, "name", None)
        if not isinstance(name, str) or len(name) > MAX_NAME_CHARS:
            raise ValueError("tool name out of bounds")
        params = getattr(tool, "params", [])
        if isinstance(params, (str, bytes, dict)) \
                or len(params) > MAX_PARAMS_PER_TOOL:
            raise ValueError("tool params out of bounds")
        for param in params:
            if len(str(getattr(param, "name", ""))) > MAX_NAME_CHARS \
                    or len(str(getattr(param, "type", ""))) \
                    > MAX_TYPE_CHARS:
                raise ValueError("param name/type out of bounds")
        if len(str(getattr(tool, "returns", ""))) > MAX_TYPE_CHARS \
                or len(str(getattr(tool, "doc", ""))) > 100_000:
            raise ValueError("tool returns/doc out of bounds")
    return tools

__all__ = [
    "generate_typescript", "ts_type",
    "generate_rust", "rust_type",
    "generate_go", "go_type",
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


def ts_type(type_name) -> str:
    if not isinstance(type_name, str) \
            or len(type_name) > MAX_TYPE_CHARS:
        raise ValueError("type name out of bounds")
    """Map a Hum type name to a TypeScript type.

    Known scalars map directly; ``array`` is ``unknown[]`` and
    ``object`` is ``Record<string, unknown>`` (never ``any``).
    ``T[]`` / ``array<T>`` recurse, ``a|b`` unions map member-wise,
    and unknown domain verbiage (``comrads``, ``evolve``) degrades
    honestly to ``unknown`` rather than inventing a shape.
    """
    name = str(type_name or "").strip()
    if "|" in name:
        parts = []
        for part in name.split("|"):
            mapped = ts_type(part)
            if mapped not in parts:
                parts.append(mapped)
        return " | ".join(parts)
    if name.endswith("[]"):
        return f"Array<{ts_type(name[:-2])}>"
    m = re.fullmatch(r"(?:array|list)<(.+)>", name, flags=re.IGNORECASE)
    if m:
        return f"Array<{ts_type(m.group(1))}>"
    return _TYPE_MAP.get(name.lower(), "unknown")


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
    return tool.effect == "channel" or tool.register == ".chan"


def generate_typescript(tools, client_name="HumClient",
                        import_path="./hum") -> str:
    """Return TypeScript source for a typed client over ``tools``.

    ``tools`` is a list of ToolDef (e.g. from ``parse_manifest``).
    Raises ValueError on an unusable client name, duplicate tools, or
    any name collision after camelCase/PascalCase conversion -- a
    silently shadowed method would call the wrong tool.
    """
    tools = _check_codegen_bounds(tools, client_name)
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


def _has_top_level_union(name: str) -> bool:
    """True when ``|`` appears outside any ``<>``/``()``/``[]`` nest,
    so ``array<string|integer>`` and ``(string|integer)[]`` are
    arrays of a union while ``string|integer[]`` is a union."""
    depth = 0
    for ch in name:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            return True
    return False


def _mapped_type(type_name, type_map, array_fmt, union_type) -> str:
    name = str(type_name or "").strip()
    if name.startswith("(") and name.endswith(")"):
        # Parenthesised type with no array suffix, e.g. (string) or
        # (string|integer); unwrap and re-dispatch.
        return _mapped_type(name[1:-1], type_map, array_fmt, union_type)
    if _has_top_level_union(name):
        return union_type
    if name.endswith("[]"):
        return array_fmt.format(
            inner=_mapped_type(name[:-2], type_map, array_fmt, union_type))
    m = re.fullmatch(r"(?:array|list)<(.+)>", name, flags=re.IGNORECASE)
    if m:
        return array_fmt.format(
            inner=_mapped_type(m.group(1), type_map, array_fmt, union_type))
    return type_map.get(name.lower(), union_type)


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


def _type_note(type_name, mapped_to, type_map):
    """Doc note when a Hum type degraded to the catch-all, else None."""
    name = str(type_name or "").strip()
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
    tools = _check_codegen_bounds(tools, client_name)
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
    tools = _check_codegen_bounds(tools, client_name)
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


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="hum_codegen",
        description="Generate a typed TypeScript, Rust, or Go client "
                    "from a .hum manifest.")
    parser.add_argument("manifest", help="path to a .hum manifest file")
    parser.add_argument("-o", "--output",
                        help="write the generated client here "
                             "(default: stdout)")
    parser.add_argument("--lang", default="typescript",
                        choices=("typescript", "rust", "go"),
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
