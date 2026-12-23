"""Language-agnostic codegen intermediate representation (IR).

Pipeline: manifest text -> ToolDef list (``hum.parse_manifest``) ->
IR (this module) -> per-language emitters (``hum_codegen``).

The IR is the explicit, documented contract every codegen target
consumes. Before this module, targets shared ``ToolDef`` as a de
facto IR: type names stayed raw strings and each emitter re-parsed
them (unions, ``array<T>``, ``T[]``, parenthesised types) with its
own string surgery, so a new target had to rediscover the type
grammar and could silently disagree with the others. Now the type
grammar is parsed exactly once, here, into an ``IRType`` tree; an
emitter only maps tree nodes to its language's types. Adding a
target (see the C/C++/PHP/Ruby/Solidity/Move/Vyper/Cairo/HTML
emitters in
``hum_codegen``)
means writing one
tree-mapping plus one source template -- no manifest or type-string
parsing.

IR shape (version ``hum-ir/1``, JSON-serialisable via ``to_dict``):

- ``IRClient``: ``name`` (client name as requested), ``tools``.
- ``IRTool``: ``name`` (wire name, exact), ``register`` (``.san`` /
  ``.kun`` / ``.chan`` / ``.hum``), ``effect`` (``read`` / ``write``
  / ``channel``), ``channel`` (derived: effect is channel or the
  register is ``.chan`` -- emitters must not re-derive it),
  ``params``, ``returns`` (IRType), ``doc``, ``language`` (source
  language of the definition, informational).
- ``IRParam``: ``name`` (wire name, exact), ``type`` (IRType),
  ``required``, ``default`` (JSON value or None).
- ``IRType``: a tree. ``kind`` is ``scalar`` (``name`` is the
  lower-cased scalar verbiage, e.g. ``string``/``integer``/a domain
  word like ``comrads``), ``array`` (``element``), or ``union``
  (``members``, order preserved, duplicates kept -- emitters dedupe
  if their language wants that). ``raw`` always carries the exact
  declared type text so emitters can document degradation honestly
  ("Hum type `comrads` maps to ...") without inventing a shape.

Semantics emitters must preserve (the checklist section 8 contract):

- Wire tool names, parameter names, and registers are emitted
  exactly as declared; identifier conversion is an emitter concern
  and collisions after conversion are emitter errors, never silent
  shadowing.
- ``channel`` tools are streaming methods; every other tool is a
  plain call. Write tools stay ``.san`` -- codegen never widens
  approval semantics.
- Unknown/domain scalar types degrade to the target's catch-all
  type (``unknown`` / ``serde_json::Value`` / ``any`` / JSON text
  in C and C++ / ``mixed`` in PHP / any JSON-safe value in
  Ruby / ``string`` JSON text in Solidity / JSON-text bytes
  in Move, bounded JSON text in Vyper, ``ByteArray`` JSON
  text in Cairo; HTML renders the
  declared text
  escaped) with a doc note, never to an invented shape.
- Generation is deterministic: same IR, byte-identical output.

Bounds: ``build_ir`` enforces the same codegen caps the emitters
always enforced (``hum_limits``), plus duplicate tool/parameter
rejection, so a hostile manifest fails once, before any emitter
runs. Stdlib only; no timestamps anywhere.
"""

import copy
import json
import re
from dataclasses import dataclass, field

try:
    from hum import parse_manifest
    from hum_limits import (
        MAX_CODEGEN_TOOLS, MAX_MANIFEST_CHARS, MAX_NAME_CHARS,
        MAX_PARAMS_PER_TOOL, MAX_TYPE_CHARS, read_capped)
except ImportError:  # pragma: no cover
    from .hum import parse_manifest
    from .hum_limits import (
        MAX_CODEGEN_TOOLS, MAX_MANIFEST_CHARS, MAX_NAME_CHARS,
        MAX_PARAMS_PER_TOOL, MAX_TYPE_CHARS, read_capped)

__all__ = [
    "IR_VERSION", "IRType", "IRParam", "IRTool", "IRClient",
    "parse_type", "build_ir", "manifest_to_ir",
    "ir_to_dict", "ir_from_dict", "ir_dumps", "ir_loads",
]

IR_VERSION = "hum-ir/1"

_MAX_DOC_CHARS = 100_000
_MAX_TYPE_DEPTH = 32


@dataclass(frozen=True)
class IRType:
    """One node of the parsed type tree. See module docstring."""

    kind: str                      # scalar | array | union
    raw: str = ""                  # exact declared type text
    name: str = ""                 # scalar: lower-cased verbiage
    element: object = None         # array: IRType
    members: tuple = ()            # union: tuple[IRType, ...]

    def to_dict(self):
        out = {"kind": self.kind, "raw": self.raw}
        if self.kind == "scalar":
            out["name"] = self.name
        elif self.kind == "array":
            out["element"] = self.element.to_dict()
        elif self.kind == "union":
            out["members"] = [m.to_dict() for m in self.members]
        return out

    @staticmethod
    def from_dict(data, _depth=0):
        if _depth > _MAX_TYPE_DEPTH or not isinstance(data, dict):
            raise ValueError("invalid IR type node")
        kind = data.get("kind")
        raw = data.get("raw", "")
        if not isinstance(raw, str) or len(raw) > MAX_TYPE_CHARS:
            raise ValueError("invalid IR type raw text")
        if kind == "scalar":
            name = data.get("name", "")
            if not isinstance(name, str) or len(name) > MAX_TYPE_CHARS:
                raise ValueError("invalid IR scalar name")
            return IRType(kind="scalar", raw=raw, name=name)
        if kind == "array":
            return IRType(
                kind="array", raw=raw,
                element=IRType.from_dict(data.get("element"),
                                         _depth + 1))
        if kind == "union":
            members = data.get("members")
            if not isinstance(members, list) or not members \
                    or len(members) > MAX_PARAMS_PER_TOOL:
                raise ValueError("invalid IR union members")
            return IRType(
                kind="union", raw=raw,
                members=tuple(IRType.from_dict(m, _depth + 1)
                              for m in members))
        raise ValueError(f"unknown IR type kind: {kind!r}")


@dataclass(frozen=True)
class IRParam:
    name: str
    type: IRType
    required: bool = True
    default: object = None

    def to_dict(self):
        return {"name": self.name, "type": self.type.to_dict(),
                "required": self.required, "default": self.default}

    @staticmethod
    def from_dict(data):
        if not isinstance(data, dict):
            raise ValueError("invalid IR param")
        name = data.get("name")
        if not isinstance(name, str) or len(name) > MAX_NAME_CHARS:
            raise ValueError("invalid IR param name")
        return IRParam(
            name=name, type=IRType.from_dict(data.get("type")),
            required=bool(data.get("required", True)),
            default=copy.deepcopy(data.get("default")))


@dataclass(frozen=True)
class IRTool:
    name: str
    register: str = ".hum"
    effect: str = "read"
    channel: bool = False
    params: tuple = ()
    returns: IRType = field(
        default_factory=lambda: IRType("scalar", "any", "any"))
    doc: str = ""
    language: str = "hum"

    def to_dict(self):
        return {
            "name": self.name, "register": self.register,
            "effect": self.effect, "channel": self.channel,
            "params": [p.to_dict() for p in self.params],
            "returns": self.returns.to_dict(), "doc": self.doc,
            "language": self.language,
        }

    @staticmethod
    def from_dict(data):
        if not isinstance(data, dict):
            raise ValueError("invalid IR tool")
        name = data.get("name")
        if not isinstance(name, str) or len(name) > MAX_NAME_CHARS:
            raise ValueError("invalid IR tool name")
        params = data.get("params", [])
        if not isinstance(params, list) \
                or len(params) > MAX_PARAMS_PER_TOOL:
            raise ValueError("invalid IR tool params")
        doc = data.get("doc", "")
        if not isinstance(doc, str) or len(doc) > _MAX_DOC_CHARS:
            raise ValueError("invalid IR tool doc")
        register = data.get("register", ".hum")
        effect = data.get("effect", "read")
        return IRTool(
            name=name, register=register, effect=effect,
            channel=bool(data.get(
                "channel",
                effect == "channel" or register == ".chan")),
            params=tuple(IRParam.from_dict(p) for p in params),
            returns=IRType.from_dict(data.get("returns")),
            doc=doc, language=str(data.get("language", "hum")))


@dataclass(frozen=True)
class IRClient:
    name: str = "HumClient"
    tools: tuple = ()
    ir_version: str = IR_VERSION

    def to_dict(self):
        return {"ir_version": self.ir_version, "name": self.name,
                "tools": [t.to_dict() for t in self.tools]}


def _split_top_level_union(name):
    """Split on ``|`` outside any ``<>``/``()``/``[]`` nest, so
    ``array<string|integer>`` and ``(string|integer)[]`` are arrays
    of a union while ``string|integer[]`` is a union. Returns None
    when there is no top-level union."""
    depth = 0
    parts = []
    start = 0
    for i, ch in enumerate(name):
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            parts.append(name[start:i])
            start = i + 1
    if not parts:
        return None
    parts.append(name[start:])
    return parts


def parse_type(type_name, _depth=0) -> IRType:
    """Parse declared type verbiage into an IRType tree.

    Grammar: ``a|b`` top-level union; ``T[]`` and ``array<T>`` /
    ``list<T>`` arrays; parentheses unwrap; anything else is a
    scalar whose name is the lower-cased verbiage (known scalars
    and domain words alike -- mapping is the emitter's job).
    """
    if _depth > _MAX_TYPE_DEPTH:
        raise ValueError("type nested too deeply")
    if type_name is None:
        type_name = ""
    if not isinstance(type_name, str) \
            or len(type_name) > MAX_TYPE_CHARS:
        raise ValueError("type name out of bounds")
    raw = type_name
    name = type_name.strip()
    if name.startswith("(") and name.endswith(")") \
            and _split_top_level_union(name) is None:
        # Parenthesised type with no array suffix, e.g. (string) or
        # (string|integer); unwrap and re-dispatch, keeping raw.
        inner = parse_type(name[1:-1], _depth + 1)
        return IRType(kind=inner.kind, raw=raw, name=inner.name,
                      element=inner.element, members=inner.members)
    parts = _split_top_level_union(name)
    if parts is not None:
        return IRType(
            kind="union", raw=raw,
            members=tuple(parse_type(p, _depth + 1) for p in parts))
    if name.endswith("[]"):
        return IRType(kind="array", raw=raw,
                      element=parse_type(name[:-2], _depth + 1))
    m = re.fullmatch(r"(?:array|list)<(.+)>", name,
                     flags=re.IGNORECASE | re.DOTALL)
    if m:
        return IRType(kind="array", raw=raw,
                      element=parse_type(m.group(1), _depth + 1))
    return IRType(kind="scalar", raw=raw, name=name.lower())


def _check_bounds(tools, client_name):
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
                or len(str(getattr(tool, "doc", ""))) > _MAX_DOC_CHARS:
            raise ValueError("tool returns/doc out of bounds")
    return tools


def build_ir(tools, client_name="HumClient") -> IRClient:
    """Lower ToolDefs (or pass through an IRClient) to the IR.

    Enforces codegen bounds and duplicate tool/parameter rejection
    once, here, so every emitter inherits the same discipline.
    """
    if isinstance(tools, IRClient):
        if client_name != "HumClient" and client_name != tools.name:
            raise ValueError(
                "client_name disagrees with the IR client name")
        return tools
    tools = _check_bounds(tools, client_name)
    seen_tools = set()
    ir_tools = []
    for tool in tools:
        if tool.name in seen_tools:
            raise ValueError(f"duplicate tool name: {tool.name!r}")
        seen_tools.add(tool.name)
        seen_params = set()
        params = []
        for param in tool.params:
            if param.name in seen_params:
                raise ValueError(
                    f"tool {tool.name!r} declares a parameter twice: "
                    f"{[p.name for p in tool.params]!r}")
            seen_params.add(param.name)
            params.append(IRParam(
                name=param.name, type=parse_type(param.type),
                required=bool(param.required),
                default=copy.deepcopy(param.default)))
        register = getattr(tool, "register", ".hum")
        effect = getattr(tool, "effect", "read")
        ir_tools.append(IRTool(
            name=tool.name, register=register, effect=effect,
            channel=(effect == "channel" or register == ".chan"),
            params=tuple(params),
            returns=parse_type(getattr(tool, "returns", "any")),
            doc=getattr(tool, "doc", "") or "",
            language=getattr(tool, "language", "hum") or "hum"))
    return IRClient(name=client_name, tools=tuple(ir_tools))


def manifest_to_ir(text, client_name="HumClient") -> IRClient:
    """Manifest text -> IR in one step."""
    return build_ir(parse_manifest(text), client_name=client_name)


def ir_to_dict(client) -> dict:
    return build_ir(client).to_dict()


def ir_from_dict(data) -> IRClient:
    if not isinstance(data, dict):
        raise ValueError("invalid IR document")
    if data.get("ir_version") != IR_VERSION:
        raise ValueError(
            f"unsupported IR version: {data.get('ir_version')!r}")
    name = data.get("name", "HumClient")
    if not isinstance(name, str) or len(name) > MAX_NAME_CHARS:
        raise ValueError("invalid IR client name")
    tools = data.get("tools", [])
    if not isinstance(tools, list) or len(tools) > MAX_CODEGEN_TOOLS:
        raise ValueError("invalid IR tools")
    ir_tools = tuple(IRTool.from_dict(t) for t in tools)
    seen = set()
    for tool in ir_tools:
        if tool.name in seen:
            raise ValueError(f"duplicate tool name: {tool.name!r}")
        seen.add(tool.name)
        param_names = [p.name for p in tool.params]
        if len(set(param_names)) != len(param_names):
            raise ValueError(
                f"tool {tool.name!r} declares a parameter twice")
    return IRClient(name=name, tools=ir_tools)


def ir_dumps(client) -> str:
    """Deterministic JSON form of the IR (sorted keys, no clock)."""
    return json.dumps(ir_to_dict(client), sort_keys=True,
                      ensure_ascii=False, separators=(",", ":")) + "\n"


def ir_loads(text) -> IRClient:
    if not isinstance(text, str) or len(text) > MAX_MANIFEST_CHARS * 16:
        raise ValueError("IR document out of bounds")
    return ir_from_dict(json.loads(text))


def main(argv=None) -> int:  # pragma: no cover - thin CLI shell
    import argparse
    import sys
    parser = argparse.ArgumentParser(
        prog="hum_ir",
        description="Print the codegen IR (JSON) for a .hum manifest.")
    parser.add_argument("manifest", help="path to a .hum manifest file")
    parser.add_argument("--client", default="HumClient")
    args = parser.parse_args(argv)
    try:
        client = manifest_to_ir(
            read_capped(args.manifest, MAX_MANIFEST_CHARS),
            client_name=args.client)
        sys.stdout.write(ir_dumps(client))
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"hum_ir: error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
