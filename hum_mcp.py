"""MCP server mode for .hum (v3.1): serve a .hum machine as a
Model Context Protocol server over stdio JSON-RPC.

An MCP host (an editor, an agent shell, another model harness)
spawns this process, speaks newline-delimited JSON-RPC 2.0 on
stdin/stdout, lists the machine's registered tools with
``tools/list``, and calls them with ``tools/call``. Every call is
mapped onto the registered .hum tool through the full spine --
strict argument binding, sentinel quarantine, capability gate,
owner approval for ``.san``/write tools, audit ledger, fail
closed. The MCP layer adds no authority of its own: a tool the
owner did not register does not exist here, a write the owner did
not approve does not run, and a capability allow never replaces
owner approval. Annotations and the ``_meta`` hum extension are
descriptions for the client, never enforcement.

Protocol surface (docs/INTEROP.md): ``initialize``,
``notifications/initialized``, ``ping``, ``tools/list`` (cursor
paginated), ``tools/call``. Protocol versions 2025-06-18,
2025-03-26, and 2024-11-05 are accepted; an unknown requested
version is answered with the newest supported one, per MCP
lifecycle rules, and the client decides whether to proceed.
Batch arrays are refused (removed from MCP in 2025-06-18).
Unknown methods, unknown tools, and malformed params are
JSON-RPC protocol errors; tool-level refusals (validation,
capability, approval, quarantine, tool failure) are tool results
with ``isError: true`` and the structured ``{error, code, hint}``
in both text content and ``structuredContent``, so a model can
self-correct without the host treating it as a transport fault.

Stdio discipline: stdout carries JSON-RPC only. Nothing in this
module prints to stdout except protocol messages; diagnostics go
to the audit ledger/history like every other .hum decision.

Standard library only, like the rest of the core.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import math
import os
import sys

try:
    from hum import (Hum, HumError, Machine, ValidationError,
                     __version__, to_mcp_tool)
    from hum_limits import (MAX_ENVELOPE_BYTES, MAX_ENVELOPE_DEPTH,
                            MAX_ENVELOPE_NODES, MAX_KEY_CHARS,
                            MAX_STRING_CHARS, LimitsError,
                            check_json)
except ImportError:  # pragma: no cover - package-relative fallback
    from .hum import (Hum, HumError, Machine, ValidationError,
                      __version__, to_mcp_tool)
    from .hum_limits import (MAX_ENVELOPE_BYTES, MAX_ENVELOPE_DEPTH,
                             MAX_ENVELOPE_NODES, MAX_KEY_CHARS,
                             MAX_STRING_CHARS, LimitsError,
                             check_json)

MCP_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MCP_LATEST_PROTOCOL = MCP_PROTOCOL_VERSIONS[0]
DEFAULT_PAGE_SIZE = 100
DEFAULT_CHANNEL_MAX_ITEMS = 100
# JSON-RPC 2.0 reserved error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class _ProtocolError(Exception):
    """A JSON-RPC protocol error: code/message/data for the wire,
    plus the .hum structured code for the audit record."""

    def __init__(self, rpc_code, message, hum_code="bad_args",
                 hint=None):
        super().__init__(message)
        self.rpc_code = rpc_code
        self.message = message
        self.hum_code = hum_code
        self.hint = hint


def _jsonable(value, depth=0):
    """Bounded JSON spelling of a tool result for MCP content.

    Plain JSON values pass through; tuples become lists; bytes
    become ``{"$bytes": hex}`` (the binary notation spelling);
    non-finite floats and exotic objects become bounded strings
    rather than crashing the transport or inventing structure.
    Depth/size are capped by the caller via check_json on the
    converted value."""
    if depth > MAX_ENVELOPE_DEPTH:
        return {"$repr": "<too deep>"}
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v, depth + 1) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v, depth + 1)
                for k, v in value.items()}
    return {"$repr": repr(value)[:512]}


class McpServer:
    """Serve one .hum machine (or bare Hum harness) over MCP.

    ``machine`` is a ``hum.Machine`` (its harness, approver, and
    ledger are used as configured) or a ``hum.Hum``. Owner policy
    stays where it already lives: ``approver`` on the harness,
    ``capability_gate`` on the harness or passed here (passing it
    here installs it on the harness, replacing any gate already
    set -- the owner configuring the server is the authority).
    ``preserve_hum`` (default True) carries the lossless register/
    effect extension in each tool's ``_meta``; set it False for a
    bare, token-leaner listing. ``call_timeout`` bounds async and
    channel calls (idle timeout for channels); sync tools run
    inline under their own harness rules, exactly as ``Hum.call``
    runs them everywhere else."""

    def __init__(self, machine, name=None, version=None,
                 capability_gate=None, preserve_hum=True,
                 page_size=DEFAULT_PAGE_SIZE,
                 channel_max_items=DEFAULT_CHANNEL_MAX_ITEMS,
                 call_timeout=None,
                 max_message_bytes=MAX_ENVELOPE_BYTES):
        # Duck-typed as well as isinstance: under `python -m hum`
        # the CLI's classes and this module's `import hum` classes
        # are distinct objects with identical shape.
        if isinstance(machine, Machine) or (
                hasattr(machine, "hum")
                and hasattr(machine, "register_tool")
                and hasattr(machine.hum, "tools")):
            self.machine = machine
            self.hum = machine.hum
            default_name = machine.name
        elif isinstance(machine, Hum) or (
                hasattr(machine, "tools")
                and hasattr(machine, "call")
                and hasattr(machine, "_fns")):
            self.machine = None
            self.hum = machine
            default_name = "hum"
        else:
            raise ValidationError(
                "McpServer needs a hum.Machine or hum.Hum",
                code="bad_args",
                hint="Register tools on a Machine or Hum first; "
                     "only registered tools are served.")
        if type(page_size) is not int \
                or not 1 <= page_size <= 4096:
            raise ValidationError("page_size out of bounds",
                                  code="bad_args")
        if type(channel_max_items) is not int \
                or not 1 <= channel_max_items <= 100000:
            raise ValidationError(
                "channel_max_items out of bounds", code="bad_args")
        if type(max_message_bytes) is not int \
                or not 1024 <= max_message_bytes \
                <= MAX_ENVELOPE_BYTES * 4:
            raise ValidationError(
                "max_message_bytes out of bounds", code="bad_args")
        if call_timeout is not None and (
                not isinstance(call_timeout, (int, float))
                or isinstance(call_timeout, bool)
                or not math.isfinite(call_timeout)
                or not 0 < call_timeout <= 3600):
            raise ValidationError("call_timeout out of bounds",
                                  code="bad_args")
        if capability_gate is not None:
            self.hum.capability_gate = capability_gate
        self.name = name or default_name
        if not isinstance(self.name, str) or not self.name \
                or len(self.name) > 256:
            raise ValidationError("server name out of bounds",
                                  code="bad_args")
        self.version = version or __version__
        self.preserve_hum = bool(preserve_hum)
        self.page_size = page_size
        self.channel_max_items = channel_max_items
        self.call_timeout = call_timeout
        self.max_message_bytes = max_message_bytes
        self._initialized = False
        self._protocol_version = None
        self._client_info = None

    # -- spine hardening ------------------------------------------------

    def _ensure_spine(self, tool):
        """A ``.san`` tool is declared + owner-approved by
        definition, and a write tool needs approval whatever its
        register. Registration paths normally add the approval
        layer already; a hand-built ToolDef might not have it, so
        serving normalises it in -- idempotently, before listing
        or calling, never removing a layer."""
        if (tool.effect == "write" or tool.register == ".san") \
                and "approval" not in tool.layers:
            tool.layers = list(tool.layers) + [
                "approval", "least_privilege"]
        if "audit" not in tool.layers:
            tool.layers = ["audit"] + list(tool.layers)

    def _audit(self, kind, name, detail):
        self.hum._record_best_effort(kind, name, detail)

    # -- tool surface ---------------------------------------------------

    def list_tools(self, cursor=None):
        """One page of MCP tool definitions, registration order.
        ``cursor`` is the opaque offset string from a previous
        page's ``nextCursor``; anything else is refused."""
        names = list(self.hum.tools)
        offset = 0
        if cursor is not None:
            if not isinstance(cursor, str) \
                    or not cursor.isdigit() \
                    or len(cursor) > 10:
                raise _ProtocolError(
                    INVALID_PARAMS, "invalid cursor",
                    hum_code="bad_args",
                    hint="Pass nextCursor from the previous "
                         "tools/list page, or omit cursor.")
            offset = int(cursor)
            if offset > len(names):
                raise _ProtocolError(
                    INVALID_PARAMS, "cursor out of range",
                    hum_code="bad_args")
        page = names[offset:offset + self.page_size]
        tools = []
        for tool_name in page:
            tool = self.hum.tools[tool_name]
            self._ensure_spine(tool)
            tools.append(to_mcp_tool(
                tool, preserve_hum=self.preserve_hum))
        result = {"tools": tools}
        if offset + self.page_size < len(names):
            result["nextCursor"] = str(offset + self.page_size)
        return result

    def call_tool(self, name, arguments=None):
        """Call one registered tool through the full spine and
        return an MCP tool result (``content`` + ``isError``).
        Unknown tools raise ``_ProtocolError`` (MCP protocol
        error); every tool-level refusal returns ``isError``."""
        if not isinstance(name, str) or not name:
            raise _ProtocolError(
                INVALID_PARAMS, "tool name must be a string",
                hum_code="bad_args")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise _ProtocolError(
                INVALID_PARAMS, "tool arguments must be an object",
                hum_code="bad_args",
                hint="Send arguments as a JSON object keyed by "
                     "parameter name.")
        if name not in self.hum.tools:
            err = self.hum._unknown_tool(name)
            self._audit("mcp_refusal", name,
                        {"code": err.code, "method": "tools/call"})
            raise _ProtocolError(
                INVALID_PARAMS, str(err), hum_code=err.code,
                hint=err.hint)
        tool = self.hum.tools[name]
        self._ensure_spine(tool)
        try:
            result = self._dispatch(name, arguments)
        except HumError as e:
            return self._error_result(e.to_dict())
        except Exception as e:
            # Structured .hum errors from a dual-imported copy of
            # the core (python -m hum) carry code/to_dict without
            # sharing class identity; honour the structure.
            if isinstance(getattr(e, "code", None), str) \
                    and callable(getattr(e, "to_dict", None)):
                return self._error_result(e.to_dict())
            # the tool itself failed
            self._audit("mcp_refusal", name,
                        {"code": "tool_error",
                         "error": type(e).__name__})
            return self._error_result({
                "error": str(e)[:1024], "code": "tool_error",
                "hint": "The tool itself failed; check its "
                        "arguments or try another tool."})
        if isinstance(result, dict) \
                and result.get("hum_quarantine"):
            # Sentinel held the call; the tool never ran. That is
            # a refusal, not a result.
            return self._error_result({
                "error": "held for owner review",
                "code": "quarantined",
                "hint": "The call matched hostile intent and was "
                        "quarantined inside the owner's harness; "
                        "it did not run. Rephrase as a plain, "
                        "declared request.",
                "tool": name})
        return self._success_result(name, result)

    def _dispatch(self, name, arguments):
        if self.hum.is_channel(name):
            return self._run_async(self._collect_channel(
                name, arguments))
        fn = self.hum._fns[name]
        if inspect.iscoroutinefunction(fn):
            return self._run_async(self.hum.acall(
                name, arguments, timeout=self.call_timeout))
        return self.hum.call(name, arguments)

    def _run_async(self, coro):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        coro.close()
        raise HumError(
            "async/channel tool called from a running event loop",
            code="async_tool",
            hint="Serve MCP from its own process (serve_stdio) or "
                 "call hum.acall/astream directly.")

    async def _collect_channel(self, name, arguments):
        items = []
        async for item in self.hum.astream(
                name, arguments, timeout=self.call_timeout):
            items.append(item)
            if len(items) > self.channel_max_items:
                raise HumError(
                    "channel exceeded MCP item cap",
                    code="too_large",
                    hint=f"Channel produced more than "
                         f"{self.channel_max_items} items; "
                         f"consume it as a .chan stream instead.")
        return items

    def _success_result(self, name, result):
        converted = _jsonable(result)
        try:
            check_json(converted, max_depth=MAX_ENVELOPE_DEPTH,
                       max_nodes=MAX_ENVELOPE_NODES,
                       max_total_chars=MAX_ENVELOPE_BYTES,
                       max_string_chars=MAX_STRING_CHARS,
                       max_key_chars=MAX_KEY_CHARS)
            text = json.dumps(converted, ensure_ascii=False,
                              allow_nan=False)
        except (LimitsError, TypeError, ValueError) as e:
            return self._error_result({
                "error": f"tool result out of bounds: {e}",
                "code": "too_large",
                "hint": "The tool returned more than the MCP "
                        "transport bound; narrow the request."})
        out = {"content": [{"type": "text", "text": text}],
               "isError": False}
        if isinstance(converted, dict):
            out["structuredContent"] = converted
        return out

    @staticmethod
    def _error_result(detail):
        return {"content": [{"type": "text",
                             "text": json.dumps(
                                 detail, ensure_ascii=False)}],
                "structuredContent": detail,
                "isError": True}

    # -- JSON-RPC -------------------------------------------------------

    def handle(self, message):
        """Handle one parsed JSON-RPC message; return the response
        dict, or None for notifications (which never get one)."""
        if isinstance(message, list):
            return self._rpc_error(
                None, INVALID_REQUEST,
                "batch requests are not supported",
                hum_code="bad_args")
        if not isinstance(message, dict):
            return self._rpc_error(
                None, INVALID_REQUEST,
                "request must be a JSON object", hum_code="bad_args")
        msg_id = message.get("id")
        is_notification = "id" not in message
        method = message.get("method")
        if message.get("jsonrpc") != "2.0" \
                or not isinstance(method, str) \
                or not method or len(method) > 256 \
                or not (msg_id is None
                        or isinstance(msg_id, (str, int))
                        and not isinstance(msg_id, bool)):
            if is_notification:
                return None
            return self._rpc_error(
                msg_id if isinstance(msg_id, (str, int))
                and not isinstance(msg_id, bool) else None,
                INVALID_REQUEST, "malformed JSON-RPC request",
                hum_code="bad_args")
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            if is_notification:
                return None
            return self._rpc_error(
                msg_id, INVALID_PARAMS, "params must be an object",
                hum_code="bad_args")
        params = params or {}
        if is_notification:
            # notifications/initialized, notifications/cancelled,
            # and anything else: accepted, never answered.
            return None
        try:
            result = self._dispatch_method(method, params)
        except _ProtocolError as e:
            self._audit("mcp_refusal", method,
                        {"code": e.hum_code, "method": method})
            return self._rpc_error(msg_id, e.rpc_code, e.message,
                                   hum_code=e.hum_code,
                                   hint=e.hint)
        except HumError as e:
            return self._rpc_error(msg_id, INTERNAL_ERROR, str(e),
                                   hum_code=e.code, hint=e.hint)
        except Exception as e:  # never leak a traceback on stdout
            self._audit("mcp_refusal", method,
                        {"code": "tool_error",
                         "error": type(e).__name__})
            return self._rpc_error(
                msg_id, INTERNAL_ERROR, "internal error",
                hum_code="tool_error")
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _dispatch_method(self, method, params):
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        if method in ("tools/list", "tools/call"):
            if not self._initialized:
                raise _ProtocolError(
                    INVALID_REQUEST,
                    "server not initialized: send initialize first",
                    hum_code="bad_args",
                    hint="MCP lifecycle: initialize, then "
                         "notifications/initialized, then "
                         "tools/list and tools/call.")
            if method == "tools/list":
                return self.list_tools(params.get("cursor"))
            return self.call_tool(params.get("name"),
                                  params.get("arguments"))
        raise _ProtocolError(
            METHOD_NOT_FOUND, f"method not found: {method}",
            hum_code="bad_args",
            hint="This server implements initialize, ping, "
                 "tools/list, and tools/call.")

    def _initialize(self, params):
        if self._initialized:
            raise _ProtocolError(
                INVALID_REQUEST, "already initialized",
                hum_code="bad_args")
        requested = params.get("protocolVersion")
        version = requested if requested in MCP_PROTOCOL_VERSIONS \
            else MCP_LATEST_PROTOCOL
        client_info = params.get("clientInfo")
        if isinstance(client_info, dict):
            self._client_info = {
                "name": str(client_info.get("name", ""))[:256],
                "version": str(
                    client_info.get("version", ""))[:256]}
        self._initialized = True
        self._protocol_version = version
        self._audit("mcp_initialize", self.name,
                    {"protocol_version": version,
                     "requested": requested
                     if isinstance(requested, str) else None,
                     "client": self._client_info})
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self.name,
                           "version": self.version},
            "instructions": (
                "Tools are .hum registered tools served through "
                "the owner's approval/audit spine: .san and write "
                "tools require owner approval and fail closed "
                "without it; refusals carry structured "
                "{error, code, hint}.")}

    def _rpc_error(self, msg_id, rpc_code, message,
                   hum_code="bad_args", hint=None):
        data = {"code": hum_code}
        if hint:
            data["hint"] = hint
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": rpc_code, "message": message,
                          "data": data}}

    def handle_line(self, line):
        """Handle one newline-delimited message (str or bytes);
        return the response line (no trailing newline) or None.
        Oversized, non-UTF-8, duplicate-keyed, or unparseable
        input is a protocol error, never a crash."""
        if isinstance(line, bytes):
            if len(line) > self.max_message_bytes:
                return self._error_line(
                    PARSE_ERROR, "message too large", "too_large")
            try:
                line = line.decode("utf-8")
            except UnicodeDecodeError:
                return self._error_line(
                    PARSE_ERROR, "message is not UTF-8", "bad_args")
        if not isinstance(line, str):
            return self._error_line(
                PARSE_ERROR, "message must be text", "bad_args")
        if len(line.encode("utf-8", "replace")) \
                > self.max_message_bytes:
            return self._error_line(
                PARSE_ERROR, "message too large", "too_large")
        if not line.strip():
            return None

        def no_duplicates(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError(f"duplicate key: {key}")
                obj[key] = value
            return obj

        try:
            message = json.loads(
                line, object_pairs_hook=no_duplicates)
            check_json(message, max_depth=MAX_ENVELOPE_DEPTH,
                       max_nodes=MAX_ENVELOPE_NODES,
                       max_total_chars=self.max_message_bytes,
                       max_string_chars=MAX_STRING_CHARS,
                       max_key_chars=MAX_KEY_CHARS)
        except (json.JSONDecodeError, RecursionError,
                LimitsError, ValueError) as e:
            return self._error_line(
                PARSE_ERROR, f"parse error: {e}"[:256], "bad_args")
        response = self.handle(message)
        if response is None:
            return None
        return json.dumps(response, ensure_ascii=False,
                          allow_nan=False)

    def _error_line(self, rpc_code, message, hum_code):
        self._audit("mcp_refusal", "stdio",
                    {"code": hum_code, "method": "stdio"})
        return json.dumps(
            self._rpc_error(None, rpc_code, message,
                            hum_code=hum_code),
            ensure_ascii=False)

    def serve_stdio(self, stdin=None, stdout=None):
        """Serve until EOF on stdin. Stdout is protocol-only;
        each response is one line, flushed immediately."""
        stdin = stdin if stdin is not None else sys.stdin
        stdout = stdout if stdout is not None else sys.stdout
        for line in stdin:
            response = self.handle_line(line)
            if response is not None:
                stdout.write(response + "\n")
                stdout.flush()
        return 0


def serve_mcp_stdio(machine, stdin=None, stdout=None, **kwargs):
    """Serve ``machine`` (Machine or Hum) as an MCP stdio server
    until EOF. Keyword arguments go to ``McpServer``."""
    return McpServer(machine, **kwargs).serve_stdio(
        stdin=stdin, stdout=stdout)


__all__ = ["McpServer", "serve_mcp_stdio", "MCP_PROTOCOL_VERSIONS",
           "MCP_LATEST_PROTOCOL", "DEFAULT_PAGE_SIZE",
           "DEFAULT_CHANNEL_MAX_ITEMS"]
