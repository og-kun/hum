"""Interop adapters for Hum (v0.3, lossless extension v3.1):
OpenAI / Anthropic / MCP / JSON Schema.

Implementation lives in hum.py so `import hum` stays one file with no
dependencies; this module re-exports the adapter surface for clarity.
The MCP server itself is hum_mcp.py. Bare projections are the
default in every dialect; ``preserve_hum=True`` carries the lossless
register/effect extension (``x-hum`` schema keyword, MCP ``_meta``)
so a round-trip restores tool semantics exactly -- see
docs/INTEROP.md.
"""
from hum import (  # noqa: F401
    HUM_EXTENSION_KEY, MCP_META_HUM_KEY, tool_semantics,
    to_json_schema, to_openai_tool, to_openai_tools,
    to_anthropic_tool, to_anthropic_tools, to_mcp_tool, to_mcp_tools,
    from_json_schema, from_openai_tool, from_anthropic_tool,
    from_mcp_tool, estimate_tokens, token_report)
