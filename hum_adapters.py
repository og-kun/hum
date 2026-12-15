"""Interop adapters for Hum (v0.3): OpenAI / Anthropic / MCP / JSON Schema.

Implementation lives in hum.py so `import hum` stays one file with no
dependencies; this module re-exports the adapter surface for clarity.
"""
from hum import (  # noqa: F401
    to_json_schema, to_openai_tool, to_openai_tools,
    to_anthropic_tool, to_anthropic_tools, to_mcp_tool, to_mcp_tools,
    from_json_schema, from_openai_tool, from_anthropic_tool,
    from_mcp_tool, estimate_tokens, token_report)
