"""MCP server for soc-center: expose read-mostly data to external agents.

This is a small, dependency-free implementation of the Model Context Protocol
(JSON-RPC 2.0 over stdio). It reuses the same SQLAlchemy models and scope policy
as the web app. Tools are read-only by default; queueing a scan is opt-in via
``SOC_MCP_ALLOW_ACTIONS=1`` and still passes through the normal scope check.

Run with::

    python -m app.mcp
"""

from app.mcp.server import McpServer, serve_stdio
from app.mcp.tools import build_resources, build_tools

__all__ = ["McpServer", "serve_stdio", "build_tools", "build_resources"]
