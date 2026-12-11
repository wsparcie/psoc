"""Entry point: ``python -m app.mcp`` runs the MCP stdio server."""

import os
import sys

from app.config import Settings
from app.db import LazySessionFactory
from app.mcp.server import McpServer, serve_stdio


def main() -> None:
    settings = Settings.from_env()
    factory = LazySessionFactory(settings.database_url)
    allow_actions = os.environ.get("SOC_MCP_ALLOW_ACTIONS", "").lower() in {
        "1",
        "true",
        "yes",
    }
    server = McpServer(factory, allow_actions=allow_actions)
    print(
        f"soc-center MCP server on stdio (queue_scan={'on' if allow_actions else 'off'})",
        file=sys.stderr,
    )
    serve_stdio(server)


if __name__ == "__main__":
    main()
