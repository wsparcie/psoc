"""Minimal Model Context Protocol server over stdio (JSON-RPC 2.0).

Implements the subset of MCP needed by agent clients: initialize, ping,
tools/list, tools/call, resources/list, resources/read and the empty
prompts/resource-template lists. Messages are newline-delimited JSON, as the
MCP stdio transport requires.
"""

import json
import sys

from app.mcp.tools import ToolError, build_resources, build_tools

SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2024-11-05"
SERVER_INFO = {"name": "soc-center", "version": "0.2.0"}


class McpServer:
    def __init__(
        self,
        session_factory,
        *,
        allow_actions: bool = False,
        tools: list[dict] | None = None,
        resources: list[dict] | None = None,
    ):
        self._session_factory = session_factory
        self._tools = tools if tools is not None else build_tools(allow_actions)
        self._resources = (
            resources if resources is not None else build_resources()
        )
        self._tools_by_name = {tool["name"]: tool for tool in self._tools}
        self._resources_by_uri = {
            resource["uri"]: resource for resource in self._resources
        }

    def handle(self, message: object) -> dict | list | None:
        if not isinstance(message, dict):
            return _error(None, -32600, "invalid request")
        if "id" not in message:
            # Notifications (e.g. notifications/initialized) need no response.
            return None
        request_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            return _error(request_id, -32602, "params must be an object")
        try:
            result = self._dispatch(method, params)
        except _RpcError as exc:
            return _error(request_id, exc.code, exc.message)
        except Exception as exc:  # keep the stream alive on unexpected errors
            return _error(request_id, -32603, f"internal error: {exc}")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def _dispatch(self, method: object, params: dict) -> dict:
        if method == "initialize":
            return self._initialize(params)
        if method == "ping":
            return {}
        if method == "tools/list":
            return {
                "tools": [
                    {
                        "name": tool["name"],
                        "description": tool["description"],
                        "inputSchema": tool["inputSchema"],
                    }
                    for tool in self._tools
                ]
            }
        if method == "tools/call":
            return self._call_tool(params)
        if method == "resources/list":
            return {
                "resources": [
                    {
                        "uri": resource["uri"],
                        "name": resource["name"],
                        "description": resource["description"],
                        "mimeType": resource["mimeType"],
                    }
                    for resource in self._resources
                ]
            }
        if method == "resources/read":
            return self._read_resource(params)
        if method == "resources/templates/list":
            return {"resourceTemplates": []}
        if method == "prompts/list":
            return {"prompts": []}
        raise _RpcError(-32601, f"method not found: {method}")

    def _initialize(self, params: dict) -> dict:
        requested = params.get("protocolVersion")
        protocol = (
            requested if requested in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        )
        return {
            "protocolVersion": protocol,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
                "prompts": {},
            },
            "serverInfo": SERVER_INFO,
        }

    def _call_tool(self, params: dict) -> dict:
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise _RpcError(-32602, "arguments must be an object")
        tool = self._tools_by_name.get(name)
        if tool is None:
            return _tool_error(f"unknown tool: {name}")
        try:
            with self._session_factory() as session:
                text = tool["handler"](session, arguments)
        except ToolError as exc:
            return _tool_error(str(exc))
        except Exception as exc:  # pragma: no cover - defensive
            return _tool_error(f"tool failed: {exc}")
        return {"content": [{"type": "text", "text": text}]}

    def _read_resource(self, params: dict) -> dict:
        uri = params.get("uri")
        resource = self._resources_by_uri.get(uri)
        if resource is None:
            raise _RpcError(-32602, f"unknown resource: {uri}")
        try:
            with self._session_factory() as session:
                text = resource["handler"](session, {})
        except ToolError as exc:
            raise _RpcError(-32603, str(exc)) from exc
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": resource["mimeType"],
                    "text": text,
                }
            ]
        }


class _RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _error(request_id, code: int, message: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _tool_error(message: str) -> dict:
    return {"content": [{"type": "text", "text": f"Error: {message}"}], "isError": True}


def serve_stdio(server: McpServer, stdin=None, stdout=None) -> None:
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            _write(stdout, _error(None, -32700, "parse error"))
            continue

        if isinstance(message, list):
            responses = [
                response
                for response in (server.handle(item) for item in message)
                if response is not None
            ]
            if responses:
                _write(stdout, responses)
        else:
            response = server.handle(message)
            if response is not None:
                _write(stdout, response)


def _write(stdout, payload: object) -> None:
    stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    stdout.flush()
