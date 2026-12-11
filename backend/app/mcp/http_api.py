"""MCP over HTTP (streamable transport): a single authenticated POST endpoint.

Implements the request/response subset of the MCP streamable-HTTP transport:
clients POST JSON-RPC messages with ``Authorization: Bearer <MCP_HTTP_TOKEN>``,
receive a JSON response (or 202 for notifications), and echo the
``Mcp-Session-Id`` returned by ``initialize``. A server-initiated SSE stream
(GET) is not offered. Authentication is a static bearer token, independent of the
browser session.
"""

import hmac
import json
import secrets
import time

from fastapi import APIRouter, HTTPException, Request, Response
from starlette.responses import JSONResponse

router = APIRouter(tags=["mcp"])

SESSION_TTL = 60 * 60


def _authorize(request: Request) -> None:
    token = getattr(request.app.state.settings, "mcp_http_token", "")
    if not token:
        raise HTTPException(status_code=503, detail="MCP HTTP is not configured")
    header = request.headers.get("authorization", "")
    if not hmac.compare_digest(header, f"Bearer {token}"):
        raise HTTPException(
            status_code=401,
            detail="unauthorized",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _prune(sessions: dict) -> None:
    cutoff = time.time() - SESSION_TTL
    for key in [key for key, seen in sessions.items() if seen < cutoff]:
        sessions.pop(key, None)


async def _json_body(request: Request):
    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="empty request body")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="invalid JSON") from exc


@router.post("/mcp")
async def mcp_post(request: Request) -> Response:
    _authorize(request)
    server = request.app.state.mcp_http
    sessions = request.app.state.mcp_sessions
    _prune(sessions)
    body = await _json_body(request)

    session_id = request.headers.get("mcp-session-id")
    if session_id and session_id not in sessions:
        raise HTTPException(status_code=404, detail="unknown MCP session")

    if isinstance(body, list):
        responses = [server.handle(item) for item in body]
        responses = [response for response in responses if response is not None]
        if not responses:
            return Response(status_code=202)
        return JSONResponse(responses)

    is_initialize = isinstance(body, dict) and body.get("method") == "initialize"
    response = server.handle(body)
    headers: dict[str, str] = {}
    if is_initialize:
        new_id = secrets.token_urlsafe(24)
        sessions[new_id] = time.time()
        headers["Mcp-Session-Id"] = new_id
    if response is None:
        return Response(status_code=202, headers=headers)
    return JSONResponse(response, headers=headers)


@router.get("/mcp")
def mcp_get(request: Request) -> Response:
    _authorize(request)
    return Response(status_code=405, headers={"Allow": "POST, DELETE"})


@router.delete("/mcp")
def mcp_delete(request: Request) -> Response:
    _authorize(request)
    session_id = request.headers.get("mcp-session-id")
    if session_id:
        request.app.state.mcp_sessions.pop(session_id, None)
    return Response(status_code=204)
