"""Tests for MCP over HTTP (bearer auth + streamable request/response)."""

import unittest

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

TOKEN = "mcp-http-secret"


def _app(token: str = TOKEN):
    return create_app(
        Settings(session_secret="test-secret-" * 4, mcp_http_token=token),
        remediation_vcs=None,
    )


class McpHttpTest(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(_app())
        self.auth = {"Authorization": f"Bearer {TOKEN}"}

    def test_requires_bearer_token(self):
        self.assertEqual(
            self.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code,
            401,
        )
        wrong = self.client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"Authorization": "Bearer nope"},
        )
        self.assertEqual(wrong.status_code, 401)
        self.assertIn("www-authenticate", {k.lower() for k in wrong.headers})

    def test_disabled_without_token(self):
        client = TestClient(_app(token=""))
        response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(response.status_code, 503)

    def test_initialize_returns_session_id(self):
        response = self.client.post(
            "/mcp",
            headers=self.auth,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                },
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("mcp-session-id", {k.lower() for k in response.headers})
        body = response.json()
        self.assertEqual(body["result"]["serverInfo"]["name"], "soc-center")

    def test_tools_list_and_notification(self):
        init = self.client.post(
            "/mcp",
            headers=self.auth,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            },
        )
        session = init.headers["mcp-session-id"]
        headers = {**self.auth, "Mcp-Session-Id": session}

        listed = self.client.post(
            "/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        )
        self.assertEqual(listed.status_code, 200)
        self.assertGreaterEqual(len(listed.json()["result"]["tools"]), 19)

        note = self.client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        self.assertEqual(note.status_code, 202)

    def test_unknown_session_and_delete(self):
        init = self.client.post(
            "/mcp",
            headers=self.auth,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        session = init.headers["mcp-session-id"]
        headers = {**self.auth, "Mcp-Session-Id": session}

        self.assertEqual(self.client.delete("/mcp", headers=headers).status_code, 204)
        gone = self.client.post(
            "/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "ping"}
        )
        self.assertEqual(gone.status_code, 404)

    def test_invalid_json_and_get(self):
        bad = self.client.post(
            "/mcp",
            headers={**self.auth, "Content-Type": "application/json"},
            content=b"{not json",
        )
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(self.client.get("/mcp", headers=self.auth).status_code, 405)


if __name__ == "__main__":
    unittest.main()
