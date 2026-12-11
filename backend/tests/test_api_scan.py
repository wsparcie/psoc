"""Tests for API discovery, JWT analysis and the exposure probe."""

import base64
import json
import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api_scan.http import FetchResponse
from app.api_scan.openapi import parse_spec
from app.api_scan.openapi_probe import build_requests
from app.config import Settings
from app.db import Base
from app.main import create_app
from app.models import Asset, Scope, ScopeKind
from app.security import hash_password

PASSWORD = "api-scan-test-password"
PASSWORD_HASH = hash_password(PASSWORD)

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "Demo API", "version": "1.0"},
    "paths": {
        "/users": {"get": {}, "post": {}},
        "/login": {"post": {}},
        "/users/{id}": {"get": {}, "delete": {}},
    },
}

GRAPHQL_OK = {"data": {"__schema": {"queryType": {"name": "Query"}}}}


class FakeFetcher:
    def __init__(self):
        self.calls = []

    def __call__(self, url, method="GET", headers=None, json_body=None):
        self.calls.append((method, url, headers))
        if method == "GET" and url.endswith("/openapi.json"):
            return FetchResponse(200, {}, json.dumps(OPENAPI))
        if method == "POST" and url.endswith("/graphql"):
            return FetchResponse(200, {}, json.dumps(GRAPHQL_OK))
        if method == "GET" and url.endswith("/public"):
            return FetchResponse(200, {}, "ok")
        if method == "GET" and url.endswith("/admin"):
            return FetchResponse(500, {}, "boom")
        if method == "GET" and url.endswith("/.env"):
            return FetchResponse(200, {}, "DB_PASSWORD=hunter2")
        if method == "GET" and url.endswith("/actuator/env"):
            return FetchResponse(200, {}, "{}")
        return FetchResponse(404, {}, "not found")


def _b64(data: dict) -> str:
    raw = json.dumps(data).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class ApiScanTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add(Scope(kind=ScopeKind.allow, value="*.lab.test"))
            session.commit()

        self.fetcher = FakeFetcher()
        settings = Settings(
            admin_username="admin",
            admin_password_hash=PASSWORD_HASH,
            session_secret="test-secret-" * 4,
        )
        self.app = create_app(
            settings,
            db_factory=self.Session,
            api_fetcher=self.fetcher,
            remediation_vcs=None,
        )
        self.client = TestClient(self.app)
        self.client.post("/auth/login", json={"username": "admin", "password": PASSWORD})

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_parse_spec(self):
        parsed = parse_spec(OPENAPI)
        self.assertEqual(parsed["title"], "Demo API")
        self.assertEqual(len(parsed["endpoints"]), 5)
        self.assertIsNone(parse_spec({"hello": "world"}))

    def test_discover_finds_spec_and_graphql(self):
        response = self.client.post("/api/discover", json={"target": "a.lab.test"})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["openapi"]["title"], "Demo API")
        self.assertEqual(len(body["endpoints"]), 5)
        self.assertTrue(body["graphql"]["introspection"])
        self.assertGreaterEqual(body["findings_created"], 2)
        with self.Session() as session:
            assets = session.execute(select(func.count()).select_from(Asset)).scalar_one()
            self.assertGreaterEqual(assets, 2)

    def test_discover_refuses_out_of_scope(self):
        response = self.client.post("/api/discover", json={"target": "evil.example"})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.fetcher.calls, [])

    def test_discover_uses_bearer_header_for_owned_api(self):
        response = self.client.post(
            "/api/discover",
            json={"target": "a.lab.test", "bearer_token": "secret-token"},
        )
        self.assertEqual(response.status_code, 200)
        auth_headers = [
            (headers or {}).get("Authorization") for _, _, headers in self.fetcher.calls
        ]
        self.assertIn("Bearer secret-token", auth_headers)

    def test_openapi_import_stores_endpoints(self):
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Offline"},
            "paths": {"/a": {"get": {}}, "/b": {"post": {}}},
        }
        response = self.client.post(
            "/api/openapi/import",
            json={"target": "api.lab.test", "document": spec},
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(len(body["endpoints"]), 2)
        self.assertEqual(body["findings_created"], 1)
        self.assertEqual(self.fetcher.calls, [])

    def test_openapi_import_rejects_invalid_document(self):
        response = self.client.post(
            "/api/openapi/import",
            json={"target": "api.lab.test", "document": {"hello": "world"}},
        )
        self.assertEqual(response.status_code, 422)

    def test_openapi_import_refuses_out_of_scope(self):
        spec = {"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}
        response = self.client.post(
            "/api/openapi/import",
            json={"target": "evil.example", "document": spec},
        )
        self.assertEqual(response.status_code, 403)

    def test_build_requests_only_safe_gets(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/public": {"get": {}},
                "/make": {"post": {}},
                "/item/{id}": {"get": {}},
            },
        }
        requests = build_requests(spec, "https://api.lab.test")
        self.assertEqual([r["path"] for r in requests], ["/public"])

    def test_openapi_probe_requires_approval(self):
        spec = {"openapi": "3.0.0", "paths": {"/public": {"get": {}}}}
        response = self.client.post(
            "/api/openapi/probe",
            json={"target": "api.lab.test", "document": spec, "approved": False},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.fetcher.calls, [])

    def test_openapi_probe_reports_server_errors(self):
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/public": {"get": {}},
                "/admin": {"get": {}},
                "/make": {"post": {}},
            },
        }
        response = self.client.post(
            "/api/openapi/probe",
            json={
                "target": "api.lab.test",
                "document": spec,
                "approved": True,
                "bearer_token": "tok",
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(len(body["requests"]), 2)
        self.assertGreaterEqual(body["findings_created"], 1)
        auth = [(headers or {}).get("Authorization") for _, _, headers in self.fetcher.calls]
        self.assertIn("Bearer tok", auth)

    def test_openapi_probe_refuses_out_of_scope(self):
        spec = {"openapi": "3.0.0", "paths": {"/public": {"get": {}}}}
        response = self.client.post(
            "/api/openapi/probe",
            json={"target": "evil.example", "document": spec, "approved": True},
        )
        self.assertEqual(response.status_code, 403)

    def test_jwt_analyze_flags_alg_none(self):
        token = _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "admin"}) + "."
        response = self.client.post("/api/jwt/analyze", json={"token": token})
        self.assertEqual(response.status_code, 200)
        ids = {finding["id"] for finding in response.json()["findings"]}
        self.assertIn("jwt-alg-none", ids)

    def test_jwt_analyze_rejects_garbage(self):
        response = self.client.post("/api/jwt/analyze", json={"token": "nope"})
        self.assertEqual(response.status_code, 422)

    def test_fuzz_requires_approval(self):
        response = self.client.post(
            "/api/fuzz", json={"target": "a.lab.test", "approved": False}
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.fetcher.calls, [])

    def test_fuzz_flags_exposed_paths(self):
        response = self.client.post(
            "/api/fuzz", json={"target": "a.lab.test", "approved": True}
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        exposed = {row["path"] for row in body["results"] if row.get("exposed")}
        self.assertIn("/.env", exposed)
        self.assertIn("/actuator/env", exposed)
        self.assertGreaterEqual(body["findings_created"], 2)


if __name__ == "__main__":
    unittest.main()
