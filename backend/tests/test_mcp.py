"""Tests for the MCP stdio server, tools and resources."""

import io
import json
import unittest

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.mcp.server import McpServer, serve_stdio
from app.models import (
    Alert,
    Asset,
    AssetKind,
    Cve,
    DetectionTest,
    Finding,
    FindingStatus,
    Job,
    JobLog,
    PlanRun,
    PlanStep,
    Schedule,
    Scope,
    ScopeKind,
    Severity,
)


class McpServerTest(unittest.TestCase):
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
            asset = Asset(kind=AssetKind.url, value="https://a.lab.test")
            session.add(asset)
            session.flush()
            finding = Finding(
                fingerprint="f" * 64,
                title="SQL injection in search",
                severity=Severity.critical,
                status=FindingStatus.new,
                asset=asset,
                location=asset.value,
            )
            session.add(finding)
            session.add(
                Cve(
                    cve_id="CVE-2021-44228",
                    description="Log4Shell",
                    severity=Severity.critical,
                    kev=True,
                    epss=0.97,
                )
            )
            session.add(
                Alert(
                    source="suricata",
                    external_id="e1",
                    title="ET SCAN port scan",
                    severity=Severity.high,
                    host="10.0.0.9",
                )
            )
            job = Job(tool="gitleaks", target="/tmp/repo")
            session.add(job)
            session.flush()
            session.add(JobLog(job_id=job.id, stream="info", message="done"))
            session.add(
                DetectionTest(name="Port scan", technique_id="T1046", safe=True)
            )
            session.add(Schedule(seed="lab.test", interval_seconds=3600))
            plan = PlanRun(target="a.lab.test", goal="test", max_steps=3)
            session.add(plan)
            session.flush()
            step = PlanStep(
                run_id=plan.id, position=0, tool="httpx", target="a.lab.test"
            )
            session.add(step)
            session.commit()
            self.finding_id = finding.id
            self.job_id = job.id
            self.plan_id = plan.id
            self.plan_step_id = step.id
        self.server = McpServer(self.Session)

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _request(self, method, params=None, request_id=1):
        return self.server.handle(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": params or {},
            }
        )

    def _tool(self, name, arguments=None):
        return self.server.handle(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}},
            }
        )

    def _text(self, response):
        return response["result"]["content"][0]["text"]

    def test_initialize_negotiates_protocol(self):
        response = self._request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        )
        result = response["result"]
        self.assertEqual(result["protocolVersion"], "2025-06-18")
        self.assertIn("tools", result["capabilities"])
        self.assertIn("resources", result["capabilities"])
        self.assertEqual(result["serverInfo"]["name"], "soc-center")

    def test_unknown_protocol_falls_back(self):
        result = self._request(
            "initialize", {"protocolVersion": "1999-01-01"}
        )["result"]
        self.assertEqual(result["protocolVersion"], "2024-11-05")

    def test_notification_has_no_response(self):
        self.assertIsNone(
            self.server.handle(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
        )

    def test_tools_list(self):
        names = {
            tool["name"]
            for tool in self._request("tools/list")["result"]["tools"]
        }
        for expected in {
            "list_findings",
            "get_finding",
            "list_cves",
            "list_alerts",
            "risk_by_host",
            "check_scope",
            "findings_report_markdown",
        }:
            self.assertIn(expected, names)
        self.assertNotIn("queue_scan", names)  # actions off by default

    def test_list_findings_returns_json(self):
        text = self._text(self._tool("list_findings"))
        rows = json.loads(text)
        self.assertEqual(rows[0]["title"], "SQL injection in search")

    def test_get_finding_includes_history(self):
        text = self._text(self._tool("get_finding", {"id": self.finding_id}))
        finding = json.loads(text)
        self.assertEqual(finding["id"], self.finding_id)
        self.assertIn("history", finding)

    def test_get_job_logs(self):
        text = self._text(self._tool("get_job_logs", {"id": self.job_id}))
        logs = json.loads(text)
        self.assertEqual(logs[0]["message"], "done")

    def test_list_cves_and_risk(self):
        cves = json.loads(self._text(self._tool("list_cves", {"kev": True})))
        self.assertEqual(cves[0]["cve_id"], "CVE-2021-44228")
        risk = json.loads(self._text(self._tool("risk_by_host")))
        hosts = {row["host"] for row in risk}
        self.assertIn("10.0.0.9", hosts)
        self.assertIn("https://a.lab.test", hosts)

    def test_check_scope_allowed_and_refused(self):
        allowed = self._tool("check_scope", {"target": "a.lab.test"})
        self.assertNotIn("isError", allowed["result"])
        self.assertTrue(json.loads(self._text(allowed))["allowed"])

        refused = self._tool("check_scope", {"target": "evil.example"})
        self.assertTrue(refused["result"]["isError"])
        self.assertIn("not allowed", self._text(refused))

    def test_unknown_tool_is_error(self):
        response = self._tool("nope")
        self.assertTrue(response["result"]["isError"])

    def test_resources(self):
        listed = self._request("resources/list")["result"]["resources"]
        uris = {resource["uri"] for resource in listed}
        self.assertIn("soc://report/findings.md", uris)
        self.assertIn("soc://risk", uris)

        read = self._request(
            "resources/read", {"uri": "soc://report/findings.md"}
        )["result"]["contents"][0]
        self.assertEqual(read["mimeType"], "text/markdown")
        self.assertIn("soc-center findings report", read["text"])

    def test_queue_scan_disabled_by_default(self):
        response = self._tool(
            "queue_scan", {"tool": "subfinder", "target": "a.lab.test"}
        )
        self.assertTrue(response["result"]["isError"])

    def test_queue_scan_enabled_and_scope_checked(self):
        server = McpServer(self.Session, allow_actions=True)
        response = server.handle(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "queue_scan",
                    "arguments": {"tool": "subfinder", "target": "a.lab.test"},
                },
            }
        )
        job = json.loads(response["result"]["content"][0]["text"])
        self.assertEqual(job["tool"], "subfinder")
        self.assertEqual(job["target"], "a.lab.test")
        with self.Session() as session:
            self.assertEqual(
                session.execute(select(func.count()).select_from(Job)).scalar_one(),
                2,
            )

    def test_queue_scan_refuses_out_of_scope(self):
        server = McpServer(self.Session, allow_actions=True)
        response = server.handle(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "queue_scan",
                    "arguments": {"tool": "subfinder", "target": "evil.example"},
                },
            }
        )
        self.assertTrue(response["result"]["isError"])
        self.assertIn("not allowed", response["result"]["content"][0]["text"])

    def test_new_read_tools(self):
        names = {
            tool["name"]
            for tool in self._request("tools/list")["result"]["tools"]
        }
        for expected in {"attack_graph", "poc_plan", "list_plans", "get_plan"}:
            self.assertIn(expected, names)

    def test_attack_graph_tool(self):
        graph = json.loads(self._text(self._tool("attack_graph")))
        self.assertIn("nodes", graph)
        self.assertIn("edges", graph)

    def test_poc_plan_tool(self):
        poc = json.loads(self._text(self._tool("poc_plan", {"finding_id": self.finding_id})))
        self.assertEqual(poc["finding_id"], self.finding_id)
        self.assertTrue(poc["steps"])

    def test_list_and_get_plan(self):
        plans = json.loads(self._text(self._tool("list_plans")))
        self.assertEqual(plans[0]["target"], "a.lab.test")
        plan = json.loads(self._text(self._tool("get_plan", {"plan_id": self.plan_id})))
        self.assertEqual(plan["steps"][0]["tool"], "httpx")

    def test_actions_gate_plan_tools(self):
        self.assertNotIn(
            "approve_plan_step",
            {tool["name"] for tool in self._request("tools/list")["result"]["tools"]},
        )
        server = McpServer(self.Session, allow_actions=True)
        names = {
            tool["name"]
            for tool in server.handle(
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
            )["result"]["tools"]
        }
        self.assertTrue({"queue_scan", "approve_plan_step", "stop_plan"} <= names)

        approved = server.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "approve_plan_step",
                    "arguments": {
                        "plan_id": self.plan_id,
                        "step_id": self.plan_step_id,
                    },
                },
            }
        )
        plan = json.loads(approved["result"]["content"][0]["text"])
        self.assertTrue(plan["steps"][0]["approved"])

    def test_graph_and_plan_resources(self):
        listed = {
            resource["uri"]
            for resource in self._request("resources/list")["result"]["resources"]
        }
        self.assertIn("soc://graph", listed)
        self.assertIn("soc://plans", listed)
        graph = self._request("resources/read", {"uri": "soc://graph"})["result"][
            "contents"
        ][0]
        self.assertIn("nodes", json.loads(graph["text"]))

    def test_serve_stdio_transport(self):
        stdin = io.StringIO(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05"},
                }
            )
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            + "\n"
        )
        stdout = io.StringIO()
        serve_stdio(self.server, stdin=stdin, stdout=stdout)
        lines = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "soc-center")
        self.assertTrue(lines[1]["result"]["tools"])


if __name__ == "__main__":
    unittest.main()
