"""Tests for recon scanners: scope filtering of discovered names."""

import unittest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.jobs.runner import CompletedProcess
from app.jobs.scanners import default_tools
from app.jobs.service import enqueue, run_job
from app.models import Asset, AssetKind, Scope, ScopeKind

SUBFINDER_OUTPUT = """a.lab.test
b.lab.test
prod.lab.test
evil.test
example.test
"""

DNSX_OUTPUT = """a.lab.test [192.0.2.10]
evil.test [198.51.100.1]
"""

HTTPX_OUTPUT = """{"url": "https://a.lab.test", "host": "a.lab.test", "tech": ["nginx", "React"]}
{"url": "https://evil.test", "host": "evil.test", "tech": ["nginx"]}
{"url": "https://prod.lab.test", "host": "prod.lab.test", "tech": []}
"""

NAABU_OUTPUT = """a.lab.test:80
192.0.2.10:443
evil.test:22
198.51.100.7:8080
"""

NMAP_OUTPUT = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.25"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="closed"/>
        <service name="mysql"/>
      </port>
    </ports>
  </host>
  <host>
    <address addr="198.51.100.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class FixtureRunner:
    def __init__(self, output):
        self.output = output
        self.argv = None
        self.stdin = None
        self.called = False

    def run(self, argv, *, timeout, on_line, should_cancel, stdin=None):
        self.called = True
        self.argv = argv
        self.stdin = stdin
        for line in self.output.splitlines():
            on_line("stdout", line)
        return CompletedProcess(0, self.output, "")


class ScannerTest(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, expire_on_commit=False)
        with self.Session() as session:
            session.add_all(
                [
                    Scope(kind=ScopeKind.allow, value="*.lab.test"),
                    Scope(kind=ScopeKind.allow, value="example.test"),
                    Scope(kind=ScopeKind.allow, value="192.0.2.0/24"),
                    Scope(kind=ScopeKind.deny, value="prod.lab.test"),
                ]
            )
            session.commit()

    def tearDown(self):
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _run(self, tool, target, output):
        with self.Session() as session:
            job = enqueue(
                session, tool=tool, target=target, tools=default_tools()
            )
            job_id = job.id
        runner = FixtureRunner(output)
        result = run_job(self.Session, job_id, runner=runner, tools=default_tools())
        return result, runner

    def _assets(self, kind):
        with self.Session() as session:
            rows = session.execute(select(Asset).where(Asset.kind == kind)).scalars()
            return sorted(a.value for a in rows)

    def test_subfinder_stores_only_in_scope_names(self):
        result, runner = self._run("subfinder", "example.test", SUBFINDER_OUTPUT)
        self.assertTrue(runner.called)
        self.assertEqual(runner.argv, ["subfinder", "-d", "example.test", "-silent"])
        self.assertEqual(
            self._assets(AssetKind.domain),
            ["a.lab.test", "b.lab.test", "example.test"],
        )
        self.assertEqual(result.status.value, "completed")

    def test_dnsx_stores_hosts_and_ips_only_in_scope(self):
        result, runner = self._run("dnsx", "a.lab.test", DNSX_OUTPUT)
        self.assertTrue(runner.called)
        self.assertEqual(runner.argv, ["dnsx", "-silent", "-a", "-resp"])
        self.assertEqual(runner.stdin, "a.lab.test\n")
        self.assertEqual(self._assets(AssetKind.host), ["192.0.2.10", "a.lab.test"])
        self.assertEqual(result.status.value, "completed")

    def test_deny_wins_over_wildcard(self):
        self._run("subfinder", "example.test", "prod.lab.test\n")
        self.assertEqual(self._assets(AssetKind.domain), [])

    def test_naabu_stores_services_only_in_scope(self):
        result, runner = self._run("naabu", "a.lab.test", NAABU_OUTPUT)
        self.assertTrue(runner.called)
        self.assertEqual(
            runner.argv,
            ["naabu", "-silent", "-host", "a.lab.test", "-top-ports", "1000"],
        )
        self.assertEqual(
            self._assets(AssetKind.service),
            ["192.0.2.10:443", "a.lab.test:80"],
        )
        self.assertEqual(result.status.value, "completed")

    def test_nmap_stores_open_services_only_in_scope(self):
        result, runner = self._run("nmap", "192.0.2.10", NMAP_OUTPUT)
        self.assertTrue(runner.called)
        self.assertEqual(runner.argv, ["nmap", "-sV", "-oX", "-", "192.0.2.10"])
        self.assertEqual(
            self._assets(AssetKind.service),
            ["192.0.2.10:22", "192.0.2.10:443"],
        )
        with self.Session() as session:
            asset = session.execute(
                select(Asset).where(Asset.value == "192.0.2.10:443")
            ).scalar_one()
            self.assertEqual(asset.technologies, ["1.25", "https", "nginx"])
        self.assertEqual(result.status.value, "completed")

    def test_httpx_writes_url_and_host_assets_with_technologies(self):
        result, runner = self._run("httpx", "a.lab.test", HTTPX_OUTPUT)
        self.assertTrue(runner.called)
        self.assertEqual(
            runner.argv,
            ["httpx", "-silent", "-json", "-tech-detect", "-u", "a.lab.test"],
        )
        self.assertEqual(self._assets(AssetKind.url), ["https://a.lab.test"])
        self.assertEqual(self._assets(AssetKind.host), ["a.lab.test"])
        with self.Session() as session:
            asset = session.execute(
                select(Asset).where(Asset.kind == AssetKind.url)
            ).scalar_one()
            self.assertEqual(asset.technologies, ["React", "nginx"])
        self.assertEqual(result.status.value, "completed")


if __name__ == "__main__":
    unittest.main()
