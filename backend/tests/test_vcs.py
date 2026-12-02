"""Tests for the Gitea VCS client request construction (no network)."""

import json
import unittest
import urllib.request

from app.agents.vcs import GiteaVCS


class FakeTransport:
    def __init__(self, response):
        self.response = response
        self.request = None

    def __call__(self, request):
        self.request = request
        return self.response


class GiteaVCSTest(unittest.TestCase):
    def test_open_pull_request_builds_api_call(self):
        transport = FakeTransport({"html_url": "https://git.test/wsparcie/soc/pulls/7"})
        vcs = GiteaVCS(
            "https://git.test",
            "tok-123",
            "wsparcie",
            "soc",
            default_branch="main",
            transport=transport,
        )
        url = vcs.open_pull_request(
            branch="remediation/abc123", title="Fix: X", patch="diff --git a/x b/x"
        )
        self.assertEqual(url, "https://git.test/wsparcie/soc/pulls/7")

        request = transport.request
        self.assertIsInstance(request, urllib.request.Request)
        self.assertEqual(request.full_url, "https://git.test/api/v1/repos/wsparcie/soc/pulls")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.headers["Authorization"], "token tok-123")

        body = json.loads(request.data)
        self.assertEqual(body["head"], "remediation/abc123")
        self.assertEqual(body["base"], "main")
        self.assertEqual(body["title"], "Fix: X")
        self.assertIn("diff --git a/x b/x", body["body"])

    def test_from_env(self):
        import os

        old_token = os.environ.get("GITEA_TOKEN")
        old_url = os.environ.get("REPO_URL")
        os.environ["GITEA_TOKEN"] = "t"
        os.environ["REPO_URL"] = "https://git.wsparcie.dev/wsparcie/soc-center.git"
        try:
            vcs = GiteaVCS.from_env()
            self.assertIsNotNone(vcs)
            self.assertEqual((vcs.owner, vcs.repo), ("wsparcie", "soc-center"))
            self.assertEqual(vcs.base_url, "https://git.wsparcie.dev")
        finally:
            if old_token is None:
                os.environ.pop("GITEA_TOKEN", None)
            else:
                os.environ["GITEA_TOKEN"] = old_token
            if old_url is None:
                os.environ.pop("REPO_URL", None)
            else:
                os.environ["REPO_URL"] = old_url


if __name__ == "__main__":
    unittest.main()
