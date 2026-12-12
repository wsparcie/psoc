"""Tests for the Gitea VCS client: patch is really applied, not pasted as text."""

import json
import unittest
import urllib.error
import urllib.request

from app.agents.vcs import GiteaError, GiteaVCS


class FakeTransport:
    """Records every request and returns the matching canned response."""

    def __init__(self, responses: dict[str, dict]):
        self.responses = responses
        self.requests: list[urllib.request.Request] = []

    def __call__(self, request: urllib.request.Request) -> dict:
        self.requests.append(request)
        key = request.full_url.rsplit("/", 1)[-1]
        return self.responses[key]


class RaisingTransport:
    """``HTTPError.read()`` returns ``bytes`` on some Python builds and an
    already-decoded ``str`` on others (depends on whether ``fp`` gets a
    BytesIO substituted); the error handler must accept either."""

    def __init__(self, read_returns: bytes | str = b"patch does not apply to main"):
        self.read_returns = read_returns

    def __call__(self, request: urllib.request.Request) -> dict:
        error = urllib.error.HTTPError(
            request.full_url, 422, "patch does not apply", {}, None
        )
        error.read = lambda: self.read_returns
        raise error


class GiteaVCSTest(unittest.TestCase):
    def _vcs(self, transport) -> GiteaVCS:
        return GiteaVCS(
            "https://git.test",
            "tok-123",
            "wsparcie",
            "soc",
            default_branch="main",
            transport=transport,
        )

    def test_open_pull_request_applies_patch_then_opens_pr(self):
        transport = FakeTransport(
            {
                "diffpatch": {"filename": "x", "sha": "abc"},
                "pulls": {"html_url": "https://git.test/wsparcie/soc/pulls/7"},
            }
        )
        vcs = self._vcs(transport)

        url = vcs.open_pull_request(
            branch="remediation/abc123", title="Fix: X", patch="diff --git a/x b/x"
        )

        self.assertEqual(url, "https://git.test/wsparcie/soc/pulls/7")
        self.assertEqual(len(transport.requests), 2)

        patch_request, pr_request = transport.requests
        self.assertEqual(
            patch_request.full_url, "https://git.test/api/v1/repos/wsparcie/soc/diffpatch"
        )
        patch_body = json.loads(patch_request.data)
        self.assertEqual(patch_body["content"], "diff --git a/x b/x")
        self.assertEqual(patch_body["branch"], "main")
        self.assertEqual(patch_body["new_branch"], "remediation/abc123")

        self.assertEqual(
            pr_request.full_url, "https://git.test/api/v1/repos/wsparcie/soc/pulls"
        )
        pr_body = json.loads(pr_request.data)
        self.assertEqual(pr_body["head"], "remediation/abc123")
        self.assertEqual(pr_body["base"], "main")
        self.assertEqual(pr_body["title"], "Fix: X")
        self.assertNotIn("diff --git", pr_body["body"])  # no more diff-as-text

        for request in transport.requests:
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.headers["Authorization"], "token tok-123")

    def test_patch_apply_failure_raises_and_never_opens_a_pr(self):
        transport = RaisingTransport(read_returns=b"patch does not apply to main")
        vcs = self._vcs(transport)

        with self.assertRaises(GiteaError) as context:
            vcs.open_pull_request(branch="remediation/x", title="Fix", patch="bad diff")
        self.assertIn("patch does not apply to main", str(context.exception))

    def test_patch_apply_failure_with_a_str_body_still_raises_cleanly(self):
        """Some Python builds hand HTTPError.read() back as str, not bytes."""
        transport = RaisingTransport(read_returns="patch does not apply (str body)")
        vcs = self._vcs(transport)

        with self.assertRaises(GiteaError) as context:
            vcs.open_pull_request(branch="remediation/x", title="Fix", patch="bad diff")
        self.assertIn("patch does not apply (str body)", str(context.exception))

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
