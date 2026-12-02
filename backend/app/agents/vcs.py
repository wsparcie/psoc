"""Real Gitea VCS client used by the remediation agent to open pull requests.

The patch is attached to the PR body; the agent never merges. Configuration is
read from the environment (GITEA_TOKEN and REPO_URL); a transport is injectable
so the request construction can be tested without network access.
"""

import json
import os
import urllib.request
from typing import Callable


class GiteaVCS:
    def __init__(
        self,
        base_url: str,
        token: str,
        owner: str,
        repo: str,
        default_branch: str = "main",
        transport: Callable[..., dict] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.owner = owner
        self.repo = repo
        self.default_branch = default_branch
        self._transport = transport or self._http

    @staticmethod
    def _http(request: urllib.request.Request) -> dict:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())

    def _build_request(self, branch: str, title: str, patch: str) -> urllib.request.Request:
        url = f"{self.base_url}/api/v1/repos/{self.owner}/{self.repo}/pulls"
        payload = {
            "title": title,
            "head": branch,
            "base": self.default_branch,
            "body": f"```diff\n{patch}\n```",
        }
        return urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"token {self.token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

    def open_pull_request(self, *, branch: str, title: str, patch: str) -> str:
        request = self._build_request(branch, title, patch)
        data = self._transport(request)
        return data["html_url"]

    @classmethod
    def from_env(cls) -> "GiteaVCS | None":
        token = os.environ.get("GITEA_TOKEN")
        url = os.environ.get("REPO_URL")
        if not token or not url:
            return None
        path = url.rstrip("/").removesuffix(".git").split("://", 1)[1]
        host, _, owner_repo = path.partition("/")
        owner, _, repo = owner_repo.partition("/")
        if not owner or not repo:
            return None
        return cls(f"https://{host}", token, owner, repo)
