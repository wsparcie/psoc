"""Real Gitea VCS client used by the remediation agent to open pull requests.

Opening a remediation PR is two real API calls, not a description with pasted
text: ``diffpatch`` creates the remediation branch from the base branch and
commits the patch onto it, then ``pulls`` opens a PR of that branch against
the base. The agent never merges anything; configuration is read from the
environment (``GITEA_TOKEN`` and ``REPO_URL``), and a transport is injectable
so request construction can be tested without network access.
"""

import json
import os
import urllib.error
import urllib.request
from typing import Callable


class GiteaError(RuntimeError):
    """Raised when a Gitea API call fails (patch apply or PR creation)."""


class GiteaVCS:
    def __init__(
        self,
        base_url: str,
        token: str,
        owner: str,
        repo: str,
        default_branch: str = "main",
        transport: Callable[[urllib.request.Request], dict] = None,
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

    def _call(self, method: str, path: str, payload: dict) -> dict:
        url = f"{self.base_url}/api/v1/repos/{self.owner}/{self.repo}{path}"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"token {self.token}",
                "Content-Type": "application/json",
            },
            method=method,
        )
        try:
            return self._transport(request)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read()
            except Exception:
                body = b""
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
            detail = body[:500] if body else str(exc)
            raise GiteaError(
                f"Gitea API {method} {url} -> {exc.code}: {detail}"
            ) from exc
        except urllib.error.URLError as exc:
            raise GiteaError(f"Gitea API unreachable: {method} {url}: {exc}") from exc

    def _apply_patch(self, branch: str, message: str, patch: str) -> None:
        """Commit ``patch`` onto a new ``branch`` created from the base branch.

        Uses Gitea's ``diffpatch`` endpoint so no local git checkout or push is
        needed; this is what actually gives the PR real file changes instead
        of a diff pasted as text in the description.
        """
        self._call(
            "POST",
            "/diffpatch",
            {
                "content": patch,
                "branch": self.default_branch,
                "new_branch": branch,
                "message": message,
            },
        )

    def _open_pr(self, branch: str, title: str) -> str:
        data = self._call(
            "POST",
            "/pulls",
            {
                "title": title,
                "head": branch,
                "base": self.default_branch,
                "body": f"Automated remediation. Branch: `{branch}`.",
            },
        )
        return data["html_url"]

    def open_pull_request(self, *, branch: str, title: str, patch: str) -> str:
        """Create ``branch`` with ``patch`` committed on it, then open a PR.

        Raises ``GiteaError`` if the patch cannot be applied (for example, it
        no longer matches the current base branch) or the PR cannot be
        opened; the caller must not record a remediation as open in that case.
        """
        self._apply_patch(branch, title, patch)
        return self._open_pr(branch, title)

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
