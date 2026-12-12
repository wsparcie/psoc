"""HTTP fetching for API discovery and fuzzing (scope-checked by callers)."""

from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx


@dataclass
class FetchResponse:
    status: int
    headers: dict = field(default_factory=dict)
    text: str = ""


def default_fetcher(
    url: str,
    method: str = "GET",
    headers: dict | None = None,
    json_body: dict | None = None,
    *,
    timeout: float = 10.0,
) -> FetchResponse:
    with httpx.Client(follow_redirects=True, timeout=timeout) as client:
        response = client.request(method, url, headers=headers, json=json_body)
        return FetchResponse(
            status=response.status_code,
            headers=dict(response.headers),
            text=response.text,
        )


def base_url(target: str) -> str:
    """Return ``scheme://netloc`` for a target, defaulting to https."""
    text = target.strip().rstrip("/")
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    return f"{parts.scheme}://{parts.netloc}"
