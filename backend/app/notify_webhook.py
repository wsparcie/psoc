"""Optional outbound webhook for high/critical findings.

Off by default: the notifier is a no-op unless ``WEBHOOK_URL`` is configured.
Failures never break the request that produced the finding. Only summary fields
are sent (never reproduction/impact or any secret).
"""

import json
import urllib.request
from urllib.parse import urlsplit

from app.models import Finding, Severity

NOTIFY_SEVERITIES = {Severity.high, Severity.critical}


class WebhookNotifier:
    def __init__(self, url: str, transport=None):
        self.url = url.strip()
        self._transport = transport or self._http

    @staticmethod
    def _http(url: str, payload: dict) -> None:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            response.read()

    def _payload(self, finding: Finding) -> dict:
        text = f"[{finding.severity.value.upper()}] {finding.title}"
        summary = {
            "id": finding.id,
            "severity": finding.severity.value,
            "title": finding.title,
            "location": finding.location,
            "cve": finding.cve,
            "kev": finding.kev,
        }
        host = urlsplit(self.url).netloc.lower()
        if "discord.com" in host or "discordapp.com" in host:
            return {"content": text, "finding": summary}
        if host.endswith("slack.com"):
            return {"text": text}
        return {"text": text, "finding": summary}

    def notify_finding(self, finding: Finding) -> bool:
        if not self.url:
            return False
        if finding.severity not in NOTIFY_SEVERITIES:
            return False
        payload = self._payload(finding)
        try:
            self._transport(self.url, payload)
            return True
        except Exception:
            return False
