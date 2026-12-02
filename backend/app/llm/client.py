"""OpenAI-compatible LLM client with secret redaction and a token budget.

Only the configured gateway is contacted (never a free model tier). Everything
sent to the model is passed through :func:`redact` first, and every response is
charged against a per-client budget.
"""

import json
import os
import re
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

_REDACTIONS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+"),
    re.compile(
        r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?[^\s'\"]+"
    ),
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.S,
    ),
]

REDACTED = "[REDACTED]"


def redact(text: str) -> str:
    for pattern in _REDACTIONS:
        text = pattern.sub(REDACTED, text)
    return text


class TokenBudgetExceeded(RuntimeError):
    pass


@dataclass
class TokenBudget:
    max_tokens: int
    used: int = 0

    def remaining(self) -> int:
        return max(0, self.max_tokens - self.used)

    def consume(self, tokens: int) -> None:
        if self.used + tokens > self.max_tokens:
            raise TokenBudgetExceeded(
                f"token budget exceeded: {self.used}+{tokens} > {self.max_tokens}"
            )
        self.used += tokens


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


@dataclass
class LLMResponse:
    content: str
    model: str
    tokens: int


Transport = Callable[[str, dict, dict], dict]


def _http_transport(url: str, headers: dict, payload: dict) -> dict:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={**headers, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.loads(response.read())


@dataclass
class LLMClient:
    base_url: str
    api_key: str
    models: dict[str, str] = field(default_factory=dict)
    budget: TokenBudget = field(default_factory=lambda: TokenBudget(100_000))
    transport: Transport = _http_transport

    @classmethod
    def from_env(cls) -> "LLMClient":
        models = {}
        default = os.environ.get("LLM_MODEL")
        if default:
            models["default"] = default
        for key, value in os.environ.items():
            if key.startswith("LLM_MODEL_") and value:
                models[key[len("LLM_MODEL_") :].lower()] = value
        budget = int(os.environ.get("LLM_TOKEN_BUDGET", 100_000))
        return cls(
            base_url=os.environ.get("LLM_BASE_URL", ""),
            api_key=os.environ.get("LLM_API_KEY", ""),
            models=models,
            budget=TokenBudget(budget),
        )

    def model_for(self, feature: str) -> str:
        model = self.models.get(feature) or self.models.get("default")
        if not model:
            raise ValueError(f"no model configured for feature {feature!r}")
        return model

    def complete(
        self, feature: str, messages: list[dict], *, max_output_tokens: int = 1024
    ) -> LLMResponse:
        model = self.model_for(feature)
        safe_messages = [
            {"role": message["role"], "content": redact(message["content"])}
            for message in messages
        ]
        payload = {
            "model": model,
            "messages": safe_messages,
            "max_tokens": max_output_tokens,
        }
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        url = self.base_url.rstrip("/") + "/chat/completions"
        data = self.transport(url, headers, payload)

        content = data["choices"][0]["message"]["content"]
        usage = data.get("usage") or {}
        tokens = usage.get("total_tokens")
        if tokens is None:
            tokens = sum(
                estimate_tokens(message["content"]) for message in safe_messages
            ) + estimate_tokens(content)
        self.budget.consume(int(tokens))
        return LLMResponse(content=content, model=model, tokens=int(tokens))
