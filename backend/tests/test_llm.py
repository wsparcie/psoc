"""Tests for the LLM client: redaction, per-feature models and budget."""

import json
import unittest

from app.llm.client import (
    LLMClient,
    TokenBudget,
    TokenBudgetExceeded,
    redact,
)


class RedactionTest(unittest.TestCase):
    def test_redacts_common_secret_shapes(self):
        # Built at runtime so no secret-shaped literal is committed.
        aws = "AKIA" + "ABC" + "DEFGHIJKLMNOP"
        token = "abcd" + "1234efgh"
        bearer = "eyJhbGci" + "Oi.payload"
        begin = "-----BEGIN RSA " + "PRIVATE KEY-----"
        end = "-----END RSA " + "PRIVATE KEY-----"
        private = "MII" + "E"
        text = (
            f"aws {aws} token={token} "
            f"Authorization: Bearer {bearer} {begin}\n{private}\n{end}"
        )
        cleaned = redact(text)
        self.assertNotIn(aws, cleaned)
        self.assertNotIn(token, cleaned)
        self.assertNotIn(bearer, cleaned)
        self.assertNotIn(private, cleaned)
        self.assertIn("[REDACTED]", cleaned)


class ClientTest(unittest.TestCase):
    def _client(self, models=None, budget=100):
        self.sent = {}

        def transport(url, headers, payload):
            self.sent = {"url": url, "headers": headers, "payload": payload}
            return {
                "choices": [{"message": {"content": "summary"}}],
                "usage": {"total_tokens": 7},
            }

        return LLMClient(
            base_url="https://gateway.test/v1",
            api_key="test-key",
            models=models or {"default": "small-model", "triage": "large-model"},
            budget=TokenBudget(budget),
            transport=transport,
        )

    def test_uses_per_feature_model_and_redacts(self):
        client = self._client()
        response = client.complete(
            "triage",
            [{"role": "user", "content": "host is up; password=hunter2"}],
        )
        self.assertEqual(response.model, "large-model")
        self.assertEqual(response.tokens, 7)
        self.assertEqual(client.budget.used, 7)
        self.assertTrue(self.sent["url"].endswith("/chat/completions"))
        self.assertEqual(self.sent["headers"]["Authorization"], "Bearer test-key")
        self.assertEqual(self.sent["payload"]["model"], "large-model")
        serialized = json.dumps(self.sent["payload"])
        self.assertNotIn("hunter2", serialized)
        self.assertIn("[REDACTED]", serialized)

    def test_falls_back_to_default_model(self):
        client = self._client()
        client.complete("other-feature", [{"role": "user", "content": "hi"}])
        self.assertEqual(self.sent["payload"]["model"], "small-model")

    def test_missing_model_raises(self):
        client = LLMClient(base_url="https://x", api_key="k", models={})
        with self.assertRaises(ValueError):
            client.complete("triage", [{"role": "user", "content": "hi"}])

    def test_budget_exceeded(self):
        client = self._client(budget=5)
        with self.assertRaises(TokenBudgetExceeded):
            client.complete("triage", [{"role": "user", "content": "hi"}])
        self.assertEqual(client.budget.used, 0)

    def test_budget_remaining(self):
        budget = TokenBudget(10)
        budget.consume(4)
        self.assertEqual(budget.remaining(), 6)


if __name__ == "__main__":
    unittest.main()
