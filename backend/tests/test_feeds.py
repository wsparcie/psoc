"""Tests for threat intelligence feed checker."""

import unittest

from app.intel.feeds import (
    IOCMatch,
    _infer_kind,
    _looks_like_ip,
    check,
    check_alert_iocs,
    clear_cache,
)

FEODO_FIXTURE = """\
# Feodo Tracker Blocklist
# Generated: 2026-12-13
1.2.3.4
5.6.7.8
evil.example.com
"""


def _fake_fetcher(url: str) -> str:
    return FEODO_FIXTURE


class IOCFeedTest(unittest.TestCase):
    def setUp(self):
        clear_cache()

    def test_ip_in_feodo(self):
        matches = check("1.2.3.4", fetcher=_fake_fetcher)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].feed, "feodo")
        self.assertEqual(matches[0].kind, "ip")

    def test_domain_in_feodo(self):
        matches = check("evil.example.com", fetcher=_fake_fetcher)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].kind, "domain")

    def test_clean_ip(self):
        matches = check("10.0.0.1", fetcher=_fake_fetcher)
        self.assertEqual(matches, [])

    def test_empty(self):
        self.assertEqual(check("", fetcher=_fake_fetcher), [])

    def test_check_alert_iocs(self):
        alert = {
            "source_ip": "1.2.3.4",
            "dest_ip": "10.0.0.1",
            "host": "clean.example.org",
        }
        results = check_alert_iocs(alert, fetcher=_fake_fetcher)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["value"], "1.2.3.4")
        self.assertEqual(results[0]["feed"], "feodo")

    def test_looks_like_ip(self):
        self.assertTrue(_looks_like_ip("1.2.3.4"))
        self.assertFalse(_looks_like_ip("evil.com"))
        self.assertFalse(_looks_like_ip("1.2.3"))

    def test_infer_kind(self):
        self.assertEqual(_infer_kind("1.2.3.4"), "ip")
        self.assertEqual(_infer_kind("evil.com"), "domain")
        self.assertEqual(_infer_kind("a" * 32), "hash")
        self.assertEqual(_infer_kind("a" * 64), "hash")

    def test_cache_ttl(self):
        """Second call uses cache; fetcher called only once."""
        call_count = [0]

        def counting_fetcher(url: str) -> str:
            call_count[0] += 1
            return FEODO_FIXTURE

        clear_cache()
        check("1.2.3.4", fetcher=counting_fetcher)
        check("5.6.7.8", fetcher=counting_fetcher)
        self.assertEqual(call_count[0], 1)
