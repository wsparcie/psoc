"""Tests for the optional upstream proxy flags on web tools."""

import os
import unittest

from app.jobs.scanners import default_tools
from app.models import Job


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.get("UPSTREAM_PROXY")
        os.environ.pop("UPSTREAM_PROXY", None)

    def tearDown(self):
        if self._old is None:
            os.environ.pop("UPSTREAM_PROXY", None)
        else:
            os.environ["UPSTREAM_PROXY"] = self._old

    def _argv(self, tool, target="a.lab.test"):
        job = Job(tool=tool, target=target, params={})
        return default_tools()[tool].argv(job)

    def test_no_proxy_by_default(self):
        for tool in ("httpx", "katana", "nuclei", "ffuf"):
            argv = self._argv(tool)
            self.assertNotIn("-proxy", argv)
            self.assertNotIn("-x", argv)

    def test_proxy_flag_added_for_web_tools(self):
        os.environ["UPSTREAM_PROXY"] = "http://127.0.0.1:8080"
        for tool in ("httpx", "katana", "nuclei"):
            argv = self._argv(tool)
            index = argv.index("-proxy")
            self.assertEqual(argv[index + 1], "http://127.0.0.1:8080")

        ffuf = self._argv("ffuf")
        index = ffuf.index("-x")
        self.assertEqual(ffuf[index + 1], "http://127.0.0.1:8080")


if __name__ == "__main__":
    unittest.main()
