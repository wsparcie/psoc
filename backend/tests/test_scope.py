import unittest

from app.scope import OutOfScope, Scope

SCOPE = Scope(
    allow=("example.test", "*.lab.test", "192.0.2.0/24"),
    deny=("prod.lab.test", "192.0.2.10"),
)


class ScopeTest(unittest.TestCase):
    def test_allowed(self):
        for target in ("example.test", "https://a.lab.test:8443/x", "192.0.2.5", "192.0.2.128/25", "EXAMPLE.test."):
            SCOPE.check(target)

    def test_refused(self):
        for target in (
            "lab.test", "evillab.test", "example.test.evil.test", "prod.lab.test", "192.0.2.10",
            "192.0.2.0/24", "198.51.100.1", "https://example.test@evil.test/", "-iL", "a.lab.test evil.test",
            "https://evil.test\\@a.lab.test/", "",
        ):
            with self.subTest(target=target), self.assertRaises(OutOfScope):
                SCOPE.check(target)

    def test_empty_scope_denies(self):
        with self.assertRaises(OutOfScope):
            Scope().check("example.test")


if __name__ == "__main__":
    unittest.main()
