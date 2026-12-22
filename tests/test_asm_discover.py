import importlib.util
import sys
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "asm_discover.py"
SPEC = importlib.util.spec_from_file_location("asm_discover", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class NormalizationTests(unittest.TestCase):
    def test_normalizes_wildcard_and_case(self):
        self.assertEqual(MODULE.normalize_domain("*.API.Example.COM."), "api.example.com")

    def test_normalizes_url(self):
        self.assertEqual(MODULE.normalize_domain("https://Portal.Example.com/path"), "portal.example.com")

    def test_rejects_invalid_hostname(self):
        self.assertIsNone(MODULE.normalize_domain("not a hostname"))

    def test_scope_boundary(self):
        self.assertTrue(MODULE.belongs_to_root("api.example.com", "example.com"))
        self.assertFalse(MODULE.belongs_to_root("example.com.evil.test", "example.com"))

    def test_exclusions(self):
        self.assertTrue(MODULE.is_excluded("vendor.example.com", ["vendor.*", "*.thirdparty.example.com"]))
        self.assertFalse(MODULE.is_excluded("www.example.com", ["vendor.*"]))

    def test_validation_does_not_require_authorization_argument(self):
        args = MODULE.parse_args(["--domain", "example.com", "--validate"])
        self.assertTrue(args.validate)

    def test_http_requires_validation(self):
        with self.assertRaises(SystemExit):
            MODULE.parse_args(["--domain", "example.com", "--http"])


if __name__ == "__main__":
    unittest.main()
