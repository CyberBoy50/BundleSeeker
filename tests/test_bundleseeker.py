import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from bundleseeker.cli import main, render_json, render_text
from bundleseeker.rules import redact
from bundleseeker.scanner import scan_text, scan_paths

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "sample-bundle.js")


class TestScanner(unittest.TestCase):
    def setUp(self):
        self.result = scan_paths([SAMPLE])
        self.rules = {f.rule for f in self.result.findings}

    def test_finds_planted_issues(self):
        for expected in ["BS-002", "BS-007", "BS-009", "BS-010", "BS-011",
                         "BS-012", "BS-013", "BS-014", "BS-018", "BS-019", "BS-030"]:
            self.assertIn(expected, self.rules, expected)

    def test_secrets_never_printed_in_full(self):
        blob = render_text(self.result) + render_json(self.result)
        self.assertNotIn("FAKEKEY1234567890abcdef", blob)
        self.assertNotIn("sk_live_FAKEFAKEFAKEFAKE1234", blob)
        self.assertNotIn("AKIAFAKEFAKEFAKEFAKE", blob)

    def test_endpoints_extracted(self):
        self.assertIn("/api/v2/orders", self.result.endpoints)

    def test_line_numbers(self):
        eval_finding = [f for f in self.result.findings if f.rule == "BS-013"][0]
        self.assertEqual(eval_finding.line, 11)

    def test_clean_code_no_critical(self):
        r = scan_text("const x = 1 + 2; export default x;", "clean.js")
        self.assertEqual(r.highest, "none")

    def test_jwt_and_bearer(self):
        text = 'h="Bearer abcdefghijklmnop1234"; t="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123";'
        rules = {f.rule for f in scan_text(text, "a.js").findings}
        self.assertIn("BS-008", rules)
        self.assertIn("BS-021", rules)

    def test_redact(self):
        self.assertNotIn("1234567890", redact("1234567890abcdef"))
        self.assertTrue(redact("short").endswith("***"))

    def test_json_shape(self):
        data = json.loads(render_json(self.result))
        self.assertEqual(data["tool"], "BundleSeeker")
        self.assertGreater(len(data["findings"]), 5)


class TestCli(unittest.TestCase):
    def test_scan_exit_code_ci_gate(self):
        self.assertEqual(main(["scan", SAMPLE]), 1)          # critical present, fail-on high
        self.assertEqual(main(["scan", SAMPLE, "--fail-on", "none"]), 0)

    def test_missing_file(self):
        self.assertEqual(main(["scan", "/nonexistent/bundle.js"]), 2)

    def test_rules_command(self):
        self.assertEqual(main(["rules"]), 0)


if __name__ == "__main__":
    unittest.main()
