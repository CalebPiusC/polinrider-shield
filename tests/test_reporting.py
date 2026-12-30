"""Tests for text, JSON, and SARIF 2.1.0 report rendering."""

from __future__ import annotations

import json
import unittest

from polinrider_shield.models import Finding, ScanReport, Severity
from polinrider_shield.reporting import (
    render_reports_json,
    render_reports_sarif,
    render_reports_text,
)


class ReportingTest(unittest.TestCase):
    def _sample_report(self) -> ScanReport:
        return ScanReport(
            target="demo-repo",
            files_scanned=12,
            findings=[
                Finding(
                    path="src/server.js",
                    rule_id="PR-001",
                    rule_name="PolinRider / BeaverTail payload signature",
                    severity=Severity.CRITICAL,
                    reason="contains PolinRider payload signature",
                    line=42,
                    remediation="Remove payload and rotate secrets.",
                )
            ],
        )

    def test_json_output_structure(self) -> None:
        raw = render_reports_json([self._sample_report()])
        data = json.loads(raw)
        self.assertEqual(data["tool"], "polinrider-shield")
        self.assertEqual(data["summary"]["infected"], 1)
        self.assertEqual(data["summary"]["total_findings"], 1)
        self.assertEqual(data["reports"][0]["findings"][0]["line"], 42)

    def test_sarif_210_output_structure(self) -> None:
        raw = render_reports_sarif([self._sample_report()])
        sarif = json.loads(raw)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "PolinRider Shield")
        self.assertGreaterEqual(len(run["tool"]["driver"]["rules"]), 16)
        res = run["results"][0]
        self.assertEqual(res["ruleId"], "PR-001")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/server.js")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 42)

    def test_text_output(self) -> None:
        txt = render_reports_text([self._sample_report()], color=False)
        self.assertIn("INFECTED", txt)
        self.assertIn("PR-001", txt)
        self.assertIn("src/server.js:42", txt)


if __name__ == "__main__":
    unittest.main()
