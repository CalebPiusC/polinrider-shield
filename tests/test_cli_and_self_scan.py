"""End-to-end CLI tests and dogfood self-scan verifying the repository scans 100% clean."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from polinrider_shield.cli import main
from polinrider_shield.iocs import IOCBundle
from polinrider_shield.scanner import scan_folder

REPO_ROOT = Path(__file__).resolve().parent.parent


class CliAndSelfScanTest(unittest.TestCase):
    def test_repository_self_scan_is_completely_clean(self) -> None:
        """Dogfood test: polinrider-shield must produce zero findings on its own source & tests."""
        iocs = IOCBundle.load()
        rep = scan_folder(REPO_ROOT, iocs, use_project_ignore=False)
        self.assertFalse(
            rep.infected,
            msg=f"Self-scan tripped on repo files: {[f.to_dict() for f in rep.findings]}",
        )

    def test_cli_rules_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["rules", "--format", "json"])
        self.assertEqual(rc, 0)
        rules = json.loads(buf.getvalue())
        self.assertGreaterEqual(len(rules), 16)
        self.assertTrue(any(r["id"] == "PR-001" for r in rules))

    def test_cli_scan_clean_and_infected_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "clean.js").write_text("export const hi = 'hello';\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["scan", str(t), "--format", "json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["summary"]["infected"], 0)

            # Add an infected file and write SARIF to file
            (t / "bad.js").write_text("global.o = '5-" + "3333-du';\n", encoding="utf-8")
            sarif_out = t / "out.sarif"
            rc2 = main(["scan", str(t), "--format", "sarif", "--output", str(sarif_out)])
            self.assertEqual(rc2, 1)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "PR-001")


if __name__ == "__main__":
    unittest.main()
