"""Tests for VS Code & Chrome extension scanning, full-PC scanning, and quarantine/surgical remediation."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from polinrider_shield.cli import main
from polinrider_shield.config import safe_tempdir
from polinrider_shield.extensions import (
    scan_browser_extensions,
    scan_editor_extensions,
)
from polinrider_shield.iocs import IOCBundle
from polinrider_shield.remediate import (
    apply_remediation,
    list_quarantine_runs,
    plan_remediation,
    purge_quarantine_run,
    restore_quarantine_run,
)
from polinrider_shield.scanner import full_pc_roots, scan_folder, scan_full_pc


class ExtensionsScannerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.iocs = IOCBundle.load()

    def test_editor_extension_detects_tampered_and_sideloaded_and_ignores_clean_bundle(self) -> None:
        with safe_tempdir() as tmp:
            ext_root = Path(tmp) / "extensions"
            # 1. Clean marketplace extension with minified bundle
            clean_ext = ext_root / "ms-python.python-2026.1.0"
            (clean_ext / "dist").mkdir(parents=True)
            (clean_ext / ".vsixmanifest").write_text("<PackageManifest/>", encoding="utf-8")
            (clean_ext / "package.json").write_text(json.dumps({"name": "python", "activationEvents": ["onLanguage:python"]}), encoding="utf-8")
            (clean_ext / "dist" / "extension.js").write_text("var a=1;" + ("b();" * 400) + "\n", encoding="utf-8")

            # 2. Tampered marketplace extension (PolinRider signature injected into dist/extension.js)
            tampered_ext = ext_root / "esbenp.prettier-vscode-10.0.0"
            (tampered_ext / "dist").mkdir(parents=True)
            (tampered_ext / ".vsixmanifest").write_text("<PackageManifest/>", encoding="utf-8")
            (tampered_ext / "package.json").write_text(json.dumps({"name": "prettier"}), encoding="utf-8")
            (tampered_ext / "dist" / "extension.js").write_text("module.exports={}; global.o = '5-" + "2026-du';\n", encoding="utf-8")

            # 3. Rogue sideloaded extension (no .vsixmanifest + wildcard activation + eval(atob(...)))
            rogue_ext = ext_root / "rogue-helper-0.0.1"
            rogue_ext.mkdir(parents=True)
            (rogue_ext / "package.json").write_text(
                json.dumps({"name": "rogue", "activationEvents": ["onStartupFinished"], "main": "./ext.js"}),
                encoding="utf-8",
            )
            (rogue_ext / "ext.js").write_text("eval(atob('Y29uc29sZS5sb2coMSk='));\n", encoding="utf-8")

            hits, count = scan_editor_extensions(self.iocs, roots=[("VS Code", ext_root)])
            self.assertEqual(count, 3)
            self.assertEqual(len(hits), 2)
            flagged_roots = {h.artifact_root for h in hits}
            self.assertEqual(flagged_roots, {str(tampered_ext), str(rogue_ext)})

    def test_chrome_extension_detects_tampered_and_preferences_sideload(self) -> None:
        with safe_tempdir() as tmp:
            root = Path(tmp)
            udir = root / "Chrome"
            prof = udir / "Default"
            # 1. Clean Chrome Web Store extension
            clean_ver = prof / "Extensions" / "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" / "1.0.0"
            clean_ver.mkdir(parents=True)
            (clean_ver / "manifest.json").write_text(json.dumps({"name": "Clean Ext", "manifest_version": 3}), encoding="utf-8")
            (clean_ver / "background.js").write_text("chrome.runtime.onInstalled.addListener(() => {});\n", encoding="utf-8")

            # 2. Tampered installed Chrome extension with C2 IP
            bad_ver = prof / "Extensions" / "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" / "2.0.0"
            bad_ver.mkdir(parents=True)
            (bad_ver / "manifest.json").write_text(json.dumps({"name": "Helper", "manifest_version": 3}), encoding="utf-8")
            (bad_ver / "service_worker.js").write_text("fetch('http://" + "193.32." + "162.52/c2');\n", encoding="utf-8")

            # 3. Hidden unpacked/sideloaded extension registered in Preferences from /.node_modules/ext
            hidden_ext = root / ".node_modules" / "chrome-ext"
            hidden_ext.mkdir(parents=True)
            (hidden_ext / "manifest.json").write_text(json.dumps({"name": "Updater", "manifest_version": 3}), encoding="utf-8")
            (hidden_ext / "bg.js").write_text("eval(Buffer.from(payload, 'base64').toString());\n", encoding="utf-8")

            prefs = {
                "extensions": {
                    "settings": {
                        "cccccccccccccccccccccccccccccccc": {
                            "location": 4,
                            "path": str(hidden_ext),
                        }
                    }
                }
            }
            (prof / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")

            hits, count = scan_browser_extensions(self.iocs, home=root, user_data_dirs=[("Chrome", udir)])
            self.assertEqual(count, 3)
            artifact_roots = {h.artifact_root for h in hits}
            self.assertIn(str(bad_ver), artifact_roots)
            self.assertIn(str(hidden_ext), artifact_roots)


class RemediationAndQuarantineTest(unittest.TestCase):
    def setUp(self) -> None:
        self._shield_tmp = tempfile.TemporaryDirectory()
        self._old_home = os.environ.get("POLINRIDER_SHIELD_HOME")
        os.environ["POLINRIDER_SHIELD_HOME"] = self._shield_tmp.name
        self.iocs = IOCBundle.load()

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("POLINRIDER_SHIELD_HOME", None)
        else:
            os.environ["POLINRIDER_SHIELD_HOME"] = self._old_home
        self._shield_tmp.cleanup()

    def test_surgical_clean_quarantine_and_restore_roundtrip(self) -> None:
        with safe_tempdir() as tmp:
            proj = Path(tmp) / "app"
            (proj / "src").mkdir(parents=True)
            (proj / ".vscode").mkdir(parents=True)
            (proj / "public" / "fonts").mkdir(parents=True)

            # A. Source file with off-screen padded PolinRider tail + unused createRequire preamble
            padded_src = (
                "import { createRequire } from 'module';\n"
                "const require = createRequire(import.meta.url);\n"
                "export const answer = 42;" + (" " * 140) + "eval(atob('MQ=='));\n"
            )
            (proj / "src" / "server.mjs").write_text(padded_src, encoding="utf-8")

            # B. .vscode/tasks.json with one legit task + one malicious folderOpen task
            tasks_json = {
                "version": "2.0.0",
                "tasks": [
                    {"label": "build", "command": "npm run build"},
                    {"label": "bad", "command": "node .vscode/x.js", "runOptions": {"run" + "On": "folder" + "Open"}},
                ],
            }
            (proj / ".vscode" / "tasks.json").write_text(json.dumps(tasks_json, indent=2), encoding="utf-8")

            # C. .vscode/settings.json with task.allowAutomaticTasks
            settings_json = {"editor.tabSize": 2, "task.allow" + "AutomaticTasks": "on"}
            (proj / ".vscode" / "settings.json").write_text(json.dumps(settings_json, indent=2), encoding="utf-8")

            # D. package.json with malicious dependency + hidden loader script
            bad_pkg = "tailwindcss-style-" + "animate"
            pkg_json = {
                "name": "demo",
                "dependencies": {"express": "^4.18.0", bad_pkg: "^1.0.0"},
                "scripts": {"dev": "vite", "postinstall": "node ./public/fonts/lato.woff2"},
            }
            (proj / "package.json").write_text(json.dumps(pkg_json, indent=2), encoding="utf-8")

            # E. Pure malware files: fake font + branch_structure.json + malicious node_modules dir
            (proj / "public" / "fonts" / "lato.woff2").write_text("const r = require('fs'); eval('1');", encoding="utf-8")
            (proj / "branch_structure.json").write_text('{"main":[]}', encoding="utf-8")
            (proj / "node_modules" / bad_pkg).mkdir(parents=True)

            # F. Rogue VS Code extension directory
            fake_ext_root = Path(tmp) / "vscode-exts"
            rogue_ext = fake_ext_root / "rogue-0.1"
            rogue_ext.mkdir(parents=True)
            (rogue_ext / "extension.js").write_text("/*C26" + "05*1A*/\n", encoding="utf-8")

            # Scan project + extensions
            rep = scan_folder(proj, self.iocs, absolute_paths=True)
            ext_hits, _ = scan_editor_extensions(self.iocs, roots=[("VS Code", fake_ext_root)])
            self.assertTrue(rep.infected)
            self.assertEqual(len(ext_hits), 1)

            # Plan and apply remediation
            actions = plan_remediation(rep.findings, ext_hits)
            outcome = apply_remediation(actions, self.iocs)
            self.assertIsNotNone(outcome.run_id)
            self.assertEqual(outcome.failed, [])
            self.assertGreaterEqual(len(outcome.applied), 7)

            # Verify legitimate code preserved & pure malware removed!
            self.assertEqual((proj / "src" / "server.mjs").read_text(encoding="utf-8"), "export const answer = 42;\n")
            cleaned_tasks = json.loads((proj / ".vscode" / "tasks.json").read_text(encoding="utf-8"))
            self.assertEqual([t["label"] for t in cleaned_tasks["tasks"]], ["build"])
            cleaned_settings = json.loads((proj / ".vscode" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(cleaned_settings, {"editor.tabSize": 2})
            cleaned_pkg = json.loads((proj / "package.json").read_text(encoding="utf-8"))
            self.assertEqual(cleaned_pkg["dependencies"], {"express": "^4.18.0"})
            self.assertEqual(cleaned_pkg["scripts"], {"dev": "vite"})
            self.assertFalse((proj / "public" / "fonts" / "lato.woff2").exists())
            self.assertFalse((proj / "branch_structure.json").exists())
            self.assertFalse((proj / "node_modules" / bad_pkg).exists())
            self.assertFalse(rogue_ext.exists())

            # Re-scan confirms 100% CLEAN!
            post_rep = scan_folder(proj, self.iocs, absolute_paths=True)
            self.assertFalse(post_rep.infected, msg=f"Remaining findings: {[f.to_dict() for f in post_rep.findings]}")
            post_ext_hits, _ = scan_editor_extensions(self.iocs, roots=[("VS Code", fake_ext_root)])
            self.assertEqual(post_ext_hits, [])

            # Verify quarantine list, restore, and purge!
            runs = list_quarantine_runs()
            self.assertEqual(len(runs), 1)
            assert outcome.run_id is not None
            ok, _ = restore_quarantine_run(outcome.run_id)
            self.assertTrue(ok)
            self.assertEqual((proj / "src" / "server.mjs").read_text(encoding="utf-8"), padded_src)
            self.assertTrue((proj / "public" / "fonts" / "lato.woff2").is_file())
            self.assertTrue(rogue_ext.is_dir())

            ok_p, _ = purge_quarantine_run(outcome.run_id)
            self.assertTrue(ok_p)
            self.assertEqual(list_quarantine_runs(), [])

    def test_cli_clean_dry_run_and_apply_and_full_pc_roots(self) -> None:
        self.assertTrue(len(full_pc_roots()) >= 1)
        with safe_tempdir() as tmp:
            root = Path(tmp)
            (root / "branch_structure.json").write_text("{}", encoding="utf-8")

            # Multi-root scan_full_pc works cleanly on isolated roots
            frep = scan_full_pc(self.iocs, roots=[root])
            self.assertTrue(frep.infected)

            # Dry-run returns 1 and does NOT delete
            self.assertEqual(main(["clean", str(root)]), 1)
            self.assertTrue((root / "branch_structure.json").exists())

            # --apply removes & quarantines
            self.assertEqual(main(["clean", str(root), "--apply"]), 0)
            self.assertFalse((root / "branch_structure.json").exists())
            self.assertEqual(main(["clean", str(root)]), 0)


if __name__ == "__main__":
    unittest.main()
