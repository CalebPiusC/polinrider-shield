"""Unit tests for cross-platform host compromise detection."""

from __future__ import annotations

import base64
import tempfile
import unittest
from pathlib import Path

from polinrider_shield.host import check_network_lines, check_process_lines, fast_host_checks
from polinrider_shield.iocs import IOCBundle


class HostChecksTest(unittest.TestCase):
    def setUp(self) -> None:
        self.iocs = IOCBundle.load()

    def test_clean_host_fixture_reports_no_indicators(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_tmp = root / "tmp"
            fake_home.mkdir()
            fake_tmp.mkdir()
            npm_cli = root / "cli.js"
            npm_cli.write_text("#!/usr/bin/env node\nconsole.log('npm');\n", encoding="utf-8")

            indicators, checked = fast_host_checks(
                self.iocs,
                home=fake_home,
                temp_dirs=[fake_tmp],
                pkg_files=[npm_cli],
                username="alice",
                check_live_runtime=False,
            )
            self.assertEqual(checked, 1)
            self.assertEqual(indicators, [])

    def test_detects_drop_dir_temp_markers_npm_tampering_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_tmp = root / "tmp"
            fake_home.mkdir()
            fake_tmp.mkdir()

            # Stage-3 drop folder
            (fake_home / ".node_modules").mkdir()
            # Temp markers
            (fake_tmp / ".pip").mkdir()
            user_marker = base64.b64encode(b"alice").decode().rstrip("=")
            (fake_tmp / user_marker).write_text("1", encoding="utf-8")
            (fake_tmp / ("tmp7A86" + "3DD1.tmp")).write_text("lock", encoding="utf-8")
            # Tampered npm CLI
            npm_cli = root / "cli.js"
            npm_cli.write_text("/* " + "npm-" + "ws */ module.exports = {};\n", encoding="utf-8")
            # Persistence ~/.npm-init.js
            (fake_home / ".npm-init.js").write_text("module.exports = {};\n", encoding="utf-8")

            indicators, checked = fast_host_checks(
                self.iocs,
                home=fake_home,
                temp_dirs=[fake_tmp],
                pkg_files=[npm_cli],
                username="alice",
                check_live_runtime=False,
            )
            self.assertEqual(checked, 1)
            cats = {i.category for i in indicators}
            self.assertEqual(cats, {"drop-folder", "temp-artifact", "pkg-manager-tamper", "persistence"})

    def test_network_exact_ip_boundary_matching(self) -> None:
        bad_ip = "193.32." + "162.52"
        lines = [
            f"tcp ESTAB 0 0 10.0.0.5:51234 {bad_ip}:443 users:((\"node\",pid=123))",
            f"tcp ESTAB 0 0 10.0.0.5:51235 1{bad_ip}:443",  # must NOT match!
            f"tcp ESTAB 0 0 10.0.0.5:51236 {bad_ip}0:443",  # must NOT match!
        ]
        hits = check_network_lines(lines, self.iocs)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].target, bad_ip)

    def test_process_detection(self) -> None:
        lines = [
            "  1234 /usr/bin/node /app/server.js",
            "  5678 /usr/bin/node /home/user/.node_modules/" + "npm-ws-" + "runner.js",
        ]
        hits = check_process_lines(lines, self.iocs)
        self.assertEqual(len(hits), 1)

    def test_cross_platform_daemon_renderers(self) -> None:
        from polinrider_shield.daemon import (
            WINDOWS_TASK_NAME,
            build_windows_schtasks_create_args,
            render_cron_line,
            render_launchd_plist,
            render_systemd_service,
            render_systemd_timer,
        )

        # Linux systemd
        svc = render_systemd_service(["/usr/local/bin/polinrider-shield"])
        self.assertIn("ExecStart=/usr/local/bin/polinrider-shield watchdog", svc)
        self.assertIn("unix:path=%t/bus", svc)
        self.assertNotIn("/run/user/1000", svc)
        self.assertNotIn("DISPLAY=:0", svc)
        self.assertIn("OnCalendar=*:0/10", render_systemd_timer(10))

        # Linux cron fallback
        cron = render_cron_line(15, ["/usr/local/bin/polinrider-shield"])
        self.assertTrue(cron.startswith("*/15 * * * *"))
        self.assertIn("# polinrider-shield-watchdog", cron)

        # macOS launchd
        plist = render_launchd_plist(10, ["/opt/homebrew/bin/polinrider-shield"])
        self.assertEqual(plist["StartInterval"], 600)
        self.assertIn("/opt/homebrew/bin", plist["EnvironmentVariables"]["PATH"])
        self.assertEqual(plist["ProgramArguments"], ["/opt/homebrew/bin/polinrider-shield", "watchdog"])

        # Windows Task Scheduler
        win_args = build_windows_schtasks_create_args(15, [r"C:\Program Files\Python312\python.exe", "-m", "polinrider_shield"])
        self.assertEqual(win_args[0], "schtasks")
        self.assertIn(WINDOWS_TASK_NAME, win_args)
        self.assertIn("15", win_args)
        self.assertTrue(any('"C:\\Program Files\\Python312\\python.exe" -m polinrider_shield watchdog' in a for a in win_args))


if __name__ == "__main__":
    unittest.main()
