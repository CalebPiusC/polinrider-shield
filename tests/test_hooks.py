"""Integration tests for Git hooks (pre-commit, pre-push, post-merge) and local hook chaining."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from polinrider_shield.config import ShieldConfig, find_real_binary, safe_tempdir
from polinrider_shield.hooks import execute_hook
from polinrider_shield.iocs import IOCBundle

REAL_GIT = find_real_binary("git")


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "SHIELD_BYPASS": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    proc = subprocess.run(
        [REAL_GIT, "-c", "core.hooksPath=/dev/null", *args],
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout.decode().strip()


class HooksTest(unittest.TestCase):
    def setUp(self) -> None:
        self._shield_tmp = tempfile.TemporaryDirectory()
        self._old_home = os.environ.get("POLINRIDER_SHIELD_HOME")
        self._old_notify = os.environ.get("POLINRIDER_SHIELD_NO_NOTIFY")
        os.environ["POLINRIDER_SHIELD_HOME"] = self._shield_tmp.name
        os.environ["POLINRIDER_SHIELD_NO_NOTIFY"] = "1"
        self.iocs = IOCBundle.load()
        self.cfg = ShieldConfig(desktop_notifications=False)

    def tearDown(self) -> None:
        if self._old_home is None:
            os.environ.pop("POLINRIDER_SHIELD_HOME", None)
        else:
            os.environ["POLINRIDER_SHIELD_HOME"] = self._old_home
        if self._old_notify is None:
            os.environ.pop("POLINRIDER_SHIELD_NO_NOTIFY", None)
        else:
            os.environ["POLINRIDER_SHIELD_NO_NOTIFY"] = self._old_notify
        self._shield_tmp.cleanup()

    def test_pre_commit_blocks_infected_staged_file_and_passes_clean(self) -> None:
        with safe_tempdir() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            (repo / "clean.js").write_text("export const ok = 1;\n", encoding="utf-8")
            _git(repo, "add", "clean.js")
            self.assertEqual(execute_hook("pre-commit", [], self.iocs, cwd=repo, config=self.cfg), 0)

            _git(repo, "commit", "-m", "clean")

            # Stage an infected payload
            (repo / "evil.js").write_text("global.o = '5-" + "1234-du';\n", encoding="utf-8")
            _git(repo, "add", "evil.js")
            self.assertEqual(execute_hook("pre-commit", [], self.iocs, cwd=repo, config=self.cfg), 1)

    def test_pre_push_blocks_infected_commit(self) -> None:
        with safe_tempdir() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            (repo / "a.js").write_text("export const ok = 1;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base = _git(repo, "rev-parse", "HEAD")

            (repo / "a.js").write_text("export const ok = 1;" + (" " * 130) + "eval(atob('MQ=='));\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "bad")
            head = _git(repo, "rev-parse", "HEAD")

            stdin_line = f"refs/heads/main {head} refs/heads/main {base}\n"
            self.assertEqual(
                execute_hook("pre-push", ["origin", "url"], self.iocs, cwd=repo, stdin_text=stdin_line, config=self.cfg),
                1,
            )

            # Pushing only the clean base commit passes
            clean_line = f"refs/heads/main {base} refs/heads/main {'0'*40}\n"
            self.assertEqual(
                execute_hook("pre-push", ["origin", "url"], self.iocs, cwd=repo, stdin_text=clean_line, config=self.cfg),
                0,
            )

    def test_installed_hook_shim_chains_local_hook_and_blocks_infected_commit(self) -> None:
        import sys
        from polinrider_shield.hooks import _render_hook_shim

        src_dir = str(Path(__file__).resolve().parent.parent / "src")
        with safe_tempdir() as tmp:
            t = Path(tmp)
            hooks_d = t / "global-hooks"
            hooks_d.mkdir()
            shim = hooks_d / "pre-commit"
            shim.write_text(_render_hook_shim("pre-commit", [sys.executable, "-m", "polinrider_shield"]), encoding="utf-8", newline="\n")
            os.chmod(shim, 0o755)

            repo = t / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            # Install a repo-local pre-commit hook that records execution
            marker = repo / ".local-hook-ran"
            local_hook = repo / ".git" / "hooks" / "pre-commit"
            local_hook.write_text(f"#!/bin/sh\necho ran >> '{marker.as_posix()}'\nexit 0\n", encoding="utf-8", newline="\n")
            os.chmod(local_hook, 0o755)

            env = {
                **os.environ,
                "PYTHONPATH": src_dir,
                "POLINRIDER_SHIELD_HOME": self._shield_tmp.name,
                "POLINRIDER_SHIELD_NO_NOTIFY": "1",
                "SHIELD_BYPASS": "1",
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            env.pop("SHIELD_ALLOW_INFECTED", None)

            # 1. Clean commit succeeds and chains to local pre-commit hook
            (repo / "ok.js").write_text("export const ok = true;\n", encoding="utf-8")
            _git(repo, "add", "ok.js")
            p_ok = subprocess.run(
                [REAL_GIT, "-c", f"core.hooksPath={hooks_d}", "commit", "-m", "clean"],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr)
            self.assertTrue(marker.is_file())
            self.assertEqual(len(marker.read_text().splitlines()), 1)

            # 2. Infected commit is blocked BEFORE local pre-commit hook runs
            (repo / "bad.js").write_text("/*RS26" + "1003*/ export const x = 1;\n", encoding="utf-8")
            _git(repo, "add", "bad.js")
            p_bad = subprocess.run(
                [REAL_GIT, "-c", f"core.hooksPath={hooks_d}", "commit", "-m", "infected"],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            self.assertIn("Commit BLOCKED", p_bad.stderr)
            self.assertEqual(len(marker.read_text().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
