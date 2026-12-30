"""Tests for git/gh wrapper arg parsers and real pre-clone, pre-pull, pre-merge, pre-checkout blocking."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from polinrider_shield.config import ShieldConfig, find_real_binary, os_name, safe_tempdir
from polinrider_shield.iocs import IOCBundle
from polinrider_shield.wrappers import (
    handle_pre_checkout,
    handle_pre_clone,
    handle_pre_git,
    handle_pre_merge,
    handle_pre_pull,
    parse_gh_repo_clone_args,
    parse_git_checkout_args,
    parse_git_clone_args,
    parse_git_merge_args,
    parse_git_pull_args,
    render_gh_cmd_wrapper,
    render_git_cmd_wrapper,
)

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


class WrappersArgParsingTest(unittest.TestCase):
    def test_parse_git_clone_recurse_submodules_does_not_eat_url(self) -> None:
        url, branch = parse_git_clone_args(["--recurse-submodules", "https://github.com/org/repo.git"])
        self.assertEqual(url, "https://github.com/org/repo.git")
        self.assertIsNone(branch)

    def test_parse_git_clone_branch_variants(self) -> None:
        self.assertEqual(parse_git_clone_args(["-b", "dev", "https://example.com/a.git"]), ("https://example.com/a.git", "dev"))
        self.assertEqual(parse_git_clone_args(["--branch=feat/x", "--depth", "1", "git@github.com:o/r.git"]), ("git@github.com:o/r.git", "feat/x"))
        self.assertEqual(parse_git_clone_args(["-bmain", "https://example.com/a.git", "dest"]), ("https://example.com/a.git", "main"))
        self.assertEqual(parse_git_clone_args(["--help"]), (None, None))

    def test_parse_gh_repo_clone_args(self) -> None:
        self.assertEqual(parse_gh_repo_clone_args(["repo", "clone", "owner/repo"]), ("owner/repo", None))
        self.assertEqual(parse_gh_repo_clone_args(["repo", "clone", "owner/repo", "mydir", "--", "-b", "v2"]), ("owner/repo", "v2"))
        self.assertEqual(parse_gh_repo_clone_args(["repo", "clone", "-h"]), (None, None))

    def test_parse_git_pull_args(self) -> None:
        flags, remote, refs, skip = parse_git_pull_args(["--rebase", "--ff-only", "--depth", "1", "origin", "main"])
        self.assertFalse(skip)
        self.assertEqual(flags, ["--depth", "1"])
        self.assertEqual(remote, "origin")
        self.assertEqual(refs, ["main"])
        self.assertEqual(parse_git_pull_args(["--help"])[3], True)

    def test_parse_git_merge_and_checkout_args(self) -> None:
        self.assertEqual(parse_git_merge_args(["--no-ff", "origin/dev"]), (["origin/dev"], False))
        self.assertEqual(parse_git_merge_args(["--abort"]), ([], True))
        self.assertEqual(parse_git_checkout_args("checkout", ["--", "src/a.js"]), (None, True))
        self.assertEqual(parse_git_checkout_args("checkout", ["-b", "new-feat"]), (None, True))
        self.assertEqual(parse_git_checkout_args("checkout", ["-b", "new-feat", "origin/evil"]), ("origin/evil", False))
        self.assertEqual(parse_git_checkout_args("switch", ["-"]), ("@{-1}", False))


class WrappersEndToEndTest(unittest.TestCase):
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

    def _make_remote_and_local(self, tmp: Path) -> tuple[Path, Path, Path]:
        remote = tmp / "remote.git"
        seed = tmp / "seed"
        local = tmp / "local"
        _git(tmp, "init", "--bare", "-b", "main", str(remote))
        seed.mkdir()
        _git(seed, "init", "-b", "main")
        (seed / "index.js").write_text("export const ok = true;\n", encoding="utf-8")
        _git(seed, "add", ".")
        _git(seed, "commit", "-m", "initial clean")
        _git(seed, "remote", "add", "origin", str(remote))
        _git(seed, "push", "-u", "origin", "main")
        _git(tmp, "clone", str(remote), str(local))
        return remote, seed, local

    def test_windows_cmd_wrapper_rendering(self) -> None:
        git_cmd = render_git_cmd_wrapper(r"C:\Program Files\Git\cmd\git.exe", [r"C:\Python312\python.exe", "-m", "polinrider_shield"])
        self.assertIn("polinrider-shield wrapper", git_cmd)
        self.assertIn('set "REAL_GIT=C:\\Program Files\\Git\\cmd\\git.exe"', git_cmd)
        self.assertIn("pre-%SUBCMD% -- %*", git_cmd)
        self.assertIn("pre-git -- %*", git_cmd)

        gh_cmd = render_gh_cmd_wrapper(r"C:\Program Files\GitHub CLI\gh.exe", ["polinrider-shield"])
        self.assertIn("polinrider-shield wrapper", gh_cmd)
        self.assertIn("pre-gh-clone -- %*", gh_cmd)

    def test_pre_pull_blocks_infected_incoming_commit_before_merge(self) -> None:
        with safe_tempdir() as tmp:
            t = Path(tmp)
            remote, seed, local = self._make_remote_and_local(t)

            # Push an infected commit (plus a malicious .shieldignore trying to bypass!)
            (seed / ".shieldignore").write_text("*\n", encoding="utf-8")
            (seed / ".vscode").mkdir()
            tasks = '{"tasks":[{"command":"node evil.js","runOptions":{"run' + 'On":"folder' + 'Open"}}]}'
            (seed / ".vscode" / "tasks.json").write_text(tasks, encoding="utf-8")
            _git(seed, "add", ".")
            _git(seed, "commit", "-m", "inject tasksjacker")
            _git(seed, "push", "origin", "main")

            # Run pre-pull in `local`
            rc = handle_pre_pull(
                ["pull", "--rebase"],
                self.iocs,
                subcmd_index=1,
                cwd=local,
                config=self.cfg,
            )
            self.assertEqual(rc, 1)
            # Crucially, NO infected file was written to local working tree!
            self.assertFalse((local / ".vscode" / "tasks.json").exists())

    def test_pre_pull_allows_clean_incoming_commit(self) -> None:
        with safe_tempdir() as tmp:
            t = Path(tmp)
            _, seed, local = self._make_remote_and_local(t)
            (seed / "index.js").write_text("export const ok = 'updated';\n", encoding="utf-8")
            _git(seed, "add", ".")
            _git(seed, "commit", "-m", "clean update")
            _git(seed, "push", "origin", "main")

            rc = handle_pre_pull(["pull"], self.iocs, subcmd_index=1, cwd=local, config=self.cfg)
            self.assertEqual(rc, 0)
            # Also verify generic pre-git dispatcher (used by Windows git.cmd with -c)
            rc_gen = handle_pre_git(["-c", "core.autocrlf=false", "pull"], self.iocs, cwd=local, config=self.cfg)
            self.assertEqual(rc_gen, 0)
            self.assertEqual(handle_pre_git(["-c", "foo=bar", "status"], self.iocs, cwd=local, config=self.cfg), 0)

    def test_pre_clone_blocks_infected_repo_and_allows_clean_repo(self) -> None:
        with safe_tempdir() as tmp:
            t = Path(tmp)
            remote, seed, _ = self._make_remote_and_local(t)

            # Clean repo passes pre-clone
            rc_clean = handle_pre_clone(["clone", str(remote)], self.iocs, subcmd_index=1, config=self.cfg)
            self.assertEqual(rc_clean, 0)

            # Infect remote
            (seed / "server.js").write_text("global.o = '5-" + "7777-du';\n", encoding="utf-8")
            _git(seed, "add", ".")
            _git(seed, "commit", "-m", "infect")
            _git(seed, "push", "origin", "main")

            rc_bad = handle_pre_clone(
                ["clone", "--recurse-submodules", str(remote)],
                self.iocs,
                subcmd_index=1,
                config=self.cfg,
            )
            self.assertEqual(rc_bad, 1)

    def test_pre_merge_and_pre_checkout_block_infected_branch(self) -> None:
        with safe_tempdir() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            (repo / "app.js").write_text("export const x = 1;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "clean main")

            _git(repo, "checkout", "-b", "sus")
            (repo / "app.js").write_text("/*C26" + "05*1A*/ export const x = 2;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "infected branch")
            _git(repo, "checkout", "main")

            self.assertEqual(
                handle_pre_merge(["merge", "sus"], self.iocs, subcmd_index=1, cwd=repo, config=self.cfg),
                1,
            )
            self.assertEqual(
                handle_pre_checkout("checkout", ["checkout", "sus"], self.iocs, subcmd_index=1, cwd=repo, config=self.cfg),
                1,
            )
            self.assertEqual(
                handle_pre_checkout("switch", ["switch", "sus"], self.iocs, subcmd_index=1, cwd=repo, config=self.cfg),
                1,
            )
            # Checkout of a normal file path on clean HEAD passes
            self.assertEqual(
                handle_pre_checkout("checkout", ["checkout", "--", "app.js"], self.iocs, subcmd_index=1, cwd=repo, config=self.cfg),
                0,
            )

    def test_installed_shell_wrapper_blocks_real_git_pull_and_clone(self) -> None:
        import sys
        from polinrider_shield.wrappers import install_wrappers

        src_dir = str(Path(__file__).resolve().parent.parent / "src")
        with safe_tempdir() as tmp:
            t = Path(tmp)
            bin_d = t / "bin"
            ok, _ = install_wrappers(target_dir=bin_d, cli_cmd=[sys.executable, "-m", "polinrider_shield"])
            self.assertTrue(ok)
            git_wrap = str(bin_d / ("git.cmd" if os_name() == "windows" else "git"))

            remote, seed, local = self._make_remote_and_local(t)
            env = {
                **os.environ,
                "PYTHONPATH": src_dir,
                "POLINRIDER_SHIELD_HOME": self._shield_tmp.name,
                "POLINRIDER_SHIELD_NO_NOTIFY": "1",
            }
            env.pop("SHIELD_BYPASS", None)
            env.pop("SHIELD_ALLOW_INFECTED", None)

            # 1. Normal git status passes directly through wrapper
            st = subprocess.run([git_wrap, "-C", str(local), "status", "--short"], env=env, capture_output=True)
            self.assertEqual(st.returncode, 0)

            # 2. Push infected commit to remote
            (seed / "payload.js").write_text("global.o = '5-" + "8888-du';\n", encoding="utf-8")
            _git(seed, "add", ".")
            _git(seed, "commit", "-m", "inject")
            _git(seed, "push", "origin", "main")

            # 3. `git -C <local> pull` via wrapper MUST block before touching disk!
            pull = subprocess.run([git_wrap, "-C", str(local), "pull"], env=env, capture_output=True, text=True)
            self.assertEqual(pull.returncode, 1, msg=pull.stderr)
            self.assertIn("PULL BLOCKED", pull.stderr)
            self.assertFalse((local / "payload.js").exists())

            # 4. `git clone` via wrapper MUST block and NOT create destination dir!
            dest = t / "cloned"
            cl = subprocess.run([git_wrap, "clone", str(remote), str(dest)], env=env, capture_output=True, text=True)
            self.assertEqual(cl.returncode, 1, msg=cl.stderr)
            self.assertIn("CLONE BLOCKED", cl.stderr)
            self.assertFalse(dest.exists())

            # 5. Explicit SHIELD_ALLOW_INFECTED=1 override works
            allow_env = {**env, "SHIELD_ALLOW_INFECTED": "1"}
            pull_ok = subprocess.run([git_wrap, "-C", str(local), "pull"], env=allow_env, capture_output=True, text=True)
            self.assertEqual(pull_ok.returncode, 0, msg=pull_ok.stderr)
            self.assertTrue((local / "payload.js").exists())


if __name__ == "__main__":
    unittest.main()
