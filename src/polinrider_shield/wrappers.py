"""PATH wrappers and pre-execution scanners for git (clone/pull/merge/checkout/switch) and gh (repo clone)."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from .config import (
    ShieldConfig,
    bin_dir,
    find_real_binary,
    is_wrapper_file,
    load_ignore_rules,
    run_cmd,
    shield_cli_command,
)
from .daemon import log_alert, send_notification
from .iocs import IOCBundle
from .models import Finding
from .reporting import format_findings_text
from .scanner import GITHUB_SLUG_RE, scan_commit_diff, scan_commits

GIT_WRAPPER_TEMPLATE = """#!/bin/sh
# polinrider-shield wrapper for `git`
# Scans repositories BEFORE clone, pull, merge, checkout, or switch writes infected files to disk.
# All other git commands pass directly through to the real git binary with zero overhead.
# Override for a single command: SHIELD_ALLOW_INFECTED=1 git <args>

REAL_GIT={real_git}
if [ ! -x "$REAL_GIT" ]; then
    REAL_GIT="/usr/bin/git"
fi

if [ "${{SHIELD_BYPASS:-0}}" = "1" ] || [ "${{SHIELD_ALLOW_INFECTED:-0}}" = "1" ]; then
    exec "$REAL_GIT" "$@"
fi

# Locate the git subcommand while skipping global flags (-C dir, -c k=v, --git-dir dir, ...).
subcmd=""
skip_next=0
subcmd_idx=0
i=0
for arg in "$@"; do
    i=$((i + 1))
    if [ "$skip_next" = "1" ]; then
        skip_next=0
        continue
    fi
    case "$arg" in
        -C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env)
            skip_next=1
            ;;
        -*)
            ;;
        *)
            subcmd="$arg"
            subcmd_idx=$i
            break
            ;;
    esac
done

case "$subcmd" in
    clone|pull|merge|checkout|switch)
        {shield_cmd} "pre-$subcmd" --subcmd-index "$subcmd_idx" -- "$@" || exit 1
        ;;
esac

exec "$REAL_GIT" "$@"
"""

GH_WRAPPER_TEMPLATE = """#!/bin/sh
# polinrider-shield wrapper for `gh`
# Scans GitHub repositories BEFORE `gh repo clone` writes files to your workspace.
# All other gh commands pass directly through to the real gh binary with zero overhead.
# Override for a single command: SHIELD_ALLOW_INFECTED=1 gh repo clone <repo>

REAL_GH={real_gh}
if [ ! -x "$REAL_GH" ]; then
    REAL_GH="/usr/bin/gh"
fi

if [ "${{SHIELD_BYPASS:-0}}" = "1" ] || [ "${{SHIELD_ALLOW_INFECTED:-0}}" = "1" ]; then
    exec "$REAL_GH" "$@"
fi

if [ "${{1:-}}" = "repo" ] && [ "${{2:-}}" = "clone" ]; then
    {shield_cmd} pre-gh-clone -- "$@" || exit 1
fi

exec "$REAL_GH" "$@"
"""


def install_wrappers(
    *,
    target_dir: Path | None = None,
    cli_cmd: Sequence[str] | None = None,
) -> tuple[bool, str]:
    bdir = target_dir or bin_dir()
    bdir.mkdir(parents=True, exist_ok=True)
    cmd = list(cli_cmd) if cli_cmd is not None else shield_cli_command()
    shield_cmd = " ".join(shlex.quote(p) for p in cmd)

    real_git = find_real_binary("git")
    real_gh = find_real_binary("gh")

    git_wrapper = bdir / "git"
    if git_wrapper.exists() and not is_wrapper_file(git_wrapper):
        return False, f"Refusing to overwrite non-shield executable at {git_wrapper}"
    git_wrapper.write_text(
        GIT_WRAPPER_TEMPLATE.format(real_git=shlex.quote(real_git), shield_cmd=shield_cmd),
        encoding="utf-8",
        newline="\n",
    )
    os.chmod(git_wrapper, 0o755)

    installed = [str(git_wrapper)]
    if os.path.exists(real_gh) or real_gh != "gh":
        gh_wrapper = bdir / "gh"
        if not gh_wrapper.exists() or is_wrapper_file(gh_wrapper):
            gh_wrapper.write_text(
                GH_WRAPPER_TEMPLATE.format(real_gh=shlex.quote(real_gh), shield_cmd=shield_cmd),
                encoding="utf-8",
                newline="\n",
            )
            os.chmod(gh_wrapper, 0o755)
            installed.append(str(gh_wrapper))

    path_entries = [os.path.normpath(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    norm_bdir = os.path.normpath(str(bdir))
    in_path = norm_bdir in path_entries
    note = "" if in_path else f" Note: add {bdir} before /usr/bin in your PATH."
    return True, f"Installed PATH wrappers: {', '.join(installed)}.{note}"


def uninstall_wrappers(*, target_dir: Path | None = None) -> tuple[bool, str]:
    bdir = target_dir or bin_dir()
    removed: list[str] = []
    for name in ("git", "gh"):
        p = bdir / name
        if p.exists() and is_wrapper_file(p):
            p.unlink()
            removed.append(str(p))
    if not removed:
        return True, f"No polinrider-shield wrappers found in {bdir}."
    return True, f"Removed wrappers: {', '.join(removed)}."


def wrappers_status(*, target_dir: Path | None = None) -> dict[str, object]:
    bdir = target_dir or bin_dir()
    git_p = bdir / "git"
    gh_p = bdir / "gh"
    path_entries = [os.path.normpath(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    norm_bdir = os.path.normpath(str(bdir))
    git_first = False
    for entry in path_entries:
        cand = Path(entry) / "git"
        if cand.exists() and os.access(cand, os.X_OK):
            git_first = is_wrapper_file(cand)
            break
    return {
        "bin_dir": str(bdir),
        "git_wrapper_installed": is_wrapper_file(git_p),
        "gh_wrapper_installed": is_wrapper_file(gh_p),
        "bin_dir_in_path": norm_bdir in path_entries,
        "git_wrapper_active_on_path": git_first,
        "real_git": find_real_binary("git"),
        "real_gh": find_real_binary("gh"),
    }


# ---------------------------------------------------------------------------
# Argument parsers for intercepted Git & gh subcommands
# ---------------------------------------------------------------------------

def split_git_argv(argv: Sequence[str], subcmd_index: int | None) -> tuple[list[str], str, list[str]]:
    """Split full git argv into (global_args, subcmd, subcmd_args)."""
    items = list(argv)
    if items and items[0] == "--":
        items = items[1:]
    if subcmd_index is not None and 1 <= subcmd_index <= len(items):
        return items[: subcmd_index - 1], items[subcmd_index - 1], items[subcmd_index:]
    # Fallback scan if subcmd_index wasn't supplied
    skip_next = False
    for idx, arg in enumerate(items):
        if skip_next:
            skip_next = False
            continue
        if arg in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"):
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return items[:idx], arg, items[idx + 1 :]
    return items, "", []


def parse_git_clone_args(argv: Sequence[str]) -> tuple[str | None, str | None]:
    """Extract (url, branch) from arguments passed after `git clone`.

    Carefully handles optional-value flags like `--recurse-submodules` (which does NOT
    consume a separate next token!) and joined short flags like `-bmain`.
    """
    value_opts = {
        "-b", "--branch", "-o", "--origin", "-u", "--upload-pack",
        "--reference", "--reference-if-able", "--separate-git-dir",
        "--depth", "--shallow-since", "--shallow-exclude", "--filter",
        "-j", "--jobs", "-c", "--config", "--server-option", "--template",
        "--bundle-uri", "--revision",
    }
    branch: str | None = None
    positionals: list[str] = []
    i = 0
    end_opts = False
    while i < len(argv):
        a = argv[i]
        if not end_opts and a in ("-h", "--help"):
            return None, None
        if not end_opts and a == "--":
            end_opts = True
            i += 1
            continue
        if not end_opts and a.startswith("-"):
            if a in ("-b", "--branch") and i + 1 < len(argv):
                branch = argv[i + 1]
                i += 2
                continue
            if a.startswith("--branch="):
                branch = a.split("=", 1)[1]
                i += 1
                continue
            if a.startswith("-b") and len(a) > 2:
                branch = a[2:]
                i += 1
                continue
            if "=" in a:
                i += 1
                continue
            if a in value_opts and i + 1 < len(argv):
                i += 2
                continue
            i += 1
            continue
        positionals.append(a)
        i += 1
    url = positionals[0] if positionals else None
    return url, branch


def parse_gh_repo_clone_args(argv: Sequence[str]) -> tuple[str | None, str | None]:
    """Extract (repo_or_url, branch) from `gh repo clone ...` arguments."""
    items = list(argv)
    if items and items[0] == "--":
        items = items[1:]
    if len(items) >= 2 and items[0] == "repo" and items[1] == "clone":
        items = items[2:]

    gh_value_opts = {"-u", "--upstream-remote-name"}
    repo: str | None = None
    git_flags: list[str] = []
    i = 0
    while i < len(items):
        a = items[i]
        if a in ("-h", "--help"):
            return None, None
        if a == "--":
            git_flags = items[i + 1 :]
            break
        if a.startswith("-"):
            if a in gh_value_opts and i + 1 < len(items):
                i += 2
                continue
            i += 1
            continue
        if repo is None:
            repo = a
        i += 1

    branch: str | None = None
    if git_flags:
        _, branch = parse_git_clone_args([*git_flags, "placeholder-url"])
    return repo, branch


def parse_git_pull_args(argv: Sequence[str]) -> tuple[list[str], str | None, list[str], bool]:
    """Parse `git pull` args into (fetch_flags, remote, refspecs, skip_scan)."""
    fetch_value_opts = {
        "--depth", "--shallow-since", "--shallow-exclude",
        "--negotiation-tip", "-o", "--server-option",
        "-j", "--jobs", "--upload-pack", "--refmap",
    }
    fetch_bool_opts = {
        "--tags", "--no-tags", "--all", "--prune", "-p",
        "--unshallow", "--update-shallow", "-4", "--ipv4", "-6", "--ipv6",
        "-f", "--force",
    }
    merge_only_value_opts = {
        "-s", "--strategy", "-X", "--strategy-option", "--cleanup",
    }

    fetch_flags: list[str] = []
    positionals: list[str] = []
    i = 0
    end_opts = False
    while i < len(argv):
        a = argv[i]
        if not end_opts and a in ("-h", "--help"):
            return [], None, [], True
        if not end_opts and a == "--":
            end_opts = True
            i += 1
            continue
        if not end_opts and a.startswith("-"):
            if a in fetch_value_opts and i + 1 < len(argv):
                fetch_flags.extend([a, argv[i + 1]])
                i += 2
                continue
            if any(a.startswith(f"{opt}=") for opt in fetch_value_opts):
                fetch_flags.append(a)
                i += 1
                continue
            if a in fetch_bool_opts:
                fetch_flags.append(a)
                i += 1
                continue
            if a in merge_only_value_opts and i + 1 < len(argv):
                i += 2
                continue
            i += 1
            continue
        positionals.append(a)
        i += 1

    remote = positionals[0] if positionals else None
    refspecs = positionals[1:] if len(positionals) > 1 else []
    return fetch_flags, remote, refspecs, False


def parse_git_merge_args(argv: Sequence[str]) -> tuple[list[str], bool]:
    """Extract target commit-ishes from `git merge` args; returns (targets, skip_scan)."""
    value_opts = {
        "-s", "--strategy", "-X", "--strategy-option",
        "-m", "--message", "-F", "--file", "--cleanup", "--into-name",
    }
    skip_flags = {"-h", "--help", "--abort", "--continue", "--quit"}
    targets: list[str] = []
    i = 0
    end_opts = False
    while i < len(argv):
        a = argv[i]
        if not end_opts and a in skip_flags:
            return [], True
        if not end_opts and a == "--":
            end_opts = True
            i += 1
            continue
        if not end_opts and a.startswith("-"):
            if a in value_opts and i + 1 < len(argv):
                i += 2
                continue
            i += 1
            continue
        targets.append(a)
        i += 1
    return targets, False


def parse_git_checkout_args(subcmd: str, argv: Sequence[str]) -> tuple[str | None, bool]:
    """Extract target commit-ish from `git checkout` or `git switch` args.

    Returns (target_rev_or_none, skip_scan). Path-only checkouts (`git checkout -- file`)
    and new branches starting from HEAD (`git checkout -b feat`) return (None, True).
    """
    value_opts = {
        "-b", "-B", "-c", "-C", "--create", "--force-create",
        "--orphan", "--conflict", "--pathspec-from-file",
    }
    skip_flags = {"-h", "--help", "--ours", "--theirs", "-p", "--patch"}

    creating_branch = False
    positionals: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in skip_flags:
            return None, True
        if a == "--":
            # Anything after `--` is pathspecs, not a commit-ish.
            break
        if a == "-":
            positionals.append("@{-1}")
            i += 1
            continue
        if a.startswith("-"):
            if a in ("-b", "-B", "-c", "-C", "--create", "--force-create"):
                creating_branch = True
                if i + 1 < len(argv):
                    i += 2
                    continue
            elif a.startswith(("--create=", "--force-create=")):
                creating_branch = True
                i += 1
                continue
            elif a in value_opts and i + 1 < len(argv):
                i += 2
                continue
            i += 1
            continue
        positionals.append(a)
        i += 1

    if not positionals:
        return None, True
    # When creating a branch (`git checkout -b new start-point`), the first remaining positional is start-point.
    # Otherwise, the first positional might be a branch/commit OR a file path; caller verifies via rev-parse.
    _ = (subcmd, creating_branch)
    return positionals[0], False


# ---------------------------------------------------------------------------
# Pre-execution scan handlers
# ---------------------------------------------------------------------------

def _report_blocked(
    action: str,
    target: str,
    findings: Sequence[Finding],
    override_hint: str,
    *,
    notify_enabled: bool = True,
) -> int:
    print(f"\n*** POLINRIDER SHIELD: {action.upper()} BLOCKED ({target}) ***", file=sys.stderr)
    for line in format_findings_text(findings, indent="  ", limit=20, color=False):
        print(line, file=sys.stderr)
    print("\nNo infected files were written to your working tree.", file=sys.stderr)
    print("If you intentionally need to inspect this repo for forensics, override with:", file=sys.stderr)
    print(f"  SHIELD_ALLOW_INFECTED=1 {override_hint}\n", file=sys.stderr)

    log_alert([f"{action} blocked ({target}): {f.rule_id} {f.path}: {f.reason}" for f in findings[:5]])
    send_notification(
        f"PolinRider Shield Blocked Git {action.title()}!",
        f"{target} contains {len(findings)} malware indicator(s). Operation aborted before touching workspace.",
        enabled=notify_enabled,
    )
    return 1


def scan_url_before_clone(
    url: str,
    iocs: IOCBundle,
    *,
    branch: str | None = None,
    max_file_bytes: int = 2_000_000,
) -> list[Finding] | None:
    """Bare shallow-clone into a temp directory and scan blobs before touching the workspace."""
    ignore = load_ignore_rules(None)  # Never trust untrusted repo's .shieldignore
    real_git = find_real_binary("git")
    with tempfile.TemporaryDirectory(prefix="polinrider-preclone-") as tmp:
        git_dir = Path(tmp) / "repo.git"
        cmd = [
            real_git,
            "-c", "core.fsmonitor=",
            "-c", "core.hooksPath=/dev/null",
            "clone", "-q", "--bare", "--depth", "1", "--single-branch",
        ]
        if branch:
            cmd += ["--branch", branch]
        cmd += ["--", url, str(git_dir)]
        proc = subprocess.run(
            cmd,
            env={**os.environ, "SHIELD_BYPASS": "1"},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.returncode != 0:
            # Let the real git/gh command show its normal auth/network/typo error.
            return None
        revs = run_cmd("git", "for-each-ref", "--format=%(refname)", "refs/heads", cwd=git_dir).split()
        if not revs:
            return []
        per_rev, _, _ = scan_commits(
            git_dir, revs, iocs, ignore=ignore, max_file_bytes=max_file_bytes
        )
        findings: list[Finding] = []
        for ref, hits in per_rev.items():
            br = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ref
            for h in hits:
                findings.append(
                    Finding(
                        path=h.path,
                        rule_id=h.rule_id,
                        rule_name=h.rule_name,
                        severity=h.severity,
                        reason=h.reason,
                        remediation=h.remediation,
                        line=h.line,
                        branch=br,
                    )
                )
        return findings


def handle_pre_clone(
    argv: Sequence[str],
    iocs: IOCBundle,
    *,
    subcmd_index: int | None = None,
    config: ShieldConfig | None = None,
) -> int:
    cfg = config or ShieldConfig.load()
    if "clone" not in cfg.intercept_commands:
        return 0
    if subcmd_index is not None:
        _, _, clone_args = split_git_argv(argv, subcmd_index)
    else:
        clone_args = list(argv[1:] if argv and argv[0] == "--" else argv)

    url, branch = parse_git_clone_args(clone_args)
    if not url:
        return 0

    print(f"[polinrider-shield] Scanning {url} before cloning...", file=sys.stderr)
    findings = scan_url_before_clone(url, iocs, branch=branch, max_file_bytes=cfg.max_file_bytes)
    if findings is None:
        return 0
    if not findings:
        print(f"[polinrider-shield] Pre-clone scan clean ({url}). Proceeding...", file=sys.stderr)
        return 0
    return _report_blocked(
        "clone",
        url,
        findings,
        f"git clone {url}",
        notify_enabled=cfg.desktop_notifications,
    )


def handle_pre_gh_clone(
    argv: Sequence[str],
    iocs: IOCBundle,
    *,
    config: ShieldConfig | None = None,
) -> int:
    cfg = config or ShieldConfig.load()
    if "clone" not in cfg.intercept_commands:
        return 0
    repo, branch = parse_gh_repo_clone_args(argv)
    if not repo:
        return 0
    url = f"https://github.com/{repo}.git" if GITHUB_SLUG_RE.fullmatch(repo) else repo
    print(f"[polinrider-shield] Scanning {repo} before cloning...", file=sys.stderr)
    findings = scan_url_before_clone(url, iocs, branch=branch, max_file_bytes=cfg.max_file_bytes)
    if findings is None:
        return 0
    if not findings:
        print(f"[polinrider-shield] Pre-clone scan clean ({repo}). Proceeding...", file=sys.stderr)
        return 0
    return _report_blocked(
        "clone",
        repo,
        findings,
        f"gh repo clone {repo}",
        notify_enabled=cfg.desktop_notifications,
    )


def _resolve_repo_root(global_args: Sequence[str], cwd: str | Path | None = None) -> Path | None:
    proc = run_cmd(
        "git",
        *global_args,
        "-c", "core.fsmonitor=",
        "-c", "core.hooksPath=/dev/null",
        "rev-parse",
        "--show-toplevel",
        cwd=cwd,
        ok=False,
    )
    if proc.returncode != 0:
        return None
    out = proc.stdout.decode(errors="replace").strip()
    return Path(out) if out else None


def _read_mergeable_fetch_heads(
    repo_root: Path,
    global_args: Sequence[str],
) -> list[str]:
    proc = run_cmd(
        "git",
        *global_args,
        "-c", "core.fsmonitor=",
        "-c", "core.hooksPath=/dev/null",
        "rev-parse",
        "--git-path",
        "FETCH_HEAD",
        cwd=repo_root,
        ok=False,
    )
    if proc.returncode != 0:
        return []
    fh_rel = proc.stdout.decode(errors="replace").strip()
    fh_path = Path(fh_rel)
    if not fh_path.is_absolute():
        fh_path = repo_root / fh_path
    if not fh_path.is_file():
        return []

    shas: list[str] = []
    try:
        content = fh_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    for line in content.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        sha = parts[0].strip()
        flag = parts[1].strip()
        if flag == "not-for-merge":
            continue
        if re.fullmatch(r"[0-9a-fA-F]{40,64}", sha):
            shas.append(sha)

    if not shas:
        # Fallback (e.g. `git pull --all` where FETCH_HEAD marks all entries not-for-merge)
        up = run_cmd(
            "git",
            *global_args,
            "rev-parse",
            "--verify",
            "-q",
            "@{upstream}",
            cwd=repo_root,
            ok=False,
        )
        if up.returncode == 0:
            sha = up.stdout.decode(errors="replace").strip()
            if sha:
                shas.append(sha)
    return list(dict.fromkeys(shas))


def handle_pre_pull(
    argv: Sequence[str],
    iocs: IOCBundle,
    *,
    subcmd_index: int | None = None,
    cwd: str | Path | None = None,
    config: ShieldConfig | None = None,
) -> int:
    """Fetch incoming commits into Git's object DB and scan BEFORE `git pull` touches the working tree."""
    cfg = config or ShieldConfig.load()
    if "pull" not in cfg.intercept_commands:
        return 0
    global_args, _, pull_args = split_git_argv(argv, subcmd_index)
    fetch_flags, remote, refspecs, skip_scan = parse_git_pull_args(pull_args)
    if skip_scan:
        return 0

    repo_root = _resolve_repo_root(global_args, cwd=cwd)
    if repo_root is None:
        return 0

    # Sanitize refspecs with `src:dst` so pre-fetch never mutates a local branch ref.
    safe_refspecs = [r.split(":", 1)[0] for r in refspecs if r.split(":", 1)[0]]

    real_git = find_real_binary("git")
    fetch_cmd = [
        real_git,
        *global_args,
        "-c", "core.fsmonitor=",
        "-c", "core.hooksPath=/dev/null",
        "fetch",
        "--quiet",
        *fetch_flags,
    ]
    if remote:
        fetch_cmd.append(remote)
        fetch_cmd.extend(safe_refspecs)

    print("[polinrider-shield] Pre-fetching and scanning incoming commits before pull...", file=sys.stderr)
    proc = subprocess.run(
        fetch_cmd,
        cwd=str(cwd) if cwd is not None else None,
        env={**os.environ, "SHIELD_BYPASS": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        # Let real `git pull` report auth/offline/remote errors naturally.
        return 0

    targets = _read_mergeable_fetch_heads(repo_root, global_args)
    if not targets:
        return 0

    head_probe = run_cmd(
        "git", *global_args, "rev-parse", "--verify", "-q", "HEAD", cwd=repo_root, ok=False
    )
    head_sha = head_probe.stdout.decode(errors="replace").strip() if head_probe.returncode == 0 else None

    # Never trust untrusted incoming .shieldignore!
    ignore = load_ignore_rules(None)
    findings: list[Finding] = []
    for sha in targets:
        if head_sha and sha == head_sha:
            continue
        rep = scan_commit_diff(
            repo_root,
            head_sha,
            sha,
            iocs,
            ignore=ignore,
            max_file_bytes=cfg.max_file_bytes,
            git_global_args=global_args,
        )
        findings.extend(rep.findings)

    if not findings:
        print("[polinrider-shield] Pre-pull scan clean. Proceeding with pull...", file=sys.stderr)
        return 0

    label = f"{remote} {' '.join(refspecs)}".strip() if remote else repo_root.name
    return _report_blocked(
        "pull",
        label,
        findings,
        f"git pull {' '.join(pull_args)}".strip(),
        notify_enabled=cfg.desktop_notifications,
    )


def handle_pre_merge(
    argv: Sequence[str],
    iocs: IOCBundle,
    *,
    subcmd_index: int | None = None,
    cwd: str | Path | None = None,
    config: ShieldConfig | None = None,
) -> int:
    """Scan incoming commits BEFORE `git merge` writes anything to the working tree."""
    cfg = config or ShieldConfig.load()
    if "merge" not in cfg.intercept_commands:
        return 0
    global_args, _, merge_args = split_git_argv(argv, subcmd_index)
    targets, skip_scan = parse_git_merge_args(merge_args)
    if skip_scan:
        return 0

    repo_root = _resolve_repo_root(global_args, cwd=cwd)
    if repo_root is None:
        return 0

    if not targets:
        targets = ["FETCH_HEAD"]

    head_probe = run_cmd(
        "git", *global_args, "rev-parse", "--verify", "-q", "HEAD", cwd=repo_root, ok=False
    )
    head_sha = head_probe.stdout.decode(errors="replace").strip() if head_probe.returncode == 0 else None

    ignore = load_ignore_rules(None)
    findings: list[Finding] = []
    for target in targets:
        tp = run_cmd(
            "git", *global_args, "rev-parse", "--verify", "-q", f"{target}^{{commit}}", cwd=repo_root, ok=False
        )
        if tp.returncode != 0:
            continue
        target_sha = tp.stdout.decode(errors="replace").strip()
        if head_sha and target_sha == head_sha:
            continue
        rep = scan_commit_diff(
            repo_root,
            head_sha,
            target_sha,
            iocs,
            ignore=ignore,
            max_file_bytes=cfg.max_file_bytes,
            git_global_args=global_args,
        )
        findings.extend(rep.findings)

    if not findings:
        return 0

    return _report_blocked(
        "merge",
        ", ".join(targets),
        findings,
        f"git merge {' '.join(merge_args)}".strip(),
        notify_enabled=cfg.desktop_notifications,
    )


def handle_pre_checkout(
    subcmd: str,
    argv: Sequence[str],
    iocs: IOCBundle,
    *,
    subcmd_index: int | None = None,
    cwd: str | Path | None = None,
    config: ShieldConfig | None = None,
) -> int:
    """Scan target branch/commit BEFORE `git checkout` or `git switch` touches the working tree."""
    cfg = config or ShieldConfig.load()
    if subcmd not in cfg.intercept_commands:
        return 0
    global_args, _, sub_args = split_git_argv(argv, subcmd_index)
    target, skip_scan = parse_git_checkout_args(subcmd, sub_args)
    if skip_scan or not target:
        return 0

    repo_root = _resolve_repo_root(global_args, cwd=cwd)
    if repo_root is None:
        return 0

    tp = run_cmd(
        "git", *global_args, "rev-parse", "--verify", "-q", f"{target}^{{commit}}", cwd=repo_root, ok=False
    )
    if tp.returncode != 0:
        # Probably a file path checkout or typo — let real git handle it.
        return 0
    target_sha = tp.stdout.decode(errors="replace").strip()

    head_probe = run_cmd(
        "git", *global_args, "rev-parse", "--verify", "-q", "HEAD", cwd=repo_root, ok=False
    )
    head_sha = head_probe.stdout.decode(errors="replace").strip() if head_probe.returncode == 0 else None
    if head_sha and target_sha == head_sha:
        return 0

    ignore = load_ignore_rules(None)
    rep = scan_commit_diff(
        repo_root,
        head_sha,
        target_sha,
        iocs,
        ignore=ignore,
        max_file_bytes=cfg.max_file_bytes,
        git_global_args=global_args,
    )
    if not rep.findings:
        return 0

    return _report_blocked(
        subcmd,
        target,
        rep.findings,
        f"git {subcmd} {' '.join(sub_args)}".strip(),
        notify_enabled=cfg.desktop_notifications,
    )
