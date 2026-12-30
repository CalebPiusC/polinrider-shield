"""Global Git hooks guard (`core.hooksPath`) with safe chaining to repository-local hooks."""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from pathlib import Path
from typing import Sequence

from .config import HOOK_MARKER, ShieldConfig, hooks_dir, load_ignore_rules, rmtree_safe, run_cmd, shield_cli_command
from .daemon import log_alert, send_notification
from .iocs import IOCBundle
from .models import Finding
from .reporting import format_findings_text
from .scanner import ZERO_OID, scan_commit_diff, scan_commits, scan_staged

ALL_GIT_HOOKS = (
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "post-rewrite",
    "pre-push",
    "pre-auto-gc",
    "sendemail-validate",
    "pre-receive",
    "update",
    "post-receive",
    "post-update",
    "push-to-checkout",
)

ACTIVE_SHIELD_HOOKS = frozenset({
    "pre-commit",
    "pre-merge-commit",
    "pre-push",
    "post-checkout",
    "post-merge",
    "post-rewrite",
})

BLOCKING_HOOKS = frozenset({"pre-commit", "pre-merge-commit", "pre-push"})


def _render_hook_shim(name: str, cli_cmd: Sequence[str]) -> str:
    # Normalize backslashes to forward slashes so Git for Windows' bundled MSYS2 /bin/sh resolves executables cleanly.
    normalized_cmd = [part.replace("\\", "/") if os.name == "nt" else part for part in cli_cmd]
    cmd_str = " ".join(shlex.quote(part) for part in normalized_cmd)
    header = (
        "#!/bin/sh\n"
        f"{HOOK_MARKER} ({name}). Remove with: polinrider-shield guard --off\n"
        f'own="$(git rev-parse --git-common-dir 2>/dev/null)/hooks/{name}"\n'
    )
    if name not in ACTIVE_SHIELD_HOOKS:
        return (
            header
            + 'if [ -x "$own" ]; then exec "$own" "$@"; fi\n'
            + "exit 0\n"
        )

    if name in ("pre-push", "post-rewrite"):
        return (
            header
            + 'input="$(cat)"\n'
            + 'if [ "${SHIELD_ALLOW_INFECTED:-0}" != "1" ]; then\n'
            + f'  if [ -n "$input" ]; then\n'
            + f'    printf "%s\\n" "$input" | {cmd_str} hook {name} "$@" || exit 1\n'
            + f"  else\n"
            + f'    {cmd_str} hook {name} "$@" </dev/null || exit 1\n'
            + f"  fi\n"
            + "fi\n"
            + 'if [ -x "$own" ]; then\n'
            + '  if [ -n "$input" ]; then\n'
            + '    printf "%s\\n" "$input" | "$own" "$@"; exit $?\n'
            + "  else\n"
            + '    "$own" "$@" </dev/null; exit $?\n'
            + "  fi\n"
            + "fi\n"
            + "exit 0\n"
        )

    return (
        header
        + 'if [ "${SHIELD_ALLOW_INFECTED:-0}" != "1" ]; then\n'
        + f'  {cmd_str} hook {name} "$@" || exit 1\n'
        + "fi\n"
        + 'if [ -x "$own" ]; then exec "$own" "$@"; fi\n'
        + "exit 0\n"
    )


def current_global_hooks_path() -> str:
    proc = run_cmd("git", "config", "--global", "core.hooksPath", ok=False)
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode(errors="replace").strip()


def current_local_hooks_path(cwd: str | Path | None = None) -> str:
    proc = run_cmd("git", "config", "--local", "core.hooksPath", cwd=cwd, ok=False)
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode(errors="replace").strip()


def guard_status() -> dict[str, object]:
    target = str(hooks_dir()).replace(os.sep, "/")
    current = current_global_hooks_path().replace("\\", "/")
    enabled = bool(current) and os.path.normpath(current) == os.path.normpath(target)
    hooks_present = all((hooks_dir() / h).is_file() for h in ACTIVE_SHIELD_HOOKS)
    return {
        "enabled": enabled and hooks_present,
        "configured_path": current,
        "expected_path": target,
        "hooks_present": hooks_present,
        "active_hooks": sorted(ACTIVE_SHIELD_HOOKS),
    }


def enable_guard(*, force: bool = False, cli_cmd: Sequence[str] | None = None) -> tuple[bool, str]:
    hdir = hooks_dir()
    target = str(hdir).replace(os.sep, "/")
    current = current_global_hooks_path()
    if current and os.path.normpath(current) != os.path.normpath(target) and not force:
        return (
            False,
            f"Git already uses a custom global core.hooksPath ({current}). "
            "Nothing was changed. Pass --force to overwrite it.",
        )

    cmd = list(cli_cmd) if cli_cmd is not None else shield_cli_command()
    hdir.mkdir(parents=True, exist_ok=True)
    for name in ALL_GIT_HOOKS:
        hook_file = hdir / name
        hook_file.write_text(_render_hook_shim(name, cmd), encoding="utf-8", newline="\n")
        os.chmod(hook_file, 0o755)

    run_cmd("git", "config", "--global", "core.hooksPath", target)
    return (
        True,
        f"Global Git hooks enabled at {target} (blocks infected pre-commit, pre-merge-commit, pre-push; "
        "audits post-checkout, post-merge, post-rewrite; chains repo-local hooks).",
    )


def disable_guard() -> tuple[bool, str]:
    hdir = hooks_dir()
    target = str(hdir).replace(os.sep, "/")
    current = current_global_hooks_path()
    if current and os.path.normpath(current) == os.path.normpath(target):
        run_cmd("git", "config", "--global", "--unset", "core.hooksPath", ok=False)
    if hdir.exists():
        rmtree_safe(hdir)
    return True, "Global Git hooks disabled."


def execute_hook(
    name: str,
    hook_args: Sequence[str],
    iocs: IOCBundle,
    *,
    cwd: str | Path | None = None,
    stdin_text: str | None = None,
    config: ShieldConfig | None = None,
) -> int:
    """Run the PolinRider Shield check for a Git hook invocation."""
    cfg = config or ShieldConfig.load()
    repo_dir = Path(cwd) if cwd is not None else Path.cwd()
    # Local repo ignore is trusted for local commits/pushes, NOT for incoming merges/checkouts.
    use_project_ignore = name in ("pre-commit", "pre-push")
    ignore = load_ignore_rules(repo_dir if use_project_ignore else None)

    findings: list[Finding] = []
    try:
        if name in ("pre-commit", "pre-merge-commit"):
            report = scan_staged(repo_dir, iocs, ignore=ignore, max_file_bytes=cfg.max_file_bytes)
            findings = report.findings
        elif name == "pre-push":
            raw_in = stdin_text if stdin_text is not None else sys.stdin.read()
            revs: list[tuple[str, str]] = []
            for line in raw_in.splitlines():
                parts = line.split()
                if len(parts) == 4 and set(parts[1]) != {"0"}:
                    local_sha, remote_sha = parts[1], parts[3]
                    revs.append((remote_sha, local_sha))
            for remote_sha, local_sha in revs:
                if set(remote_sha) == {"0"}:
                    # Pushing a new branch: scan full tree of local_sha.
                    per_rev, _, _ = scan_commits(
                        repo_dir, [local_sha], iocs, ignore=ignore, max_file_bytes=cfg.max_file_bytes
                    )
                    findings.extend(per_rev.get(local_sha, []))
                else:
                    rep = scan_commit_diff(
                        repo_dir, remote_sha, local_sha, iocs, ignore=ignore, max_file_bytes=cfg.max_file_bytes
                    )
                    findings.extend(rep.findings)
        elif name == "post-checkout":
            # Git passes: prev_head new_head branch_flag (1=branch checkout, 0=file checkout)
            if len(hook_args) >= 3 and hook_args[2] == "0":
                return 0
            prev_head = hook_args[0] if len(hook_args) >= 1 else ZERO_OID
            new_head = hook_args[1] if len(hook_args) >= 2 else "HEAD"
            rep = scan_commit_diff(
                repo_dir, prev_head, new_head, iocs, ignore=ignore, max_file_bytes=cfg.max_file_bytes
            )
            findings = rep.findings
        elif name == "post-merge":
            rep = scan_commit_diff(
                repo_dir, "ORIG_HEAD", "HEAD", iocs, ignore=ignore, max_file_bytes=cfg.max_file_bytes
            )
            findings = rep.findings
        elif name == "post-rewrite":
            per_rev, _, _ = scan_commits(
                repo_dir, ["HEAD"], iocs, ignore=ignore, max_file_bytes=cfg.max_file_bytes
            )
            findings = per_rev.get("HEAD", [])
        else:
            return 0
    except RuntimeError as exc:
        print(f"[polinrider-shield] Warning: {name} scan could not complete: {exc}", file=sys.stderr)
        return 0

    if not findings:
        return 0

    # Deduplicate findings across multiple refs
    unique: list[Finding] = []
    seen: set[tuple[str, str, int | None]] = set()
    for f in findings:
        k = (f.path, f.rule_id, f.line)
        if k not in seen:
            seen.add(k)
            unique.append(f)

    print(f"\n*** POLINRIDER SHIELD ({name}): INFECTED CODE DETECTED ***", file=sys.stderr)
    for line in format_findings_text(unique, indent="  ", limit=20, color=False):
        print(line, file=sys.stderr)

    alert_lines = [f"{name} ({repo_dir}): {f.rule_id} {f.path}: {f.reason}" for f in unique[:5]]
    log_alert(alert_lines)

    if name in BLOCKING_HOOKS:
        action = "Commit" if "commit" in name else "Push"
        print(f"\n{action} BLOCKED.", file=sys.stderr)
        print("Override (only for intentional forensics): SHIELD_ALLOW_INFECTED=1 git ...", file=sys.stderr)
        send_notification(
            f"PolinRider Shield Blocked Git {action}!",
            f"{len(unique)} indicator(s) blocked in {repo_dir.name}.",
            enabled=cfg.desktop_notifications,
        )
        return 1

    print("\nDO NOT open this folder in an editor or run npm/node in it until cleaned!", file=sys.stderr)
    send_notification(
        f"PolinRider Malware Detected After {name}!",
        f"{len(unique)} indicator(s) found in {repo_dir.name}. Do NOT open in editor or run npm!",
        enabled=cfg.desktop_notifications,
    )
    return 0
