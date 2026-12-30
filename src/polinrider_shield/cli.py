"""Command-line interface for PolinRider Shield."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_WATCHDOG_MINUTES,
    ShieldConfig,
    alerts_log,
    bin_dir,
    custom_iocs_path,
    find_real_binary,
    home_dir,
    os_name,
    shield_home,
)
from .daemon import (
    install_watchdog_daemon,
    run_watchdog,
    uninstall_watchdog_daemon,
    watchdog_daemon_status,
)
from .github_lock import list_push_repos, manage_locks
from .hooks import (
    current_local_hooks_path,
    disable_guard,
    enable_guard,
    execute_hook,
    guard_status,
)
from .host import fast_host_checks
from .iocs import IOCBundle
from .models import ScanReport, Severity
from .reporting import (
    render_machine_json,
    render_machine_text,
    render_reports_json,
    render_reports_sarif,
    render_reports_text,
    render_rules_text,
)
from .rules import all_rules
from .scanner import GITHUB_SLUG_RE, scan_folder, scan_github_repo, scan_history
from .wrappers import (
    handle_pre_checkout,
    handle_pre_clone,
    handle_pre_gh_clone,
    handle_pre_git,
    handle_pre_merge,
    handle_pre_pull,
    install_wrappers,
    path_setup_hint,
    uninstall_wrappers,
    wrappers_status,
)


def _load_iocs(cfg: ShieldConfig, cli_iocs: Sequence[str] = ()) -> IOCBundle:
    extra: list[str] = list(cfg.extra_ioc_files) + list(cli_iocs)
    return IOCBundle.load(extra)


def _write_output(text: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
    else:
        print(text)


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg, args.iocs or ())
    min_sev = Severity.parse(args.min_severity)
    max_bytes = args.max_file_bytes or cfg.max_file_bytes

    raw_targets: list[str] = []
    for t in args.target or ["."]:
        if t == "mine":
            raw_targets.extend(list_push_repos())
        else:
            raw_targets.append(t)

    reports: list[ScanReport] = []
    for target in raw_targets:
        try:
            if os.path.isdir(target):
                rep = scan_folder(
                    target,
                    iocs,
                    use_project_ignore=not args.no_ignore,
                    max_file_bytes=max_bytes,
                )
            elif GITHUB_SLUG_RE.fullmatch(target):
                rep = scan_github_repo(target, iocs, max_file_bytes=max_bytes)
            else:
                rep = ScanReport(target=target, error="not a local folder and not formatted as GitHub owner/repo")
        except RuntimeError as exc:
            rep = ScanReport(target=target, error=str(exc))
        reports.append(rep.filter_severity(min_sev))

    if args.format == "json":
        rendered = render_reports_json(reports)
    elif args.format == "sarif":
        rendered = render_reports_sarif(reports)
    else:
        rendered = render_reports_text(reports)

    _write_output(rendered, args.output)
    has_bad = any(r.infected for r in reports)
    has_err = any(r.error for r in reports)
    return 1 if (has_bad or has_err) else 0


def cmd_history(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg, args.iocs or ())
    min_sev = Severity.parse(args.min_severity)
    max_bytes = args.max_file_bytes or cfg.max_file_bytes

    rep = scan_history(
        args.path,
        iocs,
        ref=args.ref,
        use_project_ignore=not args.no_ignore,
        max_file_bytes=max_bytes,
    ).filter_severity(min_sev)

    if args.format == "json":
        rendered = render_reports_json([rep])
    elif args.format == "sarif":
        rendered = render_reports_sarif([rep])
    else:
        rendered = render_reports_text([rep], max_per_report=100)
        if rep.infected and not args.fail_on_any:
            rendered += (
                "\n\nNote: Historical blobs remain in Git object history after cleanup. "
                "Pass --fail-on-any to make historical findings exit non-zero."
            )

    _write_output(rendered, args.output)
    if rep.error:
        return 1
    if rep.infected and args.fail_on_any:
        return 1
    return 0


def cmd_machine(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg, args.iocs or ())
    min_sev = Severity.parse(args.min_severity)
    scan_root = Path(args.root).expanduser() if args.root else home_dir()

    if args.format == "text":
        print(f"Scanning host indicators and projects under {scan_root} (read-only, npm not executed)...")

    indicators, npm_checked = fast_host_checks(iocs)
    indicators = [i for i in indicators if i.severity >= min_sev]
    project_report = scan_folder(
        scan_root,
        iocs,
        use_project_ignore=not args.no_ignore,
        max_file_bytes=cfg.max_file_bytes,
    ).filter_severity(min_sev)

    if args.format == "json":
        print(render_machine_json(indicators, project_report, npm_checked))
    else:
        print(render_machine_text(indicators, project_report, npm_checked))
    return 1 if (indicators or project_report.infected) else 0


def cmd_watchdog(args: argparse.Namespace) -> int:
    if args.install:
        ok, msg = install_watchdog_daemon(args.interval)
        print(msg)
        return 0 if ok else 1
    if args.uninstall:
        ok, msg = uninstall_watchdog_daemon()
        print(msg)
        return 0 if ok else 1
    if args.status:
        st = watchdog_daemon_status()
        print(json.dumps(st, indent=2))
        return 0

    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg, args.iocs or ())
    indicators, _ = run_watchdog(iocs, cfg)
    if not indicators:
        return 0
    for ind in indicators:
        print(f"[{ind.severity.value.upper()}] {ind.target}: {ind.reason}", file=sys.stderr)
    return 1


def cmd_guard(args: argparse.Namespace) -> int:
    if args.off:
        ok, msg = disable_guard()
        print(msg)
        return 0 if ok else 1
    if args.on:
        ok, msg = enable_guard(force=args.force)
        print(msg)
        return 0 if ok else 1
    st = guard_status()
    if st["enabled"]:
        print(f"Git guard is ON ({st['configured_path']}).")
    else:
        print("Git guard is OFF. Turn it on with: polinrider-shield guard --on")
    return 0


def cmd_wrappers(args: argparse.Namespace) -> int:
    target = Path(args.bin_dir).expanduser() if args.bin_dir else None
    if args.off:
        ok, msg = uninstall_wrappers(target_dir=target)
        print(msg)
        return 0 if ok else 1
    if args.on:
        ok, msg = install_wrappers(target_dir=target)
        print(msg)
        return 0 if ok else 1
    st = wrappers_status(target_dir=target)
    if st["git_wrapper_installed"]:
        active = "active on PATH" if st["git_wrapper_active_on_path"] else "installed (NOT first on PATH!)"
        print(f"Git/gh wrappers are ON in {st['bin_dir']} ({active}).")
    else:
        print(f"Git/gh wrappers are OFF in {st['bin_dir']}. Enable with: polinrider-shield wrappers --on")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    if args.interval is not None:
        cfg.watchdog_interval_minutes = max(1, args.interval)
    cfg.save()

    all_ok = True
    if not args.no_hooks:
        ok, msg = enable_guard(force=args.force)
        print(f"[hooks]    {msg}")
        all_ok = all_ok and ok

    if not args.no_wrappers:
        bdir = Path(args.bin_dir).expanduser() if args.bin_dir else None
        ok, msg = install_wrappers(target_dir=bdir)
        print(f"[wrappers] {msg}")
        all_ok = all_ok and ok

    if not args.no_daemon:
        ok, msg = install_watchdog_daemon(cfg.watchdog_interval_minutes)
        print(f"[watchdog] {msg}")
        all_ok = all_ok and ok

    if all_ok:
        print("\nPolinRider Shield installation complete. Run `polinrider-shield doctor` to verify.")
    return 0 if all_ok else 1


def cmd_uninstall(args: argparse.Namespace) -> int:
    ok1, msg1 = disable_guard()
    print(f"[hooks]    {msg1}")
    bdir = Path(args.bin_dir).expanduser() if args.bin_dir else None
    ok2, msg2 = uninstall_wrappers(target_dir=bdir)
    print(f"[wrappers] {msg2}")
    ok3, msg3 = uninstall_watchdog_daemon()
    print(f"[watchdog] {msg3}")
    return 0 if (ok1 and ok2 and ok3) else 1


def cmd_status(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    g = guard_status()
    w = wrappers_status()
    d = watchdog_daemon_status()
    alog = alerts_log()
    alert_count = 0
    if alog.is_file():
        try:
            alert_count = sum(1 for ln in alog.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
        except OSError:
            pass

    payload = {
        "version": __version__,
        "platform": os_name(),
        "shield_home": str(shield_home()),
        "guard": g,
        "wrappers": w,
        "watchdog": d,
        "iocs": {
            "sources": list(iocs.sources),
            "bad_packages": len(iocs.bad_packages),
            "bad_domains": len(iocs.bad_domains),
            "c2_ips": len(iocs.c2_ips),
            "payload_patterns": len(iocs.payload_patterns),
        },
        "alerts_log": str(alog),
        "alerts_recorded": alert_count,
    }
    if args.format == "json":
        print(json.dumps(payload, indent=2))
        return 0

    print(f"PolinRider Shield v{__version__} ({os_name()})")
    print(f"  Home dir:       {shield_home()}")
    print(f"  Git hooks:      {'ON' if g['enabled'] else 'OFF'} ({g['configured_path'] or 'unset'})")
    w_state = "ON (active)" if w["git_wrapper_active_on_path"] else ("INSTALLED (not first on PATH)" if w["git_wrapper_installed"] else "OFF")
    print(f"  Git wrapper:    {w_state} (real git: {w['real_git']})")
    print(f"  gh wrapper:     {'ON' if w['gh_wrapper_installed'] else 'OFF'} (real gh: {w['real_gh']})")
    d_state = "ACTIVE" if d.get("active") else ("INSTALLED (inactive)" if d.get("installed") else "OFF")
    print(f"  Watchdog:       {d_state} ({d.get('platform')})")
    print(f"  IOC feeds:      {', '.join(iocs.sources)} ({len(iocs.bad_packages)} pkgs, {len(iocs.c2_ips)} C2 IPs, {len(iocs.payload_patterns)} signatures)")
    print(f"  Alerts logged:  {alert_count} ({alog})")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    issues = 0
    checks: list[tuple[str, str, str]] = []

    def ok(name: str, detail: str) -> None:
        checks.append(("OK", name, detail))

    def warn(name: str, detail: str) -> None:
        nonlocal issues
        issues += 1
        checks.append(("WARN", name, detail))

    ok("Python", f"{sys.version.split()[0]} ({sys.executable})")

    real_git = find_real_binary("git")
    if real_git != "git" and os.path.exists(real_git):
        ok("Real git", real_git)
    else:
        warn("Real git", "Could not resolve an unwrapped git binary on PATH.")

    g = guard_status()
    if g["enabled"]:
        ok("Global Git hooks", f"Active at {g['configured_path']}")
    else:
        warn("Global Git hooks", "Not enabled. Run: polinrider-shield guard --on")

    local_hp = current_local_hooks_path()
    if local_hp:
        warn(
            "Repo-local hooksPath",
            f"Current repo overrides core.hooksPath={local_hp}, which bypasses global hooks in this repo. "
            "PATH wrappers still protect clone/pull/merge/checkout.",
        )

    w = wrappers_status()
    wrapper_name = "git.cmd" if os_name() == "windows" else "git"
    if w["git_wrapper_installed"] and w["git_wrapper_active_on_path"]:
        ok("Git PATH wrapper", f"Intercepting clone/pull/merge/checkout/switch via {bin_dir() / wrapper_name}")
    elif w["git_wrapper_installed"]:
        warn("Git PATH wrapper", f"Wrapper exists in {w['bin_dir']}, but another git precedes it in PATH. {path_setup_hint()}")
    else:
        warn("Git PATH wrapper", "Not installed. Run: polinrider-shield wrappers --on")

    d = watchdog_daemon_status()
    if d.get("active"):
        ok("Watchdog daemon", f"Active ({d.get('platform')})")
    elif d.get("installed"):
        warn("Watchdog daemon", f"Installed ({d.get('platform')}) but not active.")
    else:
        warn("Watchdog daemon", "Not installed. Run: polinrider-shield watchdog --install")

    plat = os_name()
    if plat == "linux":
        ns = shutil.which("notify-send")
        if ns:
            ok("Desktop alerts", f"notify-send available ({ns})")
        else:
            warn("Desktop alerts", "notify-send not found (install libnotify-bin for desktop alerts).")
    elif plat == "macos":
        if shutil.which("osascript"):
            ok("Desktop alerts", "osascript available")
        else:
            warn("Desktop alerts", "osascript not found")
    elif plat == "windows":
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if ps:
            ok("Desktop alerts", f"PowerShell toast notifications available ({ps})")
        else:
            warn("Desktop alerts", "PowerShell not found for desktop toast notifications.")

    cfg = ShieldConfig.load()
    try:
        iocs = _load_iocs(cfg)
        ok("IOC feeds", f"Loaded cleanly ({', '.join(iocs.sources)})")
    except RuntimeError as exc:
        warn("IOC feeds", str(exc))

    cioc = custom_iocs_path()
    if not cioc.exists():
        ok("Custom IOCs", f"Optional file not present ({cioc})")

    for status, name, detail in checks:
        print(f"  [{status:4s}] {name:20s} {detail}")
    print(f"\nDoctor finished: {len(checks) - issues} passed, {issues} warning(s).")
    return 1 if issues and args.strict else 0


def cmd_lock(args: argparse.Namespace) -> int:
    results, rc = manage_locks(args.repo, enable=args.on, disable=args.off)
    counts = {"locked": 0, "open": 0, "failed": 0}
    for row in results:
        st = row["state"]
        counts[st] += 1
        if st == "locked":
            print(f"locked      {row['repo']}")
        elif st == "open":
            print(f"NOT LOCKED  {row['repo']}")
        else:
            print(f"CANNOT LOCK {row['repo']}: {row['detail']}")
    print(
        f"\n{len(results)} repos: {counts['locked']} locked, "
        f"{counts['open']} not locked, {counts['failed']} cannot be locked"
    )
    if counts["open"] and not (args.on or args.off):
        print("Run again with --on to lock them.")
    return rc


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in all_rules()], indent=2))
    else:
        print(render_rules_text())
    return 0


def cmd_hook(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    return execute_hook(args.name, args.rest, iocs, config=cfg)


def cmd_pre_git(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    return handle_pre_git(args.argv, iocs, config=cfg)


def cmd_pre_clone(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    return handle_pre_clone(args.argv, iocs, subcmd_index=args.subcmd_index, config=cfg)


def cmd_pre_clone_url(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    return handle_pre_gh_clone(["repo", "clone", args.url], iocs, config=cfg)


def cmd_pre_gh_clone(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    return handle_pre_gh_clone(args.argv, iocs, config=cfg)


def cmd_pre_pull(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    return handle_pre_pull(args.argv, iocs, subcmd_index=args.subcmd_index, config=cfg)


def cmd_pre_merge(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    return handle_pre_merge(args.argv, iocs, subcmd_index=args.subcmd_index, config=cfg)


def cmd_pre_checkout(args: argparse.Namespace) -> int:
    cfg = ShieldConfig.load()
    iocs = _load_iocs(cfg)
    sub = "switch" if args.cmd == "pre-switch" else "checkout"
    return handle_pre_checkout(sub, args.argv, iocs, subcmd_index=args.subcmd_index, config=cfg)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="polinrider-shield",
        description=(
            "PolinRider Shield — local, Git, and CI defense against PolinRider, "
            "TasksJacker, BeaverTail, and Contagious Interview developer malware."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(
        dest="cmd",
        required=True,
        metavar="scan | history | machine | watchdog | guard | wrappers | install | uninstall | status | doctor | lock | rules",
    )

    # scan
    p = sub.add_parser("scan", help="Scan local folder(s), GitHub owner/repo, or `mine`")
    p.add_argument("target", nargs="*", help="Local path, GitHub owner/repo, or 'mine' (default: .)")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("-o", "--output", help="Write report output to a file instead of stdout")
    p.add_argument("--min-severity", choices=("low", "medium", "high", "critical"), default="low")
    p.add_argument("--iocs", action="append", help="Additional custom IOC JSON file (repeatable)")
    p.add_argument("--no-ignore", action="store_true", help="Ignore project .shieldignore rules")
    p.add_argument("--max-file-bytes", type=int, default=None, help=f"Skip files larger than N bytes (default: {DEFAULT_MAX_FILE_BYTES})")
    p.set_defaults(go=cmd_scan)

    # history
    p = sub.add_parser("history", help="Forensic scan of every reachable blob in Git commit history")
    p.add_argument("path", nargs="?", default=".", help="Path to local Git repository (default: .)")
    p.add_argument("--ref", default="HEAD", help="Git ref to walk backwards from (default: HEAD)")
    p.add_argument("--fail-on-any", action="store_true", help="Exit 1 if any historical offender is found")
    p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p.add_argument("-o", "--output", help="Write report output to a file")
    p.add_argument("--min-severity", choices=("low", "medium", "high", "critical"), default="low")
    p.add_argument("--iocs", action="append", help="Additional custom IOC JSON file (repeatable)")
    p.add_argument("--no-ignore", action="store_true", help="Ignore project .shieldignore rules")
    p.add_argument("--max-file-bytes", type=int, default=None)
    p.set_defaults(go=cmd_history)

    # machine
    p = sub.add_parser("machine", help="Full read-only host compromise + project scan")
    p.add_argument("--root", help="Root directory for project scan (default: home directory)")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--min-severity", choices=("low", "medium", "high", "critical"), default="low")
    p.add_argument("--iocs", action="append", help="Additional custom IOC JSON file (repeatable)")
    p.add_argument("--no-ignore", action="store_true")
    p.set_defaults(go=cmd_machine)

    # watchdog
    p = sub.add_parser("watchdog", help="Run fast host check or manage systemd/launchd background timer")
    wd_grp = p.add_mutually_exclusive_group()
    wd_grp.add_argument("--install", action="store_true", help="Install and enable periodic background watchdog")
    wd_grp.add_argument("--uninstall", action="store_true", help="Disable and remove background watchdog")
    wd_grp.add_argument("--status", action="store_true", help="Show watchdog daemon status as JSON")
    p.add_argument("--interval", type=int, default=DEFAULT_WATCHDOG_MINUTES, help="Watchdog interval in minutes (default: 15)")
    p.add_argument("--iocs", action="append", help="Additional custom IOC JSON file (repeatable)")
    p.set_defaults(go=cmd_watchdog)

    # guard (global git hooks)
    p = sub.add_parser("guard", help="Enable/disable global Git hooks (pre-commit, pre-push, post-merge, ...)")
    onoff = p.add_mutually_exclusive_group()
    onoff.add_argument("--on", action="store_true")
    onoff.add_argument("--off", action="store_true")
    p.add_argument("--force", action="store_true", help="Overwrite an existing global core.hooksPath")
    p.set_defaults(go=cmd_guard)

    # wrappers (PATH wrappers for git & gh)
    p = sub.add_parser("wrappers", help="Enable/disable pre-clone, pre-pull, pre-merge, pre-checkout PATH wrappers")
    w_grp = p.add_mutually_exclusive_group()
    w_grp.add_argument("--on", action="store_true")
    w_grp.add_argument("--off", action="store_true")
    p.add_argument("--bin-dir", help="Target bin directory for git/gh wrappers (default: ~/.local/bin)")
    p.set_defaults(go=cmd_wrappers)

    # install / uninstall
    p = sub.add_parser("install", help="One-command setup: global Git hooks + PATH wrappers + background watchdog")
    p.add_argument("--interval", type=int, default=None, help="Watchdog interval in minutes (default: 15)")
    p.add_argument("--bin-dir", help="Target directory for git/gh PATH wrappers (default: ~/.local/bin)")
    p.add_argument("--force", action="store_true", help="Overwrite existing global core.hooksPath")
    p.add_argument("--no-hooks", action="store_true", help="Skip global Git hooks")
    p.add_argument("--no-wrappers", action="store_true", help="Skip git/gh PATH wrappers")
    p.add_argument("--no-daemon", action="store_true", help="Skip systemd/launchd watchdog timer")
    p.set_defaults(go=cmd_install)

    p = sub.add_parser("uninstall", help="Remove global Git hooks, PATH wrappers, and watchdog daemon")
    p.add_argument("--bin-dir", help="Directory where git/gh PATH wrappers were installed")
    p.set_defaults(go=cmd_uninstall)

    # status / doctor / lock / rules
    p = sub.add_parser("status", help="Show active protection status across hooks, wrappers, and watchdog")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(go=cmd_status)

    p = sub.add_parser("doctor", help="Diagnose installation health, PATH precedence, and hook overrides")
    p.add_argument("--strict", action="store_true", help="Exit 1 if any warnings are found")
    p.set_defaults(go=cmd_doctor)

    p = sub.add_parser("lock", help="Block force-pushes on your GitHub repositories via branch rulesets")
    p.add_argument("--repo", action="append", help="Target specific owner/repo (repeatable)")
    lk_grp = p.add_mutually_exclusive_group()
    lk_grp.add_argument("--on", action="store_true")
    lk_grp.add_argument("--off", action="store_true")
    p.set_defaults(go=cmd_lock)

    p = sub.add_parser("rules", help="List all built-in detection rules")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.set_defaults(go=cmd_rules)

    # Internal hook & wrapper entrypoints
    p = sub.add_parser("hook")
    p.add_argument("name")
    p.add_argument("rest", nargs="*")
    p.set_defaults(go=cmd_hook)

    for pre_name, handler in (
        ("pre-clone", cmd_pre_clone),
        ("pre-pull", cmd_pre_pull),
        ("pre-merge", cmd_pre_merge),
        ("pre-checkout", cmd_pre_checkout),
        ("pre-switch", cmd_pre_checkout),
    ):
        p = sub.add_parser(pre_name)
        p.add_argument("--subcmd-index", type=int, default=None)
        p.add_argument("argv", nargs="*")
        p.set_defaults(go=handler)

    p = sub.add_parser("pre-git")
    p.add_argument("argv", nargs="*")
    p.set_defaults(go=cmd_pre_git)

    p = sub.add_parser("pre-gh-clone")
    p.add_argument("argv", nargs="*")
    p.set_defaults(go=cmd_pre_gh_clone)

    # Backward-compatible alias for legacy gh wrapper
    p = sub.add_parser("pre-clone-url")
    p.add_argument("url")
    p.set_defaults(go=cmd_pre_clone_url)

    return ap


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        rc = int(args.go(args))
    except (RuntimeError, ValueError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        rc = 2
    if argv is None:
        sys.exit(rc)
    return rc


if __name__ == "__main__":
    main()
