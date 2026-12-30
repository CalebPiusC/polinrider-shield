"""Cross-platform host compromise detection for PolinRider / TasksJacker / BeaverTail."""

from __future__ import annotations

import base64
import getpass
import glob
import os
import shutil
import tempfile
from pathlib import Path
from typing import Iterable

from .config import home_dir, os_name, run_cmd
from .iocs import IOCBundle
from .models import HostIndicator, Severity
from .rules import NPMRC_SUSPICIOUS_RE, analyze_file


def current_username() -> str:
    try:
        user = getpass.getuser()
        if user:
            return user
    except Exception:
        pass
    return os.environ.get("USER") or os.environ.get("USERNAME") or ""


def discover_pkg_manager_files(home: Path | None = None) -> list[Path]:
    """Locate installed npm/npx/corepack CLI entrypoints across common OS & version-manager paths."""
    h = home or home_dir()
    roots = [
        "/usr/lib",
        "/usr/local/lib",
        "/opt/homebrew/lib",
        f"{h}/.nvm/versions/node/*/lib",
        f"{h}/.local/share/fnm/node-versions/*/installation/lib",
        f"{h}/.npm-global/lib",
        f"{h}/.asdf/installs/nodejs/*/lib",
        f"{h}/.local/share/mise/installs/node/*/lib",
        f"{h}/.volta/tools/image/npm/*/lib",
        f"{h}/.volta/tools/image/node/*/lib",
    ]
    if os_name() == "windows":
        appdata = os.environ.get("APPDATA")
        prog = os.environ.get("ProgramFiles", r"C:\Program Files")
        if appdata:
            roots.append(os.path.join(appdata, "npm"))
            roots.append(os.path.join(appdata, "nvm", "*"))
        roots.append(os.path.join(prog, "nodejs"))

    patterns = (
        "node_modules/npm/lib/cli.js",
        "node_modules/npm/bin/npm-cli.js",
        "node_modules/npm/bin/npx-cli.js",
        "node_modules/corepack/dist/*.js",
    )
    found: set[Path] = set()
    for root in roots:
        for pat in patterns:
            for match in glob.glob(os.path.join(root, pat)):
                p = Path(match)
                if p.is_file():
                    try:
                        found.add(p.resolve())
                    except OSError:
                        found.add(p)

    npm_bin = shutil.which("npm")
    if npm_bin:
        try:
            npm_root = Path(npm_bin).resolve().parent.parent
            cli_js = npm_root / "lib" / "cli.js"
            if cli_js.is_file():
                found.add(cli_js.resolve())
        except OSError:
            pass

    return sorted(found)


def temp_directories() -> list[Path]:
    dirs: list[Path] = []
    if os_name() == "windows":
        for var in ("TEMP", "TMP"):
            v = os.environ.get(var)
            if v:
                dirs.append(Path(v))
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            dirs.append(Path(local_app) / "Temp")
    else:
        for candidate in ("/tmp", "/var/tmp", "/dev/shm"):
            p = Path(candidate)
            if p.is_dir():
                dirs.append(p)
    sys_tmp = Path(tempfile.gettempdir())
    if sys_tmp.is_dir():
        dirs.append(sys_tmp)

    unique: list[Path] = []
    seen: set[str] = set()
    for d in dirs:
        try:
            key = str(d.resolve())
        except OSError:
            key = str(d)
        if key not in seen:
            seen.add(key)
            unique.append(d)
    return unique


def _python_site_packages_dirs(home: Path) -> list[Path]:
    patterns = [
        f"{home}/.local/lib/python3*/site-packages",
        f"{home}/Library/Python/3.*/lib/python/site-packages",
    ]
    if os_name() == "windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            patterns.append(os.path.join(appdata, "Python", "Python3*", "site-packages"))
    result: list[Path] = []
    for pat in patterns:
        for m in glob.glob(pat):
            p = Path(m)
            if p.is_dir():
                result.append(p)
    return sorted(set(result))


def _list_processes_output() -> str:
    if os_name() == "windows":
        proc = run_cmd(
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId) $($_.CommandLine)\" }",
            ok=False,
            timeout=10,
        )
        return proc.stdout.decode(errors="replace") if proc.returncode == 0 else ""
    proc = run_cmd("ps", "-eo", "pid=,args=", ok=False, timeout=10)
    return proc.stdout.decode(errors="replace") if proc.returncode == 0 else ""


def _list_network_output() -> str:
    plat = os_name()
    if plat == "linux":
        for cmd in (("ss", "-tunap"), ("netstat", "-tunap")):
            if shutil.which(cmd[0]):
                proc = run_cmd(*cmd, ok=False, timeout=10)
                if proc.returncode == 0:
                    return proc.stdout.decode(errors="replace")
        return ""
    if plat == "macos":
        for cmd in (("lsof", "-nP", "-iTCP", "-iUDP"), ("netstat", "-anv")):
            if shutil.which(cmd[0]):
                proc = run_cmd(*cmd, ok=False, timeout=10)
                if proc.returncode == 0:
                    return proc.stdout.decode(errors="replace")
        return ""
    proc = run_cmd("netstat", "-ano", ok=False, timeout=10)
    return proc.stdout.decode(errors="replace") if proc.returncode == 0 else ""


def check_process_lines(lines: Iterable[str], iocs: IOCBundle) -> list[HostIndicator]:
    indicators: list[HostIndicator] = []
    for line in lines:
        if any(rx.match(line) for rx in iocs.process_regexes):
            indicators.append(
                HostIndicator(
                    category="process",
                    severity=Severity.CRITICAL,
                    target=line.strip()[:120],
                    reason="suspected PolinRider / Stage-3 payload process is running",
                    remediation="Disconnect network immediately, capture process details, terminate the PID, and rotate credentials.",
                )
            )
    return indicators


def check_network_lines(lines: Iterable[str], iocs: IOCBundle) -> list[HostIndicator]:
    indicators: list[HostIndicator] = []
    for line in lines:
        for ip, rx in iocs.c2_ip_regexes:
            if rx.search(line):
                indicators.append(
                    HostIndicator(
                        category="network",
                        severity=Severity.CRITICAL,
                        target=ip,
                        reason=f"active network socket to known C2 IP {ip}: {line.strip()[:100]}",
                        remediation="Disconnect network immediately and isolate the host.",
                    )
                )
    return indicators


def fast_host_checks(
    iocs: IOCBundle,
    *,
    home: Path | None = None,
    temp_dirs: list[Path] | None = None,
    pkg_files: list[Path] | None = None,
    username: str | None = None,
    check_live_runtime: bool = True,
) -> tuple[list[HostIndicator], int]:
    """Run fast (<0.5s) read-only host compromise checks for `watchdog` and `machine`."""
    h = home or home_dir()
    tdirs = temp_dirs if temp_dirs is not None else temp_directories()
    npm_cli_files = pkg_files if pkg_files is not None else discover_pkg_manager_files(h)
    user = username if username is not None else current_username()

    indicators: list[HostIndicator] = []

    # 1. Stage-3 drop folders in home directory
    drop_candidates = [h / ".node_modules", h / ".node_module"]
    if os_name() == "windows" and os.environ.get("APPDATA"):
        drop_candidates.append(Path(os.environ["APPDATA"]) / ".node_modules")
    for drop_dir in drop_candidates:
        if drop_dir.exists():
            indicators.append(
                HostIndicator(
                    category="drop-folder",
                    severity=Severity.CRITICAL,
                    target=str(drop_dir),
                    reason="PolinRider Stage-3 drop directory exists",
                    remediation="Inspect contents offline, delete the directory, and rotate all machine credentials.",
                )
            )

    # 2. Temp markers, BeaverTail lockfiles, and Stage-3 Python toolkit
    b64_markers: set[str] = set()
    if user:
        b64 = base64.b64encode(user.encode("utf-8")).decode("ascii")
        b64_markers = {b64, b64.rstrip("=")}

    for tmpd in tdirs:
        pip_dir = tmpd / ".pip"
        if pip_dir.exists():
            indicators.append(
                HostIndicator(
                    category="temp-artifact",
                    severity=Severity.CRITICAL,
                    target=str(pip_dir),
                    reason="hidden Stage-3 Python toolkit directory (.pip) in temp folder",
                    remediation="Disconnect network, inspect and remove the directory, and audit running processes.",
                )
            )
        get_pip = tmpd / "get-pip.py"
        if get_pip.exists():
            indicators.append(
                HostIndicator(
                    category="temp-artifact",
                    severity=Severity.HIGH,
                    target=str(get_pip),
                    reason="suspicious get-pip.py bootstrapper in temp folder",
                    remediation="Inspect and remove if you did not intentionally download get-pip.py.",
                )
            )
        for marker in sorted(b64_markers):
            mp = tmpd / marker
            if mp.exists():
                indicators.append(
                    HostIndicator(
                        category="temp-artifact",
                        severity=Severity.CRITICAL,
                        target=str(mp),
                        reason="PolinRider Stage-3 base64-username marker file in temp folder",
                        remediation="Disconnect network and run full incident response.",
                    )
                )
        for lockname in iocs.lockfile_markers:
            lp = tmpd / lockname
            if lp.exists():
                indicators.append(
                    HostIndicator(
                        category="temp-artifact",
                        severity=Severity.CRITICAL,
                        target=str(lp),
                        reason="BeaverTail lock file present in temp folder",
                        remediation="Disconnect network, terminate suspicious node/python processes, and rotate credentials.",
                    )
                )

    # 3. Package manager CLI binary tampering (npm / npx / corepack)
    for cli_path in npm_cli_files:
        try:
            data = cli_path.read_bytes()
        except OSError:
            continue
        is_corepack_bundle = "corepack" in str(cli_path).lower() and "dist" in str(cli_path).lower()
        marker_hit = any(m in data for m in iocs.host_cli_markers)
        sig_hit = bool(analyze_file(cli_path.name, data, iocs)) if not is_corepack_bundle else bool(iocs.payload_regex.search(data))
        long_unminified_line = (not is_corepack_bundle) and any(len(ln) > 1000 for ln in data.splitlines())
        if marker_hit or sig_hit or long_unminified_line:
            indicators.append(
                HostIndicator(
                    category="pkg-manager-tamper",
                    severity=Severity.CRITICAL,
                    target=str(cli_path),
                    reason="package manager CLI file shows signs of PolinRider tampering",
                    remediation="Reinstall Node.js / npm from a clean installer and audit your projects for re-injection.",
                )
            )

    # 4. Persistence scripts (~/.npm-init.js, ~/.npmrc onload-script, shell rc payload markers)
    npm_init = h / ".npm-init.js"
    if npm_init.is_file():
        indicators.append(
            HostIndicator(
                category="persistence",
                severity=Severity.HIGH,
                target=str(npm_init),
                reason="suspicious ~/.npm-init.js persistence script exists",
                remediation="Inspect ~/.npm-init.js and delete it unless you explicitly created it.",
            )
        )

    user_npmrc = h / ".npmrc"
    if user_npmrc.is_file():
        try:
            rc_data = user_npmrc.read_bytes()
            if NPMRC_SUSPICIOUS_RE.search(rc_data) or iocs.payload_regex.search(rc_data):
                indicators.append(
                    HostIndicator(
                        category="persistence",
                        severity=Severity.HIGH,
                        target=str(user_npmrc),
                        reason="~/.npmrc configures suspicious onload-script/script-shell or payload marker",
                        remediation="Inspect ~/.npmrc and remove unauthorized script execution entries.",
                    )
                )
        except OSError:
            pass

    for rc_name in (".bashrc", ".zshrc", ".profile"):
        rc_file = h / rc_name
        if not rc_file.is_file():
            continue
        try:
            rc_data = rc_file.read_bytes()
        except OSError:
            continue
        if iocs.payload_regex.search(rc_data) or any(m in rc_data for m in iocs.host_cli_markers):
            indicators.append(
                HostIndicator(
                    category="persistence",
                    severity=Severity.CRITICAL,
                    target=str(rc_file),
                    reason=f"shell startup file {rc_name} contains PolinRider indicator",
                    remediation=f"Inspect and clean {rc_file} immediately.",
                )
            )

    # 5 & 6. Running processes and active C2 network sockets
    if check_live_runtime:
        ps_out = _list_processes_output()
        if ps_out:
            indicators.extend(check_process_lines(ps_out.splitlines(), iocs))
        net_out = _list_network_output()
        if net_out:
            indicators.extend(check_network_lines(net_out.splitlines(), iocs))

    # 7. Python credential-stealer toolkit in user site-packages
    for site in _python_site_packages_dirs(h):
        try:
            entries = {name.lower() for name in os.listdir(site)}
        except OSError:
            continue
        matched = iocs.stealer_python_packages & entries
        if len(matched) >= 3:
            indicators.append(
                HostIndicator(
                    category="stealer-toolkit",
                    severity=Severity.HIGH,
                    target=str(site),
                    reason=f"Python credential-stealing toolkit packages present ({', '.join(sorted(matched))})",
                    remediation="Inspect when these packages were installed and remove them if unauthorized.",
                )
            )

    indicators.sort(key=lambda x: (-x.severity.rank, x.category, x.target))
    return indicators, len(npm_cli_files)
