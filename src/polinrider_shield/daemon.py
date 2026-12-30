"""Cross-platform background watchdog daemon (Linux systemd/cron, macOS launchd, Windows Task Scheduler) and notifications."""

from __future__ import annotations

import os
import plistlib
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Sequence

from .config import (
    DEFAULT_WATCHDOG_MINUTES,
    ShieldConfig,
    alerts_log,
    home_dir,
    os_name,
    run_cmd,
    shield_cli_command,
    shield_home,
)
from .extensions import scan_all_extensions
from .host import fast_host_checks
from .iocs import IOCBundle
from .models import HostIndicator

SYSTEMD_SERVICE_NAME = "polinrider-shield.service"
SYSTEMD_TIMER_NAME = "polinrider-shield.timer"
CRON_MARKER = "# polinrider-shield-watchdog"
LAUNCHD_LABEL = "io.github.polinrider-shield.watchdog"
WINDOWS_TASK_NAME = "PolinRiderShieldWatchdog"


def systemd_user_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else home_dir() / ".config"
    return base / "systemd" / "user"


def launchd_plist_path() -> Path:
    return home_dir() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def log_alert(lines: Sequence[str]) -> Path:
    log_path = alerts_log()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    body = "\n".join(f"[{ts}] ALERT: {ln}" for ln in lines) + "\n"
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(body)
    return log_path


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def send_notification(title: str, message: str, *, enabled: bool = True) -> bool:
    """Send a best-effort desktop notification on Linux, macOS, or Windows."""
    if not enabled or os.environ.get("POLINRIDER_SHIELD_NO_NOTIFY") == "1":
        return False

    plat = os_name()
    if plat == "linux":
        notify = shutil.which("notify-send")
        if not notify:
            return False
        env = dict(os.environ)
        if not env.get("DISPLAY") and not env.get("WAYLAND_DISPLAY"):
            env["DISPLAY"] = ":0"
        if not env.get("DBUS_SESSION_BUS_ADDRESS"):
            uid = os.getuid() if hasattr(os, "getuid") else 1000
            bus = Path(f"/run/user/{uid}/bus")
            if bus.exists():
                env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
        try:
            proc = subprocess.run(
                [notify, "-u", "critical", "-a", "PolinRider Shield", title, message],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            return proc.returncode == 0
        except Exception:
            return False

    if plat == "macos":
        osa = shutil.which("osascript")
        if not osa:
            return False
        safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
        safe_msg = message.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
        script = f'display notification "{safe_msg}" with title "{safe_title}" sound name "Basso"'
        proc = run_cmd(osa, "-e", script, ok=False, timeout=5)
        return proc.returncode == 0

    if plat == "windows":
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if not ps:
            return False
        t_xml = _xml_escape(title)
        m_xml = _xml_escape(message.replace("\n", " "))
        ps_script = (
            "try { "
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; "
            f"$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; "
            f"$xml.LoadXml('<toast><visual><binding template=\"ToastText02\"><text id=\"1\">{t_xml}</text><text id=\"2\">{m_xml}</text></binding></visual></toast>'); "
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); "
            "$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('PolinRider Shield'); "
            "$notifier.Show($toast); "
            "} catch { exit 1 }"
        )
        proc = run_cmd(ps, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script, ok=False, timeout=6)
        return proc.returncode == 0

    return False


def run_watchdog(iocs: IOCBundle, config: ShieldConfig | None = None) -> tuple[list[HostIndicator], int]:
    """Execute one watchdog cycle (host artifacts + VS Code/Chrome extensions); log & notify if hits found."""
    cfg = config or ShieldConfig.load()
    indicators, npm_checked = fast_host_checks(iocs)
    if cfg.watchdog_scan_extensions:
        ext_hits, _ = scan_all_extensions(iocs, max_file_bytes=cfg.max_file_bytes)
        indicators.extend(ext_hits)
        indicators.sort(key=lambda x: (-x.severity.rank, x.category, x.target))
    if not indicators:
        return [], npm_checked

    lines = [f"[{ind.severity.value.upper()}] {ind.target}: {ind.reason}" for ind in indicators]
    log_alert(lines)
    summary = "; ".join(f"{i.target}: {i.reason}" for i in indicators[:3])
    send_notification(
        "PolinRider Malware Indicator Detected!",
        f"{summary}\n\nDisconnect network and run: polinrider-shield clean --machine",
        enabled=cfg.desktop_notifications,
    )
    return indicators, npm_checked


# ---------------------------------------------------------------------------
# Renderers (pure functions for testability across all platforms)
# ---------------------------------------------------------------------------

def _quote_systemd_exec(argv: Sequence[str]) -> str:
    quoted: list[str] = []
    for arg in argv:
        if any(ch.isspace() or ch in '"\\' for ch in arg):
            escaped = arg.replace("\\", "\\\\").replace('"', '\\"')
            quoted.append(f'"{escaped}"')
        else:
            quoted.append(arg)
    return " ".join(quoted)


def render_systemd_service(cli_cmd: Sequence[str] | None = None) -> str:
    cmd = list(cli_cmd) if cli_cmd is not None else shield_cli_command()
    exec_start = _quote_systemd_exec([*cmd, "watchdog"])
    return (
        "[Unit]\n"
        "Description=PolinRider Shield background host watchdog\n"
        "Documentation=https://github.com/Emerald-dev0/polinrider-shield\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={exec_start}\n"
        "Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus\n"
    )


def render_systemd_timer(interval_minutes: int = DEFAULT_WATCHDOG_MINUTES) -> str:
    interval = max(1, min(60, int(interval_minutes)))
    on_cal = f"*:0/{interval}" if interval < 60 else "hourly"
    return (
        "[Unit]\n"
        f"Description=Run PolinRider Shield watchdog every {interval} minute(s)\n\n"
        "[Timer]\n"
        f"OnCalendar={on_cal}\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def render_cron_line(
    interval_minutes: int = DEFAULT_WATCHDOG_MINUTES,
    cli_cmd: Sequence[str] | None = None,
) -> str:
    interval = max(1, min(59, int(interval_minutes)))
    cmd = list(cli_cmd) if cli_cmd is not None else shield_cli_command()
    cmd_str = " ".join(shlex.quote(p) for p in [*cmd, "watchdog"])
    return f"*/{interval} * * * * {cmd_str} >/dev/null 2>&1 {CRON_MARKER}"


def render_launchd_plist(
    interval_minutes: int = DEFAULT_WATCHDOG_MINUTES,
    cli_cmd: Sequence[str] | None = None,
) -> dict[str, Any]:
    cmd = list(cli_cmd) if cli_cmd is not None else shield_cli_command()
    return {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": [*cmd, "watchdog"],
        "StartInterval": max(60, int(interval_minutes) * 60),
        "RunAtLoad": True,
        "EnvironmentVariables": {
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        },
        "StandardErrorPath": str(shield_home() / "watchdog.err.log"),
    }


def _quote_windows_cmd(argv: Sequence[str]) -> str:
    parts: list[str] = []
    for arg in argv:
        if any(ch.isspace() or ch in '"&|<>^' for ch in arg):
            escaped = arg.replace('"', '\\"')
            parts.append(f'"{escaped}"')
        else:
            parts.append(arg)
    return " ".join(parts)


def build_windows_schtasks_create_args(
    interval_minutes: int = DEFAULT_WATCHDOG_MINUTES,
    cli_cmd: Sequence[str] | None = None,
) -> list[str]:
    interval = max(1, min(1439, int(interval_minutes)))
    cmd = list(cli_cmd) if cli_cmd is not None else shield_cli_command()
    task_run = _quote_windows_cmd([*cmd, "watchdog"])
    return [
        "schtasks",
        "/Create",
        "/F",
        "/SC",
        "MINUTE",
        "/MO",
        str(interval),
        "/TN",
        WINDOWS_TASK_NAME,
        "/TR",
        task_run,
    ]


# ---------------------------------------------------------------------------
# Linux cron helpers (fallback when systemd --user is unavailable)
# ---------------------------------------------------------------------------

def _install_cron_watchdog(interval_minutes: int, cli_cmd: Sequence[str] | None) -> tuple[bool, str]:
    existing_proc = run_cmd("crontab", "-l", ok=False)
    existing = existing_proc.stdout.decode(errors="replace") if existing_proc.returncode == 0 else ""
    lines = [ln for ln in existing.splitlines() if CRON_MARKER not in ln]
    lines.append(render_cron_line(interval_minutes, cli_cmd))
    new_tab = "\n".join(lines).strip() + "\n"
    write_p = run_cmd("crontab", "-", stdin=new_tab.encode("utf-8"), ok=False)
    if write_p.returncode == 0:
        return True, f"Installed user crontab watchdog (every {interval_minutes}m)."
    err = write_p.stderr.decode(errors="replace").strip()
    return False, f"Failed to install crontab watchdog: {err}"


def _uninstall_cron_watchdog() -> bool:
    if not shutil.which("crontab"):
        return False
    existing_proc = run_cmd("crontab", "-l", ok=False)
    if existing_proc.returncode != 0:
        return False
    existing = existing_proc.stdout.decode(errors="replace")
    if CRON_MARKER not in existing:
        return False
    remaining = [ln for ln in existing.splitlines() if CRON_MARKER not in ln]
    if remaining:
        run_cmd("crontab", "-", stdin=("\n".join(remaining) + "\n").encode("utf-8"), ok=False)
    else:
        run_cmd("crontab", "-r", ok=False)
    return True


def _cron_watchdog_installed() -> bool:
    if not shutil.which("crontab"):
        return False
    p = run_cmd("crontab", "-l", ok=False)
    return p.returncode == 0 and CRON_MARKER in p.stdout.decode(errors="replace")


# ---------------------------------------------------------------------------
# Cross-platform daemon lifecycle
# ---------------------------------------------------------------------------

def install_watchdog_daemon(
    interval_minutes: int = DEFAULT_WATCHDOG_MINUTES,
    *,
    cli_cmd: Sequence[str] | None = None,
) -> tuple[bool, str]:
    """Install and enable the OS-native periodic watchdog (Linux systemd/cron, macOS launchd, Windows Task Scheduler)."""
    plat = os_name()
    shield_home().mkdir(parents=True, exist_ok=True)

    if plat == "linux":
        if shutil.which("systemctl"):
            probe = run_cmd("systemctl", "--user", "show-environment", ok=False)
            if probe.returncode == 0:
                unit_dir = systemd_user_dir()
                unit_dir.mkdir(parents=True, exist_ok=True)
                service_path = unit_dir / SYSTEMD_SERVICE_NAME
                timer_path = unit_dir / SYSTEMD_TIMER_NAME
                service_path.write_text(render_systemd_service(cli_cmd), encoding="utf-8")
                timer_path.write_text(render_systemd_timer(interval_minutes), encoding="utf-8")
                reload_p = run_cmd("systemctl", "--user", "daemon-reload", ok=False)
                enable_p = run_cmd("systemctl", "--user", "enable", "--now", SYSTEMD_TIMER_NAME, ok=False)
                if reload_p.returncode == 0 and enable_p.returncode == 0:
                    return True, f"Installed and enabled systemd user timer ({timer_path}, every {interval_minutes}m)."
                err = (enable_p.stderr or reload_p.stderr).decode(errors="replace").strip()
                return False, f"Wrote systemd unit files in {unit_dir}, but systemctl failed: {err}"

        # Non-systemd Linux or WSL without systemd: fall back to user crontab if available.
        if shutil.which("crontab"):
            return _install_cron_watchdog(interval_minutes, cli_cmd)

        unit_dir = systemd_user_dir()
        unit_dir.mkdir(parents=True, exist_ok=True)
        (unit_dir / SYSTEMD_SERVICE_NAME).write_text(render_systemd_service(cli_cmd), encoding="utf-8")
        (unit_dir / SYSTEMD_TIMER_NAME).write_text(render_systemd_timer(interval_minutes), encoding="utf-8")
        return True, (
            f"Wrote systemd unit files in {unit_dir} (neither active systemd --user nor crontab detected; "
            "enable manually when systemd is running)."
        )

    if plat == "macos":
        plist_path = launchd_plist_path()
        plist_path.parent.mkdir(parents=True, exist_ok=True)
        plist_data = render_launchd_plist(interval_minutes, cli_cmd)
        with plist_path.open("wb") as fh:
            plistlib.dump(plist_data, fh)
        if shutil.which("launchctl"):
            uid = os.getuid() if hasattr(os, "getuid") else 501
            domain = f"gui/{uid}"
            run_cmd("launchctl", "bootout", f"{domain}/{LAUNCHD_LABEL}", ok=False)
            boot_p = run_cmd("launchctl", "bootstrap", domain, str(plist_path), ok=False)
            if boot_p.returncode == 0:
                return True, f"Installed and bootstrapped macOS LaunchAgent ({plist_path}, every {interval_minutes}m)."
            # Fallback for older macOS or headless sessions without a GUI domain
            run_cmd("launchctl", "unload", str(plist_path), ok=False)
            load_p = run_cmd("launchctl", "load", "-w", str(plist_path), ok=False)
            if load_p.returncode == 0:
                return True, f"Installed and loaded macOS LaunchAgent ({plist_path}, every {interval_minutes}m)."
            err = (boot_p.stderr or load_p.stderr).decode(errors="replace").strip()
            return False, f"Wrote LaunchAgent {plist_path}, but launchctl failed: {err}"
        return True, f"Wrote LaunchAgent {plist_path}."

    if plat == "windows":
        if not shutil.which("schtasks"):
            return False, "schtasks.exe not found; schedule `polinrider-shield watchdog` manually in Task Scheduler."
        args = build_windows_schtasks_create_args(interval_minutes, cli_cmd)
        proc = run_cmd(*args, ok=False)
        if proc.returncode == 0:
            return True, f"Installed Windows Task Scheduler job '{WINDOWS_TASK_NAME}' (every {interval_minutes}m)."
        err = (proc.stderr or proc.stdout).decode(errors="replace").strip()
        return False, f"Failed to create Windows scheduled task '{WINDOWS_TASK_NAME}': {err}"

    return False, f"Unsupported platform for daemon installation: {plat}"


def uninstall_watchdog_daemon() -> tuple[bool, str]:
    plat = os_name()
    if plat == "linux":
        removed_parts: list[str] = []
        unit_dir = systemd_user_dir()
        service_path = unit_dir / SYSTEMD_SERVICE_NAME
        timer_path = unit_dir / SYSTEMD_TIMER_NAME
        if shutil.which("systemctl"):
            run_cmd("systemctl", "--user", "disable", "--now", SYSTEMD_TIMER_NAME, ok=False)
        systemd_removed = False
        for p in (timer_path, service_path):
            if p.exists():
                p.unlink()
                systemd_removed = True
        if systemd_removed:
            if shutil.which("systemctl"):
                run_cmd("systemctl", "--user", "daemon-reload", ok=False)
            removed_parts.append("systemd units")
        if _uninstall_cron_watchdog():
            removed_parts.append("crontab entry")
        if removed_parts:
            return True, f"Removed watchdog ({', '.join(removed_parts)})."
        return True, "No Linux watchdog daemon was installed."

    if plat == "macos":
        plist_path = launchd_plist_path()
        if plist_path.exists():
            if shutil.which("launchctl"):
                uid = os.getuid() if hasattr(os, "getuid") else 501
                run_cmd("launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}", ok=False)
                run_cmd("launchctl", "unload", "-w", str(plist_path), ok=False)
            plist_path.unlink()
            return True, f"Removed macOS LaunchAgent ({plist_path})."
        return True, "No macOS LaunchAgent was installed."

    if plat == "windows":
        if not shutil.which("schtasks"):
            return True, "schtasks.exe not available."
        proc = run_cmd("schtasks", "/Delete", "/F", "/TN", WINDOWS_TASK_NAME, ok=False)
        if proc.returncode == 0:
            return True, f"Removed Windows scheduled task '{WINDOWS_TASK_NAME}'."
        return True, f"No Windows scheduled task '{WINDOWS_TASK_NAME}' was installed."

    return True, "No managed daemon to remove on this OS."


def watchdog_daemon_status() -> dict[str, object]:
    plat = os_name()
    if plat == "linux":
        unit_dir = systemd_user_dir()
        service_path = unit_dir / SYSTEMD_SERVICE_NAME
        timer_path = unit_dir / SYSTEMD_TIMER_NAME
        installed = service_path.is_file() and timer_path.is_file()
        if installed:
            active = False
            if shutil.which("systemctl"):
                p = run_cmd("systemctl", "--user", "is-active", SYSTEMD_TIMER_NAME, ok=False)
                active = p.returncode == 0
            return {
                "platform": "linux-systemd",
                "installed": True,
                "active": active,
                "service_path": str(service_path),
                "timer_path": str(timer_path),
            }
        if _cron_watchdog_installed():
            return {
                "platform": "linux-cron",
                "installed": True,
                "active": True,
            }
        return {
            "platform": "linux-systemd",
            "installed": False,
            "active": False,
            "service_path": str(service_path),
            "timer_path": str(timer_path),
        }

    if plat == "macos":
        plist_path = launchd_plist_path()
        installed = plist_path.is_file()
        active = False
        if installed and shutil.which("launchctl"):
            uid = os.getuid() if hasattr(os, "getuid") else 501
            p = run_cmd("launchctl", "print", f"gui/{uid}/{LAUNCHD_LABEL}", ok=False)
            if p.returncode == 0:
                active = True
            else:
                p2 = run_cmd("launchctl", "list", LAUNCHD_LABEL, ok=False)
                active = p2.returncode == 0
        return {
            "platform": "macos-launchd",
            "installed": installed,
            "active": active,
            "plist_path": str(plist_path),
        }

    if plat == "windows":
        if not shutil.which("schtasks"):
            return {"platform": "windows-schtasks", "installed": False, "active": False}
        proc = run_cmd("schtasks", "/Query", "/TN", WINDOWS_TASK_NAME, "/FO", "LIST", ok=False)
        if proc.returncode != 0:
            return {
                "platform": "windows-schtasks",
                "installed": False,
                "active": False,
                "task_name": WINDOWS_TASK_NAME,
            }
        out = proc.stdout.decode(errors="replace")
        active = "Disabled" not in out
        return {
            "platform": "windows-schtasks",
            "installed": True,
            "active": active,
            "task_name": WINDOWS_TASK_NAME,
        }

    return {"platform": plat, "installed": False, "active": False}
