"""Cross-platform background watchdog daemon (Linux systemd --user, macOS launchd) and notifications."""

from __future__ import annotations

import os
import plistlib
import shutil
import time
from pathlib import Path
from typing import Sequence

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
from .host import fast_host_checks
from .iocs import IOCBundle
from .models import HostIndicator

SYSTEMD_SERVICE_NAME = "polinrider-shield.service"
SYSTEMD_TIMER_NAME = "polinrider-shield.timer"
LAUNCHD_LABEL = "io.github.polinrider-shield.watchdog"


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


def send_notification(title: str, message: str, *, enabled: bool = True) -> bool:
    """Send a best-effort desktop notification on Linux or macOS."""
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
            import subprocess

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

    return False


def run_watchdog(iocs: IOCBundle, config: ShieldConfig | None = None) -> tuple[list[HostIndicator], int]:
    """Execute one fast watchdog cycle; log and notify if indicators are found."""
    cfg = config or ShieldConfig.load()
    indicators, npm_checked = fast_host_checks(iocs)
    if not indicators:
        return [], npm_checked

    lines = [f"[{ind.severity.value.upper()}] {ind.target}: {ind.reason}" for ind in indicators]
    log_alert(lines)
    summary = "; ".join(f"{i.target}: {i.reason}" for i in indicators[:3])
    send_notification(
        "PolinRider Malware Indicator Detected!",
        f"{summary}\n\nDisconnect network and run: polinrider-shield machine",
        enabled=cfg.desktop_notifications,
    )
    return indicators, npm_checked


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


def install_watchdog_daemon(
    interval_minutes: int = DEFAULT_WATCHDOG_MINUTES,
    *,
    cli_cmd: Sequence[str] | None = None,
) -> tuple[bool, str]:
    """Install and enable the OS-native periodic watchdog (systemd on Linux, launchd on macOS)."""
    plat = os_name()
    shield_home().mkdir(parents=True, exist_ok=True)

    if plat == "linux":
        unit_dir = systemd_user_dir()
        unit_dir.mkdir(parents=True, exist_ok=True)
        service_path = unit_dir / SYSTEMD_SERVICE_NAME
        timer_path = unit_dir / SYSTEMD_TIMER_NAME
        service_path.write_text(render_systemd_service(cli_cmd), encoding="utf-8")
        timer_path.write_text(render_systemd_timer(interval_minutes), encoding="utf-8")

        if shutil.which("systemctl"):
            reload_p = run_cmd("systemctl", "--user", "daemon-reload", ok=False)
            enable_p = run_cmd("systemctl", "--user", "enable", "--now", SYSTEMD_TIMER_NAME, ok=False)
            if reload_p.returncode == 0 and enable_p.returncode == 0:
                return True, f"Installed and enabled systemd user timer ({timer_path}, every {interval_minutes}m)."
            err = (enable_p.stderr or reload_p.stderr).decode(errors="replace").strip()
            return False, f"Wrote systemd unit files in {unit_dir}, but systemctl failed: {err}"
        return True, f"Wrote systemd unit files in {unit_dir} (systemctl not found; enable manually)."

    if plat == "macos":
        cmd = list(cli_cmd) if cli_cmd is not None else shield_cli_command()
        plist_path = launchd_plist_path()
        plist_path.parent.mkdir(parents=True, exist_ok=True)
        plist_data = {
            "Label": LAUNCHD_LABEL,
            "ProgramArguments": [*cmd, "watchdog"],
            "StartInterval": max(60, int(interval_minutes) * 60),
            "RunAtLoad": True,
            "StandardErrorPath": str(shield_home() / "watchdog.err.log"),
        }
        with plist_path.open("wb") as fh:
            plistlib.dump(plist_data, fh)
        if shutil.which("launchctl"):
            run_cmd("launchctl", "unload", str(plist_path), ok=False)
            load_p = run_cmd("launchctl", "load", "-w", str(plist_path), ok=False)
            if load_p.returncode == 0:
                return True, f"Installed and loaded macOS LaunchAgent ({plist_path}, every {interval_minutes}m)."
            err = load_p.stderr.decode(errors="replace").strip()
            return False, f"Wrote LaunchAgent {plist_path}, but launchctl failed: {err}"
        return True, f"Wrote LaunchAgent {plist_path}."

    return False, (
        "Automatic daemon scheduling is supported on Linux (systemd --user) and macOS (launchd). "
        "On Windows, schedule `polinrider-shield watchdog` with Task Scheduler."
    )


def uninstall_watchdog_daemon() -> tuple[bool, str]:
    plat = os_name()
    if plat == "linux":
        unit_dir = systemd_user_dir()
        service_path = unit_dir / SYSTEMD_SERVICE_NAME
        timer_path = unit_dir / SYSTEMD_TIMER_NAME
        if shutil.which("systemctl"):
            run_cmd("systemctl", "--user", "disable", "--now", SYSTEMD_TIMER_NAME, ok=False)
        removed = False
        for p in (timer_path, service_path):
            if p.exists():
                p.unlink()
                removed = True
        if shutil.which("systemctl"):
            run_cmd("systemctl", "--user", "daemon-reload", ok=False)
        return True, "Removed systemd watchdog timer/service." if removed else "No systemd watchdog units were installed."

    if plat == "macos":
        plist_path = launchd_plist_path()
        if plist_path.exists():
            if shutil.which("launchctl"):
                run_cmd("launchctl", "unload", "-w", str(plist_path), ok=False)
            plist_path.unlink()
            return True, f"Removed macOS LaunchAgent ({plist_path})."
        return True, "No macOS LaunchAgent was installed."

    return True, "No managed daemon to remove on this OS."


def watchdog_daemon_status() -> dict[str, object]:
    plat = os_name()
    if plat == "linux":
        unit_dir = systemd_user_dir()
        service_path = unit_dir / SYSTEMD_SERVICE_NAME
        timer_path = unit_dir / SYSTEMD_TIMER_NAME
        installed = service_path.is_file() and timer_path.is_file()
        active = False
        if installed and shutil.which("systemctl"):
            p = run_cmd("systemctl", "--user", "is-active", SYSTEMD_TIMER_NAME, ok=False)
            active = p.returncode == 0
        return {
            "platform": "linux-systemd",
            "installed": installed,
            "active": active,
            "service_path": str(service_path),
            "timer_path": str(timer_path),
        }

    if plat == "macos":
        plist_path = launchd_plist_path()
        installed = plist_path.is_file()
        active = False
        if installed and shutil.which("launchctl"):
            p = run_cmd("launchctl", "list", LAUNCHD_LABEL, ok=False)
            active = p.returncode == 0
        return {
            "platform": "macos-launchd",
            "installed": installed,
            "active": active,
            "plist_path": str(plist_path),
        }

    return {"platform": plat, "installed": False, "active": False}
