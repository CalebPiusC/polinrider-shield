"""VS Code (and forks) and Chrome / Chromium browser extension malware & sideload scanner."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Iterable

from .config import DEFAULT_MAX_FILE_BYTES, home_dir, os_name
from .iocs import IOCBundle
from .models import HostIndicator, Severity
from .rules import (
    BAD_PKG_LOADER_RE,
    EVAL_DECODE_RE,
    GLOBAL_LOADER_RE,
    HIDDEN_PAD_RE,
    SHELL_OBFUSCATED_EXEC_RE,
)

# Max JS files scanned per single extension so huge legitimate bundles stay fast.
MAX_FILES_PER_EXTENSION = 250

# Suspicious unpacked/sideloaded extension path fragments (BeaverTail / Contagious Interview)
SUSPICIOUS_EXT_PATH_RE = re.compile(
    r"(?:[/\\]\.node_modules?[/\\]|[/\\]\.pip[/\\]|^/(?:tmp|var/tmp|dev/shm)/|[/\\]temp[/\\]|[/\\]\.cache[/\\])",
    re.I,
)
LOAD_EXTENSION_FLAG_RE = re.compile(r"--load-extension=([^\s\"']+)", re.I)

JS_EXT_SUFFIXES = (".js", ".cjs", ".mjs")


def discover_editor_extension_roots(home: Path | None = None) -> list[tuple[str, Path]]:
    """Return [(editor_label, extensions_dir)] across VS Code and compatible forks on all OSes."""
    h = home or home_dir()
    candidates: list[tuple[str, Path]] = [
        ("VS Code", h / ".vscode" / "extensions"),
        ("VS Code Insiders", h / ".vscode-insiders" / "extensions"),
        ("VSCodium / OSS", h / ".vscode-oss" / "extensions"),
        ("VS Code Server", h / ".vscode-server" / "extensions"),
        ("VS Code Server Insiders", h / ".vscode-server-insiders" / "extensions"),
        ("Cursor", h / ".cursor" / "extensions"),
        ("Windsurf", h / ".windsurf" / "extensions"),
        ("Antigravity", h / ".antigravity" / "extensions"),
        ("Trae", h / ".trae" / "extensions"),
        ("Kiro", h / ".kiro" / "extensions"),
        ("Qoder", h / ".qoder" / "extensions"),
        ("Positron", h / ".positron" / "extensions"),
        ("Void", h / ".void" / "extensions"),
    ]
    if os_name() == "linux":
        candidates.append(("Qoder", h / ".config" / "com.qoder.app.stable" / "extensions"))
    elif os_name() == "macos":
        app_sup = h / "Library" / "Application Support"
        candidates.append(("Qoder", app_sup / "com.qoder.app.stable" / "extensions"))
    elif os_name() == "windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(("Qoder", Path(appdata) / "com.qoder.app.stable" / "extensions"))

    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for label, path in candidates:
        if not path.is_dir():
            continue
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key not in seen:
            seen.add(key)
            found.append((label, path))
    return found


def discover_browser_user_data_dirs(home: Path | None = None) -> list[tuple[str, Path]]:
    """Return [(browser_label, user_data_dir)] for Chrome and Chromium-based browsers."""
    h = home or home_dir()
    plat = os_name()
    candidates: list[tuple[str, Path]] = []

    if plat == "linux":
        cfg = h / ".config"
        candidates = [
            ("Chrome", cfg / "google-chrome"),
            ("Chrome Beta", cfg / "google-chrome-beta"),
            ("Chrome Unstable", cfg / "google-chrome-unstable"),
            ("Chromium", cfg / "chromium"),
            ("Brave", cfg / "BraveSoftware" / "Brave-Browser"),
            ("Edge", cfg / "microsoft-edge"),
            ("Vivaldi", cfg / "vivaldi"),
            ("Opera", cfg / "opera"),
            ("Chrome (Flatpak)", h / ".var" / "app" / "com.google.Chrome" / "config" / "google-chrome"),
            ("Brave (Flatpak)", h / ".var" / "app" / "com.brave.Browser" / "config" / "BraveSoftware" / "Brave-Browser"),
            ("Chromium (Snap)", h / "snap" / "chromium" / "common" / "chromium"),
        ]
    elif plat == "macos":
        app = h / "Library" / "Application Support"
        candidates = [
            ("Chrome", app / "Google" / "Chrome"),
            ("Chrome Beta", app / "Google" / "Chrome Beta"),
            ("Chromium", app / "Chromium"),
            ("Brave", app / "BraveSoftware" / "Brave-Browser"),
            ("Edge", app / "Microsoft Edge"),
            ("Vivaldi", app / "Vivaldi"),
            ("Arc", app / "Arc" / "User Data"),
            ("Opera", app / "com.operasoftware.Opera"),
        ]
    elif plat == "windows":
        local_app = Path(os.environ.get("LOCALAPPDATA") or (h / "AppData" / "Local"))
        roaming_app = Path(os.environ.get("APPDATA") or (h / "AppData" / "Roaming"))
        candidates = [
            ("Chrome", local_app / "Google" / "Chrome" / "User Data"),
            ("Chrome Beta", local_app / "Google" / "Chrome Beta" / "User Data"),
            ("Chromium", local_app / "Chromium" / "User Data"),
            ("Brave", local_app / "BraveSoftware" / "Brave-Browser" / "User Data"),
            ("Edge", local_app / "Microsoft" / "Edge" / "User Data"),
            ("Vivaldi", local_app / "Vivaldi" / "User Data"),
            ("Opera", roaming_app / "Opera Software" / "Opera Stable"),
        ]

    found: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for label, path in candidates:
        if not path.is_dir():
            continue
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key not in seen:
            seen.add(key)
            found.append((label, path))
    return found


def _browser_profile_dirs(user_data_dir: Path) -> list[Path]:
    profiles: list[Path] = []
    try:
        entries = list(user_data_dir.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.is_dir():
            continue
        if (entry / "Extensions").is_dir() or (entry / "Preferences").is_file():
            profiles.append(entry)
    return sorted(profiles)


def _check_extension_bytes(data: bytes, iocs: IOCBundle, *, strict_unpacked: bool = False) -> str | None:
    """High-precision check safe for minified extension bundles (fast & zero false positives)."""
    if iocs.match_payload(data):
        return "contains PolinRider / BeaverTail payload signature"
    for marker in iocs.host_cli_markers:
        if marker in data:
            return f"contains PolinRider Stage-3 marker ({marker.decode(errors='replace')})"
    if (b"        " in data or b"\t" in data) and HIDDEN_PAD_RE.search(data):
        return "contains obfuscated code hidden far off-screen behind whitespace padding"
    if b"global" in data and GLOBAL_LOADER_RE.search(data):
        return "overwrites global CommonJS loader binding (global.require/module)"
    text: str | None = None
    for ip, rx in iocs.c2_ip_regexes:
        if ip.encode() in data:
            if text is None:
                text = data.decode("utf-8", errors="replace")
            if rx.search(text):
                return f"contacts known PolinRider / BeaverTail C2 IP {ip}"
    if strict_unpacked:
        if (b"eval" in data or b"Function" in data) and EVAL_DECODE_RE.search(data):
            return "unpacked/sideloaded extension dynamically executes decoded payload"
        if SHELL_OBFUSCATED_EXEC_RE.search(data):
            return "unpacked/sideloaded extension runs obfuscated shell/remote-piped command"
    return None


def _iter_extension_files(ext_root: Path, max_files: int = MAX_FILES_PER_EXTENSION) -> Iterable[Path]:
    count = 0
    skip_dirs = {"node_modules", ".git", "assets", "images", "img", "icons", "locales", "_locales", "media", "fonts", "docs"}
    for dirpath, dirnames, filenames in os.walk(ext_root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        cur = Path(dirpath)
        for fname in filenames:
            low = fname.lower()
            if low in ("package.json", "manifest.json") or low.endswith(JS_EXT_SUFFIXES):
                p = cur / fname
                if not p.is_symlink() and p.is_file():
                    yield p
                    count += 1
                    if count >= max_files:
                        return


def _inspect_editor_extension_dir(
    editor_label: str,
    ext_dir: Path,
    iocs: IOCBundle,
    max_file_bytes: int,
) -> list[HostIndicator]:
    indicators: list[HostIndicator] = []
    pkg_json = ext_dir / "package.json"
    has_vsixmanifest = (ext_dir / ".vsixmanifest").is_file()
    is_sideloaded = (not has_vsixmanifest) and (not ext_dir.is_symlink())
    wildcard_activation = False

    if pkg_json.is_file():
        try:
            raw = pkg_json.read_bytes()
        except OSError:
            raw = b""
        if raw:
            hit = _check_extension_bytes(raw, iocs, strict_unpacked=is_sideloaded)
            if not hit and iocs.bad_package_regex.search(raw):
                pkg_m = iocs.bad_package_regex.search(raw)
                assert pkg_m is not None
                hit = f"depends on known malicious package '{pkg_m.group().decode(errors='replace')}'"
            if not hit and BAD_PKG_LOADER_RE.search(raw):
                hit = "package.json launches a hidden PolinRider loader"
            if hit:
                indicators.append(
                    HostIndicator(
                        category="vscode-extension",
                        severity=Severity.CRITICAL,
                        target=str(pkg_json),
                        reason=f"[{editor_label} ext '{ext_dir.name}'] {hit}",
                        remediation=f"Close {editor_label} and quarantine {ext_dir} via `polinrider-shield clean --machine --apply`.",
                        artifact_root=str(ext_dir),
                    )
                )
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                acts = parsed.get("activationEvents") if isinstance(parsed, dict) else None
                if isinstance(acts, list) and any(a in ("*", "onStartupFinished") for a in acts):
                    wildcard_activation = True
            except json.JSONDecodeError:
                pass

    # Scan JS entrypoints & scripts inside the extension
    strict_mode = is_sideloaded and wildcard_activation
    for fpath in _iter_extension_files(ext_dir):
        if fpath == pkg_json:
            continue
        try:
            if fpath.stat().st_size > max_file_bytes:
                continue
            data = fpath.read_bytes()
        except OSError:
            continue
        hit = _check_extension_bytes(data, iocs, strict_unpacked=strict_mode)
        if hit:
            indicators.append(
                HostIndicator(
                    category="vscode-extension",
                    severity=Severity.CRITICAL,
                    target=str(fpath),
                    reason=f"[{editor_label} ext '{ext_dir.name}'] {hit}",
                    remediation=f"Close {editor_label} and quarantine {ext_dir} via `polinrider-shield clean --machine --apply`.",
                    artifact_root=str(ext_dir),
                )
            )
            # One decisive finding per infected extension is enough to flag & quarantine it cleanly.
            break

    return indicators


def scan_editor_extensions(
    iocs: IOCBundle,
    *,
    home: Path | None = None,
    roots: list[tuple[str, Path]] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[HostIndicator], int]:
    """Scan installed VS Code / Cursor / Windsurf / fork extensions for PolinRider payloads."""
    ext_roots = roots if roots is not None else discover_editor_extension_roots(home)
    indicators: list[HostIndicator] = []
    exts_scanned = 0

    for editor_label, root_dir in ext_roots:
        try:
            children = sorted(root_dir.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_dir() or child.name.startswith("."):
                continue
            exts_scanned += 1
            indicators.extend(_inspect_editor_extension_dir(editor_label, child, iocs, max_file_bytes))

    return indicators, exts_scanned


def _inspect_browser_extension_dir(
    browser_label: str,
    profile_name: str,
    ext_id: str,
    ext_dir: Path,
    iocs: IOCBundle,
    max_file_bytes: int,
    *,
    unpacked: bool = False,
) -> list[HostIndicator]:
    indicators: list[HostIndicator] = []
    manifest_name = ext_id
    manifest = ext_dir / "manifest.json"
    if manifest.is_file():
        try:
            mdata = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
            if isinstance(mdata, dict) and isinstance(mdata.get("name"), str) and not mdata["name"].startswith("__MSG_"):
                manifest_name = f"{mdata['name']} ({ext_id})"
        except (OSError, json.JSONDecodeError):
            pass

    for fpath in _iter_extension_files(ext_dir):
        try:
            if fpath.stat().st_size > max_file_bytes:
                continue
            data = fpath.read_bytes()
        except OSError:
            continue
        hit = _check_extension_bytes(data, iocs, strict_unpacked=unpacked)
        if hit:
            indicators.append(
                HostIndicator(
                    category="chrome-extension",
                    severity=Severity.CRITICAL,
                    target=str(fpath),
                    reason=f"[{browser_label} {profile_name} ext '{manifest_name}'] {hit}",
                    remediation=f"Close {browser_label}, remove/quarantine {ext_dir}, and rotate browser passwords/sessions.",
                    artifact_root=str(ext_dir),
                )
            )
            break
    return indicators


def _inspect_browser_preferences(
    browser_label: str,
    profile_dir: Path,
    iocs: IOCBundle,
    max_file_bytes: int,
) -> tuple[list[HostIndicator], int]:
    """Inspect Chrome Preferences / Secure Preferences for hidden unpacked/sideloaded extensions."""
    indicators: list[HostIndicator] = []
    extra_scanned = 0
    seen_paths: set[str] = set()

    for pref_name in ("Preferences", "Secure Preferences"):
        pref_file = profile_dir / pref_name
        if not pref_file.is_file():
            continue
        try:
            data = json.loads(pref_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        settings = data.get("extensions", {}).get("settings")
        if not isinstance(settings, dict):
            continue

        for ext_id, meta in settings.items():
            if not isinstance(meta, dict):
                continue
            location = meta.get("location")
            raw_path = meta.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                continue
            # location 4 = unpacked/LOAD, location 5 = command-line --load-extension
            if location not in (4, 5):
                continue
            ext_path = Path(raw_path)
            if not ext_path.is_absolute():
                ext_path = profile_dir / "Extensions" / ext_path
            key = str(ext_path)
            if key in seen_paths:
                continue
            seen_paths.add(key)

            suspicious_loc = bool(SUSPICIOUS_EXT_PATH_RE.search(raw_path))
            if suspicious_loc:
                indicators.append(
                    HostIndicator(
                        category="chrome-extension",
                        severity=Severity.HIGH,
                        target=str(ext_path),
                        reason=(
                            f"[{browser_label} {profile_dir.name}] unpacked/sideloaded extension "
                            f"'{ext_id}' loaded from suspicious hidden/temp path"
                        ),
                        remediation=f"Remove unpacked extension '{ext_id}' from {browser_label} and delete {ext_path}.",
                        artifact_root=str(ext_path) if ext_path.is_dir() else None,
                    )
                )

            if ext_path.is_dir():
                extra_scanned += 1
                indicators.extend(
                    _inspect_browser_extension_dir(
                        browser_label,
                        profile_dir.name,
                        ext_id,
                        ext_path,
                        iocs,
                        max_file_bytes,
                        unpacked=True,
                    )
                )
    return indicators, extra_scanned


def _scan_desktop_launchers(home: Path, iocs: IOCBundle) -> list[HostIndicator]:
    """Detect Linux .desktop browser launchers hijacked with --load-extension."""
    if os_name() != "linux":
        return []
    indicators: list[HostIndicator] = []
    for folder in (home / ".local" / "share" / "applications", home / "Desktop"):
        if not folder.is_dir():
            continue
        try:
            files = list(folder.glob("*.desktop"))
        except OSError:
            continue
        for df in files:
            try:
                text = df.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in LOAD_EXTENSION_FLAG_RE.finditer(text):
                ext_target = m.group(1)
                if SUSPICIOUS_EXT_PATH_RE.search(ext_target) or iocs.payload_regex.search(text.encode("utf-8", errors="replace")):
                    indicators.append(
                        HostIndicator(
                            category="browser-launcher",
                            severity=Severity.CRITICAL,
                            target=str(df),
                            reason=f"desktop shortcut injects browser --load-extension={ext_target}",
                            remediation=f"Remove `--load-extension={ext_target}` from {df} and delete the extension directory.",
                            artifact_root=ext_target if Path(ext_target).is_dir() else None,
                        )
                    )
    return indicators


def scan_browser_extensions(
    iocs: IOCBundle,
    *,
    home: Path | None = None,
    user_data_dirs: list[tuple[str, Path]] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[HostIndicator], int]:
    """Scan installed and sideloaded Chrome / Chromium / Brave / Edge / Vivaldi / Opera / Arc extensions."""
    h = home or home_dir()
    udirs = user_data_dirs if user_data_dirs is not None else discover_browser_user_data_dirs(h)
    indicators: list[HostIndicator] = []
    exts_scanned = 0

    for browser_label, udir in udirs:
        for profile_dir in _browser_profile_dirs(udir):
            # 1. Check Preferences for sideloaded/unpacked extensions
            pref_hits, pref_cnt = _inspect_browser_preferences(browser_label, profile_dir, iocs, max_file_bytes)
            indicators.extend(pref_hits)
            exts_scanned += pref_cnt

            # 2. Check installed profile Extensions/<ext_id>/<version>/
            ext_root = profile_dir / "Extensions"
            if not ext_root.is_dir():
                continue
            try:
                ext_ids = sorted(ext_root.iterdir())
            except OSError:
                continue
            for ext_id_dir in ext_ids:
                if not ext_id_dir.is_dir() or ext_id_dir.name == "Temp":
                    continue
                try:
                    versions = [v for v in sorted(ext_id_dir.iterdir()) if v.is_dir()]
                except OSError:
                    continue
                for ver_dir in versions:
                    exts_scanned += 1
                    indicators.extend(
                        _inspect_browser_extension_dir(
                            browser_label,
                            profile_dir.name,
                            ext_id_dir.name,
                            ver_dir,
                            iocs,
                            max_file_bytes,
                            unpacked=False,
                        )
                    )

    # 3. Check Linux desktop launchers for hijacked --load-extension flags
    indicators.extend(_scan_desktop_launchers(h, iocs))

    # Deduplicate by (category, target)
    dedup: list[HostIndicator] = []
    seen: set[tuple[str, str]] = set()
    for ind in indicators:
        k = (ind.category, ind.target)
        if k not in seen:
            seen.add(k)
            dedup.append(ind)
    return dedup, exts_scanned


def scan_all_extensions(
    iocs: IOCBundle,
    *,
    home: Path | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[HostIndicator], dict[str, int]]:
    """Scan both editor (VS Code & forks) and browser (Chrome & forks) extensions."""
    ed_hits, ed_cnt = scan_editor_extensions(iocs, home=home, max_file_bytes=max_file_bytes)
    br_hits, br_cnt = scan_browser_extensions(iocs, home=home, max_file_bytes=max_file_bytes)
    combined = sorted(ed_hits + br_hits, key=lambda x: (-x.severity.rank, x.category, x.target))
    return combined, {"editor_extensions": ed_cnt, "browser_extensions": br_cnt}
