# PolinRider Shield — Detailed Setup & Incident Response Guide

This guide walks through installing, configuring, verifying, and operating **PolinRider Shield** across **Linux**, **macOS**, **Windows** (PowerShell, CMD, Git Bash, and WSL), and **GitHub Actions CI**, plus a full step-by-step **Malware Detection & Removal Runbook**.

---

## 1. Prerequisites

- **Python 3.9 or newer** (`python3 --version` or `python --version`)
- **Git** (`git --version`)
- Optional: **GitHub CLI (`gh`)** — only needed for `scan mine`, `lock --on`, and `gh repo clone` protection
- **Zero third-party Python dependencies** — PolinRider Shield uses only the Python standard library.

---

## 2. Installation by Operating System

### Linux (Ubuntu, Debian, Linux Mint, Fedora, Arch, Alpine, WSL)

```bash
# Option A: pipx (recommended — isolated tool install)
pipx install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Option B: uv
uv tool install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Option C: From a local clone
git clone https://github.com/Emerald-dev0/polinrider-shield.git
cd polinrider-shield
python3 -m pip install --user -e .
```

Enable full local protection:

```bash
polinrider-shield install
```

Ensure `~/.local/bin` comes **before** `/usr/bin` in your `PATH`. Add this to `~/.bashrc` (or `~/.zshrc` / `~/.profile`) if `polinrider-shield doctor` warns about PATH order:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Reload your shell (`source ~/.bashrc`) and verify:

```bash
polinrider-shield doctor --strict
```

**Optional desktop notifications on Linux:**
- Ubuntu / Debian / Mint: `sudo apt install libnotify-bin`
- Fedora: `sudo dnf install libnotify`
- Arch: `sudo pacman -S libnotify`

**Background watchdog on Linux:**
- On systemd distros, `polinrider-shield install` creates portable user units in `~/.config/systemd/user/polinrider-shield.{service,timer}` and runs them every 15 minutes.
- On non-systemd distros (Alpine, Void, Devuan, Docker, or WSL without systemd), it automatically falls back to a managed user `crontab` entry (`# polinrider-shield-watchdog`).

---

### macOS (Apple Silicon & Intel)

```bash
# Option A: pipx (install pipx with `brew install pipx` if needed)
pipx install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Option B: uv
uv tool install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Option C: From a local clone
git clone https://github.com/Emerald-dev0/polinrider-shield.git
cd polinrider-shield
python3 -m pip install --user -e .
```

Enable full local protection:

```bash
polinrider-shield install
```

Ensure `~/.local/bin` precedes `/opt/homebrew/bin` and `/usr/bin` in `~/.zshrc`:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
polinrider-shield doctor --strict
```

**Background watchdog & alerts on macOS:**
- Installs `~/Library/LaunchAgents/io.github.polinrider-shield.watchdog.plist` using `launchctl bootstrap gui/<uid>` (with automatic fallback to `launchctl load -w`) and includes `/opt/homebrew/bin` in the daemon `PATH`.
- Sends native macOS notifications via `osascript`.

---

### Windows (PowerShell, Command Prompt & Git Bash)

```powershell
# Option A: pipx (recommended)
pipx install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Option B: uv
uv tool install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Option C: From a local clone
git clone https://github.com/Emerald-dev0/polinrider-shield.git
cd polinrider-shield
python -m pip install --user -e .
```

Enable full local protection:

```powershell
polinrider-shield install
```

This installs:
1. Global Git hooks at `%USERPROFILE%\.shield\hooks` (executed by Git for Windows' bundled MSYS2 shell)
2. Native Windows wrappers (`git.cmd`, `gh.cmd` for PowerShell/CMD) **and** POSIX wrappers (`git`, `gh` for Git Bash) inside `%LOCALAPPDATA%\polinrider-shield\bin`
3. A per-user Windows Task Scheduler job (`PolinRiderShieldWatchdog`) running every 15 minutes with `CREATE_NO_WINDOW` (no flashing terminal windows) and Windows toast notifications.

Prepend the wrapper folder to your user `PATH` (in PowerShell, then open a new terminal):

```powershell
$bin = "$env:LOCALAPPDATA\polinrider-shield\bin"
$cur = [Environment]::GetEnvironmentVariable("Path", "User")
if ($cur -notlike "*$bin*") {
  [Environment]::SetEnvironmentVariable("Path", "$bin;$cur", "User")
}
```

Open a new PowerShell window and verify:

```powershell
polinrider-shield doctor --strict
```

---

## 3. Verifying Your Protection

Run these two commands after setup:

```bash
polinrider-shield status
polinrider-shield doctor --strict
```

Healthy output shows:
- **Global Git hooks**: ON (`pre-commit`, `pre-merge-commit`, `pre-push` blocking; `post-checkout`, `post-merge`, `post-rewrite` auditing; repo-local hooks chained)
- **Git PATH wrapper**: ON and active first on `PATH` (intercepting `clone`, `pull`, `merge`, `checkout`, `switch`)
- **gh PATH wrapper**: ON (if GitHub CLI is installed)
- **Watchdog daemon**: ACTIVE (host artifacts + VS Code & Chrome extension checks every 15 minutes)

### Lock Your GitHub Repositories Against Force-Pushes

PolinRider attempts to spread across every branch and force-push rewritten history. Enable non-fast-forward GitHub branch rulesets across all repos you administer:

```bash
gh auth login
polinrider-shield lock          # preview which repos are unlocked
polinrider-shield lock --on     # lock all eligible repos
```

---

## 4. Scanning Your Entire PC & Extensions

### Scan VS Code, Cursor, Windsurf & Chrome/Chromium Extensions

```bash
polinrider-shield extensions
polinrider-shield extensions --format json -o extensions-report.json
```

Covers:
- **Editors**: VS Code, VS Code Insiders, VSCodium/OSS, VS Code Server, Cursor, Windsurf, Antigravity, Trae, Kiro, Qoder, Positron, Void.
- **Browsers**: Google Chrome (Stable/Beta/Unstable/Flatpak), Chromium (Native/Snap), Brave (Native/Flatpak), Microsoft Edge, Vivaldi, Opera, Arc — including installed profile extensions, hidden unpacked/sideloaded extensions in `Preferences` / `Secure Preferences`, and hijacked Linux `.desktop` `--load-extension` shortcuts.

### Scan Your Home Directory + Host + Extensions

```bash
polinrider-shield machine
```

### Scan Your Entire PC (All Readable Drives / Roots)

```bash
polinrider-shield machine --full
polinrider-shield machine --full --format json -o full-pc-scan.json
```

> `--full` automatically skips OS virtual filesystems (`/proc`, `/sys`, `/dev`, `/run`, `/snap`, `/System`, `C:\Windows`, `$Recycle.Bin`, etc.) so it scans user/dev folders safely without hanging.

---

## 5. Malware Removal & Quarantine Runbook

If a scan detects PolinRider / TasksJacker / BeaverTail on your machine or in a repository:

### Step 1 — Contain Immediately
1. **Disconnect from the internet** if a live process or C2 socket is reported.
2. **Close VS Code / Cursor / Chrome** before removing extensions so locked files aren't rewritten on exit.
3. **Do not run `npm install`, `npm run dev`, or open infected folders in an editor.**

### Step 2 — Preview the Remediation Plan (Dry Run)

`clean` is **always a safe dry run** unless you pass `--apply`:

```bash
# Preview cleanup for a single infected repository
polinrider-shield clean /path/to/repo

# Preview cleanup for your whole machine (host + VS Code/Chrome extensions + $HOME projects)
polinrider-shield clean --machine

# Preview cleanup across the entire PC (all readable drives/roots)
polinrider-shield clean --machine --full
```

Review every planned action:
- **`quarantine-delete`**: pure malware artifacts (Stage-3 `~/.node_modules`, `/tmp/.pip`, BeaverTail lockfiles, fake font payloads, `branch_structure.json`, spreading `.bat` scripts, malicious `node_modules/<pkg>`, and infected VS Code or Chrome extensions) are backed up read-only (`0400`) into `~/.shield/quarantine/<run-id>/` and deleted from their original locations.
- **`surgical-clean`**: infected legitimate source/config files (`server.js`, `next.config.mjs`, `.vscode/tasks.json`, `.vscode/settings.json`, `package.json`, `.gitignore`, `.npmrc`) are backed up to quarantine first, then ONLY the injected tail/preamble/malicious entry is removed — and the cleaned file is **immediately re-scanned** to confirm 0 findings remain!
- **`kill-process`**: live running PolinRider PIDs (only terminated if you explicitly pass `--kill-processes`).
- **`manual-review`**: system package manager binaries (`/usr/lib/node_modules/npm/...`) or intertwined files that need manual inspection or clean Node.js reinstall.

### Step 3 — Apply Cleanup

```bash
# Clean a single repository
polinrider-shield clean /path/to/repo --apply

# Clean host artifacts, rogue VS Code/Chrome extensions, and projects
polinrider-shield clean --machine --apply

# Full-PC cleanup including terminating confirmed live malware PIDs
polinrider-shield clean --machine --full --apply --kill-processes
```

If any file cannot be surgically cleaned without risking source corruption, `clean` leaves it untouched and flags it for manual review — or pass `--quarantine-uncleanable` to move those files into quarantine too.

### Step 4 — Quarantine Management & Rollback

Every cleanup run creates an auditable manifest in `~/.shield/quarantine/<run-id>/manifest.json`:

```bash
polinrider-shield quarantine list
polinrider-shield quarantine restore <run-id>   # undo a cleanup run if needed
polinrider-shield quarantine purge <run-id>     # permanently shred quarantined malware once verified
```

### Step 5 — Post-Incident Checklist
1. Re-run `polinrider-shield machine` (or `machine --full`) and confirm **0 indicators**.
2. If `npm` / `corepack` CLI tampering was detected, reinstall Node.js cleanly (`nvm` / official installer).
3. In affected JS/TS repos, delete `node_modules` and reinstall safely: `npm ci --ignore-scripts`.
4. Check Git history for any earlier infected commits: `polinrider-shield history . --ref HEAD`.
5. **Rotate all credentials** that could have been read on the machine (GitHub tokens, SSH keys, `.env` API keys, DB passwords, JWT secrets, cloud keys, browser sessions, crypto wallets).

---

## 6. GitHub Actions CI & Code Scanning Setup

Create `.github/workflows/polinrider-shield.yml` in any repository:

```yaml
name: PolinRider Integrity Gate

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: Emerald-dev0/polinrider-shield@v1
        with:
          mode: both
          fail-on-history: "false"
          sarif-file: polinrider.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: polinrider.sarif
```

---

## 7. Configuration & Troubleshooting

### Custom Configuration (`~/.shield/config.json`)

```json
{
  "max_file_bytes": 2000000,
  "watchdog_interval_minutes": 15,
  "watchdog_scan_extensions": true,
  "desktop_notifications": true,
  "intercept_commands": ["clone", "pull", "merge", "checkout", "switch"],
  "extra_ioc_files": []
}
```

### Custom IOC Feeds (`~/.shield/custom-iocs.json`)

Automatically loaded on every scan, hook, and watchdog run:

```json
{
  "packages": ["example-malicious-pkg"],
  "domains": ["new-c2-bootstrapper.vercel.app"],
  "c2_ips": ["203.0.113.42"],
  "payload_patterns": ["global\\.z\\s*=\\s*['\"]7-[0-9]+-du['\"]"],
  "process_patterns": []
}
```

### Common Troubleshooting

- **"Wrapper exists, but another git precedes it in PATH"**: Put `~/.local/bin` (Linux/macOS) or `%LOCALAPPDATA%\polinrider-shield\bin` (Windows) **before** system `git` in `PATH`, then restart your terminal.
- **"Current repo overrides `core.hooksPath`" (e.g. Husky)**: Repo-local `core.hooksPath` overrides global Git hooks inside that repo. Your PATH wrapper still protects `git clone/pull/merge/checkout/switch`; you can also call `polinrider-shield hook pre-commit` from `.husky/pre-commit`.
- **Intentional forensic inspection**: Override a single Git command with `SHIELD_ALLOW_INFECTED=1 git clone <url>` (Linux/macOS) or `$env:SHIELD_ALLOW_INFECTED=1; git clone <url>` (PowerShell).
- **Complete uninstallation**: Run `polinrider-shield uninstall`, then `pipx uninstall polinrider-shield` (or `pip uninstall polinrider-shield`).
