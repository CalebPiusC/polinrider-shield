# Changelog

All notable changes to PolinRider Shield are documented here.

## [1.2.1] - 2026-12-30

### Added
- **GitHub Marketplace Action polish (`action.yml`)**:
  - Structured action outputs: `infected`, `findings-count`, `history-findings-count`, and `sarif-file`.
  - Automatic Markdown scan summary table written to `$GITHUB_STEP_SUMMARY` (`write-summary: true`).
  - Cross-platform CI assertions verifying all action outputs on Ubuntu, macOS, and Windows.

## [1.2.0] - 2026-12-30

### Added
- **VS Code & Chrome/Chromium extension malware scanning (`polinrider-shield extensions`, `EXT-001`, `EXT-002`)**:
  - Scans installed and rogue sideloaded extensions across VS Code, VS Code Insiders, VSCodium, VS Code Server, Cursor, Windsurf, Antigravity, Trae, Kiro, Qoder, Positron, and Void.
  - Scans installed and unpacked/sideloaded extensions (`Preferences` / `Secure Preferences` `location: 4/5`) across Chrome, Chromium, Brave, Edge, Vivaldi, Opera, and Arc (including Flatpak & Snap), plus Linux `.desktop` `--load-extension` hijacks.
  - Integrated directly into `machine` and background `watchdog`.
- **Full-PC scan mode (`polinrider-shield machine --full`)**: scans all readable local drives/roots while safely skipping OS virtual/system directories (`/proc`, `/sys`, `/dev`, `C:\Windows`, `$Recycle.Bin`, etc.).
- **Safe Malware Removal & Reversible Quarantine (`polinrider-shield clean` & `polinrider-shield quarantine`)**:
  - Safe dry-run by default; `--apply` backs up every removed/modified artifact read-only (`0400`) to `~/.shield/quarantine/<run-id>/` with SHA-256 manifest before removing pure malware or surgically stripping injected payloads (off-screen tails, unused `createRequire` shims, `.vscode/tasks.json`, `.vscode/settings.json`, `package.json`, `.gitignore`, `.npmrc`) and re-verifying clean!
  - Full `quarantine list | restore <id> | purge <id>` rollback & cleanup commands, plus optional `--kill-processes`.
- **Detailed setup & incident response guide** (`docs/SETUP.md`) and expanded `README.md`.

### Performance
- Optimized payload & padding detection with C-speed mathematically sound byte-needle pre-filtering (`IOCBundle.match_payload`) — **10–25x faster** on large minified bundles and full-PC/extension scans.

## [1.1.0] - 2026-12-30

### Added
- **Full Windows native support**:
  - Generates native `git.cmd` & `gh.cmd` wrappers (for PowerShell & CMD) alongside POSIX `git` & `gh` wrappers (for Git Bash) in `%LOCALAPPDATA%\polinrider-shield\bin`.
  - Automated background watchdog installation/removal/status via Windows Task Scheduler (`schtasks.exe`) and Windows desktop toast notifications via PowerShell (`CREATE_NO_WINDOW`).
  - Safe read-only Git object cleanup (`safe_tempdir`) and Windows-compatible MSYS2 hook paths.
- **macOS `launchd` hardening**: uses modern `launchctl bootstrap`/`bootout gui/<uid>` with fallback to `load -w` and injects Homebrew `PATH` inside the LaunchAgent plist.
- **Non-systemd Linux / WSL fallback**: automatically falls back to a managed user `crontab` entry when `systemd --user` is not active.
- **Cross-platform CI matrix**: tests and composite GitHub Action smoke tests run across `ubuntu-latest`, `macos-latest`, and `windows-latest`.

## [1.0.0] - 2026-12-30

### Added
- Modular zero-dependency Python 3 package (`polinrider-shield` and `shield` CLI entrypoints).
- **Pre-pull, pre-merge, pre-checkout, and pre-switch blocking** via PATH wrapper — incoming commits are fetched into Git's object database and scanned *before* touching the working tree.
- **Pre-commit and pre-merge-commit blocking** via global Git hooks scanning staged index blobs.
- **Expanded 16-rule detection engine** (`PR-001`–`PR-008`, `VSC-001`–`VSC-003`, `NPM-001`–`NPM-003`, `AST-001`, `GIT-001`):
  - Known PolinRider / TasksJacker / BeaverTail signatures, propagation metadata, and batch scripts.
  - Off-screen horizontal whitespace padding (including executed build config tails).
  - Unused CommonJS `createRequire` preambles spliced into ES modules.
  - Dynamic `eval`/`new Function` of decoded payloads and `global.require`/`global.module` loader hijacks.
  - Abnormally long single source lines with obfuscation or non-media base64 blobs.
  - VS Code `folderOpen` tasks, `task.allowAutomaticTasks`, `NODE_OPTIONS` terminal injection, DevContainer/Cursor configs.
  - Malicious npm packages, `package.json` hidden loaders & lifecycle scripts, `.npmrc` `onload-script` hooks.
  - Strict per-extension font container magic validation (with Git LFS pointer support).
  - Repository hooks (`.husky/`, `.githooks/`) and GitHub Actions workflow checks.
- **Forensic Git history scanner** (`polinrider-shield history`) with deduplicated blob scanning and introducing commit attribution.
- **Text, JSON, and SARIF 2.1.0 output** plus a zero-install composite **GitHub Action** (`action.yml`).
- **Extensible custom IOC JSON feeds** (`~/.shield/custom-iocs.json` or `--iocs`) and project `.shieldignore` allowlisting (never trusted from untrusted remotes).
- **One-command lifecycle commands**: `install`, `uninstall`, `status`, `doctor`, `rules`.
- **Cross-platform host watchdog**: Linux (`systemd --user` + `notify-send`), macOS (`launchd` + `osascript`), and Windows-aware host checks with zero hardcoded usernames, UIDs, or binary paths.

### Fixed
- Fixed `git clone --recurse-submodules <url>` argument parsing bug where the flag consumed the repository URL.
- Fixed `git cat-file --batch` handling for missing objects and enforced blob size caps before reading into memory.
- Fixed filesystem walker skipping `.github`, `.husky`, `.githooks`, `.devcontainer`, `.cursor`, and `.npmrc`.
- Removed insecure hardcoded filename exclusions (`shield.py`, `source-integrity.ts`).
- Fixed minified `corepack/dist/*.js` line-length false positives and exact C2 IP boundary matching.
