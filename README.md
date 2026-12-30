# PolinRider Shield

**Zero-dependency local, Git, and CI defense against PolinRider, TasksJacker, BeaverTail, and Contagious Interview developer malware.**

PolinRider Shield stops repository-borne malware **before infected files ever touch your working tree**, blocks local re-injection at commit and push time, monitors your workstation for Stage-3 host compromise in the background, and drops directly into GitHub Actions with SARIF 2.1.0 output.

- **Zero third-party dependencies** — pure Python 3.9+ standard library so your security tool has no dependency supply-chain surface of its own.
- **Pre-workspace blocking** — intercepts `git clone`, `gh repo clone`, `git pull`, `git merge`, `git checkout`, and `git switch` *before* files hit disk (so malicious `.vscode/tasks.json` or poisoned build configs never reach your editor).
- **Defense in depth** — global Git hooks (`pre-commit`, `pre-merge-commit`, `pre-push`, `post-checkout`, `post-merge`, `post-rewrite`) protect even when an IDE calls `/usr/bin/git` directly, while safely chaining repo-local hooks.
- **Host compromise watchdog** — fast (<0.5s) periodic check via Linux `systemd --user` (with `cron` fallback), macOS `launchd`, or Windows Task Scheduler (`schtasks`) for Stage-3 drop folders, temp markers, tampered `npm`/`corepack` CLIs, live C2 sockets, running payloads, and Python credential-stealing toolkits.
- **Cross-platform** — CI-verified on Linux, macOS, and Windows (PowerShell, CMD, Git Bash, and WSL).
- **Git history forensics & CI** — deduplicated object-DB history scanner (`polinrider-shield history`), JSON/SARIF output, and a ready-to-use GitHub Action (`action.yml`).

---

## How Defense Layers Fit Together

```
Remote Repo ──▶ [PATH Wrapper] git clone / pull / merge / checkout / switch
                    │  fetches into isolated temp or Git object DB ONLY
                    │  scans incoming blobs BEFORE working tree is modified
                    ▼  (blocks immediately if infected)
Working Tree ─▶ [Global Git Hooks] pre-commit / pre-merge-commit / pre-push
                    │  scans staged index blobs & pushed commits
                    ▼  (blocks local editor/extension re-injection)
GitHub Remotes ▶ [Branch Rulesets] polinrider-shield lock --on
                    │  blocks force-pushes across all your admin repos
                    ▼
Workstation ───▶ [Watchdog Daemon] systemd --user (Linux) / launchd (macOS)
                       every 15m: Stage-3 drop dirs, npm tampering, C2 sockets,
                       live payloads, persistence scripts + desktop alerts
```

---

## Quick Start

### 1. Install

```bash
# With pipx (recommended)
pipx install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Or with uv
uv tool install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Or from a local checkout
git clone https://github.com/Emerald-dev0/polinrider-shield.git
cd polinrider-shield
python3 -m pip install -e .
```

Both `polinrider-shield` and the short alias `shield` are installed.

### 2. Enable Full Local Protection (One Command)

```bash
polinrider-shield install
polinrider-shield doctor
```

`install` sets up:
1. **Global Git hooks** (`~/.shield/hooks` via `core.hooksPath`)
2. **Zero-overhead PATH wrappers** (`~/.local/bin/{git,gh}` on Linux/macOS; `%LOCALAPPDATA%\polinrider-shield\bin\{git.cmd,git,gh.cmd,gh}` on Windows — everyday commands like `git status`/`diff`/`log`/`add` pass straight through to real `git` with zero Python startup)
3. **Background host watchdog** (Linux `systemd --user` or `cron`, macOS `launchd`, or Windows Task Scheduler, every 15 minutes) + OS-native desktop alerts

Run `polinrider-shield doctor` after installing — if the wrapper directory isn't yet first on your `PATH`, it prints the exact command for your shell (`~/.bashrc`, `~/.zshrc`, or PowerShell).

### 3. Lock Your GitHub Repos Against Force-Pushes

PolinRider attempts to rewrite history and force-push across branches. Lock all repos where you have admin access:

```bash
polinrider-shield lock          # check current status
polinrider-shield lock --on     # activate non-fast-forward ruleset
```

---

## CLI Reference

### Scanning & Forensics

```bash
# Scan current folder or specific local paths
polinrider-shield scan .
polinrider-shield scan ~/projects/app-a ~/projects/app-b

# Scan a GitHub repository across all branches (bare shallow clone in temp dir)
polinrider-shield scan owner/repo

# Scan every GitHub repository you can push to
polinrider-shield scan mine

# Output JSON or SARIF 2.1.0 (for CI / GitHub Code Scanning)
polinrider-shield scan . --format json
polinrider-shield scan . --format sarif --output results.sarif

# Filter by minimum severity or add custom IOC feeds
polinrider-shield scan . --min-severity high --iocs ./custom-iocs.json

# Forensic scan of every reachable blob in Git commit history
polinrider-shield history . --ref HEAD
polinrider-shield history . --fail-on-any --format json

# Full read-only workstation check (host artifacts + projects under $HOME)
polinrider-shield machine
polinrider-shield machine --root ~/projects --format json
```

### Protection Management

```bash
polinrider-shield install [--interval 15] [--no-daemon] [--no-wrappers] [--no-hooks]
polinrider-shield uninstall
polinrider-shield status [--format json]
polinrider-shield doctor [--strict]

polinrider-shield guard --on | --off        # manage global Git hooks only
polinrider-shield wrappers --on | --off     # manage git/gh PATH wrappers only
polinrider-shield watchdog                  # run one fast host check now
polinrider-shield watchdog --install        # install systemd/launchd timer
polinrider-shield watchdog --uninstall      # remove timer
polinrider-shield rules [--format json]     # list all built-in detection rules
```

### Intentional Override (Forensics Only)

If you deliberately need to clone, pull, or inspect an infected repository in an isolated sandbox:

```bash
SHIELD_ALLOW_INFECTED=1 git clone <url>
SHIELD_ALLOW_INFECTED=1 git pull
```

---

## GitHub Action (CI / Code Scanning)

Because PolinRider Shield has zero external dependencies, its composite action runs directly on any runner with Python 3:

```yaml
name: PolinRider Integrity Gate

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  polinrider-shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: Emerald-dev0/polinrider-shield@v1
        with:
          mode: both
          sarif-file: polinrider.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: polinrider.sarif
```

---

## Detection Rules

| Rule ID | Severity | Category | What it detects |
|---|---|---|---|
| `PR-001` | CRITICAL | signature | Known PolinRider, TasksJacker, and BeaverTail payload markers, campaign tags, and C2 bootstrapper domains |
| `PR-002` | CRITICAL | signature | `branch_structure.json` propagation metadata and `.gitignore` rules concealing spreading batch scripts |
| `PR-003` | CRITICAL | signature | Windows spreading scripts (`temp_auto_push.bat`, `temp_interactive_push.bat`, `LAST_COMMIT_DATE`) |
| `PR-004` | HIGH | obfuscation | Off-screen horizontal whitespace padding (100+ spaces before code, or 80+ spaces in executed build configs) |
| `PR-005` | HIGH | obfuscation | `eval(...)` or `new Function(...)` executing `atob`, `Buffer.from(..., 'base64')`, or `String.fromCharCode` |
| `PR-006` | HIGH | obfuscation | Unused CommonJS `createRequire` shim spliced into an ES module (surviving preamble after partial cleanup) |
| `PR-007` | HIGH | obfuscation | Writes to `global.require`, `global.module`, `global.__dirname`, or `global.__filename` |
| `PR-008` | HIGH | obfuscation | Abnormally long (>1500 char) non-minified source lines containing obfuscation or non-media base64 blobs |
| `VSC-001` | CRITICAL | ide | `.vscode/tasks.json` running shell/runtime commands automatically on `folderOpen` |
| `VSC-002` | HIGH | ide | `.vscode/settings.json` forcing `task.allowAutomaticTasks` on or injecting `NODE_OPTIONS` into terminals |
| `VSC-003` | HIGH | ide | Malicious obfuscated execution or piped remote scripts in `.devcontainer` or `.cursor` workspace configs |
| `NPM-001` | CRITICAL | supply-chain | Known malicious packages in `package.json`, lockfiles, or installed `node_modules` |
| `NPM-002` | CRITICAL | supply-chain | `package.json` scripts launching hidden decoy loaders (`node init`, `.vscode/`, `fonts/`) or obfuscated lifecycle commands |
| `NPM-003` | HIGH | supply-chain | `.npmrc` / `.yarnrc.yml` configuring `onload-script` or custom `script-shell` |
| `AST-001` | CRITICAL | masquerade | Code pretending to be a font (strict per-extension magic bytes, Git LFS allowed) or malicious decoy `init`/`ini`/`ing` files |
| `GIT-001` | HIGH | git | Payloads, off-screen padding, or obfuscated execution inside `.husky/`, `.githooks/`, or `.github/workflows/` |

---

## Customization

### Allowlisting Verified False Positives (`.shieldignore`)

Create `.shieldignore` at a repository root (or `~/.shield/shieldignore` globally):

```text
# Ignore a specific rule on an embedded asset
PR-008:src/assets/embedded-font.ts

# Ignore all rules for a test fixture directory
tests/fixtures/samples/*
```

> **Security note:** When scanning untrusted incoming commits (`pre-clone`, `pre-pull`, `pre-merge`, `pre-checkout`, or `scan owner/repo`), PolinRider Shield intentionally **ignores** any `.shieldignore` shipped inside the untrusted repository so an attacker cannot allowlist their own payload.

### Custom IOC Feeds

Drop a JSON file at `~/.shield/custom-iocs.json` (auto-loaded) or pass `--iocs path/to/iocs.json`:

```json
{
  "packages": ["new-malicious-tailwind-pkg"],
  "domains": ["new-bootstrapper.vercel.app"],
  "c2_ips": ["203.0.113.42"],
  "payload_patterns": ["global\\.x\\s*=\\s*['\"]6-[0-9]+-du['\"]"],
  "process_patterns": []
}
```

### Configuration (`~/.shield/config.json`)

Created automatically by `polinrider-shield install`:

```json
{
  "max_file_bytes": 2000000,
  "watchdog_interval_minutes": 15,
  "desktop_notifications": true,
  "intercept_commands": ["clone", "pull", "merge", "checkout", "switch"],
  "extra_ioc_files": []
}
```

---

## License

MIT — see [LICENSE](LICENSE).
