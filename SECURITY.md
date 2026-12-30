# Security Policy

## Threat Model

PolinRider Shield is designed as a **defense-in-depth** layer against developer-targeted supply-chain malware — specifically **PolinRider**, **TasksJacker**, **BeaverTail**, and related **Contagious Interview** payloads that propagate via Git repositories, VS Code workspace tasks, fake font assets, and npm lifecycle scripts.

### What PolinRider Shield protects against
- **Pre-workspace Git ingress**: Blocks `git clone`, `gh repo clone`, `git pull`, `git merge`, `git checkout`, and `git switch` *before* infected commits write files to your working tree.
- **Local re-injection & propagation**: Blocks infected files at `pre-commit`, `pre-merge-commit`, and `pre-push` via global Git hooks, and locks GitHub repositories against force-pushes via branch rulesets.
- **Post-compromise host persistence**: Detects Stage-3 drop directories, temp markers, npm/corepack CLI tampering, suspicious running processes, active C2 sockets, and Python credential-stealing toolkits via `machine` and `watchdog`.
- **Untrusted allowlist poisoning**: Incoming remote scans (`pre-clone`, `pre-pull`, `pre-merge`, `pre-checkout`, `scan owner/repo`) intentionally ignore any `.shieldignore` committed inside the untrusted repository.

### Limitations
- **Static & indicator-based**: Novel obfuscation that does not match known signatures or structural heuristics can evade static checks. Never treat a clean scan as proof that untrusted code is safe to run.
- **IDE direct `/usr/bin/git` calls**: GUI editors that invoke `/usr/bin/git` directly bypass PATH wrappers; global Git hooks (`core.hooksPath`) still fire as a second layer, unless the repository sets its own local `core.hooksPath`. Run `polinrider-shield doctor` to verify.
- **Zero-dependency design**: PolinRider Shield uses only the Python 3 standard library so the security tool itself introduces zero third-party supply-chain risk.

## Reporting a Vulnerability or Bypass

If you discover a scanner bypass, shell-quoting issue, hook escape, or false-negative against a real PolinRider / TasksJacker / BeaverTail variant:

1. **Do not publish live malware payloads or active C2 exploit scripts in public issues.**
2. Use GitHub's **Report a vulnerability** (Private Security Advisory) on `Emerald-dev0/polinrider-shield`, or open an issue describing the structural shape using defanged/fragmented indicators.
3. Include a minimal inert test case or indicator shape so we can add a regression test.
