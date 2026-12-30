"""Filesystem, Git commit/diff/index, Git history forensic, and GitHub repository scanners."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable, Sequence

from .config import DEFAULT_MAX_FILE_BYTES, IgnoreRules, home_dir, load_ignore_rules, os_name, run_cmd, safe_tempdir, shield_home
from .iocs import IOCBundle
from .models import Finding, ScanReport, Severity
from .rules import RULES, analyze_file, worth_reading

SKIP_DIRS = frozenset({
    "node_modules",
    ".git",
    ".cache",
    ".cargo",
    ".rustup",
    ".gradle",
    "Android",
    "flutter",
    ".steam",
    ".wine",
    ".wine-ultraviewer",
    "target",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".venv",
    "venv",
    "pyodide",
    ".shield",
})

ALLOWED_DOT_DIRS = frozenset({
    ".vscode",
    ".github",
    ".husky",
    ".githooks",
    ".devcontainer",
    ".cursor",
})

# OS virtual / system directories that must never be walked during a full-PC scan.
FULL_PC_SKIP_TOPLEVEL_UNIX = frozenset({
    "proc",
    "sys",
    "dev",
    "run",
    "snap",
    "boot",
    "lost+found",
    "mnt",
    "media",
    "lib",
    "lib64",
    "lib32",
    "sbin",
    "bin",
    "System",
    "Volumes",
    "cores",
})
FULL_PC_SKIP_SUBPATHS_UNIX = (
    "/usr/share",
    "/usr/include",
    "/usr/lib",
    "/usr/libexec",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/waydroid",
    "/var/lib/flatpak",
    "/var/cache",
    "/var/log",
    "/private/var/vm",
)
FULL_PC_SKIP_WINDOWS = frozenset({
    "windows",
    "$recycle.bin",
    "system volume information",
    "perflogs",
    "recovery",
    "msocache",
    "programdata",
})

GITHUB_SLUG_RE = re.compile(r"^[\w.-]+/[\w.-]+$")
ZERO_OID = "0" * 40


def full_pc_roots() -> list[Path]:
    """Return safe, non-virtual filesystem roots for an entire-PC scan on Linux, macOS, or Windows."""
    plat = os_name()
    if plat == "windows":
        roots: list[Path] = []
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            drive = Path(f"{letter}:\\")
            if drive.exists():
                roots.append(drive)
        return roots or [home_dir()]
    if plat == "macos":
        candidates = [Path("/Users"), Path("/Applications"), Path("/opt"), Path("/tmp"), Path("/var/tmp")]
        found = [p for p in candidates if p.is_dir()]
        return found or [home_dir()]
    # Linux
    candidates = [Path("/home"), Path("/opt"), Path("/srv"), Path("/var/www"), Path("/tmp"), Path("/var/tmp"), Path("/root")]
    found = [p for p in candidates if p.is_dir() and os.access(p, os.R_OK)]
    h = home_dir()
    if h.is_dir() and not any(h == p or p in h.parents for p in found):
        found.insert(0, h)
    return found or [h]


def _is_inside_shield_home(path: Path) -> bool:
    try:
        resolved = path.resolve()
        sh = shield_home().resolve()
        return resolved == sh or sh in resolved.parents
    except OSError:
        return False


def _git_safe_args() -> tuple[str, ...]:
    return ("-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null")


def scan_folder(
    root: str | Path,
    iocs: IOCBundle,
    *,
    ignore: IgnoreRules | None = None,
    use_project_ignore: bool = True,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    absolute_paths: bool = False,
) -> ScanReport:
    """Recursively scan a local directory (read-only, never executes project code)."""
    root_path = Path(root).expanduser().resolve()
    if not root_path.is_dir():
        return ScanReport(target=str(root), error=f"not a directory: {root}")

    effective_ignore = ignore
    if effective_ignore is None:
        effective_ignore = load_ignore_rules(root_path if use_project_ignore else None)

    home_resolved = home_dir().resolve()
    is_windows = os_name() == "windows"
    findings: list[Finding] = []
    files_scanned = 0
    skipped_files = 0
    npm_meta = RULES["NPM-001"]

    for dirpath, dirnames, filenames in os.walk(root_path):
        current = Path(dirpath)
        if _is_inside_shield_home(current):
            dirnames[:] = []
            continue

        cur_posix = current.as_posix()
        if not is_windows and any(cur_posix == sp or cur_posix.startswith(sp + "/") for sp in FULL_PC_SKIP_SUBPATHS_UNIX):
            dirnames[:] = []
            continue

        # Check installed malicious packages directly in node_modules without traversing all of node_modules.
        nm_dir = current / "node_modules"
        if nm_dir.is_dir():
            for bad_pkg in iocs.bad_packages:
                candidate = nm_dir / bad_pkg
                if candidate.is_dir():
                    rel = os.path.relpath(candidate, root_path).replace(os.sep, "/")
                    if not effective_ignore.is_ignored(rel, "NPM-001"):
                        findings.append(
                            Finding(
                                path=str(candidate) if absolute_paths else rel,
                                rule_id="NPM-001",
                                rule_name=npm_meta.name,
                                severity=Severity.CRITICAL,
                                reason=f"malicious package '{bad_pkg}' is installed in node_modules",
                                remediation=npm_meta.remediation,
                            )
                        )

        inside_vscode = current.name == ".vscode"
        at_fs_root = current == current.parent
        dirnames[:] = [
            d
            for d in dirnames
            if d not in SKIP_DIRS
            and (d in ALLOWED_DOT_DIRS or not d.startswith("."))
            and not (inside_vscode and d == "extensions")
            and not (current == home_resolved and d in ("Library", "AppData", "go"))
            and not (at_fs_root and not is_windows and d in FULL_PC_SKIP_TOPLEVEL_UNIX)
            and not (at_fs_root and is_windows and d.lower() in FULL_PC_SKIP_WINDOWS)
        ]

        for filename in filenames:
            full_path = current / filename
            if full_path.is_symlink() or not full_path.is_file():
                continue
            if _is_inside_shield_home(full_path):
                continue
            rel = os.path.relpath(full_path, root_path).replace(os.sep, "/")
            if not worth_reading(rel):
                continue
            try:
                size = full_path.stat().st_size
                if size > max_file_bytes:
                    skipped_files += 1
                    continue
                data = full_path.read_bytes()
            except OSError:
                skipped_files += 1
                continue
            files_scanned += 1
            file_hits = analyze_file(rel, data, iocs, effective_ignore)
            if absolute_paths and file_hits:
                for h in file_hits:
                    findings.append(
                        Finding(
                            path=str(full_path),
                            rule_id=h.rule_id,
                            rule_name=h.rule_name,
                            severity=h.severity,
                            reason=h.reason,
                            remediation=h.remediation,
                            line=h.line,
                        )
                    )
            else:
                findings.extend(file_hits)

    findings.sort(key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.rule_id))
    return ScanReport(
        target=str(root),
        findings=findings,
        files_scanned=files_scanned,
        skipped_files=skipped_files,
    )


def scan_full_pc(
    iocs: IOCBundle,
    *,
    roots: Sequence[Path] | None = None,
    use_project_ignore: bool = True,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ScanReport:
    """Scan all non-virtual filesystem roots/drives on the machine (read-only)."""
    scan_roots = list(roots) if roots is not None else full_pc_roots()
    combined_findings: list[Finding] = []
    total_files = 0
    total_skipped = 0
    seen_real: set[str] = set()

    for r in scan_roots:
        try:
            key = str(r.resolve())
        except OSError:
            key = str(r)
        if key in seen_real or not r.is_dir():
            continue
        seen_real.add(key)
        rep = scan_folder(
            r,
            iocs,
            use_project_ignore=use_project_ignore,
            max_file_bytes=max_file_bytes,
            absolute_paths=True,
        )
        combined_findings.extend(rep.findings)
        total_files += rep.files_scanned
        total_skipped += rep.skipped_files

    # Deduplicate findings across overlapping roots
    dedup: list[Finding] = []
    seen_keys: set[tuple[str, str, int | None]] = set()
    for f in combined_findings:
        k = (f.path, f.rule_id, f.line)
        if k not in seen_keys:
            seen_keys.add(k)
            dedup.append(f)

    dedup.sort(key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.rule_id))
    return ScanReport(
        target="full-pc (" + ", ".join(str(r) for r in scan_roots) + ")",
        findings=dedup,
        files_scanned=total_files,
        skipped_files=total_skipped,
        metadata={"mode": "full-pc", "roots": [str(r) for r in scan_roots]},
    )


def scan_git_blobs(
    repo_dir: str | Path,
    blob_to_paths: dict[str, set[str]],
    iocs: IOCBundle,
    *,
    ignore: IgnoreRules | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    git_global_args: Sequence[str] = (),
) -> tuple[dict[tuple[str, str], list[Finding]], int, int]:
    """Read deduplicated Git blobs safely (with size checks and missing-blob tolerance)."""
    if not blob_to_paths:
        return {}, 0, 0

    results: dict[tuple[str, str], list[Finding]] = {}
    all_oids = list(blob_to_paths)
    qualifying: list[str] = []
    skipped = 0

    # Step 1: check object types and sizes before reading contents into memory.
    for i in range(0, len(all_oids), 1000):
        batch = all_oids[i : i + 1000]
        check_out = run_cmd(
            "git",
            *git_global_args,
            *_git_safe_args(),
            "cat-file",
            "--batch-check",
            cwd=repo_dir,
            stdin=("\n".join(batch) + "\n").encode(),
            raw=True,
        )
        for line in check_out.splitlines():
            parts = line.decode(errors="replace").split()
            if len(parts) < 3 or parts[1] != "blob":
                skipped += 1
                continue
            oid, _, size_str = parts[0], parts[1], parts[2]
            try:
                size = int(size_str)
            except ValueError:
                skipped += 1
                continue
            if size > max_file_bytes:
                skipped += 1
                continue
            qualifying.append(oid)

    # Step 2: batch-read only qualifying blobs.
    scanned_blobs = 0
    for i in range(0, len(qualifying), 500):
        batch = qualifying[i : i + 500]
        out = run_cmd(
            "git",
            *git_global_args,
            *_git_safe_args(),
            "cat-file",
            "--batch",
            cwd=repo_dir,
            stdin=("\n".join(batch) + "\n").encode(),
            raw=True,
        )
        at = 0
        total_len = len(out)
        while at < total_len:
            nl = out.find(b"\n", at)
            if nl < 0:
                break
            header = out[at:nl].decode(errors="replace").split()
            at = nl + 1
            if len(header) < 3 or header[1] != "blob":
                continue
            oid = header[0]
            try:
                size = int(header[2])
            except ValueError:
                break
            if at + size > total_len:
                break
            data = out[at : at + size]
            at += size + 1  # trailing LF
            scanned_blobs += 1
            for path in blob_to_paths.get(oid, ()):
                hits = analyze_file(path, data, iocs, ignore)
                if hits:
                    results[(path, oid)] = hits

    return results, scanned_blobs, skipped


def scan_commits(
    repo_dir: str | Path,
    revs: Iterable[str],
    iocs: IOCBundle,
    *,
    ignore: IgnoreRules | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    git_global_args: Sequence[str] = (),
) -> tuple[dict[str, list[Finding]], int, int]:
    """Scan full trees for each revision in `revs`, deduplicating shared blobs."""
    trees: dict[str, list[tuple[str, str]]] = {}
    blob_to_paths: dict[str, set[str]] = {}

    for rev in revs:
        trees[rev] = []
        raw_tree = run_cmd(
            "git",
            *git_global_args,
            *_git_safe_args(),
            "ls-tree",
            "-r",
            "-z",
            rev,
            cwd=repo_dir,
            raw=True,
        )
        for entry in raw_tree.split(b"\x00"):
            if not entry:
                continue
            tab = entry.find(b"\t")
            if tab < 0:
                continue
            meta = entry[:tab].decode(errors="replace").split()
            path = entry[tab + 1 :].decode(errors="replace")
            if len(meta) >= 3 and meta[1] == "blob" and worth_reading(path):
                oid = meta[2]
                trees[rev].append((path, oid))
                blob_to_paths.setdefault(oid, set()).add(path)

    blob_hits, scanned, skipped = scan_git_blobs(
        repo_dir,
        blob_to_paths,
        iocs,
        ignore=ignore,
        max_file_bytes=max_file_bytes,
        git_global_args=git_global_args,
    )

    per_rev: dict[str, list[Finding]] = {}
    for rev, items in trees.items():
        rev_findings: list[Finding] = []
        for path, oid in items:
            rev_findings.extend(blob_hits.get((path, oid), ()))
        rev_findings.sort(key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.rule_id))
        per_rev[rev] = rev_findings

    return per_rev, scanned, skipped


def _parse_raw_diff_z(raw: bytes) -> list[tuple[str, str]]:
    """Parse `git diff --raw -z` / `git diff-tree -r --no-commit-id -z` into [(path, new_oid)]."""
    tokens = raw.split(b"\x00")
    pairs: list[tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        if not tok.startswith(b":"):
            i += 1
            continue
        meta = tok[1:].decode(errors="replace").split()
        # Format: :<old_mode> <new_mode> <old_oid> <new_oid> <status>
        if len(meta) < 5:
            i += 1
            continue
        new_mode, new_oid, status = meta[1], meta[3], meta[4]
        status_code = status[:1]
        if status_code in ("R", "C"):
            # Rename/copy emits old_path then new_path
            if i + 2 < len(tokens):
                new_path = tokens[i + 2].decode(errors="replace")
                i += 3
            else:
                break
        else:
            if i + 1 < len(tokens):
                new_path = tokens[i + 1].decode(errors="replace")
                i += 2
            else:
                break

        if status_code == "D" or new_mode == "160000" or set(new_oid) == {"0"}:
            continue
        if worth_reading(new_path):
            pairs.append((new_path, new_oid))
    return pairs


def scan_commit_diff(
    repo_dir: str | Path,
    base_rev: str | None,
    target_rev: str,
    iocs: IOCBundle,
    *,
    ignore: IgnoreRules | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    git_global_args: Sequence[str] = (),
) -> ScanReport:
    """Scan only blobs added or modified between `base_rev` and `target_rev`.

    Falls back to scanning the full tree of `target_rev` if `base_rev` is empty,
    all zeros, or does not resolve (e.g., unborn HEAD / initial clone).
    """
    use_full_tree = not base_rev or set(base_rev) == {"0"}
    if not use_full_tree:
        probe = run_cmd(
            "git",
            *git_global_args,
            *_git_safe_args(),
            "rev-parse",
            "--verify",
            "-q",
            f"{base_rev}^{{commit}}",
            cwd=repo_dir,
            ok=False,
        )
        if probe.returncode != 0:
            use_full_tree = True

    if use_full_tree:
        per_rev, scanned, skipped = scan_commits(
            repo_dir,
            [target_rev],
            iocs,
            ignore=ignore,
            max_file_bytes=max_file_bytes,
            git_global_args=git_global_args,
        )
        return ScanReport(
            target=target_rev,
            findings=per_rev.get(target_rev, []),
            files_scanned=scanned,
            skipped_files=skipped,
            metadata={"mode": "full-tree", "target_rev": target_rev},
        )

    assert base_rev is not None
    raw_diff = run_cmd(
        "git",
        *git_global_args,
        *_git_safe_args(),
        "diff-tree",
        "-r",
        "--no-abbrev",
        "--no-commit-id",
        "--diff-filter=AMCR",
        "-z",
        base_rev,
        target_rev,
        cwd=repo_dir,
        raw=True,
    )
    pairs = _parse_raw_diff_z(raw_diff)
    blob_to_paths: dict[str, set[str]] = {}
    for path, oid in pairs:
        blob_to_paths.setdefault(oid, set()).add(path)

    blob_hits, scanned, skipped = scan_git_blobs(
        repo_dir,
        blob_to_paths,
        iocs,
        ignore=ignore,
        max_file_bytes=max_file_bytes,
        git_global_args=git_global_args,
    )
    findings: list[Finding] = []
    for path, oid in pairs:
        findings.extend(blob_hits.get((path, oid), ()))
    findings.sort(key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.rule_id))
    return ScanReport(
        target=f"{base_rev}..{target_rev}",
        findings=findings,
        files_scanned=scanned,
        skipped_files=skipped,
        metadata={"mode": "diff", "base_rev": base_rev, "target_rev": target_rev},
    )


def scan_staged(
    repo_dir: str | Path,
    iocs: IOCBundle,
    *,
    ignore: IgnoreRules | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    git_global_args: Sequence[str] = (),
) -> ScanReport:
    """Scan staged blobs currently in the Git index (used by pre-commit / pre-merge-commit)."""
    raw = run_cmd(
        "git",
        *git_global_args,
        *_git_safe_args(),
        "diff",
        "--cached",
        "--raw",
        "--no-abbrev",
        "--diff-filter=AMCR",
        "-z",
        cwd=repo_dir,
        raw=True,
    )
    pairs = _parse_raw_diff_z(raw)
    blob_to_paths: dict[str, set[str]] = {}
    for path, oid in pairs:
        blob_to_paths.setdefault(oid, set()).add(path)

    blob_hits, scanned, skipped = scan_git_blobs(
        repo_dir,
        blob_to_paths,
        iocs,
        ignore=ignore,
        max_file_bytes=max_file_bytes,
        git_global_args=git_global_args,
    )
    findings: list[Finding] = []
    for path, oid in pairs:
        findings.extend(blob_hits.get((path, oid), ()))
    findings.sort(key=lambda f: (-f.severity.rank, f.path, f.line or 0, f.rule_id))
    return ScanReport(
        target="staged",
        findings=findings,
        files_scanned=scanned,
        skipped_files=skipped,
        metadata={"mode": "staged"},
    )


def scan_history(
    repo_dir: str | Path,
    iocs: IOCBundle,
    *,
    ref: str = "HEAD",
    ignore: IgnoreRules | None = None,
    use_project_ignore: bool = True,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_commits_per_blob: int = 4,
) -> ScanReport:
    """Forensic scan of every distinct reachable blob in Git history from `ref`."""
    repo_path = Path(repo_dir).expanduser().resolve()
    effective_ignore = ignore
    if effective_ignore is None:
        effective_ignore = load_ignore_rules(repo_path if use_project_ignore else None)

    rev_out = run_cmd(
        "git",
        *_git_safe_args(),
        "rev-list",
        "--objects",
        ref,
        cwd=repo_path,
    )
    blob_to_paths: dict[str, set[str]] = {}
    for line in rev_out.splitlines():
        if not line.strip():
            continue
        sp = line.find(" ")
        if sp < 0:
            continue
        oid = line[:sp]
        path = line[sp + 1 :]
        if not path or not worth_reading(path):
            continue
        blob_to_paths.setdefault(oid, set()).add(path)

    blob_hits, scanned, skipped = scan_git_blobs(
        repo_path,
        blob_to_paths,
        iocs,
        ignore=effective_ignore,
        max_file_bytes=max_file_bytes,
    )

    commit_cache: dict[str, tuple[str, ...]] = {}
    findings: list[Finding] = []
    for (path, oid), hits in blob_hits.items():
        if oid not in commit_cache:
            proc = run_cmd(
                "git",
                *_git_safe_args(),
                "log",
                "--format=%h %cs %s",
                "--find-object",
                oid,
                ref,
                cwd=repo_path,
                ok=False,
            )
            if proc.returncode == 0:
                lines = [ln for ln in proc.stdout.decode(errors="replace").splitlines() if ln.strip()]
                commit_cache[oid] = tuple(lines[:max_commits_per_blob])
            else:
                commit_cache[oid] = ("(unresolved)",)
        commits = commit_cache[oid]
        for h in hits:
            findings.append(
                Finding(
                    path=h.path,
                    rule_id=h.rule_id,
                    rule_name=h.rule_name,
                    severity=h.severity,
                    reason=h.reason,
                    remediation=h.remediation,
                    line=h.line,
                    blob=oid[:12],
                    commits=commits,
                )
            )

    findings.sort(key=lambda f: (-f.severity.rank, f.path, f.blob or "", f.line or 0))
    return ScanReport(
        target=f"{repo_dir} ({ref})",
        findings=findings,
        files_scanned=scanned,
        skipped_files=skipped,
        metadata={
            "mode": "history",
            "ref": ref,
            "distinct_candidate_blobs": len(blob_to_paths),
        },
    )


def scan_github_repo(
    repo_slug: str,
    iocs: IOCBundle,
    *,
    ignore: IgnoreRules | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ScanReport:
    """Shallow-clone a GitHub repo (`owner/repo`) as bare in temp storage and scan all branches."""
    if not GITHUB_SLUG_RE.fullmatch(repo_slug):
        return ScanReport(target=repo_slug, error="not a valid GitHub owner/repo slug")

    # Never trust .shieldignore from an untrusted remote repo; use only local global ignore.
    effective_ignore = ignore if ignore is not None else load_ignore_rules(None)

    with safe_tempdir(prefix="polinrider-gh-") as tmp:
        git_dir = Path(tmp) / "repo.git"
        run_cmd(
            "git",
            *_git_safe_args(),
            "clone",
            "-q",
            "--bare",
            "--depth",
            "1",
            "--no-single-branch",
            f"https://github.com/{repo_slug}.git",
            str(git_dir),
        )
        branches = run_cmd("git", "for-each-ref", "--format=%(refname)", "refs/heads", cwd=git_dir).split()
        per_rev, scanned, skipped = scan_commits(
            git_dir,
            branches,
            iocs,
            ignore=effective_ignore,
            max_file_bytes=max_file_bytes,
        )
        findings: list[Finding] = []
        infected_branches: set[str] = set()
        for ref, hits in per_rev.items():
            br = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ref
            if hits:
                infected_branches.add(br)
            for h in hits:
                findings.append(
                    Finding(
                        path=h.path,
                        rule_id=h.rule_id,
                        rule_name=h.rule_name,
                        severity=h.severity,
                        reason=h.reason,
                        remediation=h.remediation,
                        line=h.line,
                        branch=br,
                    )
                )
        findings.sort(key=lambda f: (f.branch or "", -f.severity.rank, f.path, f.line or 0))
        return ScanReport(
            target=repo_slug,
            findings=findings,
            files_scanned=scanned,
            skipped_files=skipped,
            metadata={
                "mode": "github",
                "branches_total": len(branches),
                "branches_infected": len(infected_branches),
            },
        )
