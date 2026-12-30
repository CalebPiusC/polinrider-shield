"""Safe, reversible malware quarantine and surgical remediation engine (`polinrider-shield clean` / `quarantine`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from .config import os_name, rmtree_safe, run_cmd, shield_home
from .iocs import IOCBundle
from .models import Finding, HostIndicator, Severity
from .rules import (
    BAD_PKG_LOADER_CMD_RE,
    CONFIG_TAIL_PAD_RE,
    ESM_CREATE_REQUIRE_ALIAS_RE,
    ESM_CREATE_REQUIRE_IMPORT_RE,
    HIDDEN_PAD_RE,
    LIFECYCLE_SCRIPT_KEYS,
    NPMRC_SUSPICIOUS_RE,
    SUSPICIOUS_SCRIPT_CMD_RE,
    TEMP_AUTO_PUSH_TOKEN,
    TEMP_INTERACTIVE_PUSH_TOKEN,
    VSCODE_AUTO_TASKS_RE,
    VSCODE_FOLDER_OPEN_TOKEN,
    VSCODE_NODE_OPTS_RE,
    analyze_file,
)


def quarantine_root() -> Path:
    return shield_home() / "quarantine"


@dataclass
class RemediationAction:
    kind: str  # "quarantine-delete" | "surgical-clean" | "kill-process" | "manual-review"
    target: str
    reason: str
    severity: Severity
    rule_ids: tuple[str, ...] = ()
    pid: int | None = None
    rel_path: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "target": self.target,
            "reason": self.reason,
            "severity": self.severity.value,
        }
        if self.rule_ids:
            out["rule_ids"] = list(self.rule_ids)
        if self.pid is not None:
            out["pid"] = self.pid
        if self.note:
            out["note"] = self.note
        return out


@dataclass
class RemediationOutcome:
    run_id: str | None = None
    quarantine_dir: str | None = None
    applied: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)
    failed: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "quarantine_dir": self.quarantine_dir,
            "applied": self.applied,
            "skipped": self.skipped,
            "failed": self.failed,
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _backup_to_quarantine(src: Path, q_dir: Path, idx: int) -> Path:
    """Copy a file or directory into quarantine and strip execute/write bits on files."""
    items_dir = q_dir / "items"
    items_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", src.name)[:80] or "artifact"
    dest = items_dir / f"{idx:03d}_{safe_name}"
    if src.is_dir():
        shutil.copytree(src, dest, symlinks=True)
        for root, _, files in os.walk(dest):
            for fname in files:
                p = Path(root) / fname
                if not p.is_symlink():
                    try:
                        os.chmod(p, 0o400)
                    except OSError:
                        pass
    else:
        shutil.copy2(src, dest)
        try:
            os.chmod(dest, 0o400)
        except OSError:
            pass
    return dest


def _extract_pid(process_target: str) -> int | None:
    m = re.match(r"^\s*(\d+)\b", process_target)
    if not m:
        return None
    try:
        pid = int(m.group(1))
        return pid if pid > 1 else None
    except ValueError:
        return None


def _surgical_clean_bytes(
    rel_path: str,
    data: bytes,
    rule_ids: set[str],
    iocs: IOCBundle,
) -> tuple[bytes | None, str]:
    """Attempt surgical removal of known injected payloads while preserving legitimate code.

    Returns (cleaned_bytes_or_None, description). Always verified by caller via analyze_file().
    """
    norm = rel_path.replace("\\", "/")
    lower = norm.lower()
    name = lower.rsplit("/", 1)[-1]
    updated = data
    steps: list[str] = []

    # 1. .gitignore — strip lines hiding PolinRider batch scripts
    if name == ".gitignore":
        lines = updated.splitlines(keepends=True)
        kept = [
            ln for ln in lines
            if TEMP_AUTO_PUSH_TOKEN not in ln and TEMP_INTERACTIVE_PUSH_TOKEN not in ln
        ]
        if len(kept) != len(lines):
            updated = b"".join(kept)
            steps.append("removed malware script ignore lines")

    # 2. .npmrc — strip onload-script / script-shell lines
    elif name in (".npmrc", ".yarnrc", ".yarnrc.yml"):
        lines = updated.splitlines(keepends=True)
        kept = [ln for ln in lines if not NPMRC_SUSPICIOUS_RE.search(ln) and not iocs.match_payload(ln)]
        if len(kept) != len(lines):
            updated = b"".join(kept)
            steps.append("removed suspicious npmrc hook directives")

    # 3. .vscode/tasks.json — strip malicious folderOpen tasks
    elif lower.endswith(".vscode/tasks.json"):
        try:
            parsed = json.loads(updated.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "invalid JSON in .vscode/tasks.json (quarantine entire file instead)"
        if isinstance(parsed, dict) and isinstance(parsed.get("tasks"), list):
            clean_tasks = []
            for task in parsed["tasks"]:
                task_blob = json.dumps(task).encode("utf-8")
                if VSCODE_FOLDER_OPEN_TOKEN in task_blob or iocs.match_payload(task_blob):
                    continue
                clean_tasks.append(task)
            if len(clean_tasks) != len(parsed["tasks"]):
                parsed["tasks"] = clean_tasks
                updated = (json.dumps(parsed, indent=2) + "\n").encode("utf-8")
                steps.append("removed malicious folderOpen task(s)")

    # 4. .vscode/settings.json — strip task.allowAutomaticTasks / malicious NODE_OPTIONS
    elif lower.endswith(".vscode/settings.json"):
        try:
            parsed = json.loads(updated.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            # Fallback line strip if JSON5 comments are present
            lines = updated.splitlines(keepends=True)
            kept = [
                ln for ln in lines
                if not VSCODE_AUTO_TASKS_RE.search(ln) and not VSCODE_NODE_OPTS_RE.search(ln)
            ]
            if len(kept) != len(lines):
                updated = b"".join(kept)
                steps.append("removed unsafe VS Code automation lines")
        else:
            if isinstance(parsed, dict):
                changed = False
                for key in list(parsed.keys()):
                    if key == "task.allow" + "AutomaticTasks":
                        del parsed[key]
                        changed = True
                    elif key.startswith("terminal.integrated.env.") and isinstance(parsed[key], dict):
                        if "NODE_OPTIONS" in parsed[key]:
                            del parsed[key]["NODE_OPTIONS"]
                            changed = True
                if changed:
                    updated = (json.dumps(parsed, indent=2) + "\n").encode("utf-8")
                    steps.append("removed unsafe VS Code workspace settings")

    # 5. package.json — strip known malicious dependencies & hidden-loader scripts
    elif name == "package.json":
        try:
            parsed = json.loads(updated.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "invalid JSON in package.json"
        if isinstance(parsed, dict):
            changed = False
            bad_set = set(iocs.bad_packages)
            for dep_key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                deps = parsed.get(dep_key)
                if isinstance(deps, dict):
                    for bad_pkg in list(deps.keys()):
                        if bad_pkg in bad_set:
                            del deps[bad_pkg]
                            changed = True
                            steps.append(f"removed malicious dependency '{bad_pkg}'")
            scripts = parsed.get("scripts")
            if isinstance(scripts, dict):
                for s_name, cmd in list(scripts.items()):
                    if not isinstance(cmd, str):
                        continue
                    cmd_b = cmd.encode("utf-8", errors="replace")
                    if (
                        BAD_PKG_LOADER_CMD_RE.search(cmd)
                        or iocs.bad_domain_regex.search(cmd_b)
                        or iocs.match_payload(cmd_b)
                        or (s_name in LIFECYCLE_SCRIPT_KEYS and SUSPICIOUS_SCRIPT_CMD_RE.search(cmd))
                    ):
                        del scripts[s_name]
                        changed = True
                        steps.append(f"removed malicious script '{s_name}'")
            if changed:
                updated = (json.dumps(parsed, indent=2) + "\n").encode("utf-8")

    # 6. Source & config files — strip off-screen padded tails, unused createRequire preambles, appended payload lines
    else:
        lines = updated.splitlines(keepends=True)
        new_lines: list[bytes] = []
        changed = False
        for ln in lines:
            eol = b"\r\n" if ln.endswith(b"\r\n") else (b"\n" if ln.endswith(b"\n") else b"")
            body = ln[: len(ln) - len(eol)] if eol else ln

            # A. Off-screen padded tail (`...legit code...   [80+ spaces]   malicious tail`)
            pad_m = HIDDEN_PAD_RE.search(body) or (CONFIG_TAIL_PAD_RE.search(body) if "PR-004" in rule_ids else None)
            if pad_m:
                prefix = body[: pad_m.start()].rstrip(b" \t")
                if prefix:
                    new_lines.append(prefix + eol)
                changed = True
                if "stripped off-screen padded payload tail" not in steps:
                    steps.append("stripped off-screen padded payload tail")
                continue

            # B. Standalone appended PolinRider payload line (whole line is a known signature or >1500-char payload)
            if iocs.match_payload(body) and (len(body) > 300 or body.lstrip().startswith((b"global.", b"global[", b"var _$", b"/*C26", b"/*RS26", b"eval("))):
                changed = True
                if "removed injected PolinRider payload line" not in steps:
                    steps.append("removed injected PolinRider payload line")
                continue

            new_lines.append(ln)

        if changed:
            updated = b"".join(new_lines)

        # C. Unused CommonJS createRequire preamble spliced into an ES module
        if "PR-006" in rule_ids or b"createRequire" in updated:
            text = updated.decode("utf-8", errors="replace")
            if ESM_CREATE_REQUIRE_IMPORT_RE.search(text) and ESM_CREATE_REQUIRE_ALIAS_RE.search(text):
                stripped_check = ESM_CREATE_REQUIRE_ALIAS_RE.sub("", text)
                if not re.search(r"\brequire\s*[(.]", stripped_check):
                    text_lines = text.splitlines(keepends=True)
                    kept_text = [
                        tl for tl in text_lines
                        if not ESM_CREATE_REQUIRE_IMPORT_RE.search(tl)
                        and not ESM_CREATE_REQUIRE_ALIAS_RE.search(tl)
                    ]
                    if len(kept_text) != len(text_lines):
                        updated = "".join(kept_text).encode("utf-8")
                        steps.append("removed unused createRequire preamble")

    if updated == data or not steps:
        return None, "no safe automated surgical clean available"
    return updated, "; ".join(steps)


def plan_remediation(
    findings: Sequence[Finding] = (),
    indicators: Sequence[HostIndicator] = (),
    *,
    base_dir: Path | None = None,
    quarantine_uncleanable: bool = False,
) -> list[RemediationAction]:
    """Convert scan findings and host indicators into a deduplicated, reviewable remediation plan."""
    actions: list[RemediationAction] = []
    seen_targets: set[str] = set()

    # 1. Host & extension indicators
    for ind in indicators:
        if ind.category == "process":
            pid = _extract_pid(ind.target)
            key = f"pid:{pid or ind.target}"
            if key in seen_targets:
                continue
            seen_targets.add(key)
            actions.append(
                RemediationAction(
                    kind="kill-process" if pid else "manual-review",
                    target=ind.target,
                    reason=ind.reason,
                    severity=ind.severity,
                    pid=pid,
                    note="Pass --kill-processes to terminate running malware PIDs.",
                )
            )
            continue

        if ind.category in ("network", "pkg-manager-tamper", "stealer-toolkit"):
            if ind.target in seen_targets:
                continue
            seen_targets.add(ind.target)
            actions.append(
                RemediationAction(
                    kind="manual-review",
                    target=ind.target,
                    reason=ind.reason,
                    severity=ind.severity,
                    note=ind.remediation,
                )
            )
            continue

        # Removable artifacts: drop folders, temp artifacts, ~/.npm-init.js, rogue VS Code/Chrome extensions
        removable_path = ind.artifact_root or ind.target
        if removable_path in seen_targets:
            continue
        p = Path(removable_path)
        if ind.category in ("drop-folder", "temp-artifact", "vscode-extension", "chrome-extension") and p.exists():
            seen_targets.add(removable_path)
            note = ""
            if ind.category in ("vscode-extension", "chrome-extension"):
                note = "Restart your editor/browser after quarantining this extension."
            actions.append(
                RemediationAction(
                    kind="quarantine-delete",
                    target=str(p),
                    reason=ind.reason,
                    severity=ind.severity,
                    note=note,
                )
            )
        elif ind.category == "persistence" and p.name == ".npm-init.js" and p.is_file():
            seen_targets.add(str(p))
            actions.append(
                RemediationAction(
                    kind="quarantine-delete",
                    target=str(p),
                    reason=ind.reason,
                    severity=ind.severity,
                )
            )
        elif ind.category == "persistence" and p.name == ".npmrc" and p.is_file():
            seen_targets.add(str(p))
            actions.append(
                RemediationAction(
                    kind="surgical-clean",
                    target=str(p),
                    rel_path=".npmrc",
                    reason=ind.reason,
                    severity=ind.severity,
                    rule_ids=("NPM-003",),
                )
            )
        else:
            seen_targets.add(ind.target)
            actions.append(
                RemediationAction(
                    kind="manual-review",
                    target=ind.target,
                    reason=ind.reason,
                    severity=ind.severity,
                    note=ind.remediation,
                )
            )

    # 2. Group file findings by resolved path
    by_file: dict[Path, list[Finding]] = {}
    for f in findings:
        fp = Path(f.path)
        if not fp.is_absolute() and base_dir is not None:
            fp = (base_dir / fp).resolve()
        by_file.setdefault(fp, []).append(f)

    for full_path, file_findings in sorted(by_file.items()):
        target_str = str(full_path)
        if target_str in seen_targets or not full_path.exists():
            continue
        seen_targets.add(target_str)

        rule_ids = tuple(sorted({f.rule_id for f in file_findings}))
        top_sev = max(f.severity for f in file_findings)
        reason = "; ".join(dict.fromkeys(f.reason for f in file_findings))
        rel = file_findings[0].path
        name_low = full_path.name.lower()

        # Pure malware files/dirs that should always be quarantined & deleted whole
        is_pure_malware = (
            full_path.is_dir()  # e.g. node_modules/tailwindcss-style-animate
            or name_low == "branch_structure.json"
            or "PR-003" in rule_ids
            or "AST-001" in rule_ids
        )
        if is_pure_malware:
            actions.append(
                RemediationAction(
                    kind="quarantine-delete",
                    target=target_str,
                    rel_path=rel,
                    reason=reason,
                    severity=top_sev,
                    rule_ids=rule_ids,
                )
            )
        else:
            actions.append(
                RemediationAction(
                    kind="surgical-clean",
                    target=target_str,
                    rel_path=rel,
                    reason=reason,
                    severity=top_sev,
                    rule_ids=rule_ids,
                    note=(
                        "Will back up to quarantine, strip injected payload, and re-verify clean."
                        + (" Falls back to quarantine if uncleanable." if quarantine_uncleanable else "")
                    ),
                )
            )

    return actions


def apply_remediation(
    actions: Sequence[RemediationAction],
    iocs: IOCBundle,
    *,
    kill_processes: bool = False,
    quarantine_uncleanable: bool = False,
) -> RemediationOutcome:
    """Execute a remediation plan with mandatory read-only quarantine backups and post-clean verification."""
    if not actions:
        return RemediationOutcome()

    run_id = f"{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    q_dir = quarantine_root() / run_id
    outcome = RemediationOutcome(run_id=run_id, quarantine_dir=str(q_dir))
    manifest_entries: list[dict[str, Any]] = []
    q_idx = 0

    for act in actions:
        if act.kind == "manual-review":
            outcome.skipped.append({**act.to_dict(), "status": "manual-review-required"})
            continue

        if act.kind == "kill-process":
            if not kill_processes or act.pid is None:
                outcome.skipped.append({**act.to_dict(), "status": "skipped (pass --kill-processes to terminate)"})
                continue
            try:
                if os_name() == "windows":
                    proc = run_cmd("taskkill", "/F", "/PID", str(act.pid), ok=False)
                    if proc.returncode != 0:
                        raise OSError(proc.stderr.decode(errors="replace").strip() or "taskkill failed")
                else:
                    os.kill(act.pid, signal.SIGTERM)
                outcome.applied.append({**act.to_dict(), "status": f"terminated PID {act.pid}"})
            except OSError as exc:
                outcome.failed.append({**act.to_dict(), "error": str(exc)})
            continue

        target_path = Path(act.target)
        if not target_path.exists():
            outcome.skipped.append({**act.to_dict(), "status": "already removed"})
            continue

        if act.kind == "quarantine-delete":
            try:
                q_dir.mkdir(parents=True, exist_ok=True)
                q_idx += 1
                sha = _sha256_file(target_path) if target_path.is_file() else ""
                q_item = _backup_to_quarantine(target_path, q_dir, q_idx)
                if target_path.is_dir():
                    rmtree_safe(target_path)
                else:
                    target_path.unlink()
                entry = {
                    "action": "quarantine-delete",
                    "original_path": str(target_path),
                    "quarantine_path": str(q_item),
                    "is_dir": q_item.is_dir(),
                    "sha256": sha,
                    "reason": act.reason,
                    "rule_ids": list(act.rule_ids),
                }
                manifest_entries.append(entry)
                outcome.applied.append({**act.to_dict(), "status": "quarantined & removed", "quarantine_path": str(q_item)})
            except OSError as exc:
                outcome.failed.append({**act.to_dict(), "error": str(exc)})
            continue

        if act.kind == "surgical-clean":
            try:
                raw = target_path.read_bytes()
                rel = act.rel_path or target_path.name
                cleaned, desc = _surgical_clean_bytes(rel, raw, set(act.rule_ids), iocs)
                if cleaned is not None:
                    # Verify that the surgically cleaned file produces ZERO remaining findings!
                    remaining = analyze_file(rel, cleaned, iocs)
                    if not remaining:
                        q_dir.mkdir(parents=True, exist_ok=True)
                        q_idx += 1
                        sha = _sha256_file(target_path)
                        q_item = _backup_to_quarantine(target_path, q_dir, q_idx)
                        target_path.write_bytes(cleaned)
                        manifest_entries.append({
                            "action": "surgical-clean",
                            "original_path": str(target_path),
                            "quarantine_path": str(q_item),
                            "is_dir": False,
                            "sha256": sha,
                            "reason": act.reason,
                            "clean_detail": desc,
                            "rule_ids": list(act.rule_ids),
                        })
                        outcome.applied.append({
                            **act.to_dict(),
                            "status": f"cleaned & verified ({desc})",
                            "quarantine_path": str(q_item),
                        })
                        continue
                    desc = f"surgical clean left {len(remaining)} finding(s) ({remaining[0].rule_id})"

                if quarantine_uncleanable:
                    q_dir.mkdir(parents=True, exist_ok=True)
                    q_idx += 1
                    sha = _sha256_file(target_path)
                    q_item = _backup_to_quarantine(target_path, q_dir, q_idx)
                    target_path.unlink()
                    manifest_entries.append({
                        "action": "quarantine-delete",
                        "original_path": str(target_path),
                        "quarantine_path": str(q_item),
                        "is_dir": False,
                        "sha256": sha,
                        "reason": act.reason,
                        "clean_detail": f"fallback quarantine ({desc})",
                        "rule_ids": list(act.rule_ids),
                    })
                    outcome.applied.append({
                        **act.to_dict(),
                        "status": f"quarantined whole file ({desc})",
                        "quarantine_path": str(q_item),
                    })
                else:
                    outcome.skipped.append({
                        **act.to_dict(),
                        "status": f"needs manual review ({desc}; pass --quarantine-uncleanable to move to quarantine)",
                    })
            except OSError as exc:
                outcome.failed.append({**act.to_dict(), "error": str(exc)})

    if manifest_entries:
        q_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "run_id": run_id,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "entries": manifest_entries,
        }
        (q_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    else:
        outcome.run_id = None
        outcome.quarantine_dir = None

    return outcome


def list_quarantine_runs() -> list[dict[str, Any]]:
    qroot = quarantine_root()
    if not qroot.is_dir():
        return []
    runs: list[dict[str, Any]] = []
    for child in sorted(qroot.iterdir(), reverse=True):
        mf = child / "manifest.json"
        if not mf.is_file():
            continue
        try:
            data = json.loads(mf.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                runs.append(data)
        except (OSError, json.JSONDecodeError):
            continue
    return runs


def restore_quarantine_run(run_id: str) -> tuple[bool, list[str]]:
    q_dir = quarantine_root() / run_id
    mf = q_dir / "manifest.json"
    if not mf.is_file():
        return False, [f"Quarantine run '{run_id}' not found."]
    try:
        data = json.loads(mf.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, [f"Failed to read quarantine manifest: {exc}"]

    messages: list[str] = []
    ok = True
    for entry in data.get("entries", []):
        src = Path(entry["quarantine_path"])
        dst = Path(entry["original_path"])
        if not src.exists():
            messages.append(f"MISSING in quarantine: {src}")
            ok = False
            continue
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists():
                if dst.is_dir():
                    rmtree_safe(dst)
                else:
                    dst.unlink()
            if src.is_dir():
                shutil.copytree(src, dst, symlinks=True)
                for root, _, files in os.walk(dst):
                    for fn in files:
                        p = Path(root) / fn
                        if not p.is_symlink():
                            try:
                                os.chmod(p, 0o644)
                            except OSError:
                                pass
            else:
                shutil.copy2(src, dst)
                try:
                    os.chmod(dst, 0o644)
                except OSError:
                    pass
            messages.append(f"Restored: {dst}")
        except OSError as exc:
            messages.append(f"FAILED restoring {dst}: {exc}")
            ok = False
    return ok, messages


def purge_quarantine_run(run_id: str) -> tuple[bool, str]:
    q_dir = quarantine_root() / run_id
    if not q_dir.is_dir():
        return False, f"Quarantine run '{run_id}' not found."
    rmtree_safe(q_dir)
    return True, f"Permanently deleted quarantine run '{run_id}'."
