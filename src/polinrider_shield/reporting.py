"""Output formatters: human-readable text, structured JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Sequence

from . import __version__
from .models import Finding, HostIndicator, ScanReport, Severity
from .rules import RULES, all_rules

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/Emerald-dev0/polinrider-shield"


def _use_color(stream: Any = None) -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    target = stream or sys.stdout
    return hasattr(target, "isatty") and bool(target.isatty())


def _badge(severity: Severity, color: bool) -> str:
    label = severity.value.upper()
    if not color:
        return f"[{label}]"
    codes = {
        Severity.CRITICAL: "\033[1;31m",
        Severity.HIGH: "\033[31m",
        Severity.MEDIUM: "\033[33m",
        Severity.LOW: "\033[36m",
    }
    return f"{codes[severity]}[{label}]\033[0m"


def format_findings_text(
    findings: Sequence[Finding],
    *,
    indent: str = "  ",
    limit: int | None = None,
    color: bool = False,
) -> list[str]:
    lines: list[str] = []
    shown = findings if limit is None else findings[:limit]
    for f in shown:
        loc = f"{f.path}:{f.line}" if f.line is not None else f.path
        prefix = f"[{f.branch}] " if f.branch else ""
        lines.append(f"{indent}{_badge(f.severity, color)} {f.rule_id} {prefix}{loc}: {f.reason}")
        if f.blob:
            lines.append(f"{indent}   blob: {f.blob}")
        for commit in f.commits:
            lines.append(f"{indent}   commit: {commit}")
    if limit is not None and len(findings) > limit:
        lines.append(f"{indent}... and {len(findings) - limit} more finding(s)")
    return lines


def render_reports_text(
    reports: Sequence[ScanReport],
    *,
    color: bool | None = None,
    max_per_report: int | None = 50,
) -> str:
    use_clr = _use_color() if color is None else color
    out: list[str] = []
    bad = 0
    failed = 0

    for rep in reports:
        if rep.error:
            failed += 1
            out.append(f"{rep.target}: ERROR — {rep.error}")
            continue
        if rep.infected:
            bad += 1
            mode = rep.metadata.get("mode")
            if mode == "github":
                b_inf = rep.metadata.get("branches_infected", 0)
                b_tot = rep.metadata.get("branches_total", 0)
                out.append(f"{rep.target}: INFECTED on {b_inf} of {b_tot} branches ({len(rep.findings)} findings)")
            elif mode == "history":
                out.append(
                    f"{rep.target}: {len(rep.findings)} HISTORICAL FINDING(S) "
                    f"({rep.files_scanned} distinct blobs scanned)"
                )
            else:
                out.append(f"{rep.target}: INFECTED ({len(rep.findings)} findings, {rep.files_scanned} files scanned)")
            out.extend(format_findings_text(rep.findings, indent="  ", limit=max_per_report, color=use_clr))
        else:
            mode = rep.metadata.get("mode")
            if mode == "github":
                b_tot = rep.metadata.get("branches_total", 0)
                out.append(f"{rep.target}: clean across {b_tot} branches ({rep.files_scanned} blobs scanned)")
            elif mode == "history":
                out.append(f"{rep.target}: clean ({rep.files_scanned} distinct blobs scanned)")
            else:
                out.append(f"{rep.target}: clean ({rep.files_scanned} files scanned)")

    if len(reports) > 1:
        out.append(f"\nSummary: {len(reports)} target(s) checked — {bad} infected, {failed} error(s)")
    if bad:
        out.append("\nWARNING: Do not open infected workspaces in an editor or run npm/node in them until cleaned.")
    return "\n".join(out)


def render_reports_json(reports: Sequence[ScanReport]) -> str:
    payload = {
        "tool": "polinrider-shield",
        "version": __version__,
        "summary": {
            "targets": len(reports),
            "infected": sum(1 for r in reports if r.infected),
            "errors": sum(1 for r in reports if r.error),
            "total_findings": sum(len(r.findings) for r in reports),
        },
        "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(payload, indent=2)


def render_reports_sarif(reports: Sequence[ScanReport]) -> str:
    """Render scan reports as SARIF 2.1.0 for GitHub Code Scanning & CI tools."""
    sarif_rules = [
        {
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.name},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation},
            "defaultConfiguration": {"level": rule.severity.sarif_level},
            "properties": {
                "category": rule.category,
                "security-severity": rule.severity.sarif_score,
                "tags": ["security", "malware", "polinrider", rule.category],
            },
        }
        for rule in all_rules()
    ]

    results: list[dict[str, Any]] = []
    for rep in reports:
        for finding in rep.findings:
            region = {"startLine": finding.line or 1}
            location: dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    "region": region,
                }
            }
            msg = finding.reason
            if finding.branch:
                msg = f"[branch: {finding.branch}] {msg}"
            if finding.blob:
                msg = f"[blob: {finding.blob}] {msg}"
            entry: dict[str, Any] = {
                "ruleId": finding.rule_id,
                "level": finding.severity.sarif_level,
                "message": {"text": msg},
                "locations": [location],
            }
            if finding.commits:
                entry["properties"] = {"introducingCommits": list(finding.commits)}
            results.append(entry)

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PolinRider Shield",
                        "version": __version__,
                        "informationUri": TOOL_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render_machine_text(
    indicators: Sequence[HostIndicator],
    project_report: ScanReport,
    npm_checked: int,
    *,
    ext_counts: dict[str, int] | None = None,
    color: bool | None = None,
) -> str:
    use_clr = _use_color() if color is None else color
    ext_part = ""
    if ext_counts is not None:
        ext_part = (
            f", {ext_counts.get('editor_extensions', 0)} VS Code/editor extension(s), "
            f"{ext_counts.get('browser_extensions', 0)} Chrome/browser extension(s)"
        )
    lines = [
        f"Checked: Stage-3 drop folders, temp markers, {npm_checked} package-manager CLI file(s), "
        f"persistence scripts, live processes & C2 sockets{ext_part}, "
        f"and {project_report.files_scanned} project/PC file(s)."
    ]
    if indicators:
        lines.append(f"\nHOST & EXTENSION COMPROMISE INDICATORS DETECTED ({len(indicators)}):")
        for ind in indicators:
            lines.append(f"  {_badge(ind.severity, use_clr)} [{ind.category}] {ind.target}: {ind.reason}")
            if ind.remediation:
                lines.append(f"     -> {ind.remediation}")
    if project_report.infected:
        lines.append(f"\nINFECTED FILES ({len(project_report.findings)}):")
        lines.extend(format_findings_text(project_report.findings, indent="  ", limit=80, color=use_clr))
    if indicators or project_report.infected:
        lines.append("\nNext step: preview safe automated removal with:")
        lines.append("  polinrider-shield clean --machine")
        lines.append("  polinrider-shield clean --machine --apply")
    else:
        lines.append("\nClean — no known PolinRider / TasksJacker / BeaverTail indicators found.")
    return "\n".join(lines)


def render_machine_json(
    indicators: Sequence[HostIndicator],
    project_report: ScanReport,
    npm_checked: int,
    *,
    ext_counts: dict[str, int] | None = None,
) -> str:
    payload = {
        "tool": "polinrider-shield",
        "version": __version__,
        "clean": (not indicators) and (not project_report.infected),
        "npm_files_checked": npm_checked,
        "extensions_checked": ext_counts or {},
        "host_indicators": [i.to_dict() for i in indicators],
        "project_scan": project_report.to_dict(),
    }
    return json.dumps(payload, indent=2)


def render_extensions_text(
    indicators: Sequence[HostIndicator],
    counts: dict[str, int],
    *,
    color: bool | None = None,
) -> str:
    use_clr = _use_color() if color is None else color
    lines = [
        f"Checked {counts.get('editor_extensions', 0)} VS Code/editor extension(s) and "
        f"{counts.get('browser_extensions', 0)} Chrome/Chromium browser extension(s)."
    ]
    if not indicators:
        lines.append("Clean — no malicious or suspiciously sideloaded extensions found.")
        return "\n".join(lines)
    lines.append(f"\nSUSPICIOUS / INFECTED EXTENSIONS ({len(indicators)}):")
    for ind in indicators:
        lines.append(f"  {_badge(ind.severity, use_clr)} [{ind.category}] {ind.target}: {ind.reason}")
        if ind.remediation:
            lines.append(f"     -> {ind.remediation}")
    return "\n".join(lines)


def render_rules_text() -> str:
    lines = [f"Built-in PolinRider Shield rules ({len(RULES)}):"]
    for r in all_rules():
        lines.append(f"  {r.id:7s}  [{r.severity.value.upper():8s}]  ({r.category:12s})  {r.name}")
        lines.append(f"           {r.description}")
    return "\n".join(lines)
