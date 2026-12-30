"""Data models for PolinRider Shield findings, rules, host indicators, and scan reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def sarif_score(self) -> str:
        return {
            Severity.LOW: "3.0",
            Severity.MEDIUM: "5.5",
            Severity.HIGH: "8.0",
            Severity.CRITICAL: "9.5",
        }[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError as exc:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"Unknown severity {value!r}; expected one of: {valid}") from exc

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


@dataclass(frozen=True)
class RuleMeta:
    id: str
    name: str
    category: str
    severity: Severity
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity.value,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class Finding:
    path: str
    rule_id: str
    rule_name: str
    severity: Severity
    reason: str
    remediation: str = ""
    line: int | None = None
    branch: str | None = None
    blob: str | None = None
    commits: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "path": self.path,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "reason": self.reason,
        }
        if self.line is not None:
            out["line"] = self.line
        if self.branch is not None:
            out["branch"] = self.branch
        if self.blob is not None:
            out["blob"] = self.blob
        if self.commits:
            out["commits"] = list(self.commits)
        if self.remediation:
            out["remediation"] = self.remediation
        return out


@dataclass(frozen=True)
class HostIndicator:
    category: str
    severity: Severity
    target: str
    reason: str
    remediation: str = ""
    artifact_root: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "category": self.category,
            "severity": self.severity.value,
            "target": self.target,
            "reason": self.reason,
        }
        if self.remediation:
            out["remediation"] = self.remediation
        if self.artifact_root:
            out["artifact_root"] = self.artifact_root
        return out


@dataclass
class ScanReport:
    target: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    skipped_files: int = 0
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def infected(self) -> bool:
        return bool(self.findings)

    def filter_severity(self, min_severity: Severity) -> ScanReport:
        return ScanReport(
            target=self.target,
            findings=[f for f in self.findings if f.severity >= min_severity],
            files_scanned=self.files_scanned,
            skipped_files=self.skipped_files,
            error=self.error,
            metadata=dict(self.metadata),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "infected": self.infected,
            "files_scanned": self.files_scanned,
            "skipped_files": self.skipped_files,
            "error": self.error,
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.findings],
        }
