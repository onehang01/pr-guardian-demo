"""Core Pydantic domain models for PR-Guardian."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Category(str, Enum):
    """Audit dimension category."""

    STYLE = "style"
    BUG = "bug"
    SECURITY = "security"


class Severity(str, Enum):
    """Risk severity level."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]


class GateStatus(str, Enum):
    """CI quality gate status."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


class DiffHunk(BaseModel):
    """A single Unified Diff hunk."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    lines: list[str] = Field(default_factory=list)


class FileDiff(BaseModel):
    """Structured representation of a changed file in a PR."""

    path: str
    language: str = "text"
    status: str = "modified"  # added | modified | deleted | renamed
    additions: int = 0
    deletions: int = 0
    truncated: bool = False
    hunks: list[DiffHunk] = Field(default_factory=list)
    added_lines: dict[int, str] = Field(default_factory=dict)
    valid_lines: set[int] = Field(default_factory=set)

    def render_numbered_diff(self) -> str:
        """Render hunks with explicit new-file line numbers for accurate LLM auditing."""
        out: list[str] = [f"### File: {self.path} (language={self.language}, status={self.status})"]
        for hunk in self.hunks:
            out.append(hunk.header)
            new_ln = hunk.new_start
            for raw in hunk.lines:
                if raw.startswith("+"):
                    out.append(f"+[L{new_ln}] {raw[1:]}")
                    new_ln += 1
                elif raw.startswith("-"):
                    out.append(f"-       {raw[1:]}")
                elif raw.startswith(" "):
                    out.append(f" [L{new_ln}] {raw[1:]}")
                    new_ln += 1
                else:
                    out.append(raw)
        if self.truncated:
            out.append("... [truncated due to max_lines_per_file limit] ...")
        return "\n".join(out)


class PRContext(BaseModel):
    """Metadata of the Pull Request being audited."""

    repo: str = "local/demo"
    pr_number: int = 0
    title: str = "Local Diff Audit"
    description: str = ""
    author: str = "developer"
    head_sha: str = ""
    base_branch: str = "main"
    head_branch: str = "feature"


class Finding(BaseModel):
    """A single audit issue discovered by static scanner or an LLM agent."""

    category: Category
    severity: Severity
    source: str = "agent"  # static | style_agent | bug_agent | security_agent | combined
    file_path: str
    line: int | None = None
    rule_id: str = ""
    title: str
    description: str
    suggestion: str = ""
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)


class AuditMetrics(BaseModel):
    """Execution telemetry for an audit run."""

    files_audited: int = 0
    lines_added: int = 0
    duration_ms: int = 0
    total_tokens: int = 0
    agent_warnings: list[str] = Field(default_factory=list)


class AuditReport(BaseModel):
    """Complete structured output of a PR-Guardian audit."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    pr: PRContext = Field(default_factory=PRContext)
    mode: str = "mock"
    model_name: str = "mock-heuristic-v1"
    score: int = Field(default=100, ge=0, le=100)
    gate_status: GateStatus = GateStatus.PASS
    summary: str = ""
    findings: list[Finding] = Field(default_factory=list)
    metrics: AuditMetrics = Field(default_factory=AuditMetrics)
    # Kept in memory for accurate GitHub inline-comment placement; not persisted.
    added_lines_by_file: dict[str, set[int]] = Field(default_factory=dict, exclude=True)
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def category_counts(self) -> dict[str, int]:
        counts = {c.value: 0 for c in Category}
        for f in self.findings:
            counts[f.category.value] += 1
        return counts


class LLMResponse(BaseModel):
    """Unified response returned by LLMClient implementations."""

    content: str
    parsed_json: Any = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    model_name: str = ""
