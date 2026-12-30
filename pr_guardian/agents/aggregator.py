"""Aggregator referee: deduplicates findings, validates diff lines, scores, and applies quality gate."""

from __future__ import annotations

from pr_guardian.config import AuditConfig
from pr_guardian.models import (
    AuditMetrics,
    AuditReport,
    FileDiff,
    Finding,
    GateStatus,
    PRContext,
    Severity,
)

SEVERITY_DEDUCTION: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

# Equivalent rule families shared between static scanner and LLM/CWE IDs
RULE_GROUPS: dict[str, str] = {
    "SEC-001": "hardcoded-secret",
    "CWE-798": "hardcoded-secret",
    "SEC-002": "sql-injection",
    "CWE-89": "sql-injection",
    "SEC-003": "cmd-code-exec",
    "CWE-78": "cmd-code-exec",
    "CWE-94": "cmd-code-exec",
    "SEC-004": "unsafe-deser-crypto",
    "CWE-502": "unsafe-deser-crypto",
    "CWE-327": "unsafe-deser-crypto",
    "SEC-005": "xss",
    "CWE-79": "xss",
    "CWE-22": "path-traversal",
    "CWE-295": "tls-verify-disabled",
    "BUG-001": "broad-except",
    "BUG-SILENT-EXCEPT": "broad-except",
    "BUG-002": "mutable-default",
    "BUG-003": "none-comparison",
    "BUG-ZERO-DIV": "zero-division",
    "BUG-RESOURCE-LEAK": "resource-leak",
    "BUG-NONE-DEREF": "none-deref",
}


class AuditAggregator:
    """Combines static and multi-agent findings into a verified, scored AuditReport."""

    def aggregate(
        self,
        pr_context: PRContext,
        files: list[FileDiff],
        static_findings: list[Finding],
        agent_findings: list[Finding],
        config: AuditConfig,
        mode: str,
        model_name: str,
        duration_ms: int = 0,
        total_tokens: int = 0,
        agent_warnings: list[str] | None = None,
    ) -> AuditReport:
        valid_lines_by_file: dict[str, set[int]] = {f.path: f.valid_lines for f in files}
        known_files = set(valid_lines_by_file.keys())

        # 1. Validate file paths & diff line numbers (prevent LLM hallucinated lines)
        validated: list[Finding] = []
        for raw in [*static_findings, *agent_findings]:
            if raw.file_path not in known_files:
                continue
            item = raw.model_copy()
            if item.line is not None and item.line not in valid_lines_by_file[item.file_path]:
                # Downgrade invalid line number to file-level finding so GitHub API never 422s
                item.line = None
            validated.append(item)

        # 2. Deduplicate overlapping findings across static scanner and LLM agents
        deduped = self._deduplicate(validated)

        # 3. Deterministic sort: severity DESC -> file_path ASC -> line ASC
        deduped.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line if f.line is not None else 10**9))

        # 4. Score & quality gate calculation
        score = self._compute_score(deduped)
        gate_status = self._evaluate_gate(deduped, config)
        summary = self._build_summary(deduped, score, gate_status, len(files))

        lines_added = sum(f.additions for f in files)
        return AuditReport(
            pr=pr_context,
            mode=mode,
            model_name=model_name,
            score=score,
            gate_status=gate_status,
            summary=summary,
            findings=deduped,
            metrics=AuditMetrics(
                files_audited=len(files),
                lines_added=lines_added,
                duration_ms=duration_ms,
                total_tokens=total_tokens,
                agent_warnings=agent_warnings or [],
            ),
            added_lines_by_file={f.path: set(f.added_lines.keys()) for f in files},
        )

    @staticmethod
    def _rule_group(rule_id: str) -> str | None:
        return RULE_GROUPS.get(rule_id.upper().strip()) if rule_id else None

    @classmethod
    def _is_duplicate(cls, a: Finding, b: Finding) -> bool:
        if a.file_path != b.file_path or a.line != b.line or a.category != b.category:
            return False
        if a.rule_id and b.rule_id and a.rule_id.upper() == b.rule_id.upper():
            return True
        ga, gb = cls._rule_group(a.rule_id), cls._rule_group(b.rule_id)
        if ga is not None and gb is not None:
            return ga == gb
        # If both came from the same source with distinct rule IDs, keep both findings
        a_sources = set(a.source.split("+"))
        b_sources = set(b.source.split("+"))
        if not a_sources.isdisjoint(b_sources):
            return a.title[:18] == b.title[:18]
        # Cross-source (e.g. static vs LLM agent) on exact same line with unmapped rule_id
        # Only merge when the titles are effectively the same; otherwise keep
        # independent findings on the same line.
        return a.title.strip().casefold() == b.title.strip().casefold()

    @classmethod
    def _deduplicate(cls, findings: list[Finding]) -> list[Finding]:
        deduped: list[Finding] = []
        for f in findings:
            match_idx: int | None = None
            for idx, prev in enumerate(deduped):
                if cls._is_duplicate(prev, f):
                    match_idx = idx
                    break

            if match_idx is None:
                deduped.append(f)
            else:
                prev = deduped[match_idx]
                prev_sources = prev.source.split("+")
                # Prefer higher severity, then longer description (richer LLM explanation)
                if (f.severity.rank, len(f.description)) > (prev.severity.rank, len(prev.description)):
                    winner = f.model_copy()
                    merged_sources = list(dict.fromkeys([*prev_sources, *winner.source.split("+")]))
                    winner.source = "+".join(merged_sources)
                    deduped[match_idx] = winner
                elif f.source not in prev_sources:
                    prev.source = "+".join([*prev_sources, f.source])
        return deduped

    @staticmethod
    def _compute_score(findings: list[Finding]) -> int:
        penalty = sum(SEVERITY_DEDUCTION[f.severity] for f in findings)
        return max(0, 100 - penalty)

    @staticmethod
    def _evaluate_gate(findings: list[Finding], config: AuditConfig) -> GateStatus:
        if not findings:
            return GateStatus.PASS
        max_rank = max(f.severity.rank for f in findings)
        threshold = config.fail_on_rank()
        if threshold is not None and max_rank >= threshold:
            return GateStatus.FAIL
        if max_rank >= Severity.MEDIUM.rank:
            return GateStatus.WARN
        return GateStatus.PASS

    @staticmethod
    def _build_summary(
        findings: list[Finding],
        score: int,
        gate_status: GateStatus,
        file_count: int,
    ) -> str:
        if not findings:
            return f"共审计 {file_count} 个变更文件，未发现代码规范、Bug 或安全风险，质量门禁通过（评分 {score}/100）。"
        sec_cnt = sum(1 for f in findings if f.category.value == "security")
        bug_cnt = sum(1 for f in findings if f.category.value == "bug")
        sty_cnt = sum(1 for f in findings if f.category.value == "style")
        crit_high = sum(1 for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
        action = {
            GateStatus.FAIL: "触发质量门禁拦截，请优先修复严重/高危问题后重新提交。",
            GateStatus.WARN: "存在中危改进项，建议核查后再合并。",
            GateStatus.PASS: "仅包含低危或提示级建议，允许合并。",
        }[gate_status]
        return (
            f"共审计 {file_count} 个文件，发现 {len(findings)} 项问题"
            f"（安全 {sec_cnt} / 缺陷 {bug_cnt} / 规范 {sty_cnt}，其中严重及高危 {crit_high} 项），"
            f"综合评分 {score}/100。{action}"
        )
