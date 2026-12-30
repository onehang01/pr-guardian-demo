"""Markdown report renderer and GitHub inline review comment builder."""

from __future__ import annotations

from typing import Any

from pr_guardian.models import AuditReport, Category, Finding, GateStatus, Severity

REPORT_MARKER = "<!-- pr-guardian-report -->"

SEVERITY_BADGE: dict[Severity, str] = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Info",
}

CATEGORY_LABEL: dict[Category, str] = {
    Category.SECURITY: "安全审计 (Security)",
    Category.BUG: "缺陷审计 (Bug)",
    Category.STYLE: "规范审计 (Style)",
}

GATE_BADGE: dict[GateStatus, str] = {
    GateStatus.PASS: "PASS（通过）",
    GateStatus.WARN: "WARN（警告放行）",
    GateStatus.FAIL: "FAIL（门禁拦截）",
}


def render_markdown_report(report: AuditReport) -> str:
    """Render an AuditReport into a clean GitHub-flavored Markdown summary."""
    sev = report.severity_counts()
    cat = report.category_counts()

    lines: list[str] = [
        REPORT_MARKER,
        f"## PR-Guardian 智能 PR 审计报告 (`{report.id}`)",
        "",
        f"- **质量门禁**：{GATE_BADGE[report.gate_status]}",
        f"- **综合评分**：**{report.score} / 100**",
        f"- **审计范围**：{report.metrics.files_audited} 个文件 / +{report.metrics.lines_added} 行代码",
        f"- **运行引擎**：`{report.mode}` (`{report.model_name}`) | 耗时 `{report.metrics.duration_ms} ms` | Tokens `{report.metrics.total_tokens}`",
        "",
        "### 维度与风险统计",
        "",
        "| 审计维度 | 发现数 | | 严重等级 | 发现数 |",
        "| :--- | :---: | :---: | :--- | :---: |",
        f"| 安全 (Security) | {cat['security']} | | Critical | {sev['critical']} |",
        f"| 缺陷 (Bug) | {cat['bug']} | | High | {sev['high']} |",
        f"| 规范 (Style) | {cat['style']} | | Medium | {sev['medium']} |",
        f"| **总计** | **{len(report.findings)}** | | Low / Info | {sev['low']} / {sev['info']} |",
        "",
        f"> **总结**：{report.summary}",
        "",
    ]

    if report.metrics.agent_warnings:
        lines.append("> **运行告警**：" + "；".join(report.metrics.agent_warnings))
        lines.append("")

    if not report.findings:
        lines.append("本次变更未发现明显规范、Bug 或安全问题，代码质量良好。")
        return "\n".join(lines)

    lines.append("### 详细审计发现")
    lines.append("")
    for idx, f in enumerate(report.findings, 1):
        loc = f"`{f.file_path}:{f.line}`" if f.line else f"`{f.file_path}`"
        rule_tag = f" `{f.rule_id}`" if f.rule_id else ""
        lines.append(
            f"#### {idx}. [{SEVERITY_BADGE[f.severity]}] {f.title}{rule_tag}"
        )
        lines.append(f"- **维度**：{CATEGORY_LABEL[f.category]} | **位置**：{loc} | **来源**：`{f.source}`")
        lines.append(f"- **分析**：{f.description}")
        if f.suggestion:
            lines.append(f"- **修复建议**：{f.suggestion}")
        lines.append("")

    lines.append("---")
    lines.append("*Powered by **PR-Guardian** Multi-Agent Code Audit System*")
    return "\n".join(lines)


def build_inline_comments(report: AuditReport, max_comments: int = 15) -> list[dict[str, Any]]:
    """Convert line-anchored findings into GitHub Pull Request Review comment payloads."""
    comments: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    added_by_file = report.added_lines_by_file
    for f in report.findings:
        if f.line is None:
            continue
        if added_by_file and f.file_path in added_by_file and f.line not in added_by_file[f.file_path]:
            # GitHub inline comments are most useful on added lines. Reports
            # loaded from storage do not carry this map and keep their lines.
            continue
        position = (f.file_path, f.line)
        if position in seen:
            continue
        seen.add(position)
        if len(comments) >= max_comments:
            break
        body = _format_inline_body(f)
        comments.append(
            {
                "path": f.file_path,
                "line": f.line,
                "side": "RIGHT",
                "body": body,
            }
        )
    return comments


def _format_inline_body(f: Finding) -> str:
    rule_tag = f" (`{f.rule_id}`)" if f.rule_id else ""
    parts = [
        f"**[{SEVERITY_BADGE[f.severity]}] {CATEGORY_LABEL[f.category]} — {f.title}**{rule_tag}",
        "",
        f.description,
    ]
    if f.suggestion:
        parts.extend(["", f"**建议修复**：{f.suggestion}"])
    return "\n".join(parts)
