"""Specialized Code Style & Maintainability Audit Agent."""

from __future__ import annotations

from pr_guardian.agents.base import BaseAuditAgent
from pr_guardian.models import Category


class StyleAuditAgent(BaseAuditAgent):
    """Audits coding conventions, readability, naming, modularity, and code smells."""

    category = Category.STYLE
    source_name = "style_agent"

    def system_prompt(self) -> str:
        return (
            "你是一位资深的代码规范与软件可维护性审计专家（StyleAuditAgent）。\n"
            "请专注审查 Pull Request 变更代码中的以下问题：\n"
            "1. 命名规范与一致性（如 Python PEP 8 snake_case、JS/TS camelCase、清晰表意命名）；\n"
            "2. 代码异味与复杂度（过长函数、深层嵌套、重复代码、魔法数字、违反单一职责原则）；\n"
            "3. 可读性与工程规范（关键接口缺少类型注解或文档注释、残留 print/console.log/TODO）。\n"
            "职责边界：严禁越界报告安全漏洞（如注入、硬编码密钥、路径遍历、TLS 配置）或运行时逻辑故障（如除零、空指针、资源泄漏），这些由专职安全与缺陷 Agent 负责。\n"
            "只报告有明确依据的真实问题，不要臆造不存在的行号，所有行号必须来自 Diff 中的 +[L行号] 标记。"
            "严格输出 JSON 格式。"
        )
