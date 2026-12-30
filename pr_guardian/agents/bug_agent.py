"""Specialized Bug & Logic Defect Audit Agent."""

from __future__ import annotations

from pr_guardian.agents.base import BaseAuditAgent
from pr_guardian.models import Category


class BugAuditAgent(BaseAuditAgent):
    """Audits logic defects, boundary conditions, null dereferences, and resource leaks."""

    category = Category.BUG
    source_name = "bug_agent"

    def system_prompt(self) -> str:
        return (
            "你是一位资深的软件缺陷与逻辑正确性审计专家（BugAuditAgent）。\n"
            "请专注审查 Pull Request 变更代码中的以下潜在 Bug：\n"
            "1. 空值与类型风险（None/null 解引用、KeyError、类型不匹配）；\n"
            "2. 边界条件与算术错误（除零风险、数组越界、空集合处理遗漏、off-by-one 误差）；\n"
            "3. 异常与资源管理（裸 except、静默吞错、文件/数据库连接未关闭、异步并发竞态）；\n"
            "4. 业务逻辑与状态流转错误（条件判断反转、可变默认参数状态污染）。\n"
            "职责边界：严禁越界报告纯代码风格问题（命名、注释、print）或典型应用安全漏洞（SQL 注入、命令注入、硬编码密钥、TLS 校验禁用），这些由专职规范与安全 Agent 负责。\n"
            "只报告高置信度的真实逻辑隐患，所有行号必须严格来自 Diff 中的 +[L行号] 标记。"
            "严格输出 JSON 格式。"
        )
