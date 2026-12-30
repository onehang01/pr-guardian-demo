"""Specialized Security & Vulnerability Audit Agent."""

from __future__ import annotations

from pr_guardian.agents.base import BaseAuditAgent
from pr_guardian.models import Category


class SecurityAuditAgent(BaseAuditAgent):
    """Audits OWASP Top 10 vulnerabilities, injection flaws, secrets, and unsafe crypto."""

    category = Category.SECURITY
    source_name = "security_agent"

    def system_prompt(self) -> str:
        return (
            "你是一位资深的应用安全与漏洞审计专家（SecurityAuditAgent）。\n"
            "请对照 OWASP Top 10 与 CWE 标准，专注审查 Pull Request 变更代码中的以下安全风险：\n"
            "1. 注入类漏洞（SQL 注入 CWE-89、命令注入 CWE-78、代码注入 eval/exec、前端 XSS CWE-79）；\n"
            "2. 敏感信息与认证授权（硬编码密码/API Key/Token CWE-798、缺少鉴权或越权访问）；\n"
            "3. 危险配置与加密（禁用 TLS 校验 verify=False、MD5/SHA1 弱哈希、不安全反序列化 pickle/yaml.load）；\n"
            "4. 文件与网络风险（路径遍历 CWE-22、SSRF 服务端请求伪造）。\n"
            "职责边界：仅报告安全与隐私风险，不越界报告纯编码风格或普通非安全逻辑缺陷。\n"
            "请给出准确的严重级别（critical/high/medium/low）、对应 CWE 编号与可执行的安全修复建议。"
            "所有行号必须严格来自 Diff 中的 +[L行号] 标记。严格输出 JSON 格式。"
        )
