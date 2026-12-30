"""Offline heuristic Mock LLM client for zero-cost testing and demonstrations."""

from __future__ import annotations

import json
import re
from typing import Any

from pr_guardian.llm.base import LLMClient
from pr_guardian.models import LLMResponse

FILE_HEADER_RE = re.compile(r"^### File: (.+?) \(language=(\w+)")
ADDED_LINE_RE = re.compile(r"^\+\[L(\d+)\]\s?(.*)$")


class MockLLMClient(LLMClient):
    """Heuristic multi-dimension mock agent responder requiring no external API key."""

    model_name = "mock-heuristic-v1"
    mode_name = "mock"

    async def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        role = self._detect_role(system_prompt)
        findings: list[dict[str, Any]] = []

        current_file = ""
        current_lang = "text"
        func_start_line: int | None = None
        func_name = ""
        func_line_count = 0
        func_indent = 0

        for line in user_prompt.splitlines():
            hdr = FILE_HEADER_RE.match(line)
            if hdr:
                current_file = hdr.group(1)
                current_lang = hdr.group(2)
                func_start_line = None
                func_line_count = 0
                func_indent = 0
                continue

            added = ADDED_LINE_RE.match(line)
            if not added or not current_file:
                continue

            ln = int(added.group(1))
            code = added.group(2)
            stripped = code.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            if role == "style":
                findings.extend(self._analyze_style(current_file, current_lang, ln, code))
                # Track long function heuristic
                m_def = re.match(r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", code)
                if m_def:
                    func_start_line = ln
                    func_name = m_def.group(1)
                    func_line_count = 1
                    func_indent = len(code) - len(code.lstrip())
                elif func_start_line is not None:
                    indent = len(code) - len(code.lstrip())
                    if indent <= func_indent:
                        func_start_line = None
                        func_line_count = 0
                    else:
                        func_line_count += 1
                        if func_line_count == 25:
                            findings.append(
                                {
                                    "severity": "low",
                                    "file_path": current_file,
                                    "line": func_start_line,
                                    "rule_id": "STYLE-LONG-FUNC",
                                    "title": f"函数 `{func_name}` 新增逻辑偏长，建议拆分",
                                    "description": "单个函数承担过多职责会提高圈复杂度并降低单元测试可读性（违反单一职责原则 SRP）。",
                                    "suggestion": "将子步骤提取为独立的私有辅助函数，保持每个函数聚焦单一职责。",
                                    "confidence": 0.82,
                                }
                            )
            elif role == "bug":
                findings.extend(self._analyze_bug(current_file, current_lang, ln, code))
            elif role == "security":
                findings.extend(self._analyze_security(current_file, current_lang, ln, code))

        payload = {"findings": findings}
        content = json.dumps(payload, ensure_ascii=False)
        est_tokens = max(120, (len(user_prompt) + len(content)) // 4)
        return LLMResponse(
            content=content,
            parsed_json=payload,
            prompt_tokens=est_tokens // 2,
            completion_tokens=est_tokens // 2,
            total_tokens=est_tokens,
            model_name=self.model_name,
        )

    @staticmethod
    def _detect_role(system_prompt: str) -> str:
        lower = system_prompt.lower()
        if "styleauditagent" in lower:
            return "style"
        if "bugauditagent" in lower:
            return "bug"
        if "securityauditagent" in lower:
            return "security"
        if "security" in lower or "安全" in system_prompt:
            return "security"
        if "bug" in lower or "缺陷" in system_prompt:
            return "bug"
        return "style"

    @staticmethod
    def _analyze_style(file_path: str, lang: str, ln: int, code: str) -> list[dict[str, Any]]:
        res: list[dict[str, Any]] = []
        if lang == "python":
            m_func = re.match(r"^\s*def\s+([a-z]+[A-Z][A-Za-z0-9]*)\s*\(", code)
            if m_func:
                res.append(
                    {
                        "severity": "low",
                        "file_path": file_path,
                        "line": ln,
                        "rule_id": "STYLE-NAMING",
                        "title": f"函数名 `{m_func.group(1)}` 未遵循 Python snake_case 命名规范",
                        "description": "PEP 8 推荐 Python 函数使用小写加下划线（snake_case）命名，驼峰命名会破坏代码库风格一致性。",
                        "suggestion": f"建议重命名为符合 snake_case 风格的名称并补充返回类型注解。",
                        "confidence": 0.9,
                    }
                )
            if re.search(r"^\s*print\s*\(", code):
                res.append(
                    {
                        "severity": "info",
                        "file_path": file_path,
                        "line": ln,
                        "rule_id": "STYLE-PRINT",
                        "title": "业务代码中直接使用 print() 输出",
                        "description": "在生产服务代码中使用 print 不利于日志级别控制、持久化采集与可观测性监控。",
                        "suggestion": "请改为使用标准库 logging（如 logger.info / logger.debug）。",
                        "confidence": 0.85,
                    }
                )
        if re.search(r"\b(?:TODO|FIXME)\b", code):
            res.append(
                {
                    "severity": "info",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "STYLE-TODO",
                    "title": "存在未清理的 TODO/FIXME 标记",
                    "description": "PR 中遗留未追踪的 TODO/FIXME 注释容易演变为长期技术债。",
                    "suggestion": "建议在合并前完成该项或关联明确的 GitHub Issue 编号（如 TODO(#123)）。",
                    "confidence": 0.88,
                }
            )
        return res

    @staticmethod
    def _analyze_bug(file_path: str, lang: str, ln: int, code: str) -> list[dict[str, Any]]:
        res: list[dict[str, Any]] = []
        if re.search(r"\bopen\s*\([^)]+\)", code) and "with " not in code:
            res.append(
                {
                    "severity": "high",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "BUG-RESOURCE-LEAK",
                    "title": "文件句柄未使用上下文管理器（可能引发资源泄漏）",
                    "description": "直接调用 open() 而未使用 with 语句，在发生异常或提前返回时会导致文件描述符未及时关闭。",
                    "suggestion": "请使用 `with open(..., encoding='utf-8') as f:` 确保文件句柄自动安全释放。",
                    "confidence": 0.91,
                }
            )
        if re.search(r"/\s*(?:len\s*\(|count|total|size|divisor)\b", code):
            res.append(
                {
                    "severity": "high",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "BUG-ZERO-DIV",
                    "title": "潜在除零异常（ZeroDivisionError）风险",
                    "description": "分母表达式（len/count/total/divisor）在空集合或边界输入下可能为 0，直接相除将导致运行时崩溃。",
                    "suggestion": "在执行除法前显式校验分母非零（例如 `if not items: return 0.0`）。",
                    "confidence": 0.88,
                }
            )
        if re.search(r"except\s+Exception\s*:\s*pass\b", code):
            res.append(
                {
                    "severity": "medium",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "BUG-SILENT-EXCEPT",
                    "title": "静默吞掉异常（except Exception: pass）",
                    "description": "捕获通用异常后直接 pass 不做任何日志记录或补偿处理，会掩盖真实故障。",
                    "suggestion": "请至少记录异常堆栈（logger.exception(...)）并明确降级返回值。",
                    "confidence": 0.92,
                }
            )
        if re.search(r"\.get\([^)]+\)\.[A-Za-z_]+\(", code):
            res.append(
                {
                    "severity": "high",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "BUG-NONE-DEREF",
                    "title": "字典 .get() 返回值未判空即链式调用（NoneType 风险）",
                    "description": "dict.get(key) 在键不存在时默认返回 None，直接对其调用属性或方法将触发 AttributeError。",
                    "suggestion": "提供安全的默认值（如 `.get(key, '')`）或先判断 `if val is not None:`。",
                    "confidence": 0.9,
                }
            )
        return res

    @staticmethod
    def _analyze_security(file_path: str, lang: str, ln: int, code: str) -> list[dict[str, Any]]:
        res: list[dict[str, Any]] = []
        if re.search(r"requests\.(?:get|post|put|delete)\s*\([^)]*verify\s*=\s*False", code):
            res.append(
                {
                    "severity": "high",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "CWE-295",
                    "title": "禁用 TLS/SSL 证书校验（verify=False）",
                    "description": "关闭 HTTPS 证书验证会使网络通信暴露在中间人攻击（MITM）风险之下。",
                    "suggestion": "请移除 `verify=False` 并配置受信任的 CA 证书链。",
                    "confidence": 0.95,
                }
            )
        if re.search(r"(?:os\.path\.join|Path)\s*\([^)]*(?:request|user|filename|file_name)", code, re.IGNORECASE):
            res.append(
                {
                    "severity": "high",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "CWE-22",
                    "title": "潜在路径遍历漏洞（Path Traversal）",
                    "description": "直接将外部用户输入拼接为文件系统路径，攻击者可能利用 `../` 读取或覆盖任意系统文件。",
                    "suggestion": "对文件名做白名单校验或使用 `Path.resolve()` 验证目标路径严格位于允许的根目录之下。",
                    "confidence": 0.87,
                }
            )
        if re.search(r"SELECT\s+.+\s+FROM\s+.+\{", code, re.IGNORECASE):
            res.append(
                {
                    "severity": "critical",
                    "file_path": file_path,
                    "line": ln,
                    "rule_id": "CWE-89",
                    "title": "高危 SQL 注入漏洞（动态模板拼接查询语句）",
                    "description": "直接将变量插值到 SQL SELECT 语句中，未经参数化绑定即可被构造恒真条件或联合查询窃取数据库敏感数据。",
                    "suggestion": "立即改用参数化查询：`cursor.execute('SELECT ... WHERE id = ?', (user_id,))`。",
                    "confidence": 0.96,
                }
            )
        return res
