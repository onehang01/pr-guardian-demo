"""Deterministic lightweight static pre-scanner for PR diffs."""

from __future__ import annotations

import re
from dataclasses import dataclass

from pr_guardian.models import Category, FileDiff, Finding, Severity


@dataclass(frozen=True)
class StaticRule:
    """Definition of a regex-based static audit rule."""

    rule_id: str
    category: Category
    severity: Severity
    pattern: re.Pattern[str]
    title: str
    description: str
    suggestion: str
    languages: tuple[str, ...] = ()  # empty means all languages


STATIC_RULES: list[StaticRule] = [
    # --- Security rules ---
    StaticRule(
        rule_id="SEC-001",
        category=Category.SECURITY,
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
            r"BEGIN\s+(?:RSA|EC|OPENSSH)\s+PRIVATE\s+KEY|"
            r"(?:api_key|secret_key|password|passwd|access_token)\s*[:=]\s*['\"][^'\"{}\s]{6,}['\"])",
            re.IGNORECASE,
        ),
        title="疑似硬编码敏感凭证或密钥",
        description="代码中疑似直接硬编码了 API Key、密码或私钥，提交至 Git 仓库将导致凭证泄露风险（CWE-798）。",
        suggestion="请立即移除硬编码凭证，改用环境变量（os.getenv）或 GitHub Secrets / 密钥管理服务注入，并轮换已泄露的密钥。",
    ),
    StaticRule(
        rule_id="SEC-002",
        category=Category.SECURITY,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:execute|query|raw)\s*\(\s*(?:f['\"].*(?:SELECT|INSERT|UPDATE|DELETE)|"
            r"['\"].*(?:SELECT|INSERT|UPDATE|DELETE).*['\"]\s*(?:\+|%|\.format))",
            re.IGNORECASE,
        ),
        title="潜在 SQL 注入风险（字符串拼接构造查询）",
        description="检测到通过 f-string、+ 或 % 直接拼接 SQL 语句，攻击者可构造恶意输入绕过查询逻辑或窃取数据（CWE-89）。",
        suggestion="请改用参数化查询（Prepared Statement / 占位符 ? 或 %s）或 ORM 安全绑定参数。",
    ),
    StaticRule(
        rule_id="SEC-003",
        category=Category.SECURITY,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:\beval\s*\(|\bexec\s*\(|subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|\bos\.system\s*\()"
        ),
        title="危险的动态代码或系统命令执行",
        description="使用了 eval/exec、os.system 或 subprocess(shell=True)，若参数包含不可信输入将引发远程代码/命令注入（CWE-78/CWE-94）。",
        suggestion="避免使用 eval/exec；调用外部命令时使用 subprocess.run([...], shell=False) 传递参数列表，或使用 ast.literal_eval 解析字面量。",
    ),
    StaticRule(
        rule_id="SEC-004",
        category=Category.SECURITY,
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)[^)]*\)|hashlib\.(?:md5|sha1)\s*\()"
        ),
        title="不安全的反序列化或弱哈希算法",
        description="pickle.load 与未指定 SafeLoader 的 yaml.load 存在任意代码执行风险（CWE-502）；MD5/SHA1 不适用于密码或高安全签名（CWE-327）。",
        suggestion="请使用 json 或 yaml.safe_load 替代；密码哈希请使用 bcrypt/argon2，摘要校验请使用 SHA-256 及以上算法。",
        languages=("python",),
    ),
    StaticRule(
        rule_id="SEC-005",
        category=Category.SECURITY,
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\()"),
        title="潜在前端 XSS 跨站脚本注入风险",
        description="直接向 DOM 写入未转义的 HTML 字符串可能导致跨站脚本攻击（CWE-79）。",
        suggestion="优先使用 textContent 渲染纯文本；确需渲染 HTML 时，必须使用 DOMPurify 等成熟库进行严格消毒。",
        languages=("javascript", "typescript", "html"),
    ),
    # --- Bug rules ---
    StaticRule(
        rule_id="BUG-001",
        category=Category.BUG,
        severity=Severity.MEDIUM,
        pattern=re.compile(r"^\s*except\s*:\s*(?:#.*)?$"),
        title="使用裸 except 捕获所有异常",
        description="裸 except 会同时吞掉 KeyboardInterrupt、SystemExit 等系统级异常，掩盖真实故障并增加排障难度。",
        suggestion="请捕获具体异常类型（例如 except ValueError as exc:），并记录必要的错误日志。",
        languages=("python",),
    ),
    StaticRule(
        rule_id="BUG-002",
        category=Category.BUG,
        severity=Severity.MEDIUM,
        pattern=re.compile(r"^\s*def\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*=\s*(?:\[\]|\{\})"),
        title="函数默认参数使用可变对象（列表/字典）",
        description="Python 函数默认参数在定义时仅求值一次，使用 [] 或 {} 会导致跨调用状态污染的隐蔽 Bug。",
        suggestion="将默认值改为 None，并在函数体内部初始化：if items is None: items = []。",
        languages=("python",),
    ),
    StaticRule(
        rule_id="BUG-003",
        category=Category.BUG,
        severity=Severity.LOW,
        pattern=re.compile(r"(?:==\s*None|!=\s*None)"),
        title="使用 ==/!= 与 None 进行比较",
        description="自定义对象的 __eq__ 可能重载相等语义，导致与 None 比较产生非预期结果（PEP 8 规范）。",
        suggestion="请改为使用身份运算符 `is None` 或 `is not None`。",
        languages=("python",),
    ),
    # --- Style rules ---
    StaticRule(
        rule_id="STY-002",
        category=Category.STYLE,
        severity=Severity.INFO,
        pattern=re.compile(r"(?:\bconsole\.log\s*\(|\bpdb\.set_trace\s*\(|\bbreakpoint\s*\()"),
        title="疑似残留调试语句",
        description="提交代码中包含调试断点或临时控制台输出语句，可能影响生产日志整洁度或阻塞进程。",
        suggestion="合并前请清理调试语句，或替换为结构化日志记录器（logging）。",
    ),
]

NON_CODE_LANGUAGES = {"markdown", "text"}


def _is_comment_line(code: str, language: str) -> bool:
    """Language-aware comment detection without treating every '*' line as a comment."""
    stripped = code.strip()
    if not stripped:
        return True
    if language == "python":
        return stripped.startswith("#")
    if language in {"javascript", "typescript", "java", "c", "cpp", "csharp", "go", "rust", "php"}:
        return stripped.startswith(("//", "/*", "*/"))
    if language == "sql":
        return stripped.startswith("--")
    if language == "html":
        return stripped.startswith("<!--")
    # YAML, JSON, shell and other formats: '#' is the common comment marker.
    return stripped.startswith("#")


class StaticScanner:
    """Fast deterministic rule scanner operating on parsed FileDiffs."""

    def __init__(self, max_line_length: int = 120) -> None:
        self.max_line_length = max_line_length

    def scan(self, files: list[FileDiff]) -> list[Finding]:
        """Run all static rules over added lines of every file."""
        findings: list[Finding] = []
        for fdiff in files:
            if fdiff.language in NON_CODE_LANGUAGES:
                continue
            for line_no, code in fdiff.added_lines.items():
                stripped = code.strip()
                if not stripped:
                    continue

                # Skip pure comment lines for security/bug checks
                is_comment = _is_comment_line(code, fdiff.language)
                if not is_comment:
                    for rule in STATIC_RULES:
                        if rule.languages and fdiff.language not in rule.languages:
                            continue
                        if rule.pattern.search(code):
                            findings.append(
                                Finding(
                                    category=rule.category,
                                    severity=rule.severity,
                                    source="static",
                                    file_path=fdiff.path,
                                    line=line_no,
                                    rule_id=rule.rule_id,
                                    title=rule.title,
                                    description=rule.description,
                                    suggestion=rule.suggestion,
                                    confidence=0.95,
                                )
                            )

                # Line length check (style)
                if len(code) > self.max_line_length and "http://" not in code and "https://" not in code:
                    findings.append(
                        Finding(
                            category=Category.STYLE,
                            severity=Severity.LOW,
                            source="static",
                            file_path=fdiff.path,
                            line=line_no,
                            rule_id="STY-001",
                            title=f"单行代码过长（{len(code)} 字符 > {self.max_line_length}）",
                            description="过长的单行代码会降低代码在 PR Diff 视图和分屏编辑器中的可读性。",
                            suggestion=f"请合理换行或提取中间变量，将单行长度控制在 {self.max_line_length} 字符以内。",
                            confidence=0.98,
                        )
                    )
        return findings
