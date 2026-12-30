"""Integration tests for Multi-Agent Orchestrator & AuditAggregator (T3)."""

import pytest

from pr_guardian.agents.aggregator import AuditAggregator
from pr_guardian.agents.orchestrator import AuditOrchestrator
from pr_guardian.config import AuditConfig
from pr_guardian.core.diff_parser import parse_unified_diff
from pr_guardian.llm.base import LLMClient
from pr_guardian.models import Category, Finding, GateStatus, LLMResponse, PRContext, Severity
from pr_guardian.web.samples import DEMO_SAMPLES


@pytest.mark.asyncio
async def test_orchestrator_on_demo_samples():
    orchestrator = AuditOrchestrator(config=AuditConfig(llm_mode="mock"))

    # Sample 1: Security high risk -> FAIL
    s1 = DEMO_SAMPLES[0]
    r1 = await orchestrator.audit_diff(s1["diff"], PRContext(repo=s1["repo"], title=s1["pr_title"]))
    assert r1.gate_status == GateStatus.FAIL
    assert r1.score < 60
    assert r1.category_counts()["security"] >= 3
    assert r1.metrics.files_audited == 1

    # Sample 2: Bug logic defects -> FAIL
    s2 = DEMO_SAMPLES[1]
    r2 = await orchestrator.audit_diff(s2["diff"], PRContext(repo=s2["repo"], title=s2["pr_title"]))
    assert r2.gate_status == GateStatus.FAIL
    assert r2.category_counts()["bug"] >= 3

    # Sample 3: Clean PR -> PASS with score 100
    s3 = DEMO_SAMPLES[2]
    r3 = await orchestrator.audit_diff(s3["diff"], PRContext(repo=s3["repo"], title=s3["pr_title"]))
    assert r3.gate_status == GateStatus.PASS
    assert r3.score == 100
    assert len(r3.findings) == 0


@pytest.mark.asyncio
async def test_orchestrator_handles_empty_diff():
    orchestrator = AuditOrchestrator(config=AuditConfig(llm_mode="mock"))
    report = await orchestrator.audit_diff("", PRContext(repo="org/repo", pr_number=1))
    assert report.gate_status == GateStatus.PASS
    assert report.score == 100


class _FailingLLMClient(LLMClient):
    model_name = "failing-stub"
    mode_name = "mock"

    async def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        if "SecurityAuditAgent" in system_prompt:
            raise TimeoutError("Simulated upstream timeout")
        return LLMResponse(
            content='{"findings": []}',
            parsed_json={"findings": []},
            total_tokens=10,
            model_name=self.model_name,
        )


@pytest.mark.asyncio
async def test_orchestrator_graceful_degradation_on_agent_failure():
    diff = DEMO_SAMPLES[0]["diff"]
    orchestrator = AuditOrchestrator(
        config=AuditConfig(llm_mode="mock"),
        llm_client=_FailingLLMClient(),
    )
    report = await orchestrator.audit_diff(diff, PRContext(repo="org/repo", pr_number=7))
    # Static security scanner still catches critical/high issues even if SecurityAgent timed out
    assert report.gate_status == GateStatus.FAIL
    assert len(report.metrics.agent_warnings) == 1
    assert "security_agent" in report.metrics.agent_warnings[0]


def test_aggregator_clamps_hallucinated_lines_and_deduplicates():
    diff = """diff --git a/demo.py b/demo.py
new file mode 100644
--- /dev/null
+++ b/demo.py
@@ -0,0 +1,3 @@
+x = 1
+y = 2
+z = 3
"""
    files = parse_unified_diff(diff)
    static_f = [
        Finding(
            category=Category.SECURITY,
            severity=Severity.HIGH,
            source="static",
            file_path="demo.py",
            line=2,
            rule_id="SEC-002",
            title="SQL 注入",
            description="短描述",
        )
    ]
    agent_f = [
        Finding(
            category=Category.SECURITY,
            severity=Severity.CRITICAL,
            source="security_agent",
            file_path="demo.py",
            line=2,
            rule_id="CWE-89",
            title="高危 SQL 注入",
            description="更详细的 LLM 语义分析描述文本",
        ),
        Finding(
            category=Category.BUG,
            severity=Severity.MEDIUM,
            source="bug_agent",
            file_path="demo.py",
            line=9999,  # hallucinated line outside diff
            rule_id="BUG-X",
            title="越界行号测试",
            description="行号 9999 不在 diff 中",
        ),
        Finding(
            category=Category.STYLE,
            severity=Severity.LOW,
            source="style_agent",
            file_path="nonexistent.py",  # hallucinated file
            line=1,
            title="不存在的文件",
            description="应被过滤",
        ),
    ]

    report = AuditAggregator().aggregate(
        pr_context=PRContext(),
        files=files,
        static_findings=static_f,
        agent_findings=agent_f,
        config=AuditConfig(fail_on="high"),
        mode="mock",
        model_name="test",
    )

    assert len(report.findings) == 2
    # Highest severity first, deduplicated and upgraded to CRITICAL
    assert report.findings[0].severity == Severity.CRITICAL
    assert "+" in report.findings[0].source
    # Hallucinated line 9999 downgraded to None
    bug_finding = [f for f in report.findings if f.category == Category.BUG][0]
    assert bug_finding.line is None
    # Score = 100 - 25 (critical) - 7 (medium) = 68
    assert report.score == 68
    assert report.gate_status == GateStatus.FAIL


@pytest.mark.asyncio
async def test_enabled_agents_filters_static_scanner_and_preserves_distinct_same_line_vulns():
    # 1. enabled_agents=[SECURITY] must not emit static bug/style findings
    orch_sec = AuditOrchestrator(config=AuditConfig(llm_mode="mock", enabled_agents=[Category.SECURITY]))
    bug_report = await orch_sec.audit_diff(DEMO_SAMPLES[1]["diff"])
    assert bug_report.category_counts()["bug"] == 0
    assert bug_report.category_counts()["style"] == 0

    # 2. Two distinct security vulnerabilities on the exact same line must both be preserved
    dual_vuln_diff = """diff --git a/x.py b/x.py
new file mode 100644
--- /dev/null
+++ b/x.py
@@ -0,0 +1,1 @@
+eval(user_input); API_KEY = "sk-live-1234567890abcdef1234567890abcdef"
"""
    orch_all = AuditOrchestrator(config=AuditConfig(llm_mode="mock"))
    rep = await orch_all.audit_diff(dual_vuln_diff)
    rule_ids = {f.rule_id for f in rep.findings}
    assert "SEC-001" in rule_ids
    assert "SEC-003" in rule_ids


def test_agent_parse_finding_accepts_l_prefixed_line_numbers():
    from pr_guardian.agents.security_agent import SecurityAuditAgent
    from pr_guardian.llm.mock_client import MockLLMClient

    agent = SecurityAuditAgent(MockLLMClient())
    f1 = agent._parse_finding({"severity": "high", "file_path": "a.py", "line": "L12", "title": "Issue 1"})
    f2 = agent._parse_finding({"severity": "high", "file_path": "a.py", "line": "+[L25]", "title": "Issue 2"})
    assert f1 is not None and f1.line == 12
    assert f2 is not None and f2.line == 25
