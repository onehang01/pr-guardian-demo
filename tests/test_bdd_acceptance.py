"""BDD-style (Given-When-Then) executable acceptance tests & observability checks (T6).

Aligned with SE 2.0 Behavior-Driven Development (Ch1) and Ops Observability (Ch9).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from pr_guardian.agents.orchestrator import AuditOrchestrator
from pr_guardian.cli import main as cli_main
from pr_guardian.config import AuditConfig, load_config
from pr_guardian.llm import create_llm_client
from pr_guardian.llm.openai_client import OpenAICompatibleClient
from pr_guardian.models import AuditReport, GateStatus, PRContext
from pr_guardian.storage.database import AuditDatabase
from pr_guardian.web.app import create_app
from pr_guardian.web.samples import DEMO_SAMPLES


@pytest.mark.asyncio
async def test_bdd_scenario_high_risk_security_pr_blocked_by_gate():
    """Feature: PR 自动化安全门禁
    Scenario: PR 引入硬编码密钥与 SQL 注入漏洞时自动阻断合并
      Given 一个启用了规范/Bug/安全三维度审计且阻断阈值为 high 的 PR-Guardian 实例
      When 开发者提交包含硬编码 API Key 与拼接 SQL 的 PR Diff
      Then 系统应返回 GateStatus.FAIL
      And 综合评分应低于 60 分
      And 报告中必须包含 CWE-89/SEC-002 与 SEC-001 级别的安全告警
    """
    # Given
    orchestrator = AuditOrchestrator(config=AuditConfig(llm_mode="mock", fail_on="high"))
    sample = DEMO_SAMPLES[0]

    # When
    report = await orchestrator.audit_diff(
        sample["diff"], PRContext(repo=sample["repo"], pr_number=10, title=sample["pr_title"])
    )

    # Then
    assert report.gate_status == GateStatus.FAIL
    assert report.score < 60
    sec_rules = {f.rule_id for f in report.findings if f.category.value == "security"}
    assert "SEC-001" in sec_rules
    assert ("CWE-89" in sec_rules) or ("SEC-002" in sec_rules)


@pytest.mark.asyncio
async def test_bdd_scenario_clean_pr_passes_gate():
    """Feature: PR 自动化质量门禁
    Scenario: 规范且无缺陷的 PR 应顺利通过门禁
      Given 一个标准配置的 PR-Guardian 实例
      When 开发者提交带类型注解、文档字符串且做了除零防护的干净 PR Diff
      Then 系统应返回 GateStatus.PASS 且综合评分为 100 分
    """
    orchestrator = AuditOrchestrator(config=AuditConfig(llm_mode="mock", fail_on="high"))
    sample = DEMO_SAMPLES[2]

    report = await orchestrator.audit_diff(
        sample["diff"], PRContext(repo=sample["repo"], pr_number=11, title=sample["pr_title"])
    )

    assert report.gate_status == GateStatus.PASS
    assert report.score == 100
    assert report.findings == []


@pytest.mark.asyncio
async def test_openai_client_retry_on_429_and_success():
    """Verify OpenAICompatibleClient retries transient HTTP 429 and parses fenced JSON."""
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, json={"error": "rate_limited"})
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '```json\n{"findings": [{"severity": "high", "file_path": "a.py", "line": 1, "title": "SQLi", "description": "bad"}]}\n```'
                        }
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            },
        )

    client = OpenAICompatibleClient(
        base_url="https://mock.llm.local/v1",
        api_key="test-key",
        model="deepseek-chat",
        max_retries=2,
        transport=httpx.MockTransport(handler),
    )
    resp = await client.chat_json("system", "user")
    assert attempts["count"] == 2
    assert resp.total_tokens == 150
    assert resp.parsed_json["findings"][0]["title"] == "SQLi"


@pytest.mark.asyncio
async def test_openai_client_does_not_retry_401():
    """Verify non-retryable HTTP 401 fails immediately without pointless retries."""
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        return httpx.Response(401, json={"error": "invalid_api_key"})

    client = OpenAICompatibleClient(
        base_url="https://mock.llm.local/v1",
        api_key="bad-key",
        model="deepseek-chat",
        max_retries=2,
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(httpx.HTTPStatusError):
        await client.chat_json("system", "user")
    assert attempts["count"] == 1


def test_config_loading_and_factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg_file = tmp_path / ".pr-guardian.yml"
    cfg_file.write_text("fail_on: critical\nmax_inline_comments: 8\n", encoding="utf-8")
    monkeypatch.setenv("LLM_MODE", "openai")
    monkeypatch.setenv("LLM_API_KEY", "sk-test-env-key")
    monkeypatch.setenv("LLM_BASE_URL", "https://api.example.com/v1")
    monkeypatch.setenv("LLM_MODEL", "qwen-max")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test")
    monkeypatch.setenv("PR_GUARDIAN_SERVER_URL", "http://localhost:8000")
    monkeypatch.setenv("PR_GUARDIAN_DB_PATH", str(tmp_path / "custom.db"))

    cfg = load_config(cfg_file)
    assert cfg.fail_on == "critical"
    assert cfg.max_inline_comments == 8
    assert cfg.llm_mode == "openai"
    assert cfg.llm_model == "qwen-max"

    llm = create_llm_client(cfg)
    assert isinstance(llm, OpenAICompatibleClient)


def test_prometheus_metrics_and_report_ingestion(tmp_path: Path):
    db = AuditDatabase(tmp_path / "obs.db")
    app = create_app(
        config=AuditConfig(
            llm_mode="mock",
            db_path=str(tmp_path / "obs.db"),
            report_token="test-token",
        ),
        db=db,
    )
    client = TestClient(app)

    # Ingest an external CLI report via POST /api/v1/audits/report
    sample_report = AuditReport(
        pr=PRContext(repo="org/actions-repo", pr_number=99, title="ci: test ingestion"),
        score=92,
        gate_status=GateStatus.WARN,
        summary="Ingested from GitHub Actions",
    )
    r_ingest = client.post(
        "/api/v1/audits/report",
        json=sample_report.model_dump(),
        headers={"Authorization": "Bearer test-token"},
    )
    assert r_ingest.status_code == 200
    assert r_ingest.json()["status"] == "saved"

    # Verify Prometheus metrics endpoint
    r_metrics = client.get("/api/v1/metrics")
    assert r_metrics.status_code == 200
    body = r_metrics.text
    assert "pr_guardian_audits_total 1" in body
    assert 'pr_guardian_gate_total{status="WARN"} 1' in body
    assert "pr_guardian_avg_score 92.0" in body


def test_cli_audit_pr_flow_with_mocked_github(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_mock_token")
    monkeypatch.setenv("LLM_MODE", "mock")

    fake_ctx = PRContext(repo="org/demo", pr_number=5, title="feat: mock pr", head_sha="deadbeef")
    with (
        patch(
            "pr_guardian.cli.GitHubClient.fetch_pr_and_diff",
            new=AsyncMock(return_value=(fake_ctx, DEMO_SAMPLES[2]["diff"])),
        ),
        patch(
            "pr_guardian.cli.GitHubClient.publish_audit_report",
            new=AsyncMock(return_value={"summary_updated": True, "inline_posted": 0}),
        ),
    ):
        rc = cli_main(["audit-pr", "--repo", "org/demo", "--pr", "5", "--mode", "mock"])
        assert rc == 0
