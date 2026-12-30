"""Integration tests for OpenAI JSON extractor and GitHubClient with MockTransport (T4)."""

import httpx
import pytest

from pr_guardian.core.report_formatter import REPORT_MARKER, build_inline_comments, render_markdown_report
from pr_guardian.github.client import GitHubClient
from pr_guardian.llm.openai_client import OpenAICompatibleClient, extract_json_payload
from pr_guardian.models import AuditReport, Category, Finding, GateStatus, PRContext, Severity


def test_extract_json_payload_variants():
    assert extract_json_payload('{"findings": []}') == {"findings": []}
    fenced = 'Here is the result:\n```json\n{"findings": [{"title": "ok"}]}\n```'
    assert extract_json_payload(fenced)["findings"][0]["title"] == "ok"
    noisy = 'Analysis complete: {"findings": [{"line": 5}]} Thanks!'
    assert extract_json_payload(noisy)["findings"][0]["line"] == 5
    with pytest.raises(ValueError):
        extract_json_payload("not json at all")


@pytest.mark.asyncio
async def test_github_client_fetch_and_publish_idempotent():
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path == "/repos/org/demo/pulls/42":
            return httpx.Response(
                200,
                json={
                    "title": "feat: test PR",
                    "body": "desc",
                    "user": {"login": "alice"},
                    "head": {"sha": "abc123", "ref": "feat-x"},
                    "base": {"ref": "main"},
                },
            )
        if request.method == "GET" and request.url.path == "/user":
            return httpx.Response(200, json={"login": "pr-guardian-bot"})
        if request.method == "GET" and request.url.path == "/repos/org/demo/pulls/42/files":
            return httpx.Response(
                200,
                json=[
                    {
                        "filename": "app.py",
                        "status": "modified",
                        "patch": "@@ -1,1 +1,2 @@\n a = 1\n+b = 2",
                    }
                ],
            )
        if request.method == "GET" and request.url.path == "/repos/org/demo/issues/42/comments":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 9001,
                        "body": f"{REPORT_MARKER}\nold report",
                        "user": {"login": "pr-guardian-bot", "type": "Bot"},
                    }
                ],
            )
        if request.method == "GET" and request.url.path == "/repos/org/demo/pulls/42/reviews":
            return httpx.Response(200, json=[])
        if request.method == "PATCH" and request.url.path == "/repos/org/demo/issues/comments/9001":
            return httpx.Response(200, json={"id": 9001})
        if request.method == "POST" and request.url.path == "/repos/org/demo/pulls/42/reviews":
            # Simulate GitHub 422 fallback for unmapped line
            return httpx.Response(422, json={"message": "Unprocessable Entity"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    gh = GitHubClient(token="test-token", transport=transport)

    ctx, diff = await gh.fetch_pr_and_diff("org/demo", 42)
    assert ctx.title == "feat: test PR"
    assert ctx.author == "alice"
    assert "+b = 2" in diff

    report = AuditReport(
        pr=ctx,
        score=85,
        gate_status=GateStatus.FAIL,
        summary="Found 1 high issue",
        findings=[
            Finding(
                category=Category.SECURITY,
                severity=Severity.HIGH,
                source="security_agent",
                file_path="app.py",
                line=2,
                rule_id="SEC-003",
                title="Command injection",
                description="Unsafe shell execution",
                suggestion="Use shell=False",
            )
        ],
    )

    md = render_markdown_report(report)
    assert REPORT_MARKER in md
    assert len(build_inline_comments(report)) == 1

    pub = await gh.publish_audit_report("org/demo", 42, report)
    assert pub["summary_updated"] is True
    assert pub["inline_posted"] == 0  # gracefully fell back on 422
    assert ("PATCH", "/repos/org/demo/issues/comments/9001") in calls
