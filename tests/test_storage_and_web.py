"""System & API tests for SQLite persistence, FastAPI Web endpoints, and CLI (T5)."""

from pathlib import Path

from fastapi.testclient import TestClient

from pr_guardian.cli import main as cli_main
from pr_guardian.config import AuditConfig
from pr_guardian.storage.database import AuditDatabase
from pr_guardian.web.app import create_app
from pr_guardian.web.samples import DEMO_SAMPLES


def test_web_api_and_sqlite_persistence(tmp_path: Path):
    db_file = tmp_path / "test_pr_guardian.db"
    cfg = AuditConfig(llm_mode="mock", db_path=str(db_file), api_token="test-token")
    db = AuditDatabase(db_file)
    app = create_app(config=cfg, db=db)
    client = TestClient(app)

    # 1. Index page & health
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "PR-Guardian" in r_idx.text

    r_health = client.get("/api/v1/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    # 2. Built-in samples
    r_samples = client.get("/api/v1/samples")
    assert r_samples.status_code == 200
    samples = r_samples.json()
    assert len(samples) == 3

    # 3. Trigger live audit on high-risk sample & clean sample
    r_run1 = client.post(
        "/api/v1/audits/run",
        headers={"Authorization": "Bearer test-token"},
        json={
            "repo": samples[0]["repo"],
            "pr_number": 101,
            "pr_title": samples[0]["pr_title"],
            "diff_text": samples[0]["diff"],
        },
    )
    assert r_run1.status_code == 200
    data1 = r_run1.json()
    audit_id_1 = data1["report"]["id"]
    assert data1["report"]["gate_status"] == "FAIL"
    assert "## PR-Guardian" in data1["markdown"]

    r_run2 = client.post(
        "/api/v1/audits/run",
        headers={"Authorization": "Bearer test-token"},
        json={
            "repo": samples[2]["repo"],
            "pr_number": 102,
            "pr_title": samples[2]["pr_title"],
            "diff_text": samples[2]["diff"],
        },
    )
    assert r_run2.status_code == 200
    assert r_run2.json()["report"]["gate_status"] == "PASS"

    # 4. Query detail, list, and stats
    r_detail = client.get(f"/api/v1/audits/{audit_id_1}")
    assert r_detail.status_code == 200
    assert r_detail.json()["report"]["id"] == audit_id_1

    r_404 = client.get("/api/v1/audits/nonexistent-id")
    assert r_404.status_code == 404

    r_list = client.get("/api/v1/audits?limit=10")
    assert r_list.status_code == 200
    assert r_list.json()["count"] == 2
    assert r_list.json()["total"] == 2

    r_stats = client.get("/api/v1/stats")
    assert r_stats.status_code == 200
    st = r_stats.json()
    assert st["total_runs"] == 2
    assert st["fail_count"] == 1
    assert st["pass_count"] == 1
    assert st["by_category"]["security"] >= 3


def test_cli_audit_diff_exit_codes(tmp_path: Path):
    vuln_diff = tmp_path / "vuln.diff"
    vuln_diff.write_text(DEMO_SAMPLES[0]["diff"], encoding="utf-8")

    clean_diff = tmp_path / "clean.diff"
    clean_diff.write_text(DEMO_SAMPLES[2]["diff"], encoding="utf-8")

    # High-risk PR fails CI gate (exit code 1)
    assert cli_main(["audit-diff", "--file", str(vuln_diff), "--mode", "mock"]) == 1
    # With --no-fail exits 0
    assert cli_main(["audit-diff", "--file", str(vuln_diff), "--mode", "mock", "--no-fail"]) == 0
    # Clean PR passes CI gate (exit code 0)
    assert cli_main(["audit-diff", "--file", str(clean_diff), "--mode", "mock", "--output", "json"]) == 0
    # Missing file returns exit code 2
    assert cli_main(["audit-diff", "--file", str(tmp_path / "missing.diff")]) == 2


def test_report_ingestion_security_and_warnings_persistence(tmp_path: Path):
    from pr_guardian.models import AuditMetrics, AuditReport, GateStatus, PRContext

    db = AuditDatabase(tmp_path / "sec.db")
    cfg = AuditConfig(llm_mode="mock", db_path=str(tmp_path / "sec.db"), report_token="secret-tok")
    app = create_app(config=cfg, db=db)
    client = TestClient(app)

    good_report = AuditReport(
        id="valid_run-01",
        pr=PRContext(repo="org/repo", pr_number=7, title="test"),
        score=88,
        gate_status=GateStatus.WARN,
        summary="ok",
        metrics=AuditMetrics(files_audited=1, lines_added=5, duration_ms=12, agent_warnings=["warn-1"]),
    )

    # Missing or wrong token rejected with 401
    assert client.post("/api/v1/audits/report", json=good_report.model_dump()).status_code == 401
    assert (
        client.post(
            "/api/v1/audits/report",
            json=good_report.model_dump(),
            headers={"Authorization": "Bearer wrong"},
        ).status_code
        == 401
    )

    # XSS-like audit id rejected with 422 even with valid token
    bad_id_payload = good_report.model_copy(update={"id": "bad');alert(1)//"}).model_dump()
    assert (
        client.post(
            "/api/v1/audits/report",
            json=bad_id_payload,
            headers={"Authorization": "Bearer secret-tok"},
        ).status_code
        == 422
    )

    # Valid token & id succeeds and persists agent_warnings
    r_ok = client.post(
        "/api/v1/audits/report",
        json=good_report.model_dump(),
        headers={"Authorization": "Bearer secret-tok"},
    )
    assert r_ok.status_code == 200
    loaded = db.get_run("valid_run-01")
    assert loaded is not None
    assert loaded.metrics.agent_warnings == ["warn-1"]
