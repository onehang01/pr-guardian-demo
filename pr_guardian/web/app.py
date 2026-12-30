"""FastAPI backend application serving REST API and the PR-Guardian Web console."""

from __future__ import annotations

import asyncio
import hmac
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from pr_guardian import __version__
from pr_guardian.agents.orchestrator import AuditOrchestrator
from pr_guardian.config import AuditConfig, load_config
from pr_guardian.core.report_formatter import render_markdown_report
from pr_guardian.models import AuditReport, PRContext
from pr_guardian.storage.database import AuditDatabase
from pr_guardian.web.samples import DEMO_SAMPLES

STATIC_DIR = Path(__file__).parent / "static"
SAFE_AUDIT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class RunAuditRequest(BaseModel):
    """Payload for triggering a live diff audit via the Web console."""

    repo: str = Field(default="local/demo", min_length=1)
    pr_number: int = Field(default=0, ge=0)
    pr_title: str = Field(default="Interactive Diff Audit", min_length=1)
    author: str = Field(default="developer")
    diff_text: str = Field(..., min_length=1)
    mode: str | None = Field(default=None, description="Optional override: mock | openai")


def _valid_bearer(authorization: str | None, token: str) -> bool:
    if not token:
        return False
    return bool(authorization) and hmac.compare_digest(authorization, f"Bearer {token}")


def _is_loopback(request: Request) -> bool:
    host = request.client.host if request.client else ""
    return host in LOOPBACK_HOSTS


def _require_write_access(request: Request, token: str, action: str) -> None:
    """Require a configured token for remote writes; local browser remains usable."""
    if token:
        if not _valid_bearer(request.headers.get("authorization"), token):
            raise HTTPException(status_code=401, detail=f"Invalid or missing token for {action}.")
        return
    if not _is_loopback(request):
        raise HTTPException(
            status_code=401,
            detail=f"{action} from a non-loopback client requires a configured API token.",
        )


def create_app(
    config: AuditConfig | None = None,
    db: AuditDatabase | None = None,
) -> FastAPI:
    """Create and wire the FastAPI application."""
    cfg = config or load_config()
    database = db or AuditDatabase(cfg.db_path, max_stored_runs=cfg.max_stored_runs)

    app = FastAPI(
        title="PR-Guardian API",
        description="Multi-Agent Automated GitHub PR Audit System (Style, Bug, Security)",
        version=__version__,
    )

    request_log: dict[str, deque[float]] = defaultdict(deque)
    metrics_state: dict[str, Any] = {
        "audits_total": 0,
        "gate": {"PASS": 0, "WARN": 0, "FAIL": 0},
        "category": {"style": 0, "bug": 0, "security": 0},
        "seen": {},
    }

    def rate_limit(request: Request, action: str) -> None:
        limit = cfg.rate_limit_per_minute
        if not limit or limit <= 0:
            return
        key = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = request_log[key]
        while bucket and now - bucket[0] >= 60:
            bucket.popleft()
        if len(bucket) >= limit:
            raise HTTPException(status_code=429, detail=f"Too many {action} requests; retry later.")
        bucket.append(now)

    def record_metrics(report: AuditReport) -> None:
        old = metrics_state["seen"].get(report.id)
        if old is not None:
            metrics_state["gate"][old["gate"]] -= 1
            for key, value in old["cats"].items():
                metrics_state["category"][key] -= value
        else:
            metrics_state["audits_total"] += 1
        cats = {"style": 0, "bug": 0, "security": 0}
        for finding in report.findings:
            cats[finding.category.value] = cats.get(finding.category.value, 0) + 1
        metrics_state["gate"][report.gate_status.value] += 1
        for key, value in cats.items():
            metrics_state["category"][key] += value
        metrics_state["seen"][report.id] = {"gate": report.gate_status.value, "cats": cats}

    @app.middleware("http")
    async def enforce_body_limit(request: Request, call_next):
        if request.method == "POST" and request.url.path in {
            "/api/v1/audits/run",
            "/api/v1/audits/report",
        }:
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    if int(content_length) > cfg.max_request_bytes:
                        return JSONResponse(status_code=413, content={"detail": "Request body too large."})
                except ValueError:
                    return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})
        return await call_next(request)

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        html_file = STATIC_DIR / "index.html"
        if not html_file.exists():
            raise HTTPException(status_code=404, detail="Web UI asset not found.")
        return HTMLResponse(html_file.read_text(encoding="utf-8"))

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "llm_mode": cfg.llm_mode,
            "llm_model": cfg.llm_model if cfg.llm_mode == "openai" else "mock-heuristic-v1",
            "fail_on": cfg.fail_on,
        }

    @app.get("/api/v1/stats")
    async def stats() -> dict[str, Any]:
        return await asyncio.to_thread(database.get_stats)

    @app.get("/api/v1/metrics", response_class=PlainTextResponse)
    async def prometheus_metrics() -> PlainTextResponse:
        """Expose Prometheus-compatible observability metrics."""
        s = await asyncio.to_thread(database.get_stats)
        lines = [
            "# HELP pr_guardian_audits_total Audits saved by this server process",
            "# TYPE pr_guardian_audits_total counter",
            f"pr_guardian_audits_total {metrics_state['audits_total']}",
            "# HELP pr_guardian_avg_score Average code quality score in the database (0-100)",
            "# TYPE pr_guardian_avg_score gauge",
            f"pr_guardian_avg_score {s['avg_score']}",
            "# HELP pr_guardian_gate_total Audit outcomes in this server process",
            "# TYPE pr_guardian_gate_total counter",
            f'pr_guardian_gate_total{{status="PASS"}} {metrics_state["gate"]["PASS"]}',
            f'pr_guardian_gate_total{{status="WARN"}} {metrics_state["gate"]["WARN"]}',
            f'pr_guardian_gate_total{{status="FAIL"}} {metrics_state["gate"]["FAIL"]}',
            "# HELP pr_guardian_findings_total Audit findings saved by this server process by category",
            "# TYPE pr_guardian_findings_total counter",
            f'pr_guardian_findings_total{{category="security"}} {metrics_state["category"]["security"]}',
            f'pr_guardian_findings_total{{category="bug"}} {metrics_state["category"]["bug"]}',
            f'pr_guardian_findings_total{{category="style"}} {metrics_state["category"]["style"]}',
        ]
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")

    @app.get("/api/v1/samples")
    async def samples() -> list[dict[str, str]]:
        return DEMO_SAMPLES

    @app.get("/api/v1/audits")
    async def list_audits(limit: int = 20, offset: int = 0) -> dict[str, Any]:
        items = await asyncio.to_thread(
            database.list_runs, max(1, min(limit, 100)), max(0, offset)
        )
        total = await asyncio.to_thread(database.count_runs)
        return {"items": items, "count": len(items), "total": total}

    @app.get("/api/v1/audits/{audit_id}")
    async def get_audit(audit_id: str) -> dict[str, Any]:
        report = await asyncio.to_thread(database.get_run, audit_id)
        if report is None:
            raise HTTPException(status_code=404, detail=f"Audit {audit_id} not found.")
        return {
            "report": report.model_dump(),
            "markdown": render_markdown_report(report),
        }

    @app.post("/api/v1/audits/run")
    async def run_audit(
        req: RunAuditRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_write_access(request, cfg.api_token, "audit run")
        rate_limit(request, "audit")
        if len(req.diff_text) > cfg.max_diff_chars:
            raise HTTPException(
                status_code=413,
                detail=f"diff_text exceeds the {cfg.max_diff_chars} character limit.",
            )
        run_cfg = cfg.model_copy()
        if req.mode in ("mock", "openai"):
            if req.mode == "openai" and not run_cfg.llm_api_key:
                run_cfg.llm_mode = "mock"
            else:
                run_cfg.llm_mode = req.mode  # type: ignore[assignment]

        orchestrator = AuditOrchestrator(config=run_cfg)
        pr_ctx = PRContext(
            repo=req.repo,
            pr_number=req.pr_number,
            title=req.pr_title,
            author=req.author,
        )
        report = await orchestrator.audit_diff(req.diff_text, pr_ctx)
        await asyncio.to_thread(database.save_report, report)
        record_metrics(report)
        return {
            "report": report.model_dump(),
            "markdown": render_markdown_report(report),
        }

    @app.post("/api/v1/audits/report")
    async def ingest_report(
        report: AuditReport,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, str]:
        _require_write_access(request, cfg.report_token, "report ingestion")
        rate_limit(request, "report ingestion")
        if len(report.findings) > cfg.max_report_findings:
            raise HTTPException(
                status_code=413,
                detail=f"Report contains more than {cfg.max_report_findings} findings.",
            )
        if not SAFE_AUDIT_ID_RE.match(report.id):
            raise HTTPException(status_code=422, detail="Invalid audit report id format.")
        audit_id = await asyncio.to_thread(database.save_report, report)
        record_metrics(report)
        return {"status": "saved", "audit_id": audit_id}

    return app
