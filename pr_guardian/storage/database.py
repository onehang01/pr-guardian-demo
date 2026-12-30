"""SQLite persistence layer for audit runs, findings, and dashboard statistics."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from pr_guardian.models import (
    AuditMetrics,
    AuditReport,
    Category,
    Finding,
    GateStatus,
    PRContext,
    Severity,
)

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS audit_runs (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    pr_title TEXT NOT NULL,
    author TEXT NOT NULL,
    pr_description TEXT DEFAULT '',
    base_branch TEXT DEFAULT '',
    head_branch TEXT DEFAULT '',
    commit_sha TEXT DEFAULT '',
    mode TEXT NOT NULL,
    model_name TEXT NOT NULL,
    score INTEGER NOT NULL,
    gate_status TEXT NOT NULL,
    summary TEXT NOT NULL,
    files_audited INTEGER NOT NULL,
    lines_added INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    total_tokens INTEGER DEFAULT 0,
    agent_warnings TEXT DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER,
    rule_id TEXT DEFAULT '',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    suggestion TEXT NOT NULL,
    confidence REAL DEFAULT 0.9,
    FOREIGN KEY (audit_id) REFERENCES audit_runs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_audit_runs_created ON audit_runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_runs_repo_pr ON audit_runs(repo, pr_number);
CREATE INDEX IF NOT EXISTS idx_audit_findings_audit_id ON audit_findings(audit_id);
"""


class AuditDatabase:
    """Thread-safe lightweight SQLite store for AuditReport persistence."""

    def __init__(self, db_path: str | Path = "data/pr_guardian.db", max_stored_runs: int = 10_000) -> None:
        self.db_path = Path(db_path)
        self.max_stored_runs = max_stored_runs
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """Yield a managed SQLite connection that commits/rolls back and always closes."""
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._session() as conn:
            conn.executescript(SCHEMA_SQL)
            # Lightweight migration for pre-existing databases lacking agent_warnings
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit_runs)").fetchall()}
            if "agent_warnings" not in cols:
                conn.execute("ALTER TABLE audit_runs ADD COLUMN agent_warnings TEXT DEFAULT '[]'")
            for name, ddl in (
                ("pr_description", "pr_description TEXT DEFAULT ''"),
                ("base_branch", "base_branch TEXT DEFAULT ''"),
                ("head_branch", "head_branch TEXT DEFAULT ''"),
            ):
                if name not in cols:
                    conn.execute(f"ALTER TABLE audit_runs ADD COLUMN {ddl}")

    def save_report(self, report: AuditReport) -> str:
        """Persist an AuditReport and all of its findings atomically."""
        with self._session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_runs (
                    id, repo, pr_number, pr_title, author, pr_description,
                    base_branch, head_branch, commit_sha,
                    mode, model_name, score, gate_status, summary,
                    files_audited, lines_added, duration_ms, total_tokens,
                    agent_warnings, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.id,
                    report.pr.repo,
                    report.pr.pr_number,
                    report.pr.title,
                    report.pr.author,
                    report.pr.description,
                    report.pr.base_branch,
                    report.pr.head_branch,
                    report.pr.head_sha,
                    report.mode,
                    report.model_name,
                    report.score,
                    report.gate_status.value,
                    report.summary,
                    report.metrics.files_audited,
                    report.metrics.lines_added,
                    report.metrics.duration_ms,
                    report.metrics.total_tokens,
                    json.dumps(report.metrics.agent_warnings, ensure_ascii=False),
                    report.created_at,
                ),
            )
            conn.execute("DELETE FROM audit_findings WHERE audit_id = ?", (report.id,))
            conn.executemany(
                """
                INSERT INTO audit_findings (
                    audit_id, category, severity, source, file_path,
                    line, rule_id, title, description, suggestion, confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        report.id,
                        f.category.value,
                        f.severity.value,
                        f.source,
                        f.file_path,
                        f.line,
                        f.rule_id,
                        f.title,
                        f.description,
                        f.suggestion,
                        f.confidence,
                    )
                    for f in report.findings
                ],
            )
            self._prune_old_runs(conn)
        return report.id

    def _prune_old_runs(self, conn: sqlite3.Connection) -> None:
        """Keep the most recently inserted audit runs bounded in size."""
        if not self.max_stored_runs or self.max_stored_runs <= 0:
            return
        conn.execute(
            """
            DELETE FROM audit_runs
            WHERE rowid NOT IN (
                SELECT rowid FROM audit_runs ORDER BY rowid DESC LIMIT ?
            )
            """,
            (self.max_stored_runs,),
        )

    def list_runs(self, limit: int = 20, offset: int = 0) -> list[dict[str, Any]]:
        """List recent audit runs with finding counts."""
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT r.*,
                       COUNT(f.id) AS finding_count,
                       SUM(CASE WHEN f.severity IN ('critical', 'high') THEN 1 ELSE 0 END) AS high_risk_count
                FROM audit_runs r
                LEFT JOIN audit_findings f ON r.id = f.audit_id
                GROUP BY r.id
                ORDER BY r.created_at DESC, r.id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def count_runs(self) -> int:
        """Return the total number of stored audit runs."""
        with self._session() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_runs").fetchone()
        return int(row["cnt"] if row else 0)

    def get_run(self, audit_id: str) -> AuditReport | None:
        """Retrieve a full AuditReport with findings by ID."""
        with self._session() as conn:
            row = conn.execute("SELECT * FROM audit_runs WHERE id = ?", (audit_id,)).fetchone()
            if row is None:
                return None
            f_rows = conn.execute(
                "SELECT * FROM audit_findings WHERE audit_id = ? ORDER BY id ASC",
                (audit_id,),
            ).fetchall()

        findings = [
            Finding(
                category=Category(r["category"]),
                severity=Severity(r["severity"]),
                source=r["source"],
                file_path=r["file_path"],
                line=r["line"],
                rule_id=r["rule_id"],
                title=r["title"],
                description=r["description"],
                suggestion=r["suggestion"],
                confidence=float(r["confidence"]),
            )
            for r in f_rows
        ]

        raw_warnings = row["agent_warnings"] if "agent_warnings" in row.keys() else "[]"
        try:
            agent_warnings = json.loads(raw_warnings or "[]")
            if not isinstance(agent_warnings, list):
                agent_warnings = []
        except json.JSONDecodeError:
            agent_warnings = []

        return AuditReport(
            id=row["id"],
            pr=PRContext(
                repo=row["repo"],
                pr_number=row["pr_number"],
                title=row["pr_title"],
                author=row["author"],
                description=row["pr_description"] or "",
                base_branch=row["base_branch"] or "main",
                head_branch=row["head_branch"] or "",
                head_sha=row["commit_sha"],
            ),
            mode=row["mode"],
            model_name=row["model_name"],
            score=row["score"],
            gate_status=GateStatus(row["gate_status"]),
            summary=row["summary"],
            findings=findings,
            metrics=AuditMetrics(
                files_audited=row["files_audited"],
                lines_added=row["lines_added"],
                duration_ms=row["duration_ms"],
                total_tokens=row["total_tokens"],
                agent_warnings=agent_warnings,
            ),
            created_at=row["created_at"],
        )

    def get_stats(self) -> dict[str, Any]:
        """Compute aggregate statistics for the Web dashboard."""
        with self._session() as conn:
            run_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_runs,
                    COALESCE(AVG(score), 0) AS avg_score,
                    SUM(CASE WHEN gate_status = 'PASS' THEN 1 ELSE 0 END) AS pass_count,
                    SUM(CASE WHEN gate_status = 'WARN' THEN 1 ELSE 0 END) AS warn_count,
                    SUM(CASE WHEN gate_status = 'FAIL' THEN 1 ELSE 0 END) AS fail_count
                FROM audit_runs
                """
            ).fetchone()

            cat_rows = conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM audit_findings GROUP BY category"
            ).fetchall()
            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM audit_findings GROUP BY severity"
            ).fetchall()

        by_category = {c.value: 0 for c in Category}
        for r in cat_rows:
            by_category[r["category"]] = r["cnt"]

        by_severity = {s.value: 0 for s in Severity}
        for r in sev_rows:
            by_severity[r["severity"]] = r["cnt"]

        return {
            "total_runs": run_row["total_runs"] or 0,
            "avg_score": round(float(run_row["avg_score"] or 0), 1),
            "pass_count": run_row["pass_count"] or 0,
            "warn_count": run_row["warn_count"] or 0,
            "fail_count": run_row["fail_count"] or 0,
            "by_category": by_category,
            "by_severity": by_severity,
        }
