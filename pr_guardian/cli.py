"""Command-line and GitHub Actions entrypoint for PR-Guardian."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

import httpx
import uvicorn

from pr_guardian.agents.orchestrator import AuditOrchestrator
from pr_guardian.config import load_config
from pr_guardian.core.report_formatter import render_markdown_report
from pr_guardian.github.client import GitHubClient
from pr_guardian.models import GateStatus, PRContext

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("pr_guardian.cli")


def _configure_stdio() -> None:
    """Ensure UTF-8 output on Windows consoles so Unicode reports never crash."""
    for stream in (sys.stdout, sys.stderr):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            try:
                reconfig(encoding="utf-8", errors="replace")
            except Exception:
                pass


async def _report_to_server(server_url: str, report_dict: dict, report_token: str = "") -> None:
    url = f"{server_url.rstrip('/')}/api/v1/audits/report"
    headers = {"Authorization": f"Bearer {report_token}"} if report_token else {}
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, json=report_dict, headers=headers)
            resp.raise_for_status()
            logger.info("Audit report synced to server: %s", url)
    except Exception as exc:
        logger.warning("Failed to sync report to server %s (ignored): %s", url, exc)


async def _cmd_audit_pr(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.mode:
        if args.mode == "openai" and not cfg.llm_api_key:
            logger.warning("Requested --mode openai without LLM_API_KEY; falling back to mock mode.")
            cfg.llm_mode = "mock"
        else:
            cfg.llm_mode = args.mode
    if not cfg.github_token:
        logger.error("GITHUB_TOKEN is required for audit-pr.")
        return 2

    gh = GitHubClient(token=cfg.github_token)
    logger.info("Fetching PR #%d from %s ...", args.pr, args.repo)
    pr_ctx, diff_text = await gh.fetch_pr_and_diff(args.repo, args.pr)

    orchestrator = AuditOrchestrator(config=cfg)
    report = await orchestrator.audit_diff(diff_text, pr_ctx)

    print(render_markdown_report(report))

    if not args.dry_run:
        try:
            pub = await gh.publish_audit_report(
                args.repo,
                args.pr,
                report,
                max_inline_comments=cfg.max_inline_comments,
            )
            logger.info("Published to GitHub PR #%d: %s", args.pr, pub)
        except Exception as exc:  # noqa: BLE001 - audit result is still useful
            logger.warning("Failed to publish result to GitHub PR #%d (ignored): %s", args.pr, exc)

    if cfg.server_url:
        await _report_to_server(cfg.server_url, report.model_dump(), cfg.report_token)

    if report.gate_status == GateStatus.FAIL and not args.no_fail:
        logger.error("Quality gate FAILED (score=%d).", report.score)
        return 1
    return 0


async def _cmd_audit_diff(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    if args.mode:
        if args.mode == "openai" and not cfg.llm_api_key:
            logger.warning("Requested --mode openai without LLM_API_KEY; falling back to mock mode.")
            cfg.llm_mode = "mock"
        else:
            cfg.llm_mode = args.mode

    diff_path = Path(args.file)
    if not diff_path.exists():
        logger.error("Diff file not found: %s", diff_path)
        return 2

    diff_text = diff_path.read_text(encoding="utf-8")
    ctx = PRContext(repo=args.repo, pr_number=args.pr, title=args.title)
    orchestrator = AuditOrchestrator(config=cfg)
    report = await orchestrator.audit_diff(diff_text, ctx)

    if args.output == "json":
        print(json.dumps(report.model_dump(), ensure_ascii=False, indent=2))
    else:
        print(render_markdown_report(report))

    if report.gate_status == GateStatus.FAIL and not args.no_fail:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pr-guardian",
        description="PR-Guardian: Multi-Agent Automated GitHub PR Audit System",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_pr = sub.add_parser("audit-pr", help="Audit a live GitHub Pull Request")
    p_pr.add_argument("--repo", required=True, help="GitHub repository in owner/repo format")
    p_pr.add_argument("--pr", required=True, type=int, help="Pull Request number")
    p_pr.add_argument("--config", default=".pr-guardian.yml", help="Path to YAML policy file")
    p_pr.add_argument("--mode", choices=["mock", "openai"], default=None)
    p_pr.add_argument("--dry-run", action="store_true", help="Do not post comments back to GitHub")
    p_pr.add_argument("--no-fail", action="store_true", help="Always exit 0 even on gate FAIL")

    p_diff = sub.add_parser("audit-diff", help="Audit a local Unified Diff file")
    p_diff.add_argument("--file", required=True, help="Path to local .diff file")
    p_diff.add_argument("--repo", default="local/demo")
    p_diff.add_argument("--pr", type=int, default=0)
    p_diff.add_argument("--title", default="Local Diff Audit")
    p_diff.add_argument("--config", default=".pr-guardian.yml")
    p_diff.add_argument("--mode", choices=["mock", "openai"], default=None)
    p_diff.add_argument("--output", choices=["md", "json"], default="md")
    p_diff.add_argument("--no-fail", action="store_true")

    p_srv = sub.add_parser("serve", help="Start the FastAPI backend and Web dashboard")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit-pr":
        return asyncio.run(_cmd_audit_pr(args))
    if args.command == "audit-diff":
        return asyncio.run(_cmd_audit_diff(args))
    if args.command == "serve":
        from pr_guardian.web.app import create_app

        uvicorn.run(create_app(), host=args.host, port=args.port)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
