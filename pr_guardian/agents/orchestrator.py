"""Multi-Agent asynchronous orchestrator coordinating static pre-scan and specialized agents."""

from __future__ import annotations

import asyncio
import logging
import time

from pr_guardian.agents.aggregator import AuditAggregator
from pr_guardian.agents.base import BaseAuditAgent
from pr_guardian.agents.bug_agent import BugAuditAgent
from pr_guardian.agents.security_agent import SecurityAuditAgent
from pr_guardian.agents.style_agent import StyleAuditAgent
from pr_guardian.config import AuditConfig
from pr_guardian.core.diff_parser import parse_unified_diff
from pr_guardian.core.static_scanner import StaticScanner
from pr_guardian.llm import LLMClient, create_llm_client
from pr_guardian.models import AuditMetrics, AuditReport, Category, Finding, GateStatus, PRContext

logger = logging.getLogger(__name__)


class AuditOrchestrator:
    """End-to-end PR audit pipeline orchestrator."""

    def __init__(
        self,
        config: AuditConfig | None = None,
        llm_client: LLMClient | None = None,
    ) -> None:
        self.config = config or AuditConfig()
        self.llm_client = llm_client or create_llm_client(self.config)
        self.static_scanner = StaticScanner()
        self.aggregator = AuditAggregator()

    def _build_agents(self) -> list[BaseAuditAgent]:
        mapping: dict[Category, type[BaseAuditAgent]] = {
            Category.STYLE: StyleAuditAgent,
            Category.BUG: BugAuditAgent,
            Category.SECURITY: SecurityAuditAgent,
        }
        return [
            mapping[cat](self.llm_client, max_prompt_chars=self.config.max_prompt_chars)
            for cat in self.config.enabled_agents
            if cat in mapping
        ]

    async def audit_diff(
        self,
        diff_text: str,
        pr_context: PRContext | None = None,
    ) -> AuditReport:
        """Execute full multi-agent audit over a Unified Diff string."""
        start = time.perf_counter()
        ctx = pr_context or PRContext()

        files = parse_unified_diff(
            diff_text,
            ignore_paths=self.config.ignore_paths,
            max_lines_per_file=self.config.max_lines_per_file,
            max_files=self.config.max_files_per_pr,
            max_total_lines=self.config.max_total_lines,
        )

        if not files:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            return AuditReport(
                pr=ctx,
                mode=self.llm_client.mode_name,
                model_name=self.llm_client.model_name,
                score=100,
                gate_status=GateStatus.PASS,
                summary="本次 PR 无需要审计的有效代码变更（可能为空变更或均匹配忽略规则），质量门禁通过。",
                findings=[],
                metrics=AuditMetrics(duration_ms=elapsed_ms),
            )

        # Stage 1: Deterministic static pre-scan (respecting enabled_agents policy)
        enabled_set = set(self.config.enabled_agents)
        static_findings = [
            f for f in self.static_scanner.scan(files) if f.category in enabled_set
        ]

        # Stage 2: Concurrent multi-agent semantic audit
        agents = self._build_agents()
        agent_findings: list[Finding] = []
        total_tokens = 0
        warnings: list[str] = []
        tasks = [
            asyncio.create_task(agent.analyze(files, ctx, static_findings))
            for agent in agents
        ]
        timeout = self.config.audit_timeout_seconds
        if timeout and timeout > 0:
            done, pending = await asyncio.wait(tasks, timeout=timeout)
            if pending:
                msg = f"整体审计超过 {timeout:.0f} 秒，已取消未完成的 Agent"
                logger.warning(msg)
                warnings.append(msg)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
        else:
            done, pending = await asyncio.wait(tasks)

        raw_results: list[object] = []
        for task in tasks:
            if task in done:
                try:
                    raw_results.append(task.result())
                except Exception as exc:  # noqa: BLE001 - isolate agent failures
                    raw_results.append(exc)
            else:
                raw_results.append(TimeoutError(f"audit timeout after {timeout} seconds"))

        for agent, res in zip(agents, raw_results):
            if isinstance(res, Exception):
                msg = f"{agent.source_name} 执行异常已自动降级: {res}"
                logger.warning(msg)
                warnings.append(msg)
            else:
                findings_part, tokens_part = res
                agent_findings.extend(findings_part)
                total_tokens += tokens_part

        elapsed_ms = int((time.perf_counter() - start) * 1000)

        # Stage 3: Referee aggregation, validation, scoring, and quality gate
        return self.aggregator.aggregate(
            pr_context=ctx,
            files=files,
            static_findings=static_findings,
            agent_findings=agent_findings,
            config=self.config,
            mode=self.llm_client.mode_name,
            model_name=self.llm_client.model_name,
            duration_ms=elapsed_ms,
            total_tokens=total_tokens,
            agent_warnings=warnings,
        )
