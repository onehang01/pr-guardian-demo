"""Configuration loading from environment variables and .pr-guardian.yml."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from pr_guardian.models import Category, Severity

DEFAULT_IGNORE_PATHS: list[str] = [
    "*.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "*.min.js",
    "*.min.css",
    "dist/*",
    "build/*",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.pdf",
    "*.zip",
]


class AuditConfig(BaseModel):
    """Runtime and policy configuration for PR-Guardian."""

    # LLM settings
    llm_mode: Literal["openai", "mock"] = "mock"
    llm_base_url: str = "https://api.deepseek.com/v1"
    llm_api_key: str = ""
    llm_model: str = "deepseek-chat"
    llm_timeout_seconds: float = 60.0
    llm_max_retries: int = 2
    llm_max_tokens: int = 2048
    llm_json_mode: bool = True

    # Audit policy settings
    fail_on: Literal["critical", "high", "medium", "low", "none"] = "high"
    enabled_agents: list[Category] = Field(
        default_factory=lambda: [Category.STYLE, Category.BUG, Category.SECURITY]
    )
    max_inline_comments: int = 15
    max_lines_per_file: int = 800
    max_files_per_pr: int = 30
    max_total_lines: int = 2400
    max_prompt_chars: int = 120_000
    audit_timeout_seconds: float = 120.0
    ignore_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_IGNORE_PATHS))

    # Integration & storage settings
    github_token: str = ""
    server_url: str = ""
    report_token: str = ""
    api_token: str = ""
    rate_limit_per_minute: int = 30
    max_diff_chars: int = 200_000
    max_report_findings: int = 1000
    max_request_bytes: int = 2_000_000
    max_stored_runs: int = 10_000
    db_path: str = "data/pr_guardian.db"

    def fail_on_rank(self) -> int | None:
        if self.fail_on == "none":
            return None
        return Severity(self.fail_on).rank


def load_config(config_path: str | Path | None = None) -> AuditConfig:
    """Load configuration merging YAML file defaults with environment overrides."""
    data: dict = {}

    # 1. Load YAML policy file if present
    if config_path:
        path = Path(config_path)
    else:
        path = Path(".pr-guardian.yml")

    if path.exists() and path.is_file():
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if isinstance(raw, dict):
            data.update(raw)

    # 2. Apply environment variable overrides
    env_llm_key = os.getenv("LLM_API_KEY", "").strip()
    env_llm_mode = os.getenv("LLM_MODE", "").strip().lower()
    if env_llm_mode in ("openai", "mock"):
        data["llm_mode"] = env_llm_mode
    elif env_llm_key:
        data["llm_mode"] = "openai"
    else:
        data.setdefault("llm_mode", "mock")

    if env_llm_key:
        data["llm_api_key"] = env_llm_key
    if os.getenv("LLM_BASE_URL"):
        data["llm_base_url"] = os.getenv("LLM_BASE_URL", "").strip()
    if os.getenv("LLM_MODEL"):
        data["llm_model"] = os.getenv("LLM_MODEL", "").strip()
    if os.getenv("LLM_TIMEOUT_SECONDS"):
        data["llm_timeout_seconds"] = float(os.getenv("LLM_TIMEOUT_SECONDS", "60").strip())
    if os.getenv("LLM_MAX_RETRIES"):
        data["llm_max_retries"] = int(os.getenv("LLM_MAX_RETRIES", "2").strip())
    if os.getenv("LLM_MAX_TOKENS"):
        data["llm_max_tokens"] = int(os.getenv("LLM_MAX_TOKENS", "2048").strip())
    if os.getenv("LLM_JSON_MODE"):
        data["llm_json_mode"] = os.getenv("LLM_JSON_MODE", "").strip().lower() in ("1", "true", "yes", "on")
    if os.getenv("GITHUB_TOKEN"):
        data["github_token"] = os.getenv("GITHUB_TOKEN", "").strip()
    if os.getenv("PR_GUARDIAN_SERVER_URL"):
        data["server_url"] = os.getenv("PR_GUARDIAN_SERVER_URL", "").strip()
    if os.getenv("PR_GUARDIAN_REPORT_TOKEN"):
        data["report_token"] = os.getenv("PR_GUARDIAN_REPORT_TOKEN", "").strip()
    if os.getenv("PR_GUARDIAN_API_TOKEN"):
        data["api_token"] = os.getenv("PR_GUARDIAN_API_TOKEN", "").strip()
    if os.getenv("PR_GUARDIAN_RATE_LIMIT_PER_MINUTE"):
        data["rate_limit_per_minute"] = int(os.getenv("PR_GUARDIAN_RATE_LIMIT_PER_MINUTE", "30").strip())
    if os.getenv("PR_GUARDIAN_MAX_STORED_RUNS"):
        data["max_stored_runs"] = int(os.getenv("PR_GUARDIAN_MAX_STORED_RUNS", "10000").strip())
    if os.getenv("PR_GUARDIAN_DB_PATH"):
        data["db_path"] = os.getenv("PR_GUARDIAN_DB_PATH", "").strip()

    # Auto fallback to mock if openai mode has no key
    if data.get("llm_mode") == "openai" and not data.get("llm_api_key"):
        data["llm_mode"] = "mock"

    return AuditConfig(**data)
