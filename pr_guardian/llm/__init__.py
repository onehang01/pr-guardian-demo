"""LLM client adapters supporting OpenAI-compatible APIs and offline Mock mode."""

from pr_guardian.config import AuditConfig
from pr_guardian.llm.base import LLMClient
from pr_guardian.llm.mock_client import MockLLMClient
from pr_guardian.llm.openai_client import OpenAICompatibleClient


def create_llm_client(config: AuditConfig) -> LLMClient:
    """Factory method returning the configured LLMClient implementation."""
    if config.llm_mode == "openai" and config.llm_api_key:
        return OpenAICompatibleClient(
            base_url=config.llm_base_url,
            api_key=config.llm_api_key,
            model=config.llm_model,
            timeout=config.llm_timeout_seconds,
            max_retries=config.llm_max_retries,
            max_tokens=config.llm_max_tokens,
            json_mode=config.llm_json_mode,
        )
    return MockLLMClient()


__all__ = ["LLMClient", "OpenAICompatibleClient", "MockLLMClient", "create_llm_client"]
