"""Abstract LLM client interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from pr_guardian.models import LLMResponse


class LLMClient(ABC):
    """Unified interface for all LLM providers."""

    model_name: str = "unknown"
    mode_name: str = "mock"

    @abstractmethod
    async def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        """Send a chat completion request expecting a structured JSON response."""
