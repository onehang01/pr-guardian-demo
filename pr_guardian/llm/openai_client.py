"""OpenAI-compatible asynchronous LLM client (DeepSeek / Qwen / OpenAI / Ollama)."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

import httpx

from pr_guardian.llm.base import LLMClient
from pr_guardian.models import LLMResponse

logger = logging.getLogger(__name__)

JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


def extract_json_payload(text: str) -> Any:
    """Resiliently parse JSON from an LLM response, handling markdown fences."""
    cleaned = text.strip()
    if not cleaned:
        return {"findings": []}
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    fence_match = JSON_FENCE_RE.search(cleaned)
    if fence_match:
        try:
            return json.loads(fence_match.group(1).strip())
        except json.JSONDecodeError:
            pass

    # Fallback: locate outermost JSON object or array
    for start_char, end_char in (("{", "}"), ("[", "]")):
        start = cleaned.find(start_char)
        end = cleaned.rfind(end_char)
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                continue

    raise ValueError("Unable to extract valid JSON from LLM response.")


class OpenAICompatibleClient(LLMClient):
    """Async client for any OpenAI-compatible `/chat/completions` endpoint."""

    mode_name = "openai"

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = 60.0,
        max_retries: int = 2,
        max_tokens: int = 2048,
        json_mode: bool = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model_name = model
        self.timeout = timeout
        self.max_retries = max_retries
        self.max_tokens = max_tokens
        self.json_mode = json_mode
        self.transport = transport

    async def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model_name,
            "temperature": 0.1,
            "max_tokens": self.max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}

        last_error: Exception | None = None
        async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport) as client:
            for attempt in range(self.max_retries + 1):
                try:
                    resp = await client.post(url, headers=headers, json=payload)
                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                        await asyncio.sleep(0.05 if self.transport is not None else 1.5 * (2**attempt))
                        continue
                    resp.raise_for_status()
                    data = resp.json()
                    try:
                        content = data["choices"][0]["message"]["content"]
                    except (KeyError, IndexError, TypeError) as exc:
                        raise ValueError(f"Malformed LLM response: missing choices/message/content ({exc})") from exc
                    if not isinstance(content, str):
                        raise ValueError("Malformed LLM response: content is not a string")
                    usage = data.get("usage") or {}
                    parsed = extract_json_payload(content)
                    return LLMResponse(
                        content=content,
                        parsed_json=parsed,
                        prompt_tokens=int(usage.get("prompt_tokens", 0)),
                        completion_tokens=int(usage.get("completion_tokens", 0)),
                        total_tokens=int(usage.get("total_tokens", 0)),
                        model_name=self.model_name,
                    )
                except httpx.HTTPStatusError as exc:
                    last_error = exc
                    retryable = exc.response.status_code in (429, 500, 502, 503, 504)
                    logger.warning("LLM HTTP error on attempt %d: %s", attempt + 1, exc)
                    if retryable and attempt < self.max_retries:
                        await asyncio.sleep(0.05 if self.transport is not None else 1.5 * (2**attempt))
                    else:
                        raise
                except (httpx.TimeoutException, httpx.ConnectError, ValueError) as exc:
                    last_error = exc
                    logger.warning("LLM request attempt %d failed: %s", attempt + 1, exc)
                    if attempt < self.max_retries:
                        await asyncio.sleep(0.05 if self.transport is not None else 1.5 * (2**attempt))
                    else:
                        raise

        raise RuntimeError(f"LLM request failed after retries: {last_error}")
