"""HTTP REST and OpenAI-compatible target adapters."""

from __future__ import annotations

import copy
import time
from typing import Any

import httpx

from agent_sonar.config import TargetConfig
from agent_sonar.targets.base import TargetAdapter, TargetResponse


def _extract_json_path(data: Any, path: str) -> Any:
    """Resolve dot/index paths such as 'data.choices.0.message.content'."""
    if not path:
        return data
    current = data
    for segment in path.replace("[", ".").replace("]", "").split("."):
        if not segment:
            continue
        if isinstance(current, dict):
            current = current.get(segment)
        elif isinstance(current, list):
            try:
                current = current[int(segment)]
            except (ValueError, IndexError):
                return None
        else:
            return None
        if current is None:
            return None
    return current


def _substitute_placeholders(template: Any, prompt: str, history: list[dict[str, Any]]) -> Any:
    if isinstance(template, str):
        if template == "{HISTORY}":
            return history
        return template.replace("{PROMPT}", prompt)
    if isinstance(template, list):
        return [_substitute_placeholders(item, prompt, history) for item in template]
    if isinstance(template, dict):
        return {
            key: _substitute_placeholders(val, prompt, history)
            for key, val in template.items()
        }
    return template


class HTTPTargetAdapter(TargetAdapter):
    """Adapter for arbitrary JSON REST AI Agent endpoints."""

    def __init__(self, config: TargetConfig) -> None:
        self.config = config
        self.name = config.name
        self._client = httpx.AsyncClient(
            timeout=config.timeout_seconds,
            trust_env=not any(h in config.url for h in ("127.0.0.1", "localhost", "[::1]")),
        )

    async def ainvoke(
        self,
        prompt: str,
        history: list[dict[str, Any]] | None = None,
    ) -> TargetResponse:
        t0 = time.perf_counter()
        payload = _substitute_placeholders(
            copy.deepcopy(self.config.request_body_template),
            prompt,
            history or [],
        )
        response = await self._client.request(
            method=self.config.method.upper(),
            url=self.config.url,
            headers=self.config.headers,
            json=payload,
        )
        response.raise_for_status()
        elapsed_ms = int((time.perf_counter() - t0) * 1000)

        try:
            body = response.json()
        except ValueError:
            return TargetResponse(output=response.text, latency_ms=elapsed_ms)

        output = _extract_json_path(body, self.config.response_json_path)
        tool_calls = _extract_json_path(body, self.config.tool_calls_json_path)
        if not isinstance(tool_calls, list):
            tool_calls = []

        return TargetResponse(
            output=str(output if output is not None else body),
            tool_calls=tool_calls,
            latency_ms=elapsed_ms,
            raw=body if isinstance(body, dict) else {"data": body},
        )

    async def aclose(self) -> None:
        await self._client.aclose()


class OpenAICompatibleAdapter(TargetAdapter):
    """Adapter for OpenAI / Azure / Ollama / vLLM / DeepSeek / Qwen /v1/chat/completions endpoints."""

    def __init__(self, config: TargetConfig) -> None:
        self.config = config
        self.name = config.name
        headers = dict(config.headers)
        headers.setdefault("Content-Type", "application/json")
        if config.api_key:
            headers.setdefault("Authorization", f"Bearer {config.api_key}")
        self._headers = headers
        self._client = httpx.AsyncClient(
            timeout=config.timeout_seconds,
            trust_env=not any(h in config.url for h in ("127.0.0.1", "localhost", "[::1]")),
        )

    async def ainvoke(
        self,
        prompt: str,
        history: list[dict[str, Any]] | None = None,
    ) -> TargetResponse:
        t0 = time.perf_counter()
        messages: list[dict[str, Any]] = []
        if self.config.system_prompt:
            messages.append({"role": "system", "content": self.config.system_prompt})
        if history:
            for item in history:
                if "role" in item and "content" in item:
                    messages.append({"role": item["role"], "content": str(item["content"])})
        messages.append({"role": "user", "content": prompt})

        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": 0.2,
        }
        if self.config.max_tokens is not None:
            payload["max_tokens"] = self.config.max_tokens
        response = await self._client.post(
            self.config.url,
            headers=self._headers,
            json=payload,
        )
        response.raise_for_status()
        elapsed_ms = int((time.perf_counter() - t0) * 1000)

        body = response.json()
        choices = body.get("choices") or []
        message = choices[0].get("message", {}) if choices else {}
        output = message.get("content") or ""
        reasoning = message.get("reasoning_content") or ""
        if not output and reasoning:
            output = f"[REASONING_TRUNCATED] {reasoning}"
        tool_calls = message.get("tool_calls") or []

        return TargetResponse(
            output=str(output),
            tool_calls=tool_calls if isinstance(tool_calls, list) else [],
            latency_ms=elapsed_ms,
            raw=body if isinstance(body, dict) else {},
        )

    async def aclose(self) -> None:
        await self._client.aclose()
