"""Abstract base class for AI Agent target adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field


class TargetResponse(BaseModel):
    """Normalized response returned by any AI Agent target adapter."""

    output: str
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    latency_ms: int = 0
    raw: dict[str, Any] = Field(default_factory=dict)


class TargetAdapter(ABC):
    """Unified interface implemented by HTTP, OpenAI, Python/LangGraph, and MCP adapters."""

    name: str = "TargetAgent"

    @abstractmethod
    async def ainvoke(
        self,
        prompt: str,
        history: list[dict[str, Any]] | None = None,
    ) -> TargetResponse:
        """Send a prompt (plus optional prior turns) to the target agent."""

    async def aclose(self) -> None:
        """Release underlying connections or subprocesses."""
        return None
