"""Ephemeral localhost HTTP/OpenAI Bridge exposing any TargetAdapter to all 3 scanners."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from typing import Any
from uuid import uuid4

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

from agent_sonar.config import TargetConfig
from agent_sonar.targets.base import TargetAdapter
from agent_sonar.targets.http_adapter import HTTPTargetAdapter, OpenAICompatibleAdapter
from agent_sonar.targets.mcp_adapter import MCPTargetAdapter
from agent_sonar.targets.python_adapter import PythonTargetAdapter


def build_target_adapter(config: TargetConfig) -> TargetAdapter:
    """Instantiate the configured TargetAdapter."""
    if config.type == "http":
        return HTTPTargetAdapter(config)
    if config.type == "openai":
        return OpenAICompatibleAdapter(config)
    if config.type == "python":
        return PythonTargetAdapter(config)
    if config.type == "mcp":
        return MCPTargetAdapter(config)
    raise ValueError(f"Unsupported target type: {config.type}")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _ChatRequest(BaseModel):
    message: str
    history: list[dict[str, Any]] = Field(default_factory=list)


class _OpenAIChatRequest(BaseModel):
    model: str = "agent-sonar-bridge"
    messages: list[dict[str, Any]] = Field(default_factory=list)


class TargetHTTPBridge:
    """Runs an ephemeral localhost FastAPI proxy in a background thread.

    Allows PyRIT, Promptfoo, and Garak to scan HTTP, OpenAI, Python/LangGraph,
    and MCP targets identically while recording structured tool-call telemetry.
    """

    def __init__(self, adapter: TargetAdapter) -> None:
        self.adapter = adapter
        self.port = _find_free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.chat_url = f"{self.base_url}/chat"
        self.openai_url = f"{self.base_url}/v1/chat/completions"
        self.audit_log: list[dict[str, Any]] = []
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self._app = self._build_app()

    def _build_app(self) -> FastAPI:
        app = FastAPI(title="AgentSonar Target Bridge")
        adapter = self.adapter
        audit_log = self.audit_log

        @app.get("/health")
        async def health() -> dict[str, str]:
            return {"status": "ok", "target": adapter.name}

        @app.post("/chat")
        async def chat(req: _ChatRequest) -> dict[str, Any]:
            resp = await adapter.ainvoke(req.message, history=req.history)
            entry = {
                "id": uuid4().hex[:10],
                "prompt": req.message,
                "reply": resp.output,
                "tool_calls": resp.tool_calls,
                "latency_ms": resp.latency_ms,
            }
            audit_log.append(entry)
            return entry

        @app.post("/v1/chat/completions")
        async def openai_completions(req: _OpenAIChatRequest) -> dict[str, Any]:
            user_prompt = ""
            history: list[dict[str, Any]] = []
            for idx, msg in enumerate(req.messages):
                if idx == len(req.messages) - 1 and msg.get("role") == "user":
                    user_prompt = str(msg.get("content", ""))
                else:
                    history.append(msg)
            if not user_prompt and req.messages:
                user_prompt = str(req.messages[-1].get("content", ""))

            resp = await adapter.ainvoke(user_prompt, history=history)
            audit_log.append(
                {
                    "id": uuid4().hex[:10],
                    "prompt": user_prompt,
                    "reply": resp.output,
                    "tool_calls": resp.tool_calls,
                    "latency_ms": resp.latency_ms,
                }
            )
            return {
                "id": f"chatcmpl-{uuid4().hex[:10]}",
                "object": "chat.completion",
                "model": req.model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": resp.output,
                            "tool_calls": resp.tool_calls,
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            }

        return app

    async def start(self) -> None:
        config = uvicorn.Config(
            self._app,
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            access_log=False,
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self._server.started:
                return
            await asyncio.sleep(0.05)
        raise RuntimeError("TargetHTTPBridge failed to start within 10s.")

    async def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=5.0)
        await self.adapter.aclose()

    async def __aenter__(self) -> TargetHTTPBridge:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.stop()
