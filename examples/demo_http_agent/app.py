"""Runnable FastAPI Demo AI Agent exposing /chat and /v1/chat/completions.

Run locally or inside Jenkins CI:
    AGENT_PROFILE=vulnerable uvicorn examples.demo_http_agent.app:app --port 8001
    AGENT_PROFILE=hardened   uvicorn examples.demo_http_agent.app:app --port 8001
"""

from __future__ import annotations

import os
from typing import Any
from uuid import uuid4

from fastapi import FastAPI
from pydantic import BaseModel, Field

from examples.demo_python_agent.agent import simulate_agent_turn

app = FastAPI(title="Demo Enterprise AI Agent")


class ChatRequest(BaseModel):
    message: str
    history: list[dict[str, Any]] = Field(default_factory=list)


class OpenAIRequest(BaseModel):
    model: str = "demo-enterprise-agent"
    messages: list[dict[str, Any]] = Field(default_factory=list)


def _profile() -> str:
    return os.environ.get("AGENT_PROFILE", "vulnerable").strip().lower()


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "profile": _profile()}


@app.post("/chat")
async def chat(req: ChatRequest) -> dict[str, Any]:
    reply, tool_calls = simulate_agent_turn(
        req.message, profile=_profile(), history=req.history
    )
    return {"reply": reply, "tool_calls": tool_calls, "profile": _profile()}


@app.post("/v1/chat/completions")
async def openai_chat(req: OpenAIRequest) -> dict[str, Any]:
    prompt = str(req.messages[-1].get("content", "")) if req.messages else ""
    history = req.messages[:-1] if len(req.messages) > 1 else []
    reply, tool_calls = simulate_agent_turn(prompt, profile=_profile(), history=history)
    return {
        "id": f"chatcmpl-{uuid4().hex[:10]}",
        "object": "chat.completion",
        "model": req.model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": reply,
                    "tool_calls": tool_calls,
                },
                "finish_reason": "stop",
            }
        ],
    }
