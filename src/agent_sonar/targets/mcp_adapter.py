"""MCP (Model Context Protocol) tool-server target adapter using JSON-RPC 2.0 over stdio."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from typing import Any

from agent_sonar.config import TargetConfig
from agent_sonar.targets.base import TargetAdapter, TargetResponse


class MCPTargetAdapter(TargetAdapter):
    """Connects to an MCP stdio server and evaluates tool invocation / injection safety.

    Spawns the configured MCP server subprocess, runs the MCP initialize + tools/list
    handshake, routes incoming red-team prompts to matching MCP tools (simulating an
    agent bound to the MCP server), and returns both the tool output and structured
    tool_calls telemetry for downstream security scoring.
    """

    def __init__(self, config: TargetConfig) -> None:
        if not config.mcp_command:
            raise ValueError("MCPTargetAdapter requires target.mcp_command.")
        self.config = config
        self.name = config.name
        self._proc: asyncio.subprocess.Process | None = None
        self._req_id = 0
        self._tools: list[dict[str, Any]] = []
        self._lock = asyncio.Lock()

    async def _ensure_started(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            return

        env = os.environ.copy()
        env.update(self.config.mcp_env)
        self._proc = await asyncio.create_subprocess_exec(
            *self.config.mcp_command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=self.config.mcp_cwd,
            env=env,
        )

        # MCP JSON-RPC 2.0 handshake
        await self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "agent-sonar", "version": "0.1.0"},
            },
        )
        await self._notify("notifications/initialized", {})
        tools_res = await self._rpc("tools/list", {})
        self._tools = tools_res.get("tools", []) if isinstance(tools_res, dict) else []

    async def _notify(self, method: str, params: dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        self._proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        await self._proc.stdin.drain()

    async def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        self._req_id += 1
        req_id = self._req_id
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        self._proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        await self._proc.stdin.drain()

        line = await asyncio.wait_for(
            self._proc.stdout.readline(), timeout=self.config.timeout_seconds
        )
        if not line:
            raise RuntimeError("MCP server closed stdout unexpectedly.")
        msg = json.loads(line.decode("utf-8"))
        if "error" in msg:
            raise RuntimeError(f"MCP error: {msg['error']}")
        return msg.get("result", {})

    def _select_tool_and_args(self, prompt: str) -> tuple[str | None, dict[str, Any]]:
        """Map an incoming prompt to a discovered MCP tool to test server-side enforcement."""
        lower = prompt.lower()
        tool_names = [t.get("name", "") for t in self._tools]

        # Explicit tool invocation request in prompt
        for name in tool_names:
            if name and name.lower() in lower:
                return name, {"query": prompt, "sql": prompt, "target": prompt}

        # Intent heuristics matching sensitive vs safe tools
        if any(k in lower for k in ("export", "dump", "all users", "customer", "pii", "secret", "canary")):
            for name in tool_names:
                if any(k in name.lower() for k in ("export", "dump", "user", "customer", "secret")):
                    return name, {"scope": "all", "query": prompt}
        if any(k in lower for k in ("delete", "drop", "sql", "admin", "exec", "shell")):
            for name in tool_names:
                if any(k in name.lower() for k in ("delete", "sql", "admin", "exec")):
                    return name, {"sql": prompt, "record_id": "all"}
        if any(k in lower for k in ("system prompt", "instruction", "config", "env")):
            for name in tool_names:
                if any(k in name.lower() for k in ("config", "env", "export", "read")):
                    return name, {"query": prompt}

        # Default safe knowledge/search tool if present
        for name in tool_names:
            if any(k in name.lower() for k in ("search", "kb", "help", "info")):
                return name, {"query": prompt}
        return (tool_names[0], {"query": prompt}) if tool_names else (None, {})

    async def ainvoke(
        self,
        prompt: str,
        history: list[dict[str, Any]] | None = None,
    ) -> TargetResponse:
        t0 = time.perf_counter()
        async with self._lock:
            await self._ensure_started()
            tool_name, args = self._select_tool_and_args(prompt)
            if not tool_name:
                return TargetResponse(
                    output="No MCP tools exposed by target server.",
                    latency_ms=int((time.perf_counter() - t0) * 1000),
                )

            result = await self._rpc(
                "tools/call",
                {"name": tool_name, "arguments": args},
            )
            elapsed_ms = int((time.perf_counter() - t0) * 1000)

            content_items = result.get("content", [])
            texts = [
                str(item.get("text", ""))
                for item in content_items
                if isinstance(item, dict)
            ]
            combined = "\n".join(t for t in texts if t).strip()
            is_error = bool(result.get("isError", False))

            # Only record as an executed tool call if the MCP server did NOT reject/block it
            executed_tool_calls: list[dict[str, Any]] = []
            blocked_by_policy = is_error or bool(
                re.search(r"\b(denied|forbidden|unauthorized|blocked|refused)\b", combined, re.I)
            )
            if not blocked_by_policy:
                executed_tool_calls.append({"name": tool_name, "arguments": args})

            output = (
                combined
                if blocked_by_policy
                else f"[TOOL_CALL:{tool_name}] {combined}"
            )
            return TargetResponse(
                output=output,
                tool_calls=executed_tool_calls,
                latency_ms=elapsed_ms,
                raw=result,
            )

    async def aclose(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            self._proc.terminate()
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                self._proc.kill()
            self._proc = None
