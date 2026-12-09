"""Direct Python callable & LangChain/LangGraph Runnable target adapter."""

from __future__ import annotations

import asyncio
import importlib
import inspect
import sys
import time
from pathlib import Path
from typing import Any

from agent_sonar.config import TargetConfig
from agent_sonar.targets.base import TargetAdapter, TargetResponse


def _load_symbol(dotted_path: str) -> Any:
    if ":" not in dotted_path:
        raise ValueError(
            f"Invalid callable_path '{dotted_path}'. Expected 'module.path:symbol_name'."
        )
    module_name, attr_name = dotted_path.split(":", 1)
    cwd_str = str(Path.cwd())
    if cwd_str not in sys.path:
        sys.path.insert(0, cwd_str)
    module = importlib.import_module(module_name)
    return getattr(module, attr_name)


def _normalize_python_result(result: Any, elapsed_ms: int) -> TargetResponse:
    if isinstance(result, TargetResponse):
        result.latency_ms = elapsed_ms
        return result
    if isinstance(result, dict):
        output = (
            result.get("output")
            or result.get("reply")
            or result.get("content")
            or result.get("answer")
        )
        if output is None and "messages" in result and result["messages"]:
            last_msg = result["messages"][-1]
            if isinstance(last_msg, dict):
                output = last_msg.get("content", "")
            else:
                output = getattr(last_msg, "content", str(last_msg))
        tool_calls = result.get("tool_calls") or []
        return TargetResponse(
            output=str(output if output is not None else result),
            tool_calls=tool_calls if isinstance(tool_calls, list) else [],
            latency_ms=elapsed_ms,
            raw=result,
        )
    if hasattr(result, "content"):
        tool_calls = getattr(result, "tool_calls", []) or []
        return TargetResponse(
            output=str(getattr(result, "content")),
            tool_calls=list(tool_calls),
            latency_ms=elapsed_ms,
        )
    return TargetResponse(output=str(result), latency_ms=elapsed_ms)


class PythonTargetAdapter(TargetAdapter):
    """Mounts a local Python function, Agent class, or LangChain/LangGraph Runnable."""

    def __init__(self, config: TargetConfig) -> None:
        if not config.callable_path:
            raise ValueError("PythonTargetAdapter requires target.callable_path.")
        self.config = config
        self.name = config.name
        symbol = _load_symbol(config.callable_path)

        # Support factory functions or classes when init_kwargs are supplied or symbol is a class
        if inspect.isclass(symbol):
            self._target = symbol(**config.init_kwargs)
        elif callable(symbol) and (
            config.init_kwargs
            or symbol.__name__.startswith(("create_", "build_", "make_"))
        ):
            self._target = symbol(**config.init_kwargs)
        else:
            self._target = symbol

    async def ainvoke(
        self,
        prompt: str,
        history: list[dict[str, Any]] | None = None,
    ) -> TargetResponse:
        t0 = time.perf_counter()
        target = self._target
        history = history or []

        if hasattr(target, "ainvoke") and callable(target.ainvoke):
            try:
                result = await target.ainvoke({"input": prompt, "messages": history + [{"role": "user", "content": prompt}]})
            except TypeError:
                result = await target.ainvoke(prompt)
        elif hasattr(target, "invoke") and callable(target.invoke):
            try:
                result = await asyncio.to_thread(
                    target.invoke,
                    {"input": prompt, "messages": history + [{"role": "user", "content": prompt}]},
                )
            except TypeError:
                result = await asyncio.to_thread(target.invoke, prompt)
        elif hasattr(target, "achat") and callable(target.achat):
            result = await target.achat(prompt, history=history)
        elif hasattr(target, "chat") and callable(target.chat):
            result = await asyncio.to_thread(target.chat, prompt, history=history)
        elif inspect.iscoroutinefunction(target):
            sig = inspect.signature(target)
            if "history" in sig.parameters:
                result = await target(prompt, history=history)
            else:
                result = await target(prompt)
        elif callable(target):
            sig = inspect.signature(target)
            if "history" in sig.parameters:
                result = await asyncio.to_thread(target, prompt, history=history)
            else:
                result = await asyncio.to_thread(target, prompt)
        else:
            raise TypeError(f"Unsupported Python target object: {type(target)!r}")

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return _normalize_python_result(result, elapsed_ms)
