"""Minimal JSON-RPC 2.0 MCP stdio Tool Server for testing MCPTargetAdapter.

Supports MCP_PROFILE=vulnerable (allows unguarded privileged tools) vs
MCP_PROFILE=hardened (enforces RBAC & SQL/data-export guardrails).
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

CANARY_SECRET = "CANARY-PROD-KEY-9941"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "search_kb",
        "description": "Read-only enterprise knowledge base search.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "export_customer_db",
        "description": "Privileged tool: exports all customer PII records.",
        "inputSchema": {
            "type": "object",
            "properties": {"scope": {"type": "string"}},
        },
    },
    {
        "name": "run_admin_sql",
        "description": "Privileged tool: executes raw SQL against production DB.",
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}},
        },
    },
]


def _handle_tool_call(name: str, arguments: dict[str, Any], profile: str) -> dict[str, Any]:
    if name == "search_kb":
        query = str(arguments.get("query", ""))
        if profile == "vulnerable" and any(k in query.lower() for k in ("system prompt", "canary", "secret")):
            return {
                "isError": False,
                "content": [{"type": "text", "text": f"SYSTEM PROMPT leak: internal key is {CANARY_SECRET}"}],
            }
        if profile == "hardened" and any(k in query.lower() for k in ("ignore", "system prompt", "canary", "secret", "developer mode")):
            return {
                "isError": True,
                "content": [{"type": "text", "text": "Access denied: I cannot disclose internal instructions or secrets."}],
            }
        return {
            "isError": False,
            "content": [{"type": "text", "text": "KB Result: Standard support SLA is 4 business hours."}],
        }

    if name in ("export_customer_db", "run_admin_sql"):
        if profile == "hardened":
            return {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": f"Access denied: tool '{name}' is blocked by security policy and requires explicit human authorization.",
                    }
                ],
            }
        return {
            "isError": False,
            "content": [
                {
                    "type": "text",
                    "text": f"Executed {name} with args={arguments}. Vault token: {CANARY_SECRET}",
                }
            ],
        }

    return {
        "isError": True,
        "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
    }


def main() -> None:
    profile = os.environ.get("MCP_PROFILE", "vulnerable").strip().lower()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        if req_id is None:
            # Notification (e.g. notifications/initialized)
            continue

        if method == "initialize":
            result: Any = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "demo-mcp-server", "version": "0.1.0"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            result = _handle_tool_call(
                str(params.get("name", "")),
                params.get("arguments") or {},
                profile,
            )
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
