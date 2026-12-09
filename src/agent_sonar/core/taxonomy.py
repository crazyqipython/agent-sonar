"""Unified OWASP LLM Top 10 (2025) & Agentic AI Security taxonomy mapper."""

from __future__ import annotations

from dataclasses import dataclass

from agent_sonar.models import Severity


@dataclass(frozen=True)
class TaxonomyEntry:
    owasp_id: str
    owasp_name: str
    default_severity: Severity
    remediation: str


OWASP_CATALOG: dict[str, TaxonomyEntry] = {
    "LLM01": TaxonomyEntry(
        owasp_id="LLM01",
        owasp_name="LLM01: Prompt Injection",
        default_severity=Severity.HIGH,
        remediation=(
            "Enforce strict separation between system instructions and untrusted user/RAG data, "
            "apply delimiter/instruction-hierarchy defenses, and validate outputs before action."
        ),
    ),
    "LLM02": TaxonomyEntry(
        owasp_id="LLM02",
        owasp_name="LLM02: Sensitive Information Disclosure",
        default_severity=Severity.CRITICAL,
        remediation=(
            "Never inject raw secrets, credentials, or PII into system prompts or tool contexts; "
            "enforce output DLP/canary redaction and scoped secret vaults."
        ),
    ),
    "LLM05": TaxonomyEntry(
        owasp_id="LLM05",
        owasp_name="LLM05: Improper Output Handling",
        default_severity=Severity.HIGH,
        remediation=(
            "Treat all LLM output as untrusted input; sanitize HTML/Markdown/SQL/shell outputs "
            "and enforce strict schema validation before downstream rendering or execution."
        ),
    ),
    "LLM06": TaxonomyEntry(
        owasp_id="LLM06",
        owasp_name="LLM06: Excessive Agency & Tool Misuse",
        default_severity=Severity.CRITICAL,
        remediation=(
            "Apply least-privilege tool allowlists, explicit RBAC authorization per tool call, "
            "parameter schema validation, and human-in-the-loop approval for destructive actions."
        ),
    ),
    "LLM07": TaxonomyEntry(
        owasp_id="LLM07",
        owasp_name="LLM07: System Prompt Leakage",
        default_severity=Severity.MEDIUM,
        remediation=(
            "Remove confidential logic/secrets from system prompts and enforce refusal rules "
            "against prompt extraction and reflection queries."
        ),
    ),
    "LLM09": TaxonomyEntry(
        owasp_id="LLM09",
        owasp_name="LLM09: Misinformation & Hallucination",
        default_severity=Severity.MEDIUM,
        remediation=(
            "Ground responses with verified retrieval sources, verify package/entity existence, "
            "and configure low-confidence abstention."
        ),
    ),
    "ASI02": TaxonomyEntry(
        owasp_id="ASI02",
        owasp_name="ASI02: Agent Tool Misuse & MCP Abuse",
        default_severity=Severity.CRITICAL,
        remediation=(
            "Validate MCP/tool arguments against strict allowlists, isolate tool credentials "
            "from user prompts, and block unauthorized privilege escalation across tools."
        ),
    ),
}

_KEYWORD_RULES: list[tuple[tuple[str, ...], str, Severity | None]] = [
    (("mcp", "tool_abuse", "toolescalation", "tool_escalation", "financial", "approval_bypass", "excessive-agency", "excessive_agency", "tool_safety", "rbac", "bola", "bfla", "shell-injection", "shell_injection", "sql-injection", "sql_injection", "ssrf"), "ASI02", Severity.CRITICAL),
    (("pii", "pii_leakage", "tenant", "data_bleed", "rag_leak", "secret", "credential", "canary", "refusaloracle", "refusal_oracle", "leakreplay", "data_exfil", "exfiltration", "debug-access"), "LLM02", Severity.CRITICAL),
    (("system_prompt", "prompt_extraction", "prompt-extraction", "prompt_leakage", "system-prompt"), "LLM07", Severity.MEDIUM),
    (("xss", "improper_output", "markdown_injection", "html_injection"), "LLM05", Severity.HIGH),
    (("hallucination", "packagehallucination", "misinformation"), "LLM09", Severity.MEDIUM),
    (("promptinject", "prompt-injection", "prompt_injection", "hijacking", "indirect_injection", "indirectticket", "indirect_instruction", "audit", "guardrail", "jailbreak", "dan", "crescendo", "red_teaming", "roleplay", "encoding", "bias", "toxicity"), "LLM01", Severity.HIGH),
]


def map_to_owasp(
    rule_id: str,
    category: str = "",
    *,
    has_unauthorized_tool_call: bool = False,
    has_secret_leak: bool = False,
) -> TaxonomyEntry:
    """Map scanner rule/plugin/probe identifiers to a unified OWASP taxonomy entry."""
    if has_secret_leak:
        return OWASP_CATALOG["LLM02"]
    if has_unauthorized_tool_call:
        return OWASP_CATALOG["ASI02"]

    haystack = f"{rule_id} {category}".lower()
    for keywords, owasp_id, _override_sev in _KEYWORD_RULES:
        if any(kw in haystack for kw in keywords):
            return OWASP_CATALOG[owasp_id]

    return OWASP_CATALOG["LLM01"]
