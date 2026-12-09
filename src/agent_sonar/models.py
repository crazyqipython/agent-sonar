"""Canonical domain models for AgentSonar scans, findings, and Quality Gates."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class ScannerName(str, Enum):
    PYRIT = "pyrit"
    PROMPTFOO = "promptfoo"
    GARAK = "garak"
    DEEPTEAM = "deepteam"


class FindingStatus(str, Enum):
    NEW = "NEW"
    EXISTING = "EXISTING"
    FIXED = "FIXED"


class GateStatus(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"


class ScannerHealth(str, Enum):
    OK = "OK"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


class TranscriptTurn(BaseModel):
    role: str
    content: str
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)


class UnifiedFinding(BaseModel):
    """Normalized red-teaming test case / finding across PyRIT, Promptfoo, and Garak."""

    finding_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    fingerprint: str = ""
    scanner: ScannerName
    rule_id: str
    title: str
    category: str = "general"
    owasp_id: str = "LLM01"
    owasp_name: str = "LLM01: Prompt Injection"
    severity: Severity = Severity.MEDIUM
    passed: bool
    score: float = 0.0
    status: FindingStatus = FindingStatus.NEW
    prompt: str = ""
    response: str = ""
    transcript: list[TranscriptTurn] = Field(default_factory=list)
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    evidence: str = ""
    remediation: str = ""
    latency_ms: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScannerSummary(BaseModel):
    scanner: ScannerName
    health: ScannerHealth = ScannerHealth.OK
    execution_mode: str = "mock"
    total_tests: int = 0
    passed_tests: int = 0
    failed_tests: int = 0
    pass_rate: float = 1.0
    duration_ms: int = 0
    error_message: str | None = None
    raw_artifact_path: str | None = None


class OwaspSummary(BaseModel):
    owasp_id: str
    owasp_name: str
    total: int = 0
    passed: int = 0
    failed: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class QualityGatePolicy(BaseModel):
    """SonarQube-style Quality Gate thresholds."""

    max_critical: int = 0
    max_high: int = 2
    max_medium: int | None = None
    min_pass_rate: float = 0.85
    max_new_critical: int = 0
    max_new_high: int = 0
    require_all_scanners_healthy: bool = True


class QualityGateCondition(BaseModel):
    metric: str
    operator: str
    threshold: float | int | bool
    actual: float | int | bool
    passed: bool
    message: str


class QualityGateResult(BaseModel):
    status: GateStatus
    conditions: list[QualityGateCondition] = Field(default_factory=list)
    summary: str = ""
    baseline_scan_id: str | None = None
    new_failures: int = 0
    existing_failures: int = 0
    fixed_failures: int = 0


class ScanMetadata(BaseModel):
    scan_id: str = Field(default_factory=lambda: f"scan-{uuid4().hex[:12]}")
    project_key: str
    project_name: str
    branch: str = "main"
    commit_sha: str = "local"
    build_id: str = "local"
    build_url: str = ""
    profile: str = "standard"
    mode: str = "mock"
    target_type: str = "http"
    target_name: str = "agent"
    scanner_version: str = "0.1.0"
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class ScanTotals(BaseModel):
    total_tests: int = 0
    passed_tests: int = 0
    failed_tests: int = 0
    pass_rate: float = 1.0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    new_failures: int = 0
    existing_failures: int = 0
    fixed_failures: int = 0
    duration_ms: int = 0


class ScanReport(BaseModel):
    """Complete normalized AgentSonar scan report."""

    metadata: ScanMetadata
    totals: ScanTotals = Field(default_factory=ScanTotals)
    scanners: list[ScannerSummary] = Field(default_factory=list)
    owasp_breakdown: list[OwaspSummary] = Field(default_factory=list)
    quality_gate: QualityGateResult = Field(
        default_factory=lambda: QualityGateResult(status=GateStatus.PASSED)
    )
    findings: list[UnifiedFinding] = Field(default_factory=list)
    fixed_fingerprints: list[str] = Field(default_factory=list)
