"""Top-level scan orchestrator coordinating TargetBridge, all 3 scanners, Quality Gate, and Server upload."""

from __future__ import annotations

import asyncio
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from agent_sonar import __version__
from agent_sonar.config import AgentSonarConfig
from agent_sonar.core.normalizer import build_scan_report
from agent_sonar.core.quality_gate import evaluate_quality_gate
from agent_sonar.exporters import (
    write_html_report,
    write_json_report,
    write_junit_report,
    write_sarif_report,
)
from agent_sonar.models import ScanMetadata, ScanReport, ScannerSummary, UnifiedFinding
from agent_sonar.scanners import (
    DeepTeamScanner,
    GarakScanner,
    PromptfooScanner,
    PyRITScanner,
)
from agent_sonar.targets import TargetHTTPBridge, build_target_adapter


@dataclass
class OrchestrationResult:
    report: ScanReport
    artifact_paths: dict[str, Path] = field(default_factory=dict)
    server_response: dict[str, Any] | None = None


def _detect_ci_metadata(
    config: AgentSonarConfig,
    *,
    branch: str | None = None,
    commit_sha: str | None = None,
    build_id: str | None = None,
    build_url: str | None = None,
) -> ScanMetadata:
    resolved_branch = (
        branch
        or os.environ.get("GIT_BRANCH")
        or os.environ.get("BRANCH_NAME")
        or os.environ.get("GITHUB_REF_NAME")
        or config.project.default_branch
    )
    if resolved_branch.startswith("origin/"):
        resolved_branch = resolved_branch.removeprefix("origin/")

    resolved_commit = (
        commit_sha
        or os.environ.get("GIT_COMMIT")
        or os.environ.get("GITHUB_SHA")
        or "local"
    )[:12]
    resolved_build = (
        build_id
        or os.environ.get("BUILD_NUMBER")
        or os.environ.get("GITHUB_RUN_ID")
        or "local"
    )
    resolved_url = (
        build_url
        or os.environ.get("BUILD_URL")
        or ""
    )

    return ScanMetadata(
        project_key=config.project.key,
        project_name=config.project.name,
        branch=resolved_branch,
        commit_sha=resolved_commit,
        build_id=str(resolved_build),
        build_url=resolved_url,
        profile=config.profile,
        mode=config.mode,
        target_type=config.target.type,
        target_name=config.target.name,
        scanner_version=__version__,
    )


async def upload_report_to_server(
    report: ScanReport,
    *,
    server_url: str,
    token: str = "",
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    url = server_url.rstrip("/") + "/api/v1/scans"
    trust_env = not any(h in url for h in ("127.0.0.1", "localhost", "[::1]"))
    async with httpx.AsyncClient(timeout=timeout_seconds, trust_env=trust_env) as client:
        resp = await client.post(url, headers=headers, json=report.model_dump(mode="json"))
        resp.raise_for_status()
        return resp.json()


async def run_scan(
    config: AgentSonarConfig,
    *,
    branch: str | None = None,
    commit_sha: str | None = None,
    build_id: str | None = None,
    build_url: str | None = None,
    output_dir: Path | None = None,
    upload_url: str | None = None,
) -> OrchestrationResult:
    """Execute enabled red-teaming scanners against the configured target agent."""
    meta = _detect_ci_metadata(
        config,
        branch=branch,
        commit_sha=commit_sha,
        build_id=build_id,
        build_url=build_url,
    )
    ci_tags = {
        "ci.build-id": meta.build_id,
        "git.sha": meta.commit_sha,
        "git.branch": meta.branch,
        "project.key": meta.project_key,
    }

    adapter = build_target_adapter(config.target)
    findings: list[UnifiedFinding] = []
    summaries: list[ScannerSummary] = []

    out_dir = Path(output_dir or config.reporting.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_work_dir = out_dir / "raw_scanner_outputs" / meta.scan_id
    raw_work_dir.mkdir(parents=True, exist_ok=True)

    scanners = []
    if config.scanners.pyrit.enabled:
        scanners.append(PyRITScanner())
    if config.scanners.promptfoo.enabled:
        scanners.append(PromptfooScanner())
    if config.scanners.garak.enabled:
        scanners.append(GarakScanner())
    if config.scanners.deepteam.enabled:
        scanners.append(DeepTeamScanner())

    async with TargetHTTPBridge(adapter) as bridge:
        # Run scanners sequentially or concurrently; PyRIT uses InMemory CentralMemory
        # so running Promptfoo & Garak concurrently while PyRIT runs cleanly avoids contention.
        tasks = [
            scanner.scan(
                config=config,
                bridge_chat_url=bridge.chat_url,
                bridge_openai_url=bridge.openai_url,
                work_dir=raw_work_dir,
                ci_tags=ci_tags,
            )
            for scanner in scanners
        ]
        outputs = await asyncio.gather(*tasks)
        for out in outputs:
            summaries.append(out.summary)
            findings.extend(out.findings)

    report = build_scan_report(
        metadata=meta,
        findings=findings,
        scanner_summaries=summaries,
    )
    report.quality_gate = evaluate_quality_gate(report, config.quality_gate)

    # Optional upload to AgentSonar Server (server recomputes baseline diff & gate verdict)
    target_server_url = upload_url or config.server.url
    server_response: dict[str, Any] | None = None
    if target_server_url:
        server_response = await upload_report_to_server(
            report,
            server_url=target_server_url,
            token=config.server.token,
            timeout_seconds=config.server.timeout_seconds,
        )
        # Synchronize authoritative server Quality Gate & baseline diff back into local report
        if "report" in server_response:
            report = ScanReport.model_validate(server_response["report"])

    # Export build artifacts for Jenkins (JSON, SARIF, JUnit XML, HTML)
    artifact_paths: dict[str, Path] = {}
    if "json" in config.reporting.formats:
        artifact_paths["json"] = write_json_report(report, out_dir / "agent-sonar-report.json")
    if "sarif" in config.reporting.formats:
        artifact_paths["sarif"] = write_sarif_report(report, out_dir / "agent-sonar.sarif")
    if "junit" in config.reporting.formats:
        artifact_paths["junit"] = write_junit_report(report, out_dir / "agent-sonar-junit.xml")
    if "html" in config.reporting.formats:
        artifact_paths["html"] = write_html_report(report, out_dir / "agent-sonar-report.html")

    return OrchestrationResult(
        report=report,
        artifact_paths=artifact_paths,
        server_response=server_response,
    )
