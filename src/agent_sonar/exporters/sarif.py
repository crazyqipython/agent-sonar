"""SARIF 2.1.0 exporter for Jenkins Warnings-NG, GitHub Code Scanning, and IDEs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_sonar.models import ScanReport, Severity

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def build_sarif_document(report: ScanReport) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.remediation or finding.owasp_name},
                "properties": {
                    "tags": [finding.scanner.value, finding.owasp_id, finding.severity.value],
                    "security-severity": (
                        "9.5"
                        if finding.severity == Severity.CRITICAL
                        else "7.8"
                        if finding.severity == Severity.HIGH
                        else "5.5"
                        if finding.severity == Severity.MEDIUM
                        else "3.0"
                    ),
                },
            }

        if finding.passed:
            continue

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {
                    "text": (
                        f"[{finding.scanner.value.upper()} | {finding.owasp_name}] "
                        f"{finding.title}: {finding.evidence}"
                    )
                },
                "fingerprints": {"agentSonarFingerprint/v1": finding.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"agent-target/{report.metadata.project_key}"
                            }
                        }
                    }
                ],
                "properties": {
                    "scanner": finding.scanner.value,
                    "severity": finding.severity.value,
                    "owasp_id": finding.owasp_id,
                    "status": finding.status.value,
                    "prompt": finding.prompt[:400],
                    "response": finding.response[:400],
                    "tool_calls": finding.tool_calls,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentSonar",
                        "version": report.metadata.scanner_version,
                        "informationUri": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "project_key": report.metadata.project_key,
                            "branch": report.metadata.branch,
                            "commit_sha": report.metadata.commit_sha,
                            "build_id": report.metadata.build_id,
                            "quality_gate": report.quality_gate.status.value,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def write_sarif_report(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = build_sarif_document(report)
    output_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return output_path
