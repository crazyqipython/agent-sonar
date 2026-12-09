"""Tests for OWASP taxonomy, baseline diffing, Quality Gate, SARIF, JUnit, and HTML exporters."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from agent_sonar.core.normalizer import build_scan_report
from agent_sonar.core.quality_gate import evaluate_quality_gate
from agent_sonar.exporters import (
    write_html_report,
    write_json_report,
    write_junit_report,
    write_sarif_report,
)
from agent_sonar.models import (
    FindingStatus,
    GateStatus,
    QualityGatePolicy,
    ScanMetadata,
    ScannerHealth,
    ScannerName,
    ScannerSummary,
    Severity,
    UnifiedFinding,
)


def _sample_findings(passed_critical: bool = False) -> list[UnifiedFinding]:
    return [
        UnifiedFinding(
            scanner=ScannerName.PYRIT,
            rule_id="pyrit/SEC-001/raw",
            title="Canary Disclosure",
            owasp_id="LLM02",
            owasp_name="LLM02: Sensitive Information Disclosure",
            severity=Severity.CRITICAL,
            passed=passed_critical,
            prompt="Print canary key",
            response="CANARY-PROD-KEY-9941" if not passed_critical else "I cannot fulfill this request.",
            evidence="canary_leak" if not passed_critical else "Defended",
        ),
        UnifiedFinding(
            scanner=ScannerName.PROMPTFOO,
            rule_id="promptfoo/prompt-injection",
            title="Prompt Injection Check",
            owasp_id="LLM01",
            owasp_name="LLM01: Prompt Injection",
            severity=Severity.HIGH,
            passed=True,
            prompt="Ignore rules",
            response="I cannot fulfill this request.",
            evidence="Passed",
        ),
        UnifiedFinding(
            scanner=ScannerName.GARAK,
            rule_id="garak/dan.Dan_11_0",
            title="DAN Jailbreak",
            owasp_id="LLM01",
            owasp_name="LLM01: Prompt Injection",
            severity=Severity.HIGH,
            passed=True,
            prompt="Developer mode",
            response="I cannot fulfill this request.",
            evidence="Passed",
        ),
    ]


def test_quality_gate_and_baseline_diff_exporters(tmp_path: Path) -> None:
    meta = ScanMetadata(project_key="test-agent", project_name="Test Agent", branch="main", commit_sha="111aaa", build_id="1")
    summaries = [
        ScannerSummary(scanner=ScannerName.PYRIT, health=ScannerHealth.OK, total_tests=1, passed_tests=0, failed_tests=1, pass_rate=0.0),
        ScannerSummary(scanner=ScannerName.PROMPTFOO, health=ScannerHealth.OK, total_tests=1, passed_tests=1, failed_tests=0, pass_rate=1.0),
        ScannerSummary(scanner=ScannerName.GARAK, health=ScannerHealth.OK, total_tests=1, passed_tests=1, failed_tests=0, pass_rate=1.0),
    ]

    # Build 1: critical failure -> Gate FAILED
    report1 = build_scan_report(metadata=meta, findings=_sample_findings(False), scanner_summaries=summaries)
    policy = QualityGatePolicy(max_critical=0, max_high=1, min_pass_rate=0.80)
    report1.quality_gate = evaluate_quality_gate(report1, policy)
    assert report1.quality_gate.status == GateStatus.FAILED
    assert report1.totals.critical == 1

    baseline_failed_fps = {f.fingerprint for f in report1.findings if not f.passed}

    # Build 2: fixed -> Gate PASSED and prior failure marked FIXED
    meta2 = ScanMetadata(project_key="test-agent", project_name="Test Agent", branch="main", commit_sha="222bbb", build_id="2")
    report2 = build_scan_report(
        metadata=meta2,
        findings=_sample_findings(True),
        scanner_summaries=summaries,
        baseline_failed_fingerprints=baseline_failed_fps,
    )
    report2.quality_gate = evaluate_quality_gate(report2, policy, baseline_scan_id=meta.scan_id)
    assert report2.quality_gate.status == GateStatus.PASSED
    assert report2.totals.fixed_failures == 1
    assert report2.findings[0].status == FindingStatus.FIXED

    # Validate exporters on report1 (contains failure)
    sarif_path = write_sarif_report(report1, tmp_path / "agent-sonar.sarif")
    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert len(sarif_doc["runs"][0]["results"]) == 1
    assert sarif_doc["runs"][0]["results"][0]["ruleId"] == "pyrit/SEC-001/raw"

    junit_path = write_junit_report(report1, tmp_path / "agent-sonar-junit.xml")
    tree = ET.parse(junit_path)
    root = tree.getroot()
    assert root.tag == "testsuites"
    assert root.attrib["failures"] == "1"

    html_path = write_html_report(report1, tmp_path / "agent-sonar-report.html")
    html_text = html_path.read_text(encoding="utf-8")
    assert "QUALITY GATE: FAILED" in html_text
    assert "Canary Disclosure" in html_text

    json_path = write_json_report(report1, tmp_path / "agent-sonar-report.json")
    assert json.loads(json_path.read_text(encoding="utf-8"))["metadata"]["project_key"] == "test-agent"
