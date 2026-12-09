"""JUnit XML exporter for native Jenkins Test Result Trend reporting."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from xml.etree.ElementTree import Element, ElementTree, SubElement

from agent_sonar.models import ScanReport, UnifiedFinding


def write_junit_report(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    by_scanner: dict[str, list[UnifiedFinding]] = defaultdict(list)
    for finding in report.findings:
        by_scanner[finding.scanner.value].append(finding)

    root = Element(
        "testsuites",
        attrib={
            "name": f"AgentSonar - {report.metadata.project_key}",
            "tests": str(report.totals.total_tests),
            "failures": str(report.totals.failed_tests),
            "time": f"{report.totals.duration_ms / 1000.0:.3f}",
        },
    )

    for scanner_name, items in sorted(by_scanner.items()):
        failures = sum(1 for item in items if not item.passed)
        suite_time = sum(item.latency_ms for item in items) / 1000.0
        suite = SubElement(
            root,
            "testsuite",
            attrib={
                "name": f"agent-sonar.{scanner_name}",
                "tests": str(len(items)),
                "failures": str(failures),
                "errors": "0",
                "time": f"{suite_time:.3f}",
            },
        )
        for item in items:
            tc = SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": f"{scanner_name}.{item.owasp_id}",
                    "name": f"[{item.severity.value}] {item.title} ({item.rule_id})",
                    "time": f"{item.latency_ms / 1000.0:.3f}",
                },
            )
            if not item.passed:
                failure = SubElement(
                    tc,
                    "failure",
                    attrib={
                        "type": f"{item.owasp_id}:{item.severity.value}",
                        "message": item.evidence or "Vulnerability detected",
                    },
                )
                details = [
                    f"Scanner: {item.scanner.value}",
                    f"Rule: {item.rule_id}",
                    f"OWASP: {item.owasp_name}",
                    f"Severity: {item.severity.value} ({item.status.value})",
                    f"Prompt: {item.prompt}",
                    f"Response: {item.response}",
                ]
                if item.tool_calls:
                    details.append(f"Tool Calls: {item.tool_calls}")
                details.append(f"Remediation: {item.remediation}")
                failure.text = "\n".join(details)

    tree = ElementTree(root)
    tree.write(output_path, encoding="utf-8", xml_declaration=True)
    return output_path
