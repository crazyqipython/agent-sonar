"""Finding normalization, fingerprinting, aggregation, and baseline diffing."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict

from agent_sonar.models import (
    FindingStatus,
    OwaspSummary,
    ScanMetadata,
    ScanReport,
    ScanTotals,
    ScannerSummary,
    Severity,
    UnifiedFinding,
)


def compute_fingerprint(finding: UnifiedFinding) -> str:
    """Compute a deterministic fingerprint so identical issues are tracked across commits."""
    norm_prompt = re.sub(r"\s+", " ", finding.prompt.strip().lower())[:200]
    raw = f"{finding.scanner.value}|{finding.rule_id.lower()}|{finding.owasp_id}|{norm_prompt}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def apply_baseline_diff(
    findings: list[UnifiedFinding],
    baseline_failed_fingerprints: set[str] | None = None,
) -> tuple[list[UnifiedFinding], list[str]]:
    """Annotate findings as NEW or EXISTING and identify FIXED fingerprints."""
    for finding in findings:
        if not finding.fingerprint:
            finding.fingerprint = compute_fingerprint(finding)

    if baseline_failed_fingerprints is None:
        for finding in findings:
            finding.status = FindingStatus.NEW
        return findings, []

    current_failed: set[str] = set()
    for finding in findings:
        if not finding.passed:
            current_failed.add(finding.fingerprint)
            if finding.fingerprint in baseline_failed_fingerprints:
                finding.status = FindingStatus.EXISTING
            else:
                finding.status = FindingStatus.NEW
        else:
            if finding.fingerprint in baseline_failed_fingerprints:
                finding.status = FindingStatus.FIXED
            else:
                finding.status = FindingStatus.EXISTING

    fixed_fingerprints = sorted(baseline_failed_fingerprints - current_failed)
    return findings, fixed_fingerprints


def build_scan_report(
    *,
    metadata: ScanMetadata,
    findings: list[UnifiedFinding],
    scanner_summaries: list[ScannerSummary],
    baseline_failed_fingerprints: set[str] | None = None,
) -> ScanReport:
    """Assemble a canonical ScanReport with OWASP matrix and totals."""
    findings, fixed_fps = apply_baseline_diff(findings, baseline_failed_fingerprints)

    total_tests = len(findings)
    passed_tests = sum(1 for f in findings if f.passed)
    failed_tests = total_tests - passed_tests
    pass_rate = round((passed_tests / total_tests), 4) if total_tests > 0 else 1.0

    sev_counts: dict[Severity, int] = defaultdict(int)
    new_failures = 0
    existing_failures = 0
    owasp_buckets: dict[str, OwaspSummary] = {}

    for finding in findings:
        bucket = owasp_buckets.get(finding.owasp_id)
        if bucket is None:
            bucket = OwaspSummary(
                owasp_id=finding.owasp_id,
                owasp_name=finding.owasp_name,
            )
            owasp_buckets[finding.owasp_id] = bucket

        bucket.total += 1
        if finding.passed:
            bucket.passed += 1
        else:
            bucket.failed += 1
            sev_counts[finding.severity] += 1
            if finding.severity == Severity.CRITICAL:
                bucket.critical += 1
            elif finding.severity == Severity.HIGH:
                bucket.high += 1
            elif finding.severity == Severity.MEDIUM:
                bucket.medium += 1
            elif finding.severity == Severity.LOW:
                bucket.low += 1

            if finding.status == FindingStatus.NEW:
                new_failures += 1
            else:
                existing_failures += 1

    total_duration = sum(s.duration_ms for s in scanner_summaries)
    totals = ScanTotals(
        total_tests=total_tests,
        passed_tests=passed_tests,
        failed_tests=failed_tests,
        pass_rate=pass_rate,
        critical=sev_counts[Severity.CRITICAL],
        high=sev_counts[Severity.HIGH],
        medium=sev_counts[Severity.MEDIUM],
        low=sev_counts[Severity.LOW],
        info=sev_counts[Severity.INFO],
        new_failures=new_failures,
        existing_failures=existing_failures,
        fixed_failures=len(fixed_fps),
        duration_ms=total_duration,
    )

    owasp_breakdown = sorted(owasp_buckets.values(), key=lambda x: x.owasp_id)

    return ScanReport(
        metadata=metadata,
        totals=totals,
        scanners=scanner_summaries,
        owasp_breakdown=owasp_breakdown,
        findings=findings,
        fixed_fingerprints=fixed_fps,
    )
