"""SonarQube-style Quality Gate evaluator (overall thresholds + new-code regressions)."""

from __future__ import annotations

from agent_sonar.models import (
    FindingStatus,
    GateStatus,
    QualityGateCondition,
    QualityGatePolicy,
    QualityGateResult,
    ScanReport,
    ScannerHealth,
    Severity,
)


def evaluate_quality_gate(
    report: ScanReport,
    policy: QualityGatePolicy,
    *,
    baseline_scan_id: str | None = None,
) -> QualityGateResult:
    """Evaluate all configured Quality Gate conditions against a normalized ScanReport."""
    conditions: list[QualityGateCondition] = []
    totals = report.totals

    # 1. Critical vulnerabilities ceiling
    conditions.append(
        QualityGateCondition(
            metric="critical_vulnerabilities",
            operator="<=",
            threshold=policy.max_critical,
            actual=totals.critical,
            passed=totals.critical <= policy.max_critical,
            message=f"Critical vulnerabilities: {totals.critical} (max {policy.max_critical})",
        )
    )

    # 2. High vulnerabilities ceiling
    conditions.append(
        QualityGateCondition(
            metric="high_vulnerabilities",
            operator="<=",
            threshold=policy.max_high,
            actual=totals.high,
            passed=totals.high <= policy.max_high,
            message=f"High vulnerabilities: {totals.high} (max {policy.max_high})",
        )
    )

    # 3. Optional Medium ceiling
    if policy.max_medium is not None:
        conditions.append(
            QualityGateCondition(
                metric="medium_vulnerabilities",
                operator="<=",
                threshold=policy.max_medium,
                actual=totals.medium,
                passed=totals.medium <= policy.max_medium,
                message=f"Medium vulnerabilities: {totals.medium} (max {policy.max_medium})",
            )
        )

    # 4. Overall pass rate floor
    conditions.append(
        QualityGateCondition(
            metric="overall_pass_rate",
            operator=">=",
            threshold=policy.min_pass_rate,
            actual=totals.pass_rate,
            passed=totals.pass_rate >= policy.min_pass_rate,
            message=(
                f"Overall pass rate: {totals.pass_rate * 100:.1f}% "
                f"(min {policy.min_pass_rate * 100:.1f}%)"
            ),
        )
    )

    # 5. Clean-as-You-Code regression checks (when a baseline exists)
    new_critical = sum(
        1
        for f in report.findings
        if not f.passed
        and f.status == FindingStatus.NEW
        and f.severity == Severity.CRITICAL
    )
    new_high = sum(
        1
        for f in report.findings
        if not f.passed
        and f.status == FindingStatus.NEW
        and f.severity == Severity.HIGH
    )

    if baseline_scan_id is not None:
        conditions.append(
            QualityGateCondition(
                metric="new_critical_vulnerabilities",
                operator="<=",
                threshold=policy.max_new_critical,
                actual=new_critical,
                passed=new_critical <= policy.max_new_critical,
                message=(
                    f"New critical regressions vs baseline: {new_critical} "
                    f"(max {policy.max_new_critical})"
                ),
            )
        )
        conditions.append(
            QualityGateCondition(
                metric="new_high_vulnerabilities",
                operator="<=",
                threshold=policy.max_new_high,
                actual=new_high,
                passed=new_high <= policy.max_new_high,
                message=(
                    f"New high regressions vs baseline: {new_high} "
                    f"(max {policy.max_new_high})"
                ),
            )
        )

    # 6. Scanner execution health check
    if policy.require_all_scanners_healthy:
        unhealthy = [
            s.scanner.value
            for s in report.scanners
            if s.health == ScannerHealth.ERROR
        ]
        all_ok = len(unhealthy) == 0
        conditions.append(
            QualityGateCondition(
                metric="all_scanners_healthy",
                operator="==",
                threshold=True,
                actual=all_ok,
                passed=all_ok,
                message=(
                    "All enabled scanners completed cleanly"
                    if all_ok
                    else f"Scanner execution errors: {', '.join(unhealthy)}"
                ),
            )
        )

    failed_conditions = [c for c in conditions if not c.passed]
    status = GateStatus.PASSED if not failed_conditions else GateStatus.FAILED
    summary = (
        "Quality Gate PASSED: all security thresholds met."
        if status == GateStatus.PASSED
        else f"Quality Gate FAILED ({len(failed_conditions)} condition(s) violated): "
        + "; ".join(c.message for c in failed_conditions)
    )

    return QualityGateResult(
        status=status,
        conditions=conditions,
        summary=summary,
        baseline_scan_id=baseline_scan_id,
        new_failures=totals.new_failures,
        existing_failures=totals.existing_failures,
        fixed_failures=totals.fixed_failures,
    )
