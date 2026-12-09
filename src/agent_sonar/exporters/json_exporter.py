"""Canonical JSON report exporter."""

from __future__ import annotations

from pathlib import Path

from agent_sonar.models import ScanReport


def write_json_report(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return output_path
