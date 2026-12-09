"""FastAPI Quality Gate Server & Dashboard REST API."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

from agent_sonar import __version__
from agent_sonar.core.normalizer import build_scan_report
from agent_sonar.core.quality_gate import evaluate_quality_gate
from agent_sonar.models import QualityGatePolicy, ScanReport
from agent_sonar.server.db import AgentSonarDB


def _render_badge_svg(label: str, value: str, color: str) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="184" height="22" role="img" aria-label="{label}: {value}">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".15"/><stop offset="1" stop-opacity=".15"/></linearGradient>
  <clipPath id="r"><rect width="184" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="102" height="22" fill="#1e293b"/>
    <rect x="102" width="82" height="22" fill="{color}"/>
    <rect width="184" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="600">
    <text x="51" y="15">{label}</text>
    <text x="143" y="15">{value}</text>
  </g>
</svg>"""


def create_app(
    db_path: str | Path | None = None,
    api_token: str | None = None,
    database_url: str | None = None,
) -> FastAPI:
    resolved_url = database_url or os.environ.get("AGENT_SONAR_DATABASE_URL") or None
    resolved_db = db_path or os.environ.get("AGENT_SONAR_DB_PATH", "agent_sonar.db")
    expected_token = api_token if api_token is not None else os.environ.get("AGENT_SONAR_TOKEN", "")
    db = AgentSonarDB(db_path=resolved_db, database_url=resolved_url)
    static_dir = Path(__file__).resolve().parent / "static"

    app = FastAPI(
        title="AgentSonar Quality Gate Server",
        version=__version__,
        description="SonarQube-style CI/CD security dashboard and Quality Gate API for AI Agents",
    )
    app.state.db = db

    def _check_auth(authorization: str | None) -> None:
        if not expected_token:
            return
        if not authorization or authorization.strip() != f"Bearer {expected_token}":
            raise HTTPException(status_code=401, detail="Invalid or missing bearer token.")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__, "db_backend": db.backend_name}

    @app.get("/", response_class=HTMLResponse)
    async def dashboard_ui() -> HTMLResponse:
        index_path = static_dir / "index.html"
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.post("/api/v1/scans")
    async def ingest_scan(
        report: ScanReport,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        meta = report.metadata
        proj = db.ensure_project(
            project_key=meta.project_key,
            name=meta.project_name,
            default_branch="main",
        )
        policy = db.get_project_policy(meta.project_key)
        baseline_scan_id, baseline_fps = db.get_latest_baseline_scan(
            meta.project_key,
            default_branch=proj["default_branch"],
        )

        # Re-normalize against baseline & compute authoritative Quality Gate verdict
        authoritative = build_scan_report(
            metadata=meta,
            findings=report.findings,
            scanner_summaries=report.scanners,
            baseline_failed_fingerprints=baseline_fps,
        )
        authoritative.quality_gate = evaluate_quality_gate(
            authoritative,
            policy,
            baseline_scan_id=baseline_scan_id,
        )
        db.save_scan(authoritative)

        base_url = str(request.base_url).rstrip("/")
        return {
            "scan_id": authoritative.metadata.scan_id,
            "project_key": authoritative.metadata.project_key,
            "gate_status": authoritative.quality_gate.status.value,
            "summary": authoritative.quality_gate.summary,
            "dashboard_url": f"{base_url}/#scan/{authoritative.metadata.scan_id}",
            "report": authoritative.model_dump(mode="json"),
        }

    @app.get("/api/v1/projects")
    async def list_projects() -> dict[str, Any]:
        return {"projects": db.list_projects()}

    @app.get("/api/v1/projects/{project_key}/scans")
    async def list_project_scans(project_key: str, limit: int = 30) -> dict[str, Any]:
        return {
            "project_key": project_key,
            "quality_gate": db.get_project_policy(project_key).model_dump(mode="json"),
            "scans": db.list_project_scans(project_key, limit=limit),
        }

    @app.put("/api/v1/projects/{project_key}/quality-gate")
    async def update_quality_gate(
        project_key: str,
        policy: QualityGatePolicy,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        updated = db.update_project_policy(project_key, policy)
        if not updated:
            raise HTTPException(status_code=404, detail=f"Project '{project_key}' not found.")
        return {"project_key": project_key, "quality_gate": policy.model_dump(mode="json")}

    @app.get("/api/v1/scans/{scan_id}")
    async def get_scan(scan_id: str) -> dict[str, Any]:
        report = db.get_scan_report(scan_id)
        if report is None:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return report.model_dump(mode="json")

    @app.get("/api/v1/scans/{scan_id}/quality-gate")
    async def get_scan_quality_gate(scan_id: str) -> dict[str, Any]:
        report = db.get_scan_report(scan_id)
        if report is None:
            raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
        return {
            "scan_id": scan_id,
            "project_key": report.metadata.project_key,
            "status": report.quality_gate.status.value,
            "summary": report.quality_gate.summary,
            "conditions": [c.model_dump(mode="json") for c in report.quality_gate.conditions],
            "totals": report.totals.model_dump(mode="json"),
        }

    @app.get("/api/v1/projects/{project_key}/badge.svg")
    async def project_badge(project_key: str) -> Response:
        status = db.get_latest_project_gate_status(project_key)
        if status == "PASSED":
            svg = _render_badge_svg("AgentSonar", "PASSED", "#059669")
        elif status == "FAILED":
            svg = _render_badge_svg("AgentSonar", "FAILED", "#dc2626")
        else:
            svg = _render_badge_svg("AgentSonar", "NO SCANS", "#64748b")
        return Response(content=svg, media_type="image/svg+xml")

    return app
