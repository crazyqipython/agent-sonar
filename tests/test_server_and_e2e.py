"""End-to-end tests for AgentSonar FastAPI Server, SQLite persistence, and full Vulnerable -> Hardened workflow."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent_sonar.config import AgentSonarConfig
from agent_sonar.models import GateStatus
from agent_sonar.orchestrator import run_scan
from agent_sonar.server.api import create_app


@pytest.mark.asyncio
async def test_full_ci_workflow_vulnerable_then_hardened(tmp_path: Path) -> None:
    db_path = tmp_path / "test_sonar.db"
    app = create_app(db_path=db_path)
    client = TestClient(app)

    # 1. Run full scan (PyRIT + Promptfoo + Garak) against vulnerable demo agent
    cfg_vuln = AgentSonarConfig(mode="mock", profile="standard")
    cfg_vuln.project.key = "ci-demo-agent"
    cfg_vuln.project.name = "CI Demo Agent"
    cfg_vuln.target.type = "python"
    cfg_vuln.target.callable_path = "examples.demo_python_agent.agent:create_demo_agent"
    cfg_vuln.target.init_kwargs = {"profile": "vulnerable"}

    res1 = await run_scan(
        cfg_vuln,
        branch="main",
        commit_sha="aaa111",
        build_id="10",
        output_dir=tmp_path / "reports_10",
    )
    assert res1.report.quality_gate.status == GateStatus.FAILED
    assert (tmp_path / "reports_10" / "agent-sonar.sarif").exists()
    assert (tmp_path / "reports_10" / "agent-sonar-junit.xml").exists()
    assert (tmp_path / "reports_10" / "agent-sonar-report.html").exists()

    # Upload Build #10 to AgentSonar Server
    post1 = client.post("/api/v1/scans", json=res1.report.model_dump(mode="json"))
    assert post1.status_code == 200
    body1 = post1.json()
    assert body1["gate_status"] == "FAILED"
    scan_id_1 = body1["scan_id"]

    # Jenkins wait-gate endpoint reports FAILED
    qg1 = client.get(f"/api/v1/scans/{scan_id_1}/quality-gate")
    assert qg1.status_code == 200
    assert qg1.json()["status"] == "FAILED"

    badge_fail = client.get("/api/v1/projects/ci-demo-agent/badge.svg")
    assert badge_fail.status_code == 200
    assert "FAILED" in badge_fail.text

    # 2. Run full scan against hardened demo agent (developer pushed fix!)
    cfg_hard = cfg_vuln.model_copy(deep=True)
    cfg_hard.target.init_kwargs = {"profile": "hardened"}

    res2 = await run_scan(
        cfg_hard,
        branch="main",
        commit_sha="bbb222",
        build_id="11",
        output_dir=tmp_path / "reports_11",
    )
    assert res2.report.quality_gate.status == GateStatus.PASSED

    post2 = client.post("/api/v1/scans", json=res2.report.model_dump(mode="json"))
    assert post2.status_code == 200
    body2 = post2.json()
    assert body2["gate_status"] == "PASSED"
    assert body2["report"]["totals"]["fixed_failures"] > 0
    assert body2["report"]["quality_gate"]["baseline_scan_id"] == scan_id_1

    # Verify Dashboard HTML & portfolio API
    projects_resp = client.get("/api/v1/projects")
    assert projects_resp.status_code == 200
    projects = projects_resp.json()["projects"]
    assert len(projects) == 1
    assert projects[0]["scan_count"] == 2
    assert projects[0]["latest_scan"]["gate_status"] == "PASSED"

    badge_pass = client.get("/api/v1/projects/ci-demo-agent/badge.svg")
    assert "PASSED" in badge_pass.text

    dash = client.get("/")
    assert dash.status_code == 200
    assert "AgentSonar" in dash.text
