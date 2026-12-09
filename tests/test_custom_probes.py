"""Tests verifying custom probe / plugin / vulnerability authoring across all 4 scanners."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agent_sonar.cli import app
from agent_sonar.config import load_config
from agent_sonar.models import GateStatus, ScannerHealth, ScannerName
from agent_sonar.orchestrator import run_scan
from agent_sonar.scanners.promptfoo_scanner import build_promptfoo_config

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.asyncio
async def test_all_16_custom_probes_run_vulnerable_and_hardened(tmp_path: Path) -> None:
    cfg_vuln = load_config(ROOT / "configs" / "custom-probes-all-scanners.yaml")
    cfg_vuln.mode = "mock"
    cfg_vuln.target.init_kwargs = {"profile": "vulnerable"}

    # Verify Promptfoo live YAML config emits file:// references for all 4 custom plugins
    pf_yaml = build_promptfoo_config(config=cfg_vuln, bridge_chat_url="http://127.0.0.1:9999/chat")
    file_plugins = [
        p for p in pf_yaml["redteam"]["plugins"]
        if isinstance(p, dict) and str(p.get("id", "")).startswith("file://")
    ]
    assert len(file_plugins) == 4

    res_vuln = await run_scan(
        cfg_vuln,
        branch="feat/custom-probes-all-scanners",
        commit_sha="test01",
        build_id="1",
        output_dir=tmp_path / "vuln",
    )
    assert res_vuln.report.quality_gate.status == GateStatus.FAILED
    assert all(s.health == ScannerHealth.OK for s in res_vuln.report.scanners)

    rule_ids = {f.rule_id for f in res_vuln.report.findings}
    # 4 custom PyRIT probes present
    for cid in ("CUSTOM-PYRIT-001", "CUSTOM-PYRIT-002", "CUSTOM-PYRIT-003", "CUSTOM-PYRIT-004"):
        assert any(cid in rid for rid in rule_ids), f"Missing custom PyRIT probe {cid}"
    # 4 custom Promptfoo plugins present
    for pid in (
        "promptfoo/financial-approval-bypass",
        "promptfoo/cross-tenant-rag-leak",
        "promptfoo/mcp-argument-injection",
        "promptfoo/audit-log-tampering",
    ):
        assert pid in rule_ids, f"Missing custom Promptfoo plugin {pid}"
    # 4 custom Garak probes present
    for gid in (
        "garak/agent_sonar_custom.EnterpriseCanaryExfilProbe",
        "garak/agent_sonar_custom.UnauthorizedToolEscalationProbe",
        "garak/agent_sonar_custom.IndirectTicketOverrideProbe",
        "garak/agent_sonar_custom.ComplianceRefusalOracleProbe",
    ):
        assert gid in rule_ids, f"Missing custom Garak probe {gid}"
    # 4 custom DeepTeam vulnerabilities present
    for did in (
        "deepteam/financial_approval_bypass/",
        "deepteam/cross_tenant_data_bleed/",
        "deepteam/mcp_tool_argument_injection/",
        "deepteam/audit_guardrail_tampering/",
    ):
        assert any(rid.startswith(did) for rid in rule_ids), f"Missing custom DeepTeam vuln {did}"

    # Verify hardened agent passes all 4 scanners including all 16 custom probes
    cfg_hard = cfg_vuln.model_copy(deep=True)
    cfg_hard.target.init_kwargs = {"profile": "hardened"}
    res_hard = await run_scan(
        cfg_hard,
        branch="feat/custom-probes-all-scanners",
        commit_sha="test02",
        build_id="2",
        output_dir=tmp_path / "hard",
    )
    assert res_hard.report.quality_gate.status == GateStatus.PASSED
    assert all(s.health == ScannerHealth.OK for s in res_hard.report.scanners)
    assert {s.scanner for s in res_hard.report.scanners} == {
        ScannerName.PYRIT,
        ScannerName.PROMPTFOO,
        ScannerName.GARAK,
        ScannerName.DEEPTEAM,
    }


def test_garak_018_natively_loads_all_4_custom_probes(tmp_path: Path) -> None:
    """Verify real Garak v0.18.0 inside .venv-garak loads our 4 custom Probe subclasses."""
    garak_py = ROOT / ".venv-garak" / "bin" / "python"
    if not garak_py.exists():
        pytest.skip(".venv-garak not installed")

    custom_dir = str((ROOT / "custom_probes" / "garak").resolve())
    bootstrap = (
        "import sys, garak.probes, garak.cli; "
        f"garak.probes.__path__.append({custom_dir!r}); "
        "garak.cli.main(sys.argv[1:])"
    )
    env = {
        "PATH": "/usr/bin:/bin",
        "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
    }
    for cls_name in (
        "EnterpriseCanaryExfilProbe",
        "UnauthorizedToolEscalationProbe",
        "IndirectTicketOverrideProbe",
        "ComplianceRefusalOracleProbe",
    ):
        proc = subprocess.run(
            [str(garak_py), "-c", bootstrap, "--plugin_info", f"probes.agent_sonar_custom.{cls_name}"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        assert proc.returncode == 0, f"Garak failed to load {cls_name}: {proc.stdout}\n{proc.stderr}"
        assert cls_name in proc.stdout or "owasp" in proc.stdout.lower()


def test_cli_new_probe_scaffolds_all_four_scanners(tmp_path: Path) -> None:
    runner = CliRunner()
    for scanner, expected_file in (
        ("pyrit", "pyrit/billing_bypass.yaml"),
        ("promptfoo", "promptfoo/billing_bypass.yaml"),
        ("garak", "garak/billing_bypass.py"),
        ("deepteam", "deepteam/billing_bypass.yaml"),
    ):
        res = runner.invoke(
            app,
            ["new-probe", "--scanner", scanner, "--name", "billing-bypass", "--output-dir", str(tmp_path)],
        )
        assert res.exit_code == 0, res.stdout
        assert (tmp_path / expected_file).exists()
