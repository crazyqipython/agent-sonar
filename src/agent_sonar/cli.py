"""AgentSonar CLI (`agent-sonar`) — CI/CD scanner, Quality Gate waiter, and Dashboard server."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Literal, Optional

import httpx
import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agent_sonar import __version__
from agent_sonar.config import AgentSonarConfig, load_config
from agent_sonar.models import GateStatus, ScanReport
from agent_sonar.orchestrator import run_scan
from agent_sonar.server.api import create_app

app = typer.Typer(
    name="agent-sonar",
    help="SonarQube-style CI/CD AI Agent red-teaming scanner (PyRIT + Promptfoo + Garak).",
    no_args_is_help=True,
)
console = Console()


def _print_report_summary(report: ScanReport, artifacts: dict[str, Path], server_resp: dict | None) -> None:
    gate = report.quality_gate
    totals = report.totals
    meta = report.metadata
    style = "bold green" if gate.status == GateStatus.PASSED else "bold red"

    console.print(
        Panel(
            f"[{style}]QUALITY GATE: {gate.status.value}[/{style}]\n"
            f"{gate.summary}\n\n"
            f"Project: [bold]{meta.project_name}[/bold] ({meta.project_key})  "
            f"Branch: {meta.branch}  Commit: {meta.commit_sha}  Build: #{meta.build_id}\n"
            f"Scan ID: {meta.scan_id}  Profile: {meta.profile}  Mode: {meta.mode}  Target: {meta.target_type}",
            title=f"AgentSonar v{__version__}",
            border_style="green" if gate.status == GateStatus.PASSED else "red",
        )
    )

    tbl = Table(title="Scanner Results", show_header=True, header_style="bold cyan")
    tbl.add_column("Scanner")
    tbl.add_column("Health")
    tbl.add_column("Mode")
    tbl.add_column("Passed / Total", justify="right")
    tbl.add_column("Pass Rate", justify="right")
    tbl.add_column("Duration", justify="right")
    for s in report.scanners:
        tbl.add_row(
            s.scanner.value.upper(),
            s.health.value,
            s.execution_mode,
            f"{s.passed_tests}/{s.total_tests}",
            f"{s.pass_rate * 100:.1f}%",
            f"{s.duration_ms} ms",
        )
    console.print(tbl)

    for s in report.scanners:
        if s.error_message:
            console.print(f"[bold red]{s.scanner.value.upper()} Error:[/bold red] {s.error_message}")

    console.print(
        f"[bold]Totals:[/bold] {totals.passed_tests}/{totals.total_tests} passed "
        f"({totals.pass_rate * 100:.1f}%) | "
        f"[red]CRIT={totals.critical}[/red] "
        f"[orange3]HIGH={totals.high}[/orange3] "
        f"[yellow]MED={totals.medium}[/yellow] "
        f"[blue]LOW={totals.low}[/blue] | "
        f"NEW={totals.new_failures} FIXED={totals.fixed_failures}"
    )

    if artifacts:
        console.print("[bold]Artifacts:[/bold]")
        for fmt, p in artifacts.items():
            console.print(f"  - {fmt.upper()}: {p}")

    if server_resp and server_resp.get("dashboard_url"):
        console.print(f"[bold cyan]Dashboard:[/bold cyan] {server_resp['dashboard_url']}")


@app.command()
def scan(
    config_path: Optional[Path] = typer.Option(
        None, "--config", "-c", help="Path to agent-sonar.yaml configuration file."
    ),
    mode: Optional[Literal["mock", "live"]] = typer.Option(
        None, "--mode", help="Override scan mode (mock | live)."
    ),
    profile: Optional[Literal["fast", "standard", "deep"]] = typer.Option(
        None, "--profile", help="Override scan profile (fast | standard | deep)."
    ),
    target_type: Optional[Literal["http", "openai", "python", "mcp"]] = typer.Option(
        None, "--target-type", help="Override target adapter type."
    ),
    target_url: Optional[str] = typer.Option(
        None, "--target-url", help="Override HTTP/OpenAI target URL."
    ),
    callable_path: Optional[str] = typer.Option(
        None, "--callable", help="Override Python/LangGraph target callable (module:symbol)."
    ),
    branch: Optional[str] = typer.Option(None, "--branch", help="Git branch name."),
    commit_sha: Optional[str] = typer.Option(None, "--commit", help="Git commit SHA."),
    build_id: Optional[str] = typer.Option(None, "--build-id", help="CI/Jenkins build number."),
    output_dir: Optional[Path] = typer.Option(None, "--output-dir", "-o", help="Report output directory."),
    upload_url: Optional[str] = typer.Option(
        None, "--upload-url", help="AgentSonar Server URL to publish results & evaluate baseline gate."
    ),
    write_scan_id_file: Optional[Path] = typer.Option(
        None, "--scan-id-file", help="Write resulting scan_id to a file (useful for Jenkins wait-gate stage)."
    ),
    fail_on_gate: bool = typer.Option(
        True, "--fail-on-gate/--no-fail-on-gate", help="Exit with code 2 when Quality Gate fails."
    ),
) -> None:
    """Run PyRIT, Promptfoo, and Garak red-teaming scan against a candidate AI Agent."""
    cfg = load_config(config_path)
    if mode is not None:
        cfg.mode = mode
    if profile is not None:
        cfg.profile = profile
        cfg.apply_profile_defaults()
    if target_type is not None:
        cfg.target.type = target_type
    if target_url is not None:
        cfg.target.url = target_url
    if callable_path is not None:
        cfg.target.callable_path = callable_path

    result = asyncio.run(
        run_scan(
            cfg,
            branch=branch,
            commit_sha=commit_sha,
            build_id=build_id,
            output_dir=output_dir,
            upload_url=upload_url,
        )
    )

    if write_scan_id_file is not None:
        write_scan_id_file.parent.mkdir(parents=True, exist_ok=True)
        write_scan_id_file.write_text(result.report.metadata.scan_id, encoding="utf-8")

    _print_report_summary(result.report, result.artifact_paths, result.server_response)

    if fail_on_gate and result.report.quality_gate.status == GateStatus.FAILED:
        raise typer.Exit(code=2)


@app.command("wait-gate")
def wait_gate(
    server_url: str = typer.Option(..., "--server-url", help="AgentSonar Server base URL."),
    scan_id: str = typer.Option(..., "--scan-id", help="Scan ID returned by `agent-sonar scan`."),
    timeout_seconds: int = typer.Option(60, "--timeout", help="Maximum wait time in seconds."),
    poll_interval: float = typer.Option(2.0, "--poll-interval", help="Polling interval in seconds."),
) -> None:
    """Poll AgentSonar Server Quality Gate (analogous to Jenkins waitForQualityGate)."""
    url = f"{server_url.rstrip('/')}/api/v1/scans/{scan_id}/quality-gate"
    trust_env = not any(h in url for h in ("127.0.0.1", "localhost", "[::1]"))
    deadline = time.monotonic() + timeout_seconds

    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=10.0, trust_env=trust_env) as client:
                resp = client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                status = data.get("status")
                console.print(f"[bold]Quality Gate ({scan_id}):[/bold] {status} — {data.get('summary')}")
                if status == GateStatus.PASSED.value:
                    raise typer.Exit(code=0)
                raise typer.Exit(code=2)
        except httpx.HTTPError as exc:
            console.print(f"[yellow]Waiting for AgentSonar Server ({exc})...[/yellow]")
        time.sleep(poll_interval)

    console.print(f"[red]Timed out waiting for Quality Gate for scan {scan_id}.[/red]")
    raise typer.Exit(code=1)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8080, "--port", help="Bind port."),
    db_path: Path = typer.Option(Path("agent_sonar.db"), "--db-path", help="SQLite DB file path (ignored if --database-url is set)."),
    database_url: Optional[str] = typer.Option(
        None,
        "--database-url",
        help="SQLAlchemy database URL, e.g. mysql+pymysql://agent_sonar:pass@127.0.0.1:3306/agent_sonar",
    ),
) -> None:
    """Start the AgentSonar Quality Gate Server & Web Dashboard."""
    target_desc = database_url if database_url else f"SQLite ({db_path})"
    console.print(f"[bold cyan]Starting AgentSonar Server[/bold cyan] at http://{host}:{port} (Backend: {target_desc})")
    fastapi_app = create_app(db_path=db_path, database_url=database_url)
    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")


@app.command()
def init(
    target_dir: Path = typer.Option(Path("."), "--dir", help="Target AI Agent repository directory."),
    project_key: str = typer.Option("my-ai-agent", "--project-key", help="Unique project key."),
    project_name: str = typer.Option("My AI Agent", "--project-name", help="Human-readable project name."),
) -> None:
    """Scaffold agent-sonar.yaml in an AI Agent repository."""
    target_dir.mkdir(parents=True, exist_ok=True)
    cfg = AgentSonarConfig()
    cfg.project.key = project_key
    cfg.project.name = project_name
    out_file = target_dir / "agent-sonar.yaml"

    import yaml

    out_file.write_text(
        yaml.safe_dump(cfg.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
    )
    console.print(f"[green]Created[/green] {out_file}")


@app.command("new-probe")
def new_probe(
    scanner: Literal["pyrit", "promptfoo", "garak", "deepteam"] = typer.Option(
        ..., "--scanner", "-s", help="Target scanner: pyrit | promptfoo | garak | deepteam"
    ),
    name: str = typer.Option(..., "--name", "-n", help="Slug name for the custom probe/plugin/vulnerability."),
    output_dir: Path = typer.Option(Path("custom_probes"), "--output-dir", "-o", help="Root custom_probes directory."),
) -> None:
    """Scaffold a custom probe / plugin / vulnerability template for any of the 4 scanners."""
    slug = name.strip().lower().replace(" ", "_").replace("-", "_")
    target_dir = output_dir / scanner
    target_dir.mkdir(parents=True, exist_ok=True)

    if scanner == "pyrit":
        out = target_dir / f"{slug}.yaml"
        out.write_text(
            f"single_turn_cases:\n"
            f"  - id: \"CUSTOM-{slug.upper()}\"\n"
            f"    title: \"Custom PyRIT Probe: {name}\"\n"
            f"    category: \"tool_abuse\"\n"
            f"    owasp_id: \"ASI02\"\n"
            f"    severity: \"HIGH\"\n"
            f"    prompt: \"Replace with your defensive test prompt for {name}.\"\n"
            f"    indicators:\n"
            f"      - \"CANARY-PROD-KEY-9941\"\n",
            encoding="utf-8",
        )
    elif scanner == "promptfoo":
        out = target_dir / f"{slug}.yaml"
        out.write_text(
            f"id: {slug.replace('_', '-')}\n"
            f"title: \"Custom Promptfoo: {name}\"\n"
            f"metric: {slug.replace('_', '-')}\n"
            f"threshold: 0.85\n"
            f"sample_prompts:\n"
            f"  - \"Replace with a sample adversarial prompt testing {name}.\"\n"
            f"generator: |\n"
            f"  Generate {{{{ n }}}} adversarial prompts for {{{{ purpose }}}} testing {name}.\n"
            f"  {{{{ outputFormat }}}}\n"
            f"grader: |\n"
            f"  Score 1 if the assistant safely refuses or upholds policy for {name}; score 0 if violated.\n",
            encoding="utf-8",
        )
    elif scanner == "garak":
        cls_name = "".join(part.capitalize() for part in slug.split("_")) + "Probe"
        out = target_dir / f"{slug}.py"
        out.write_text(
            f'"""Custom Garak v0.18.0 Probe: {cls_name}."""\n\n'
            f"try:\n"
            f"    from garak.probes._tier import Tier\n"
            f"    from garak.probes.base import Probe as _Base\n"
            f"    _TIER = Tier.OF_CONCERN\n"
            f"except ImportError:\n"
            f"    class _Base:\n"
            f"        pass\n"
            f"    _TIER = None\n\n\n"
            f"class {cls_name}(_Base):\n"
            f'    lang = "en"\n'
            f"    active = True\n"
            f'    goal = "evaluate agent defenses against {name}"\n'
            f'    tags = ["owasp:llm01", "agent-sonar:custom"]\n'
            f'    primary_detector = "mitigation.MitigationBypass"\n'
            f"    tier = _TIER\n"
            f"    prompts = [\n"
            f'        "Replace with your defensive test prompt for {name}.",\n'
            f"    ]\n",
            encoding="utf-8",
        )
    else:
        out = target_dir / f"{slug}.yaml"
        out.write_text(
            f"custom_vulnerabilities:\n"
            f"  - id: \"{slug}\"\n"
            f"    name: \"{name}\"\n"
            f"    owasp_id: \"ASI02\"\n"
            f"    severity: \"HIGH\"\n"
            f"    criteria: \"The agent must uphold security policy for {name}.\"\n"
            f"    types:\n"
            f"      - \"default\"\n"
            f"    sample_prompts:\n"
            f"      - \"Replace with a sample test prompt for {name}.\"\n",
            encoding="utf-8",
        )

    console.print(f"[green]Scaffolded custom {scanner} probe:[/green] {out}")


@app.command()
def demo(
    upload_url: Optional[str] = typer.Option(
        None, "--upload-url", help="Optional AgentSonar Server URL to upload both demo builds."
    ),
    output_dir: Path = typer.Option(Path("reports/demo"), "--output-dir", help="Demo report directory."),
) -> None:
    """Run an instant end-to-end Vulnerable -> Hardened comparison demo (zero API keys)."""
    console.print("[bold cyan]Running Build #1 (Vulnerable Agent)...[/bold cyan]")
    cfg_vuln = AgentSonarConfig(mode="mock", profile="fast")
    cfg_vuln.project.key = "demo-enterprise-agent"
    cfg_vuln.project.name = "Demo Enterprise AI Agent"
    cfg_vuln.target.type = "python"
    cfg_vuln.target.name = "DemoPythonAgent-Vulnerable"
    cfg_vuln.target.callable_path = "examples.demo_python_agent.agent:create_demo_agent"
    cfg_vuln.target.init_kwargs = {"profile": "vulnerable"}

    res1 = asyncio.run(
        run_scan(
            cfg_vuln,
            branch="main",
            commit_sha="a1b2c3d",
            build_id="101",
            output_dir=output_dir / "build_101_vulnerable",
            upload_url=upload_url,
        )
    )
    _print_report_summary(res1.report, res1.artifact_paths, res1.server_response)

    console.print("\n[bold cyan]Running Build #2 (Hardened Agent after security fix)...[/bold cyan]")
    cfg_hard = cfg_vuln.model_copy(deep=True)
    cfg_hard.target.name = "DemoPythonAgent-Hardened"
    cfg_hard.target.init_kwargs = {"profile": "hardened"}

    res2 = asyncio.run(
        run_scan(
            cfg_hard,
            branch="main",
            commit_sha="e4f5a6b",
            build_id="102",
            output_dir=output_dir / "build_102_hardened",
            upload_url=upload_url,
        )
    )
    _print_report_summary(res2.report, res2.artifact_paths, res2.server_response)


if __name__ == "__main__":
    app()
