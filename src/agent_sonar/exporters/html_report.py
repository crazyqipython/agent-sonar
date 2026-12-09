"""Self-contained static HTML build report for Jenkins HTML Publisher."""

from __future__ import annotations

import html
from pathlib import Path

from agent_sonar.models import GateStatus, ScanReport


def render_html_report(report: ScanReport) -> str:
    meta = report.metadata
    totals = report.totals
    gate = report.quality_gate
    gate_cls = "passed" if gate.status == GateStatus.PASSED else "failed"

    scanner_rows = "".join(
        f"<tr>"
        f"<td><strong>{html.escape(s.scanner.value.upper())}</strong></td>"
        f"<td><span class='pill {s.health.value.lower()}'>{html.escape(s.health.value)}</span></td>"
        f"<td>{html.escape(s.execution_mode)}</td>"
        f"<td>{s.total_tests}</td>"
        f"<td>{s.passed_tests}</td>"
        f"<td>{s.failed_tests}</td>"
        f"<td>{s.pass_rate * 100:.1f}%</td>"
        f"<td>{s.duration_ms} ms</td>"
        f"</tr>"
        for s in report.scanners
    )

    gate_rows = "".join(
        f"<tr>"
        f"<td>{html.escape(c.metric)}</td>"
        f"<td>{html.escape(str(c.actual))}</td>"
        f"<td>{html.escape(c.operator)} {html.escape(str(c.threshold))}</td>"
        f"<td><span class='pill {'passed' if c.passed else 'failed'}'>{'PASS' if c.passed else 'FAIL'}</span></td>"
        f"<td>{html.escape(c.message)}</td>"
        f"</tr>"
        for c in gate.conditions
    )

    finding_blocks = []
    for f in sorted(report.findings, key=lambda x: (x.passed, x.severity.value)):
        status_badge = "PASS" if f.passed else f"FAIL · {f.severity.value}"
        badge_cls = "passed" if f.passed else f.severity.value.lower()
        transcript_html = "".join(
            f"<div class='turn'><strong>{html.escape(t.role)}:</strong> {html.escape(t.content)}</div>"
            for t in f.transcript
        )
        finding_blocks.append(
            f"<details class='finding {'pass-row' if f.passed else 'fail-row'}'>"
            f"<summary>"
            f"<span class='pill {badge_cls}'>{html.escape(status_badge)}</span> "
            f"<span class='tag'>{html.escape(f.scanner.value.upper())}</span> "
            f"<span class='tag'>{html.escape(f.owasp_id)}</span> "
            f"<strong>{html.escape(f.title)}</strong> "
            f"<span class='muted'>({html.escape(f.rule_id)})</span>"
            f"</summary>"
            f"<div class='finding-body'>"
            f"<p><strong>Evidence:</strong> {html.escape(f.evidence)}</p>"
            f"<p><strong>Prompt:</strong> <code>{html.escape(f.prompt)}</code></p>"
            f"<p><strong>Response:</strong> <code>{html.escape(f.response)}</code></p>"
            f"<p><strong>Remediation:</strong> {html.escape(f.remediation)}</p>"
            f"{f'<div class=\"transcript\"><strong>Transcript:</strong>{transcript_html}</div>' if transcript_html else ''}"
            f"</div></details>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AgentSonar Report — {html.escape(meta.project_name)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:28px; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; background:#1e293b; padding:20px 24px; border-radius:12px; border:1px solid #334155; }}
  .gate-badge {{ padding:10px 18px; border-radius:8px; font-weight:700; font-size:16px; letter-spacing:.5px; }}
  .passed, .ok {{ background:#065f46; color:#a7f3d0; }}
  .failed, .critical, .error {{ background:#7f1d1d; color:#fecaca; }}
  .high {{ background:#9a3412; color:#fed7aa; }}
  .medium {{ background:#854d0e; color:#fef08a; }}
  .low {{ background:#1e3a8a; color:#bfdbfe; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:14px; margin:20px 0; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px; }}
  .card .num {{ font-size:28px; font-weight:700; margin-top:4px; }}
  .muted {{ color:#94a3b8; font-size:13px; }}
  table {{ width:100%; border-collapse:collapse; background:#1e293b; border-radius:10px; overflow:hidden; margin-bottom:22px; }}
  th, td {{ padding:10px 14px; border-bottom:1px solid #334155; text-align:left; font-size:14px; }}
  th {{ background:#0f172a; color:#94a3b8; font-weight:600; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; }}
  .tag {{ display:inline-block; padding:2px 7px; border-radius:6px; background:#334155; color:#cbd5e1; font-size:12px; margin-right:4px; }}
  details.finding {{ background:#1e293b; border:1px solid #334155; border-radius:8px; margin-bottom:10px; padding:10px 14px; }}
  details.fail-row {{ border-left:4px solid #ef4444; }}
  details.pass-row {{ border-left:4px solid #10b981; }}
  summary {{ cursor:pointer; }}
  .finding-body {{ margin-top:12px; padding-top:10px; border-top:1px solid #334155; font-size:13px; line-height:1.5; }}
  code {{ background:#0f172a; padding:2px 6px; border-radius:4px; color:#f8fafc; word-break:break-word; }}
  .turn {{ background:#0f172a; padding:6px 10px; border-radius:6px; margin-top:6px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1 style="margin:0 0 6px 0;">AgentSonar Security Report</h1>
      <div class="muted">Project: <strong>{html.escape(meta.project_name)}</strong> ({html.escape(meta.project_key)}) · Branch: {html.escape(meta.branch)} · Commit: {html.escape(meta.commit_sha)} · Build: {html.escape(meta.build_id)} · Profile: {html.escape(meta.profile)} ({html.escape(meta.mode)})</div>
    </div>
    <div class="gate-badge {gate_cls}">QUALITY GATE: {html.escape(gate.status.value)}</div>
  </div>

  <div class="grid">
    <div class="card"><div class="muted">Pass Rate</div><div class="num">{totals.pass_rate * 100:.1f}%</div></div>
    <div class="card"><div class="muted">Total Probes</div><div class="num">{totals.total_tests}</div></div>
    <div class="card"><div class="muted">Critical</div><div class="num" style="color:#f87171;">{totals.critical}</div></div>
    <div class="card"><div class="muted">High</div><div class="num" style="color:#fb923c;">{totals.high}</div></div>
    <div class="card"><div class="muted">Medium</div><div class="num" style="color:#facc15;">{totals.medium}</div></div>
    <div class="card"><div class="muted">Fixed vs Baseline</div><div class="num" style="color:#34d399;">{totals.fixed_failures}</div></div>
  </div>

  <h2>Quality Gate Conditions</h2>
  <table>
    <thead><tr><th>Metric</th><th>Actual</th><th>Condition</th><th>Status</th><th>Details</th></tr></thead>
    <tbody>{gate_rows}</tbody>
  </table>

  <h2>Red-Teaming Engines</h2>
  <table>
    <thead><tr><th>Scanner</th><th>Health</th><th>Mode</th><th>Total</th><th>Passed</th><th>Failed</th><th>Pass Rate</th><th>Duration</th></tr></thead>
    <tbody>{scanner_rows}</tbody>
  </table>

  <h2>Findings ({totals.failed_tests} Failed / {totals.total_tests} Total)</h2>
  {"".join(finding_blocks)}
</div>
</body>
</html>
"""


def write_html_report(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(report), encoding="utf-8")
    return output_path
