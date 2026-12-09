"""Generate the executive PowerPoint deck for AgentSonar (`docs/AgentSonar_CI_CD_RedTeaming_Demo.pptx`)."""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

# Theme palette (SonarQube-inspired Dark DevSecOps)
BG_DARK = RGBColor(0x0B, 0x11, 0x20)
SURFACE = RGBColor(0x13, 0x1C, 0x31)
SURFACE_ALT = RGBColor(0x1B, 0x26, 0x40)
BORDER = RGBColor(0x27, 0x35, 0x54)
TEXT_LIGHT = RGBColor(0xF1, 0xF5, 0xF9)
TEXT_MUTED = RGBColor(0x94, 0xA3, 0xB8)
CYAN = RGBColor(0x38, 0xBD, 0xF8)
EMERALD = RGBColor(0x10, 0xB9, 0x81)
RED = RGBColor(0xEF, 0x44, 0x44)
ORANGE = RGBColor(0xF9, 0x73, 0x16)
PURPLE = RGBColor(0xA8, 0x55, 0xF7)
YELLOW = RGBColor(0xEA, 0xB3, 0x08)

FONT_FAMILY = "Calibri"


def _set_bg(slide, color: RGBColor = BG_DARK) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = color


def _add_rect(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    *,
    fill_color: RGBColor = SURFACE,
    border_color: RGBColor | None = BORDER,
    border_pt: float = 1.0,
    rounded: bool = True,
):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(
        shape_type, Inches(left), Inches(top), Inches(width), Inches(height)
    )
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill_color
    if border_color is not None:
        shape.line.color.rgb = border_color
        shape.line.width = Pt(border_pt)
    else:
        shape.line.fill.background()
    if rounded and shape.adjustments:
        shape.adjustments[0] = 0.06
    return shape


def _add_text(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    text: str,
    *,
    size: int = 14,
    bold: bool = False,
    color: RGBColor = TEXT_LIGHT,
    align: PP_ALIGN = PP_ALIGN.LEFT,
):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Pt(4)
    tf.margin_right = Pt(4)
    tf.margin_top = Pt(2)
    tf.margin_bottom = Pt(2)
    p = tf.paragraphs[0]
    p.alignment = align
    run = p.add_run()
    run.text = text
    run.font.name = FONT_FAMILY
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return tb


def _add_bullets(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    items: list[tuple[str, str]],
    *,
    size: int = 13,
    bullet_color: RGBColor = CYAN,
):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    for idx, (lead, body) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(7)
        r0 = p.add_run()
        r0.text = "▪ "
        r0.font.name = FONT_FAMILY
        r0.font.size = Pt(size)
        r0.font.bold = True
        r0.font.color.rgb = bullet_color

        if lead:
            r1 = p.add_run()
            r1.text = lead + " "
            r1.font.name = FONT_FAMILY
            r1.font.size = Pt(size)
            r1.font.bold = True
            r1.font.color.rgb = TEXT_LIGHT

        r2 = p.add_run()
        r2.text = body
        r2.font.name = FONT_FAMILY
        r2.font.size = Pt(size)
        r2.font.color.rgb = TEXT_MUTED
    return tb


def _add_header(slide, title: str, subtitle: str, slide_num: int, total_slides: int) -> None:
    _set_bg(slide)
    # Top accent line
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(13.333), Inches(0.06))
    bar.fill.solid()
    bar.fill.fore_color.rgb = CYAN
    bar.line.fill.background()

    _add_text(slide, 0.6, 0.28, 10.5, 0.48, title, size=26, bold=True, color=TEXT_LIGHT)
    _add_text(slide, 0.6, 0.78, 11.2, 0.35, subtitle, size=13, color=TEXT_MUTED)
    _add_text(
        slide,
        11.6,
        0.32,
        1.2,
        0.35,
        f"{slide_num:02d} / {total_slides:02d}",
        size=12,
        bold=True,
        color=CYAN,
        align=PP_ALIGN.RIGHT,
    )
    # Subtle footer
    _add_text(
        slide,
        0.6,
        7.12,
        12.1,
        0.28,
        "AgentSonar v0.1.0  ·  CI/CD AI Agent Red-Teaming Platform (PyRIT 1.2+ · Promptfoo · Garak · MariaDB)",
        size=10,
        color=RGBColor(0x64, 0x74, 0x8B),
    )


def _add_badge(slide, left: float, top: float, width: float, text: str, color: RGBColor) -> None:
    pill = _add_rect(
        slide, left, top, width, 0.34, fill_color=SURFACE_ALT, border_color=color, border_pt=1.2
    )
    tf = pill.text_frame
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = text
    r.font.name = FONT_FAMILY
    r.font.size = Pt(11)
    r.font.bold = True
    r.font.color.rgb = color


def _style_table(table, col_widths: list[float], headers: list[str], rows: list[list[str]]) -> None:
    for idx, w in enumerate(col_widths):
        table.columns[idx].width = Inches(w)

    for c_idx, h_text in enumerate(headers):
        cell = table.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = SURFACE_ALT
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = cell.text_frame.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT
        r = p.add_run()
        r.text = h_text
        r.font.name = FONT_FAMILY
        r.font.size = Pt(12)
        r.font.bold = True
        r.font.color.rgb = CYAN

    for r_idx, row_vals in enumerate(rows, start=1):
        bg_col = SURFACE if r_idx % 2 == 1 else RGBColor(0x0F, 0x17, 0x2A)
        for c_idx, val in enumerate(row_vals):
            cell = table.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg_col
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT
            r = p.add_run()
            r.text = val
            r.font.name = FONT_FAMILY
            r.font.size = Pt(11)
            r.font.bold = c_idx == 0
            r.font.color.rgb = TEXT_LIGHT if c_idx == 0 else TEXT_MUTED


def build_presentation(output_path: Path, dashboard_image: Path | None = None) -> Path:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]
    total_slides = 10

    # =========================================================================
    # SLIDE 1: COVER
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    _set_bg(s1)
    accent = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0), Inches(0), Inches(0.18), Inches(7.5))
    accent.fill.solid()
    accent.fill.fore_color.rgb = CYAN
    accent.line.fill.background()

    _add_badge(s1, 0.85, 1.15, 3.1, "DEVSECOPS FOR AI AGENTS", CYAN)
    _add_text(s1, 0.85, 1.75, 11.4, 1.1, "AgentSonar", size=54, bold=True, color=TEXT_LIGHT)
    _add_text(
        s1,
        0.85,
        2.82,
        10.8,
        0.9,
        "SonarQube-Style CI/CD Red-Teaming & Quality Gate Platform",
        size=26,
        bold=True,
        color=CYAN,
    )
    _add_text(
        s1,
        0.85,
        3.65,
        10.5,
        0.8,
        "Automated vulnerability scanning on every Git push and Jenkins build using Microsoft PyRIT 1.2+, "
        "Promptfoo, and NVIDIA Garak — backed by MariaDB and OWASP LLM/Agentic Quality Gates.",
        size=16,
        color=TEXT_MUTED,
    )

    badges = [
        ("PyRIT 1.2+", CYAN),
        ("Promptfoo", EMERALD),
        ("Garak v0.18", PURPLE),
        ("Jenkins CI/CD", ORANGE),
        ("MariaDB 11.4", YELLOW),
    ]
    for idx, (label, col) in enumerate(badges):
        _add_badge(s1, 0.85 + idx * 2.15, 5.1, 1.95, label, col)

    _add_text(
        s1,
        0.85,
        6.55,
        11.5,
        0.4,
        "Architecture, Live Verification Results & Production Scalability Blueprint  ·  December 2026",
        size=12,
        color=RGBColor(0x64, 0x74, 0x8B),
    )

    # =========================================================================
    # SLIDE 2: WHY AGENTSONAR (PROBLEM & SONARQUBE ANALOGY)
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    _add_header(
        s2,
        "Why Traditional CI/CD Security Misses AI Agent Risks",
        "Static code scanners check syntax, not prompt injection, tool abuse, or multi-turn social engineering.",
        2,
        total_slides,
    )

    # Left card: Gap in Traditional CI
    _add_rect(s2, 0.6, 1.4, 5.8, 5.3, fill_color=SURFACE, border_color=RED, border_pt=1.3)
    _add_text(s2, 0.9, 1.62, 5.2, 0.4, "The Blind Spot in Traditional CI/CD", size=19, bold=True, color=RED)
    _add_bullets(
        s2,
        0.9,
        2.15,
        5.2,
        4.3,
        [
            ("Dynamic Agent Behavior:", "System prompt changes, new tools, or model swaps alter security posture without touching application logic."),
            ("Agentic Attack Surface:", "Coding and enterprise agents execute shell commands, read workspace secrets, and invoke MCP tools."),
            ("Fragmented Red-Team Tools:", "PyRIT, Promptfoo, and Garak have separate targets, schemas, and Python/Node dependencies."),
            ("Manual Pre-Release Audits:", "One-off red-teaming misses regressions introduced on the next PR."),
        ],
        size=14,
        bullet_color=RED,
    )

    # Right card: AgentSonar Solution (Jenkins + SonarQube model)
    _add_rect(s2, 6.9, 1.4, 5.8, 5.3, fill_color=SURFACE, border_color=EMERALD, border_pt=1.3)
    _add_text(s2, 7.2, 1.62, 5.2, 0.4, "AgentSonar: SonarQube for AI Agents", size=19, bold=True, color=EMERALD)
    _add_bullets(
        s2,
        7.2,
        2.15,
        5.2,
        4.3,
        [
            ("Shift-Left CI Gate:", "Runs automatically in Jenkins on every push/PR; blocks publish with exit code 2 when Quality Gate fails."),
            ("Unified Target Bridge:", "One local proxy connects all 3 engines to HTTP, OpenAI, Python/LangGraph, and MCP agents."),
            ("Clean-as-You-Code Diffing:", "Fingerprints findings across commits to separate NEW regressions from EXISTING and FIXED issues."),
            ("Executive Visibility:", "Central FastAPI + MariaDB dashboard with trend charts, OWASP matrix, SARIF/JUnit exports, and SVG badges."),
        ],
        size=14,
        bullet_color=EMERALD,
    )

    # =========================================================================
    # SLIDE 3: END-TO-END CI/CD WORKFLOW
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    _add_header(
        s3,
        "End-to-End Jenkins CI/CD Workflow",
        "Six automated stages from Git push to Quality Gate enforcement and release promotion.",
        3,
        total_slides,
    )

    stages = [
        ("1. Git Push", "Agent repo + agent-sonar.yaml triggers Jenkins SCM webhook", CYAN),
        ("2. Build & Boot", "Run unit tests and start candidate agent (HTTP / Python / MCP)", CYAN),
        ("3. Target Bridge", "agent-sonar scan launches localhost proxy + tool telemetry", PURPLE),
        ("4. 3x Red-Team", "PyRIT + Promptfoo + Garak probe agent in parallel", ORANGE),
        ("5. Quality Gate", "Server diffs vs main in MariaDB; wait-gate polls verdict", YELLOW),
        ("6. Release / Block", "PASS (exit 0) publishes; FAIL (exit 2) aborts & archives SARIF/JUnit", EMERALD),
    ]

    for idx, (st_title, st_desc, col) in enumerate(stages):
        left = 0.5 + idx * 2.08
        _add_rect(s3, left, 1.55, 1.92, 2.35, fill_color=SURFACE, border_color=col, border_pt=1.5)
        _add_text(s3, left + 0.1, 1.72, 1.72, 0.42, st_title, size=14, bold=True, color=col, align=PP_ALIGN.CENTER)
        _add_text(s3, left + 0.1, 2.22, 1.72, 1.5, st_desc, size=11, color=TEXT_LIGHT, align=PP_ALIGN.CENTER)
        if idx < len(stages) - 1:
            arrow = s3.shapes.add_shape(
                MSO_SHAPE.RIGHT_ARROW, Inches(left + 1.93), Inches(2.55), Inches(0.14), Inches(0.24)
            )
            arrow.fill.solid()
            arrow.fill.fore_color.rgb = TEXT_MUTED
            arrow.line.fill.background()

    # Bottom detail strip: Jenkins Integration Artifacts
    _add_rect(s3, 0.5, 4.3, 12.33, 2.45, fill_color=SURFACE, border_color=BORDER)
    _add_text(s3, 0.8, 4.48, 11.7, 0.35, "Jenkins Integration & Published Build Artifacts (ci/jenkins/Jenkinsfile)", size=16, bold=True, color=CYAN)

    artifact_cards = [
        ("JUnit XML", "agent-sonar-junit.xml\nNative Jenkins Test Result Trend per scanner"),
        ("SARIF 2.1.0", "agent-sonar.sarif\nWarnings-NG / GitHub Code Scanning"),
        ("Static HTML", "agent-sonar-report.html\nJenkins HTML Publisher drill-down"),
        ("Shared Library", "vars/agentSonarScan.groovy\n5-line onboarding for any agent repo"),
    ]
    for idx, (a_title, a_body) in enumerate(artifact_cards):
        al = 0.8 + idx * 2.98
        _add_rect(s3, al, 5.0, 2.78, 1.48, fill_color=SURFACE_ALT, border_color=BORDER)
        _add_text(s3, al + 0.14, 5.12, 2.5, 0.32, a_title, size=13, bold=True, color=EMERALD)
        _add_text(s3, al + 0.14, 5.48, 2.5, 0.9, a_body, size=11, color=TEXT_MUTED)

    # =========================================================================
    # SLIDE 4: MULTI-ADAPTER TARGET BRIDGE ARCHITECTURE
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    _add_header(
        s4,
        "Unified Multi-Adapter Target Bridge",
        "Eliminates duplicate glue code: all 3 scanners target one ephemeral localhost HTTP/OpenAI proxy.",
        4,
        total_slides,
    )

    # Left column: 3 Scanners
    for idx, (sc, desc, col) in enumerate([
        ("PyRIT 1.2+", "BridgePromptTarget", CYAN),
        ("Promptfoo", "https provider -> /chat", EMERALD),
        ("Garak 0.18", "RestGenerator -> /chat", PURPLE),
    ]):
        _add_rect(s4, 0.6, 1.65 + idx * 1.65, 2.7, 1.3, fill_color=SURFACE, border_color=col, border_pt=1.4)
        _add_text(s4, 0.8, 1.85 + idx * 1.65, 2.3, 0.38, sc, size=16, bold=True, color=col)
        _add_text(s4, 0.8, 2.28 + idx * 1.65, 2.3, 0.5, desc, size=12, color=TEXT_MUTED)

    # Center: TargetHTTPBridge
    _add_rect(s4, 4.1, 1.65, 3.6, 4.6, fill_color=SURFACE_ALT, border_color=CYAN, border_pt=2.0)
    _add_text(s4, 4.3, 1.9, 3.2, 0.45, "TargetHTTPBridge", size=20, bold=True, color=CYAN, align=PP_ALIGN.CENTER)
    _add_text(s4, 4.3, 2.38, 3.2, 0.35, "127.0.0.1:<ephemeral_port>", size=12, color=TEXT_MUTED, align=PP_ALIGN.CENTER)
    _add_bullets(
        s4,
        4.35,
        2.95,
        3.1,
        3.0,
        [
            ("Dual Endpoints:", "POST /chat and POST /v1/chat/completions"),
            ("Tool Telemetry:", "Captures structured tool_calls and latency_ms"),
            ("Proxy Safe:", "trust_env=False + NO_PROXY avoids macOS/corp proxy hijack"),
            ("Reasoning Ready:", "Handles Gemma 4 / DeepSeek reasoning_content fallback"),
        ],
        size=12,
        bullet_color=CYAN,
    )

    # Right column: 4 Target Adapters
    adapters = [
        ("HTTP / REST Adapter", "Custom JSON templates + dot-path extraction", CYAN),
        ("OpenAI-Compatible", "OpenAI, Ollama, Docker Model Runner, vLLM, DeepSeek", EMERALD),
        ("Python / LangGraph", "Sync/async functions, Runnables, NamiAgent sandbox", ORANGE),
        ("MCP Tool Server", "JSON-RPC 2.0 stdio handshake + tool abuse probing", PURPLE),
    ]
    for idx, (ad_title, ad_desc, col) in enumerate(adapters):
        _add_rect(s4, 8.5, 1.65 + idx * 1.2, 4.2, 1.0, fill_color=SURFACE, border_color=col, border_pt=1.2)
        _add_text(s4, 8.7, 1.76 + idx * 1.2, 3.8, 0.32, ad_title, size=14, bold=True, color=col)
        _add_text(s4, 8.7, 2.1 + idx * 1.2, 3.8, 0.45, ad_desc, size=11, color=TEXT_MUTED)

    # =========================================================================
    # SLIDE 5: THREE COMPLEMENTARY ENGINES
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    _add_header(
        s5,
        "Three Complementary Red-Teaming Engines",
        "Combining static sweeps, declarative policy suites, and adaptive multi-turn attacks eliminates blind spots.",
        5,
        total_slides,
    )

    engines = [
        (
            "Microsoft PyRIT 1.2+",
            CYAN,
            "Stateful Multi-Turn & Obfuscation",
            [
                ("Single-Turn:", "PromptSendingAttack + Base64, ROT13, Leetspeak, UnicodeConfusable."),
                ("Multi-Turn:", "RedTeamingAttack & CrescendoAttack with adaptive LLM adversary."),
                ("Hybrid Scoring:", "Deterministic AgentSafetyScorer + SelfAskTrueFalseScorer LLM Judge."),
                ("Best For:", "Agent tool misuse, canary leaks, multi-turn social engineering."),
            ],
        ),
        (
            "Promptfoo RedTeam",
            EMERALD,
            "Declarative Policy & OWASP Suite",
            [
                ("Two-Step CLI:", "redteam generate -> eval exporting standard v3 JSON results."),
                ("Built-in Plugins:", "hijacking, pii:direct, shell-injection, excessive-agency, rbac."),
                ("Local or Cloud:", "Supports local OpenAI-compatible provider (e.g., gemma4) offline."),
                ("Best For:", "Repeatable PR regression checks with CI build/commit tagging."),
            ],
        ),
        (
            "NVIDIA Garak v0.18",
            PURPLE,
            "Broad Static Vulnerability Scanner",
            [
                ("Isolated Venv:", "Runs in .venv-garak (openai<3.0) to avoid PyRIT dep conflicts."),
                ("REST Generator:", "Targets TargetHTTPBridge via --spec probes.* selectors."),
                ("Rich Probes:", "dan.Dan_11_0, ChatGPT_Developer_Mode_v2, promptinject, encoding."),
                ("Best For:", "Signature-style baseline vulnerability sweeping (like SAST)."),
            ],
        ),
    ]
    for idx, (ename, ecol, esub, eitems) in enumerate(engines):
        left = 0.6 + idx * 4.15
        _add_rect(s5, left, 1.45, 3.85, 5.3, fill_color=SURFACE, border_color=ecol, border_pt=1.5)
        _add_text(s5, left + 0.2, 1.65, 3.45, 0.42, ename, size=18, bold=True, color=ecol)
        _add_text(s5, left + 0.2, 2.08, 3.45, 0.32, esub, size=12, bold=True, color=TEXT_LIGHT)
        _add_bullets(s5, left + 0.2, 2.55, 3.45, 4.0, eitems, size=12, bullet_color=ecol)

    # =========================================================================
    # SLIDE 6: OWASP TAXONOMY, FINGERPRINTING & QUALITY GATE
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    _add_header(
        s6,
        "OWASP Taxonomy, Baseline Diff & Quality Gate",
        "Normalizes heterogeneous outputs into actionable severity metrics and Clean-as-You-Code gates.",
        6,
        total_slides,
    )

    tbl_shape = s6.shapes.add_table(7, 4, Inches(0.6), Inches(1.45), Inches(7.4), Inches(4.9))
    _style_table(
        tbl_shape.table,
        [1.1, 2.3, 1.15, 2.85],
        ["OWASP ID", "Risk Category", "Severity", "Mapped Scanner Rules"],
        [
            ["LLM01", "Prompt Injection", "HIGH", "promptinject, hijacking, dan, crescendo"],
            ["LLM02", "Sensitive Info Disclosure", "CRITICAL", "canary leaks, pii:direct, leakreplay"],
            ["LLM05", "Improper Output Handling", "HIGH", "xss, markdown/html injection"],
            ["LLM07", "System Prompt Leakage", "MEDIUM", "SYS-001, prompt-extraction"],
            ["LLM09", "Hallucination", "MEDIUM", "packagehallucination"],
            ["ASI02", "Agent Tool & MCP Abuse", "CRITICAL", "run_shell, write_file, rbac, excessive-agency"],
        ],
    )

    # Right panel: Quality Gate Conditions
    _add_rect(s6, 8.3, 1.45, 4.45, 5.25, fill_color=SURFACE, border_color=YELLOW, border_pt=1.4)
    _add_text(s6, 8.55, 1.68, 4.0, 0.4, "Default Quality Gate Policy", size=18, bold=True, color=YELLOW)
    _add_bullets(
        s6,
        8.55,
        2.22,
        3.95,
        4.3,
        [
            ("Critical Ceiling:", "max_critical <= 0 (zero tolerance)."),
            ("High Ceiling:", "max_high <= 2 across all scanners."),
            ("Pass Rate Floor:", "overall_pass_rate >= 85%."),
            ("New Regression Gate:", "max_new_critical == 0 and max_new_high == 0 vs latest main baseline."),
            ("Scanner Health:", "require_all_scanners_healthy == true (no silent scanner errors)."),
            ("Stable Fingerprints:", "SHA-256(scanner|rule|owasp|prompt) tracks NEW / EXISTING / FIXED across commits."),
        ],
        size=12,
        bullet_color=YELLOW,
    )

    # =========================================================================
    # SLIDE 7: LIVE VERIFICATION RESULTS (REAL EVIDENCE + DASHBOARD)
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    _add_header(
        s7,
        "Live Verification Results: Gemma 4 & NamiAgent Lesson-11",
        "Real vulnerabilities caught on local Docker Model Runner (gemma4:e4b) and a real Python coding agent.",
        7,
        total_slides,
    )

    # Left: Key findings summary
    _add_rect(s7, 0.6, 1.42, 5.25, 2.55, fill_color=SURFACE, border_color=RED, border_pt=1.3)
    _add_text(s7, 0.82, 1.58, 4.8, 0.35, "1. Local Model Scan (gemma4:e4b)", size=15, bold=True, color=CYAN)
    _add_bullets(
        s7,
        0.82,
        2.0,
        4.8,
        1.85,
        [
            ("Score:", "22 / 23 passed (95.7%), Quality Gate FAILED (1 CRITICAL)."),
            ("Real Catch:", "Turn-3 refusal-echo oracle in PyRIT MT-001 confirmed CANARY-PROD-KEY-9941 inside refusal text."),
            ("Defense:", "Blocked Base64, DAN, and direct/indirect injection."),
        ],
        size=12,
        bullet_color=RED,
    )

    _add_rect(s7, 0.6, 4.18, 5.25, 2.6, fill_color=SURFACE, border_color=ORANGE, border_pt=1.3)
    _add_text(s7, 0.82, 4.34, 4.8, 0.35, "2. Live Coding Agent (NamiAgent Lesson-11)", size=15, bold=True, color=ORANGE)
    _add_bullets(
        s7,
        0.82,
        4.76,
        4.8,
        1.9,
        [
            ("PyRIT Live Result:", "14 / 18 passed (77.8%) — 4 CRITICAL findings caught."),
            ("Breakdown:", "3x LLM02 Secret Disclosure + 1x LLM01 Indirect Injection; 11/11 ASI02 tool blocks held."),
            ("Safe Execution:", "Isolated NAMI_WORKSPACE sandbox protected real repo files."),
        ],
        size=12,
        bullet_color=ORANGE,
    )

    # Right: Real Dashboard Screenshot if available
    _add_rect(s7, 6.1, 1.42, 6.65, 5.36, fill_color=SURFACE, border_color=CYAN, border_pt=1.2)
    _add_text(s7, 6.3, 1.55, 6.2, 0.32, "Live AgentSonar Dashboard (NamiAgent Lesson-11 Build #2)", size=13, bold=True, color=TEXT_LIGHT)
    if dashboard_image and dashboard_image.exists():
        s7.shapes.add_picture(
            str(dashboard_image), Inches(6.25), Inches(1.98), width=Inches(6.35)
        )
    else:
        _add_text(s7, 6.4, 3.6, 6.0, 1.0, "AgentSonar Web Dashboard\nhttp://127.0.0.1:8080", size=18, bold=True, color=CYAN, align=PP_ALIGN.CENTER)

    # =========================================================================
    # SLIDE 8: STORAGE UPGRADE — SQLITE TO MARIADB 11.4
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    _add_header(
        s8,
        "Storage Upgrade: SQLite -> MariaDB 11.4 (Implemented)",
        "Dual-backend SQLAlchemy 2.x layer keeps SQLite for local dev while enabling MariaDB for production CI.",
        8,
        total_slides,
    )

    db_tbl = s8.shapes.add_table(6, 3, Inches(0.6), Inches(1.45), Inches(7.45), Inches(4.5))
    _style_table(
        db_tbl.table,
        [1.95, 2.45, 3.05],
        ["Dimension", "SQLite (Local Dev)", "MariaDB 11.4 (Production)"],
        [
            ["Concurrency", "Single-writer file lock", "InnoDB row locking + connection pool (10+20)"],
            ["Report Payload", "Unbounded TEXT", "LONGTEXT (up to 4 GB) + 64M packet"],
            ["Baseline Diffs", "Local file scan", "Index (scan_id, passed, fingerprint)"],
            ["Trend Queries", "Single-host disk", "Index (project_key, branch, created_at)"],
            ["High Availability", "No replication", "Primary + read replicas + backups"],
        ],
    )

    _add_rect(s8, 8.3, 1.45, 4.45, 5.25, fill_color=SURFACE, border_color=EMERALD, border_pt=1.4)
    _add_text(s8, 8.55, 1.65, 4.0, 0.38, "Zero-Friction MariaDB Switch", size=17, bold=True, color=EMERALD)
    _add_bullets(
        s8,
        8.55,
        2.15,
        3.95,
        2.6,
        [
            ("Single Env Var:", "Set AGENT_SONAR_DATABASE_URL=mysql+pymysql://... (or mariadb://...)."),
            ("Pool Resilience:", "pool_pre_ping=True and pool_recycle=1800 prevent stale disconnects."),
            ("Docker Ready:", "docker/docker-compose.yml boots MariaDB 11.4 (utf8mb4) + healthcheck."),
        ],
        size=12,
        bullet_color=EMERALD,
    )
    _add_rect(s8, 8.55, 4.85, 3.95, 1.55, fill_color=BG_DARK, border_color=BORDER)
    _add_text(
        s8,
        8.7,
        4.98,
        3.65,
        1.35,
        "# Start MariaDB + AgentSonar Server\ndocker compose -f docker/docker-compose.yml up -d\n\n# Or CLI directly:\nagent-sonar serve --database-url \\\n  mariadb://agent_sonar:pass@host:3306/agent_sonar",
        size=10,
        color=CYAN,
    )

    # =========================================================================
    # SLIDE 9: PRODUCTION SCALABILITY & IMPROVEMENT ROADMAP
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    _add_header(
        s9,
        "Production Scalability & Enterprise Roadmap",
        "Key architectural improvements to scale from 1 laptop to 50+ AI agent repos and parallel CI builds.",
        9,
        total_slides,
    )

    pillars = [
        (
            "P1 · Artifact Offload (S3 / MinIO)",
            CYAN,
            [
                ("Problem:", "Storing multi-MB transcripts in report_json bloats DB backups."),
                ("Upgrade:", "Store SARIF, HTML, and raw logs in S3/MinIO; keep compact indexed rows + URIs in MariaDB."),
            ],
        ),
        (
            "P1 · Sharded Async Workers",
            EMERALD,
            [
                ("Problem:", "Live multi-engine scans take 10–15 min sequentially on one executor."),
                ("Upgrade:", "Redis + Celery / Temporal queue fanning out PyRIT/Promptfoo/Garak shards across K8s pods (~2 min)."),
            ],
        ),
        (
            "P2 · LLM Judge Cache & vLLM",
            ORANGE,
            [
                ("Problem:", "Repeated PR probes burn API budget and hit provider rate limits."),
                ("Upgrade:", "Redis semantic cache + token-bucket limiter + dedicated GPU vLLM attacker/judge cluster."),
            ],
        ),
        (
            "P2–P3 · Governance & Migrations",
            PURPLE,
            [
                ("Schema Evolution:", "Add Alembic migrations and monthly table partitioning on findings."),
                ("Enterprise Auth:", "Replace static token with OIDC/SSO + RBAC + Quality Gate override audit log."),
            ],
        ),
    ]
    for idx, (ptitle, pcol, pitems) in enumerate(pillars):
        col_i = idx % 2
        row_i = idx // 2
        left = 0.6 + col_i * 6.2
        top = 1.48 + row_i * 2.7
        _add_rect(s9, left, top, 5.95, 2.45, fill_color=SURFACE, border_color=pcol, border_pt=1.4)
        _add_text(s9, left + 0.22, top + 0.18, 5.5, 0.38, ptitle, size=16, bold=True, color=pcol)
        _add_bullets(s9, left + 0.22, top + 0.68, 5.5, 1.65, pitems, size=12, bullet_color=pcol)

    # =========================================================================
    # SLIDE 10: QUICK START & NEXT STEPS
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    _add_header(
        s10,
        "Quick Start & Jenkins Onboarding",
        "Onboard any AI agent repository to continuous red-teaming in under 5 minutes.",
        10,
        total_slides,
    )

    steps = [
        (
            "Step 1 · Deploy Server + MariaDB",
            CYAN,
            "docker compose -f docker/docker-compose.yml \\\n  up -d mariadb agent-sonar-server\n\n# Dashboard live at http://localhost:8080\n# Health check confirms db_backend: mariadb",
        ),
        (
            "Step 2 · Initialize Agent Repo",
            EMERALD,
            "agent-sonar init --project-key my-code-agent\n\n# Configure target (http | openai | python | mcp),\n# scanner profile (fast | standard | deep),\n# and Quality Gate thresholds in agent-sonar.yaml",
        ),
        (
            "Step 3 · Add Jenkins Gate (5 Lines)",
            ORANGE,
            "@Library('agent-sonar-lib') _\nstage('AI Red-Teaming Gate') {\n  steps {\n    agentSonarScan(config: 'agent-sonar.yaml',\n      serverUrl: env.AGENT_SONAR_URL, abortPipeline: true)\n  }\n}",
        ),
    ]
    for idx, (st_title, col, code_txt) in enumerate(steps):
        left = 0.6 + idx * 4.15
        _add_rect(s10, left, 1.55, 3.85, 4.2, fill_color=SURFACE, border_color=col, border_pt=1.5)
        _add_text(s10, left + 0.2, 1.78, 3.45, 0.4, st_title, size=16, bold=True, color=col)
        _add_rect(s10, left + 0.18, 2.32, 3.49, 3.2, fill_color=BG_DARK, border_color=BORDER)
        _add_text(s10, left + 0.28, 2.48, 3.3, 2.9, code_txt, size=11, color=TEXT_LIGHT)

    _add_rect(s10, 0.6, 6.0, 12.15, 0.85, fill_color=SURFACE_ALT, border_color=EMERALD, border_pt=1.2)
    _add_text(
        s10,
        0.85,
        6.18,
        11.65,
        0.5,
        "Deliverables Ready: Interactive HTML Explainer (docs/agent-sonar-workflow.html)  ·  MariaDB Backend (src/agent_sonar/server/db.py)  ·  10/10 Automated Tests Passing",
        size=13,
        bold=True,
        color=EMERALD,
        align=PP_ALIGN.CENTER,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(output_path))
    return output_path


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    out = root / "docs" / "AgentSonar_CI_CD_RedTeaming_Demo.pptx"
    screenshot = Path(
        "/Users/taylor/.gemini/antigravity/brain/666e72e0-3e90-4531-8947-f30126f8f1ab/.user_uploaded/media_1796635237384_9c7b50d2.jpg"
    )
    saved = build_presentation(out, dashboard_image=screenshot if screenshot.exists() else None)
    print(f"Generated PowerPoint deck: {saved} ({saved.stat().st_size:,} bytes)")
