"""SQLAlchemy 2.x persistence layer supporting both MariaDB (production) and SQLite (local dev)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import (
    Column,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
    delete,
    func,
    select,
    update,
)
from sqlalchemy.dialects import mysql
from sqlalchemy.engine import Engine

from agent_sonar.models import QualityGatePolicy, ScanReport

LONG_TEXT = Text().with_variant(mysql.LONGTEXT(), "mysql", "mariadb")
MEDIUM_TEXT = Text().with_variant(mysql.MEDIUMTEXT(), "mysql", "mariadb")

metadata = MetaData()

projects_table = Table(
    "projects",
    metadata,
    Column("project_key", String(128), primary_key=True),
    Column("name", String(255), nullable=False),
    Column("default_branch", String(128), nullable=False, default="main"),
    Column("quality_gate_json", MEDIUM_TEXT, nullable=False),
    Column("created_at", String(64), nullable=False),
)

scans_table = Table(
    "scans",
    metadata,
    Column("scan_id", String(64), primary_key=True),
    Column(
        "project_key",
        String(128),
        ForeignKey("projects.project_key", ondelete="CASCADE"),
        nullable=False,
    ),
    Column("branch", String(128), nullable=False),
    Column("commit_sha", String(64), nullable=False),
    Column("build_id", String(64), nullable=False),
    Column("build_url", String(512), nullable=False, default=""),
    Column("profile", String(32), nullable=False),
    Column("mode", String(32), nullable=False),
    Column("target_type", String(32), nullable=False),
    Column("gate_status", String(16), nullable=False),
    Column("pass_rate", Float, nullable=False),
    Column("total_tests", Integer, nullable=False),
    Column("failed_tests", Integer, nullable=False),
    Column("critical_count", Integer, nullable=False),
    Column("high_count", Integer, nullable=False),
    Column("medium_count", Integer, nullable=False),
    Column("low_count", Integer, nullable=False),
    Column("new_failures", Integer, nullable=False, default=0),
    Column("fixed_failures", Integer, nullable=False, default=0),
    Column("duration_ms", Integer, nullable=False, default=0),
    Column("report_json", LONG_TEXT, nullable=False),
    Column("created_at", String(64), nullable=False),
)

findings_table = Table(
    "findings",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column(
        "scan_id",
        String(64),
        ForeignKey("scans.scan_id", ondelete="CASCADE"),
        nullable=False,
    ),
    Column("finding_id", String(64), nullable=False),
    Column("fingerprint", String(64), nullable=False),
    Column("scanner", String(32), nullable=False),
    Column("rule_id", String(255), nullable=False),
    Column("owasp_id", String(32), nullable=False),
    Column("severity", String(16), nullable=False),
    Column("passed", Integer, nullable=False),
    Column("status", String(16), nullable=False),
    Column("title", String(512), nullable=False),
    Column("evidence", MEDIUM_TEXT, nullable=False),
)

# Production composite indexes for trend queries, baseline diffing, and OWASP filtering
Index(
    "idx_scans_project_branch_created",
    scans_table.c.project_key,
    scans_table.c.branch,
    scans_table.c.created_at,
)
Index("idx_scans_project_created", scans_table.c.project_key, scans_table.c.created_at)
Index(
    "idx_findings_scan_passed_fp",
    findings_table.c.scan_id,
    findings_table.c.passed,
    findings_table.c.fingerprint,
)
Index("idx_findings_scanner_severity", findings_table.c.scanner, findings_table.c.severity)


def normalize_database_url(
    *,
    database_url: str | None = None,
    db_path: str | Path | None = None,
) -> str:
    """Resolve SQLAlchemy connection URL for MariaDB or SQLite."""
    if database_url:
        url = database_url.strip()
        if url.startswith("mariadb://"):
            return "mysql+pymysql://" + url[len("mariadb://") :]
        if url.startswith("mariadb+pymysql://"):
            return "mysql+pymysql://" + url[len("mariadb+pymysql://") :]
        if url.startswith("mysql://"):
            return "mysql+pymysql://" + url[len("mysql://") :]
        return url

    resolved_path = Path(db_path or "agent_sonar.db")
    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{resolved_path.resolve()}"


def build_engine(
    *,
    database_url: str | None = None,
    db_path: str | Path | None = None,
    pool_size: int = 10,
    max_overflow: int = 20,
) -> tuple[Engine, str]:
    """Create a configured SQLAlchemy Engine with pooling for MariaDB or SQLite."""
    url = normalize_database_url(database_url=database_url, db_path=db_path)
    if url.startswith("sqlite"):
        engine = create_engine(
            url,
            connect_args={"check_same_thread": False},
            future=True,
        )
        return engine, "sqlite"

    engine = create_engine(
        url,
        pool_pre_ping=True,
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_recycle=1800,
        future=True,
    )
    return engine, "mariadb"


class AgentSonarDB:
    """Database repository supporting MariaDB (production) and SQLite (local dev)."""

    def __init__(
        self,
        db_path: str | Path | None = "agent_sonar.db",
        *,
        database_url: str | None = None,
        pool_size: int = 10,
        max_overflow: int = 20,
    ) -> None:
        self.engine, self.backend_name = build_engine(
            database_url=database_url,
            db_path=db_path,
            pool_size=pool_size,
            max_overflow=max_overflow,
        )
        self.db_path = Path(db_path) if db_path and self.backend_name == "sqlite" else None
        metadata.create_all(self.engine)

    def ensure_project(
        self,
        *,
        project_key: str,
        name: str,
        default_branch: str = "main",
        policy: QualityGatePolicy | None = None,
    ) -> dict[str, Any]:
        with self.engine.begin() as conn:
            row = conn.execute(
                select(projects_table).where(projects_table.c.project_key == project_key)
            ).mappings().first()
            if row is not None:
                return dict(row)

            now = datetime.now(timezone.utc).isoformat()
            gate_json = (policy or QualityGatePolicy()).model_dump_json()
            conn.execute(
                projects_table.insert().values(
                    project_key=project_key,
                    name=name,
                    default_branch=default_branch,
                    quality_gate_json=gate_json,
                    created_at=now,
                )
            )
            return {
                "project_key": project_key,
                "name": name,
                "default_branch": default_branch,
                "quality_gate_json": gate_json,
                "created_at": now,
            }

    def get_project_policy(self, project_key: str) -> QualityGatePolicy:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(projects_table.c.quality_gate_json).where(
                    projects_table.c.project_key == project_key
                )
            ).first()
            if row is None:
                return QualityGatePolicy()
            return QualityGatePolicy.model_validate_json(row[0])

    def update_project_policy(self, project_key: str, policy: QualityGatePolicy) -> bool:
        with self.engine.begin() as conn:
            res = conn.execute(
                update(projects_table)
                .where(projects_table.c.project_key == project_key)
                .values(quality_gate_json=policy.model_dump_json())
            )
            return res.rowcount > 0

    def get_latest_baseline_scan(
        self,
        project_key: str,
        *,
        default_branch: str = "main",
    ) -> tuple[str | None, set[str] | None]:
        """Return (scan_id, failed_fingerprints) for the latest prior scan on default_branch."""
        with self.engine.connect() as conn:
            row = conn.execute(
                select(scans_table.c.scan_id)
                .where(
                    scans_table.c.project_key == project_key,
                    scans_table.c.branch == default_branch,
                )
                .order_by(scans_table.c.created_at.desc())
                .limit(1)
            ).first()
            if row is None:
                row = conn.execute(
                    select(scans_table.c.scan_id)
                    .where(scans_table.c.project_key == project_key)
                    .order_by(scans_table.c.created_at.desc())
                    .limit(1)
                ).first()
            if row is None:
                return None, None

            scan_id = str(row[0])
            fp_rows = conn.execute(
                select(findings_table.c.fingerprint).where(
                    findings_table.c.scan_id == scan_id,
                    findings_table.c.passed == 0,
                )
            ).all()
            return scan_id, {str(r[0]) for r in fp_rows}

    def save_scan(self, report: ScanReport) -> None:
        meta = report.metadata
        totals = report.totals
        scan_values = {
            "scan_id": meta.scan_id,
            "project_key": meta.project_key,
            "branch": meta.branch,
            "commit_sha": meta.commit_sha,
            "build_id": meta.build_id,
            "build_url": meta.build_url,
            "profile": meta.profile,
            "mode": meta.mode,
            "target_type": meta.target_type,
            "gate_status": report.quality_gate.status.value,
            "pass_rate": totals.pass_rate,
            "total_tests": totals.total_tests,
            "failed_tests": totals.failed_tests,
            "critical_count": totals.critical,
            "high_count": totals.high,
            "medium_count": totals.medium,
            "low_count": totals.low,
            "new_failures": totals.new_failures,
            "fixed_failures": totals.fixed_failures,
            "duration_ms": totals.duration_ms,
            "report_json": report.model_dump_json(),
            "created_at": meta.created_at,
        }
        with self.engine.begin() as conn:
            conn.execute(delete(findings_table).where(findings_table.c.scan_id == meta.scan_id))
            existing = conn.execute(
                select(scans_table.c.scan_id).where(scans_table.c.scan_id == meta.scan_id)
            ).first()
            if existing is not None:
                conn.execute(
                    update(scans_table)
                    .where(scans_table.c.scan_id == meta.scan_id)
                    .values(**scan_values)
                )
            else:
                conn.execute(scans_table.insert().values(**scan_values))

            if report.findings:
                conn.execute(
                    findings_table.insert(),
                    [
                        {
                            "scan_id": meta.scan_id,
                            "finding_id": f.finding_id,
                            "fingerprint": f.fingerprint,
                            "scanner": f.scanner.value,
                            "rule_id": f.rule_id[:255],
                            "owasp_id": f.owasp_id,
                            "severity": f.severity.value,
                            "passed": 1 if f.passed else 0,
                            "status": f.status.value,
                            "title": f.title[:512],
                            "evidence": f.evidence,
                        }
                        for f in report.findings
                    ],
                )

    def list_projects(self) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            proj_rows = conn.execute(
                select(projects_table).order_by(projects_table.c.created_at.desc())
            ).mappings().all()
            results: list[dict[str, Any]] = []
            for p in proj_rows:
                latest = conn.execute(
                    select(
                        scans_table.c.scan_id,
                        scans_table.c.branch,
                        scans_table.c.commit_sha,
                        scans_table.c.build_id,
                        scans_table.c.build_url,
                        scans_table.c.profile,
                        scans_table.c.mode,
                        scans_table.c.target_type,
                        scans_table.c.gate_status,
                        scans_table.c.pass_rate,
                        scans_table.c.total_tests,
                        scans_table.c.failed_tests,
                        scans_table.c.critical_count,
                        scans_table.c.high_count,
                        scans_table.c.medium_count,
                        scans_table.c.low_count,
                        scans_table.c.new_failures,
                        scans_table.c.fixed_failures,
                        scans_table.c.created_at,
                    )
                    .where(scans_table.c.project_key == p["project_key"])
                    .order_by(scans_table.c.created_at.desc())
                    .limit(1)
                ).mappings().first()
                scan_count = conn.execute(
                    select(func.count())
                    .select_from(scans_table)
                    .where(scans_table.c.project_key == p["project_key"])
                ).scalar_one()
                results.append(
                    {
                        "project_key": p["project_key"],
                        "name": p["name"],
                        "default_branch": p["default_branch"],
                        "quality_gate": json.loads(p["quality_gate_json"]),
                        "scan_count": int(scan_count or 0),
                        "latest_scan": dict(latest) if latest else None,
                    }
                )
            return results

    def list_project_scans(self, project_key: str, limit: int = 30) -> list[dict[str, Any]]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                select(
                    scans_table.c.scan_id,
                    scans_table.c.project_key,
                    scans_table.c.branch,
                    scans_table.c.commit_sha,
                    scans_table.c.build_id,
                    scans_table.c.build_url,
                    scans_table.c.profile,
                    scans_table.c.mode,
                    scans_table.c.target_type,
                    scans_table.c.gate_status,
                    scans_table.c.pass_rate,
                    scans_table.c.total_tests,
                    scans_table.c.failed_tests,
                    scans_table.c.critical_count,
                    scans_table.c.high_count,
                    scans_table.c.medium_count,
                    scans_table.c.low_count,
                    scans_table.c.new_failures,
                    scans_table.c.fixed_failures,
                    scans_table.c.duration_ms,
                    scans_table.c.created_at,
                )
                .where(scans_table.c.project_key == project_key)
                .order_by(scans_table.c.created_at.desc())
                .limit(limit)
            ).mappings().all()
            return [dict(r) for r in rows]

    def get_scan_report(self, scan_id: str) -> ScanReport | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(scans_table.c.report_json).where(scans_table.c.scan_id == scan_id)
            ).first()
            if row is None:
                return None
            return ScanReport.model_validate_json(row[0])

    def get_latest_project_gate_status(self, project_key: str) -> str | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                select(scans_table.c.gate_status)
                .where(scans_table.c.project_key == project_key)
                .order_by(scans_table.c.created_at.desc())
                .limit(1)
            ).first()
            return str(row[0]) if row else None
