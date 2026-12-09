"""Tests for MariaDB / SQLAlchemy dual-backend schema, URL normalization, and DDL compilation."""

from __future__ import annotations

from sqlalchemy.dialects import mysql
from sqlalchemy.schema import CreateIndex, CreateTable

from agent_sonar.server.db import (
    findings_table,
    metadata,
    normalize_database_url,
    projects_table,
    scans_table,
)


def test_mariadb_url_normalization() -> None:
    assert (
        normalize_database_url(database_url="mariadb://user:pw@db:3306/agent_sonar")
        == "mysql+pymysql://user:pw@db:3306/agent_sonar"
    )
    assert (
        normalize_database_url(database_url="mariadb+pymysql://user:pw@db:3306/agent_sonar")
        == "mysql+pymysql://user:pw@db:3306/agent_sonar"
    )
    assert (
        normalize_database_url(database_url="mysql://user:pw@db:3306/agent_sonar")
        == "mysql+pymysql://user:pw@db:3306/agent_sonar"
    )


def test_mariadb_ddl_compiles_with_longtext_and_indexes() -> None:
    dialect = mysql.dialect()
    projects_ddl = str(CreateTable(projects_table).compile(dialect=dialect))
    scans_ddl = str(CreateTable(scans_table).compile(dialect=dialect))
    findings_ddl = str(CreateTable(findings_table).compile(dialect=dialect))

    assert "MEDIUMTEXT" in projects_ddl
    assert "LONGTEXT" in scans_ddl
    assert "FOREIGN KEY(project_key) REFERENCES projects (project_key) ON DELETE CASCADE" in scans_ddl
    assert "FOREIGN KEY(scan_id) REFERENCES scans (scan_id) ON DELETE CASCADE" in findings_ddl

    index_ddls = [
        str(CreateIndex(idx).compile(dialect=dialect))
        for table in metadata.sorted_tables
        for idx in table.indexes
    ]
    joined = "\n".join(index_ddls)
    assert "idx_scans_project_branch_created" in joined
    assert "idx_findings_scan_passed_fp" in joined
    assert "idx_findings_scanner_severity" in joined
