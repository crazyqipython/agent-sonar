"""AgentSonar: CI/CD AI Agent red-teaming and Quality Gate platform."""

from __future__ import annotations

import os
import sys
from pathlib import Path

__version__ = "0.1.0"


def _ensure_writable_runtime_home() -> None:
    """Ensure PyRIT / appdirs data paths are writable in locked-down CI containers."""
    probe_dir = (
        Path.home() / "Library" / "Application Support" / "dbdata"
        if sys.platform == "darwin"
        else Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "dbdata"
    )
    try:
        probe_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        local_home = Path(os.environ.get("AGENT_SONAR_HOME", str(Path.cwd() / ".agent_sonar_home"))).resolve()
        (local_home / "Library" / "Application Support").mkdir(parents=True, exist_ok=True)
        (local_home / ".local" / "share").mkdir(parents=True, exist_ok=True)
        os.environ["HOME"] = str(local_home)
        os.environ["XDG_DATA_HOME"] = str(local_home / ".local" / "share")


_ensure_writable_runtime_home()

