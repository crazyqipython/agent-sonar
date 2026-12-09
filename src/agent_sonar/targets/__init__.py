"""Multi-adapter AI Agent targets and ephemeral HTTP bridge."""

from agent_sonar.targets.base import TargetAdapter, TargetResponse
from agent_sonar.targets.bridge import TargetHTTPBridge, build_target_adapter

__all__ = ["TargetAdapter", "TargetResponse", "TargetHTTPBridge", "build_target_adapter"]
