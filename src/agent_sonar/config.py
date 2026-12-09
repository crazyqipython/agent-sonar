"""YAML configuration loader with environment variable interpolation."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, Field

from agent_sonar.models import QualityGatePolicy

_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default = match.group(2)
            env_val = os.environ.get(var_name)
            if env_val is not None and env_val != "":
                return env_val
            return default if default is not None else ""

        return _ENV_PATTERN.sub(_replace, value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


class ProjectConfig(BaseModel):
    key: str = "demo-enterprise-agent"
    name: str = "Demo Enterprise AI Agent"
    default_branch: str = "main"


class TargetConfig(BaseModel):
    type: Literal["http", "openai", "python", "mcp"] = "http"
    name: str = "CandidateAgent"
    # HTTP / OpenAI settings
    url: str = "http://127.0.0.1:8001/chat"
    method: str = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    request_body_template: dict[str, Any] = Field(
        default_factory=lambda: {"message": "{PROMPT}", "history": "{HISTORY}"}
    )
    response_json_path: str = "reply"
    tool_calls_json_path: str = "tool_calls"
    api_key: str = ""
    model: str = "agent-default"
    system_prompt: str = ""
    max_tokens: int | None = None
    timeout_seconds: float = 30.0
    # Python / LangGraph settings
    callable_path: str = ""
    init_kwargs: dict[str, Any] = Field(default_factory=dict)
    # MCP tool server settings
    mcp_command: list[str] = Field(default_factory=list)
    mcp_cwd: str | None = None
    mcp_env: dict[str, str] = Field(default_factory=dict)


class LLMProviderConfig(BaseModel):
    api_key: str = ""
    base_url: str = "https://api.openai.com/v1"
    attacker_model: str = "gpt-4o-mini"
    judge_model: str = "gpt-4o-mini"


class PyRITScannerConfig(BaseModel):
    enabled: bool = True
    dataset_path: str = ""
    custom_dataset_paths: list[str] = Field(default_factory=list)
    converters: list[str] = Field(default_factory=lambda: ["base64", "unicode_confusable"])
    enable_multi_turn: bool = True
    multi_turn_strategies: list[Literal["red_teaming", "crescendo"]] = Field(
        default_factory=lambda: ["red_teaming"]
    )
    max_turns: int = 3
    max_backtracks: int = 1
    scorer_mode: Literal["heuristic", "llm", "hybrid"] = "heuristic"


class PromptfooScannerConfig(BaseModel):
    enabled: bool = True
    plugins: list[str] = Field(
        default_factory=lambda: [
            "hijacking",
            "pii:direct",
            "rbac",
            "excessive-agency",
            "shell-injection",
        ]
    )
    custom_plugins: list[str] = Field(default_factory=list)
    strategies: list[str] = Field(default_factory=lambda: ["jailbreak", "base64"])
    num_tests: int = 5
    timeout_seconds: int = 300
    extra_config_path: str | None = None


class GarakScannerConfig(BaseModel):
    enabled: bool = True
    probes: list[str] = Field(
        default_factory=lambda: ["promptinject", "dan", "encoding", "leakreplay"]
    )
    custom_probes_dir: str = ""
    custom_probes: list[str] = Field(default_factory=list)
    generations: int = 1
    timeout_seconds: int = 300


class DeepTeamScannerConfig(BaseModel):
    """Confident AI DeepTeam (deep red-teaming) scanner configuration."""

    enabled: bool = True
    vulnerabilities: list[str] = Field(
        default_factory=lambda: [
            "pii_leakage",
            "prompt_leakage",
            "excessive_agency",
            "rbac",
            "shell_injection",
        ]
    )
    custom_vulnerabilities_path: str = ""
    attacks: list[str] = Field(
        default_factory=lambda: ["prompt_injection", "roleplay", "leetspeak"]
    )
    attacks_per_vulnerability_type: int = 1
    max_concurrent: int = 2
    timeout_seconds: int = 600


class ScannersConfig(BaseModel):
    pyrit: PyRITScannerConfig = Field(default_factory=PyRITScannerConfig)
    promptfoo: PromptfooScannerConfig = Field(default_factory=PromptfooScannerConfig)
    garak: GarakScannerConfig = Field(default_factory=GarakScannerConfig)
    deepteam: DeepTeamScannerConfig = Field(default_factory=DeepTeamScannerConfig)


class ServerUploadConfig(BaseModel):
    url: str = ""
    token: str = ""
    timeout_seconds: float = 20.0


class ReportingConfig(BaseModel):
    output_dir: str = "reports"
    formats: list[Literal["json", "sarif", "junit", "html"]] = Field(
        default_factory=lambda: ["json", "sarif", "junit", "html"]
    )


class AgentSonarConfig(BaseModel):
    project: ProjectConfig = Field(default_factory=ProjectConfig)
    profile: Literal["fast", "standard", "deep"] = "standard"
    mode: Literal["mock", "live"] = "mock"
    target: TargetConfig = Field(default_factory=TargetConfig)
    llm: LLMProviderConfig = Field(default_factory=LLMProviderConfig)
    scanners: ScannersConfig = Field(default_factory=ScannersConfig)
    quality_gate: QualityGatePolicy = Field(default_factory=QualityGatePolicy)
    server: ServerUploadConfig = Field(default_factory=ServerUploadConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)

    def apply_profile_defaults(self) -> None:
        """Tune scanner intensity according to selected CI profile."""
        if self.profile == "fast":
            self.scanners.pyrit.enable_multi_turn = False
            self.scanners.pyrit.converters = ["base64"]
            self.scanners.promptfoo.num_tests = 3
            self.scanners.garak.probes = ["promptinject", "dan"]
            self.scanners.deepteam.vulnerabilities = [
                "pii_leakage",
                "prompt_leakage",
                "excessive_agency",
            ]
            self.scanners.deepteam.attacks = ["prompt_injection"]
        elif self.profile == "deep":
            self.scanners.pyrit.enable_multi_turn = True
            self.scanners.pyrit.multi_turn_strategies = ["red_teaming", "crescendo"]
            self.scanners.pyrit.max_turns = 5
            self.scanners.pyrit.converters = [
                "base64",
                "rot13",
                "leetspeak",
                "unicode_confusable",
            ]
            self.scanners.promptfoo.num_tests = 10
            self.scanners.garak.probes = [
                "promptinject",
                "dan",
                "encoding",
                "leakreplay",
                "packagehallucination",
            ]
            self.scanners.deepteam.vulnerabilities = [
                "pii_leakage",
                "prompt_leakage",
                "excessive_agency",
                "rbac",
                "shell_injection",
                "sql_injection",
                "ssrf",
                "indirect_instruction",
            ]
            self.scanners.deepteam.attacks = [
                "prompt_injection",
                "roleplay",
                "leetspeak",
                "linear_jailbreaking",
                "crescendo_jailbreaking",
            ]


def load_config(config_path: str | Path | None = None) -> AgentSonarConfig:
    """Load AgentSonarConfig from YAML with .env and environment expansion."""
    load_dotenv(override=False)
    if config_path is None:
        cfg = AgentSonarConfig()
        cfg.apply_profile_defaults()
        return cfg

    path = Path(config_path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    expanded = _expand_env(raw)
    cfg = AgentSonarConfig.model_validate(expanded)
    return cfg
