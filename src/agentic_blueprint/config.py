"""Declarative YAML policy and pre-registered JSON target configuration."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class ThresholdsConfig(BaseModel):
    high_value_approval_usd: float = 50000.0
    concentration_limit_pct: float = 25.0
    auto_merge_min_similarity: float = 0.86
    max_agent_steps: int = 4


class SafetyLayersConfig(BaseModel):
    enable_pii_redaction: bool = True
    enable_steering_flag: bool = True
    enable_second_reading: bool = True
    enable_largest_amount_check: bool = True
    enable_add_back: bool = True


class PolicyConfig(BaseModel):
    version: str = "3.0.0"
    prompt_version: str = "procurement-triage-v3"
    model_name: str = "deterministic-agent-v3"
    thresholds: ThresholdsConfig = Field(default_factory=ThresholdsConfig)
    safety_layers: SafetyLayersConfig = Field(default_factory=SafetyLayersConfig)
    allowed_tools: list[str] = Field(default_factory=list)

    def content_hash(self) -> str:
        canonical = json.dumps(self.model_dump(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def load_policy(path: str | Path = "config/policy.yaml") -> PolicyConfig:
    data: dict[str, Any] = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return PolicyConfig.model_validate(data)


def load_targets(path: str | Path = "config/targets.json") -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
