"""User-facing configuration schema. Loaded from .aegis.yaml or CLI flags."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class GithubConfig(BaseModel):
    repo: str | None = None
    base_branch: str = "main"
    branch_prefix: str = "aegis/"
    reviewers: list[str] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=lambda: ["security", "aegis-triage"])


class TriageConfig(BaseModel):
    backend: str = "anthropic"
    model: str | None = None
    batch_size: int = 10
    min_confidence_for_pr: float = 0.7


class ScanConfig(BaseModel):
    enabled: list[str] = Field(default_factory=lambda: ["trivy", "checkov"])
    ignore_paths: list[str] = Field(default_factory=lambda: [".git", "node_modules", "vendor"])


class Config(BaseModel):
    scan: ScanConfig = Field(default_factory=ScanConfig)
    triage: TriageConfig = Field(default_factory=TriageConfig)
    github: GithubConfig = Field(default_factory=GithubConfig)

    @classmethod
    def load(cls, path: Path | None) -> "Config":
        if path is None or not path.exists():
            return cls()
        data: dict[str, Any] = yaml.safe_load(path.read_text()) or {}
        return cls.model_validate(data)
