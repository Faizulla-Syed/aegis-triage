"""PROpener turns triage decisions into GitHub PRs."""
from __future__ import annotations

from pathlib import Path

from aegis_triage.github import GithubClient
from aegis_triage.models import Finding, TriageResult

# TODO: templating, labels, review requests
class PROpener:
    def __init__(self, client: GithubClient) -> None:
        self.client = client

    def open(self, finding: Finding, result: TriageResult, local_repo: Path) -> str:
        raise NotImplementedError
