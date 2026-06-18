"""Semgrep adapter. Parses `semgrep --json` SAST findings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegis_triage.models import Finding, Location, Severity
from aegis_triage.scanners.base import Scanner

_SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.INFO,
}


class SemgrepScanner(Scanner):
    name = "semgrep"
    binary = "semgrep"

    def __init__(self, config: str = "auto", timeout: int = 900) -> None:
        super().__init__(timeout=timeout)
        self.config = config

    def _build_command(self, target: Path) -> list[str]:
        return [
            self.binary,
            "scan",
            "--config", self.config,
            "--json",
            "--quiet",
            "--metrics", "off",
            str(target),
        ]

    def _parse_output(self, stdout: str, target: Path) -> list[Finding]:
        if not stdout.strip():
            return []
        data = json.loads(stdout)
        findings: list[Finding] = []
        for r in data.get("results", []):
            findings.append(self._to_finding(r))
        return findings

    def _to_finding(self, r: dict[str, Any]) -> Finding:
        extra = r.get("extra", {})
        raw_sev = extra.get("severity", "").upper()
        path = r.get("path", "")
        start = r.get("start", {}).get("line")
        end = r.get("end", {}).get("line")
        return Finding(
            id=f"semgrep:{r['check_id']}:{path}:{start or 0}",
            scanner="semgrep",
            rule_id=r["check_id"],
            title=extra.get("message", r["check_id"]).split("\n")[0][:120],
            description=extra.get("message", ""),
            severity=_SEVERITY_MAP.get(raw_sev, Severity.MEDIUM),
            location=Location(path=path, line_start=start, line_end=end),
            references=extra.get("metadata", {}).get("references", []) or [],
            raw=r,
        )
