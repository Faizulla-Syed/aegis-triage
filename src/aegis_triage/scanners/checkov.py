"""Checkov adapter. WIP - only handles IaC misconfig findings for now."""
from __future__ import annotations

import json
from pathlib import Path

from aegis_triage.models import Finding, Location, Severity
from aegis_triage.scanners.base import Scanner


class CheckovScanner(Scanner):
    name = "checkov"
    binary = "checkov"

    def _build_command(self, target: Path) -> list[str]:
        return [
            self.binary,
            "-d", str(target),
            "-o", "json",
            "--quiet",
        ]

    def _parse_output(self, stdout: str, target: Path) -> list[Finding]:
        if not stdout.strip():
            return []
        # TODO: checkov emits an array when multiple frameworks match; handle that
        data = json.loads(stdout)
        results = data.get("results", {})
        failed = results.get("failed_checks", [])
        findings: list[Finding] = []
        for f in failed:
            findings.append(
                Finding(
                    id=f"checkov:{f['check_id']}:{f['file_path']}",
                    scanner="checkov",
                    rule_id=f["check_id"],
                    title=f.get("check_name", f["check_id"]),
                    description="",
                    severity=Severity.MEDIUM,  # placeholder
                    location=Location(path=f["file_path"]),
                    raw=f,
                )
            )
        return findings
