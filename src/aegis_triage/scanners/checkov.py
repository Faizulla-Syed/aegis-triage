"""Checkov adapter. Handles Terraform, CloudFormation, Kubernetes, Helm, etc."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegis_triage.models import Finding, Location, Severity
from aegis_triage.scanners.base import Scanner

# Checkov severity strings come from the underlying policy metadata and are
# inconsistent across frameworks. This is our best-effort mapping.
# Severity normalization lives in Severity.parse so all three scanners share one
# vocabulary. The old local map defaulted to MEDIUM, which meant community-edition
# checkov (which emits "severity": null for most checks) marked everything MEDIUM -
# manufacturing confidence the data does not support. UNKNOWN is the honest answer.


class CheckovScanner(Scanner):
    name = "checkov"
    binary = "checkov"

    def _build_command(self, target: Path) -> list[str]:
        return [
            self.binary,
            "-d", str(target),
            "-o", "json",
            "--quiet",
            "--skip-download",  # avoid network hit for policy updates in CI
            "--soft-fail",
        ]

    def _acceptable_exit_codes(self) -> set[int]:
        # --soft-fail makes checkov return 0 on findings.
        return {0}

    def _parse_output(self, stdout: str, target: Path) -> list[Finding]:
        if not stdout.strip():
            return []
        parsed = json.loads(stdout)

        # Checkov returns either a dict (single framework) or a list (multi-framework).
        frameworks: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]

        findings: list[Finding] = []
        for framework in frameworks:
            results = framework.get("results", {})
            for f in results.get("failed_checks", []):
                findings.append(self._to_finding(f, framework.get("check_type", "iac")))
        return findings

    def _to_finding(self, f: dict[str, Any], check_type: str) -> Finding:
        line_range = f.get("file_line_range") or [None, None]
        line_start = line_range[0] if len(line_range) > 0 else None
        line_end = line_range[1] if len(line_range) > 1 else None
        return Finding(
            id=f"checkov:{f['check_id']}:{f['file_path']}:{line_start or 0}",
            scanner="checkov",
            rule_id=f["check_id"],
            title=f.get("check_name", f["check_id"]),
            description=f.get("guideline") or "",
            severity=Severity.parse(f.get("severity")),
            location=Location(
                path=f["file_path"],
                line_start=line_start,
                line_end=line_end,
            ),
            # Checkov emits "guideline": null for many checks, so .get(key, "")
            # is not enough here - the key is present, the value is None.
            references=[f["guideline"]] if (f.get("guideline") or "").startswith("http") else [],
            raw={"check_type": check_type, **f},
        )
