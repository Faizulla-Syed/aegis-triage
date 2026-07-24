"""Trivy adapter. Parses `trivy fs --format json` output into Findings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegis_triage.models import Finding, Location, Severity
from aegis_triage.scanners.base import Scanner


class TrivyScanner(Scanner):
    name = "trivy"
    binary = "trivy"

    def _acceptable_exit_codes(self) -> set[int]:
        # Trivy only returns non-zero for findings when --exit-code is passed,
        # which we do not pass. So any non-zero here is a genuine failure -
        # notably exit 1 for "failed to download vulnerability DB", which the
        # inherited {0, 1} default silently accepted as a clean scan.
        return {0}

    def _build_command(self, target: Path) -> list[str]:
        return [
            self.binary,
            "fs",
            "--format", "json",
            "--quiet",
            "--scanners", "vuln,secret,misconfig",
            str(target),
        ]

    def _parse_output(self, stdout: str, target: Path) -> list[Finding]:
        if not stdout.strip():
            return []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as e:
            # Trivy sometimes prints a warning banner on the first line.
            first_brace = stdout.find("{")
            if first_brace > 0:
                data = json.loads(stdout[first_brace:])
            else:
                raise ValueError(f"could not parse trivy output: {e}") from e

        findings: list[Finding] = []
        for result in data.get("Results", []):
            target_path = result.get("Target", "")
            for v in result.get("Vulnerabilities", []) or []:
                findings.append(self._vuln_to_finding(v, target_path))
            for m in result.get("Misconfigurations", []) or []:
                findings.append(self._misconfig_to_finding(m, target_path))
            for s in result.get("Secrets", []) or []:
                findings.append(self._secret_to_finding(s, target_path))
        return findings

    def _vuln_to_finding(self, v: dict[str, Any], target_path: str) -> Finding:
        vuln_id = v.get("VulnerabilityID", "UNKNOWN")
        pkg = v.get("PkgName", "")
        # Include the installed version: the same CVE can legitimately appear
        # twice for one package name at different versions (vendored copies,
        # multi-stage images), and those are distinct findings.
        installed = v.get("InstalledVersion", "")
        return Finding(
            id=f"trivy:{vuln_id}:{target_path}:{pkg}:{installed}",
            scanner="trivy",
            rule_id=vuln_id,
            title=v.get("Title") or f"{vuln_id} in {pkg}",
            description=v.get("Description", ""),
            severity=Severity.parse(v.get("Severity")),
            location=Location(path=target_path),
            fixed_version=v.get("FixedVersion"),
            cve=vuln_id if vuln_id.startswith("CVE-") else None,
            references=v.get("References", []) or [],
            raw=v,
        )

    def _misconfig_to_finding(self, m: dict[str, Any], target_path: str) -> Finding:
        rid = m.get("ID", "UNKNOWN")
        cause = m.get("CauseMetadata") or {}
        start_line = cause.get("StartLine")
        # The line number is part of the identity. Without it a rule that fires
        # twice in one file (e.g. DS002 on lines 3 and 17 of a multi-stage
        # Dockerfile) produces two Findings with the same id, and the engine's
        # by-id dict silently collapses them into one.
        return Finding(
            id=f"trivy:{rid}:{target_path}:{start_line if start_line is not None else 0}",
            scanner="trivy",
            rule_id=rid,
            title=m.get("Title", rid),
            description=m.get("Description", ""),
            severity=Severity.parse(m.get("Severity")),
            location=Location(
                path=target_path,
                line_start=start_line,
                line_end=cause.get("EndLine"),
            ),
            references=m.get("References", []) or [],
            raw=m,
        )

    def _secret_to_finding(self, s: dict[str, Any], target_path: str) -> Finding:
        rid = s.get("RuleID", "SECRET")
        return Finding(
            id=f"trivy:{rid}:{target_path}:{s.get('StartLine', 0)}",
            scanner="trivy",
            rule_id=rid,
            title=s.get("Title", "Secret detected"),
            description=s.get("Match", ""),
            severity=Severity.HIGH,
            location=Location(
                path=target_path,
                line_start=s.get("StartLine"),
                line_end=s.get("EndLine"),
            ),
            raw=s,
        )
