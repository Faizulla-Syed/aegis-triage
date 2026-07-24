from __future__ import annotations

import json
from pathlib import Path

from aegis_triage.models import Severity
from aegis_triage.scanners.checkov import CheckovScanner
from aegis_triage.scanners.trivy import TrivyScanner

FIXTURES = Path(__file__).parent / "fixtures"


def test_trivy_parses_vulnerability_and_misconfig():
    scanner = TrivyScanner()
    findings = scanner._parse_output((FIXTURES / "trivy_sample.json").read_text(), Path("."))
    assert len(findings) == 2

    vuln = next(f for f in findings if f.cve == "CVE-2023-45803")
    assert vuln.severity == Severity.MEDIUM
    assert vuln.fixed_version == "1.26.17"
    assert vuln.location.path == "requirements.txt"

    misconfig = next(f for f in findings if f.rule_id == "DS002")
    assert misconfig.severity == Severity.HIGH
    assert misconfig.location.line_start == 3


def test_trivy_handles_empty_output():
    scanner = TrivyScanner()
    assert scanner._parse_output("", Path(".")) == []
    assert scanner._parse_output("{}", Path(".")) == []


def test_trivy_recovers_from_leading_banner():
    scanner = TrivyScanner()
    # Trivy sometimes prints an update banner before JSON.
    stdout = "INFO New version available\n" + (FIXTURES / "trivy_sample.json").read_text()
    findings = scanner._parse_output(stdout, Path("."))
    assert len(findings) == 2


def test_checkov_parses_failed_checks_with_severity():
    scanner = CheckovScanner()
    findings = scanner._parse_output((FIXTURES / "checkov_sample.json").read_text(), Path("."))
    assert len(findings) == 2

    high = next(f for f in findings if f.rule_id == "CKV_AWS_20")
    assert high.severity == Severity.HIGH
    assert high.location.path == "s3.tf"
    assert high.location.line_start == 4


def test_checkov_handles_multi_framework_list_output():
    scanner = CheckovScanner()
    multi = f"[{(FIXTURES / 'checkov_sample.json').read_text()}]"
    findings = scanner._parse_output(multi, Path("."))
    assert len(findings) == 2


def test_checkov_handles_null_guideline():
    """Real checkov output carries "guideline": null for many checks.

    The key is present with a None value, so .get("guideline", "") returns
    None rather than the default - this crashed a live scan on .startswith().
    """
    scanner = CheckovScanner()
    payload = json.dumps(
        {
            "check_type": "terraform",
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_18",
                        "check_name": "Ensure S3 bucket has access logging enabled",
                        "file_path": "main.tf",
                        "file_line_range": [1, 5],
                        "severity": None,
                        "guideline": None,
                    }
                ]
            },
        }
    )
    findings = scanner._parse_output(payload, Path("."))
    assert len(findings) == 1
    assert findings[0].references == []
    assert findings[0].description == ""
    # Community-edition checkov emits "severity": null. UNKNOWN is the honest
    # answer; the old local map defaulted these to MEDIUM, which invented a
    # severity the data never supplied.
    assert findings[0].severity == Severity.UNKNOWN
