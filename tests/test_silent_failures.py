"""Regressions for failures that used to produce wrong answers silently.

Every case here previously either reported a clean scan when nothing was
scanned, discarded an entire run's work, or quietly merged two findings
into one. None of them raised anything a user would notice.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from aegis_triage.models import Finding, Location, Severity
from aegis_triage.scanners.base import ScannerError
from aegis_triage.scanners.semgrep import SemgrepScanner
from aegis_triage.scanners.trivy import TrivyScanner
from aegis_triage.triage.engine import TriageEngine


class _FakeProc:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_trivy_fatal_error_is_not_reported_as_a_clean_scan(monkeypatch):
    """Trivy exits 1 on fatal error with empty stdout.

    The inherited {0, 1} acceptable-exit-codes meant this parsed to zero
    findings and exited 0 - a scheduled scan would report "all clean" having
    scanned nothing at all.
    """
    scanner = TrivyScanner()
    monkeypatch.setattr(scanner, "check_installed", lambda: None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: _FakeProc(1, "", "FATAL failed to download vulnerability DB"),
    )
    with pytest.raises(ScannerError, match="exited with 1"):
        scanner.scan(Path("."))


def test_nonzero_exit_with_empty_stdout_is_a_failure(monkeypatch):
    """Semgrep legitimately uses exit 1 for "findings found" - but then it
    also emits a report. Exit 1 with no output is a failure."""
    scanner = SemgrepScanner()
    monkeypatch.setattr(scanner, "check_installed", lambda: None)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(1, "   ", "boom"))
    with pytest.raises(ScannerError, match="no output"):
        scanner.scan(Path("."))


def test_semgrep_exit_1_with_findings_still_works(monkeypatch):
    scanner = SemgrepScanner()
    monkeypatch.setattr(scanner, "check_installed", lambda: None)
    payload = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit",
                    "path": "app.py",
                    "start": {"line": 3},
                    "end": {"line": 3},
                    "extra": {"severity": "ERROR", "message": "eval is dangerous"},
                }
            ]
        }
    )
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _FakeProc(1, payload))
    findings = scanner.scan(Path("."))
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


def test_trivy_misconfig_ids_include_line_number():
    """One rule firing twice in a file must yield two distinct ids.

    Without the line number both became "trivy:DS002:Dockerfile" and the
    engine's by-id dict silently collapsed them into a single finding.
    """
    scanner = TrivyScanner()
    payload = json.dumps(
        {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Misconfigurations": [
                        {"ID": "DS002", "Title": "root user", "Severity": "HIGH",
                         "CauseMetadata": {"StartLine": 3, "EndLine": 3}},
                        {"ID": "DS002", "Title": "root user", "Severity": "HIGH",
                         "CauseMetadata": {"StartLine": 17, "EndLine": 17}},
                    ],
                }
            ]
        }
    )
    findings = scanner._parse_output(payload, Path("."))
    assert len(findings) == 2
    assert len({f.id for f in findings}) == 2, "ids collapsed - findings would be lost"


def test_semgrep_severity_vocabulary_is_not_flattened_to_medium():
    """The old local map only knew ERROR/WARNING/INFO, so newer CVSS-style
    names fell through to MEDIUM - downgrading criticals."""
    scanner = SemgrepScanner()

    def one(sev):
        payload = json.dumps(
            {"results": [{"check_id": "r", "path": "a.py", "start": {"line": 1},
                          "end": {"line": 1}, "extra": {"severity": sev, "message": "m"}}]}
        )
        return scanner._parse_output(payload, Path("."))[0].severity

    assert one("CRITICAL") == Severity.CRITICAL
    assert one("HIGH") == Severity.HIGH
    assert one("ERROR") == Severity.HIGH
    assert one("LOW") == Severity.LOW
    assert one("WARNING") == Severity.MEDIUM
    assert one(None) == Severity.UNKNOWN


def test_severity_parse_covers_vendor_vocabularies():
    assert Severity.parse("important") == Severity.HIGH   # Red Hat
    assert Severity.parse("negligible") == Severity.LOW   # Debian
    assert Severity.parse("note") == Severity.INFO        # SARIF
    assert Severity.parse("bogus") == Severity.UNKNOWN


# --- engine: malformed LLM output must not destroy the run ---


class _Backend:
    def __init__(self, response: str):
        self.response = response

    def complete(self, system: str, user: str) -> str:
        return self.response


def _finding(fid: str = "f1") -> Finding:
    return Finding(
        id=fid, scanner="trivy", rule_id="R1", title="t", description="d",
        severity=Severity.HIGH, location=Location(path="a.py"),
    )


@pytest.mark.parametrize(
    "confidence,expected",
    [(0.9, 0.9), ("0.9", 0.9), (95, 0.95), ("95%", 0.95),
     (None, 0.0), ("high", 0.0), (-5, 0.0), (1000, 1.0)],
)
def test_confidence_is_coerced_not_fatal(confidence, expected):
    """Each of these used to raise (ValueError / TypeError / ValidationError)
    and abort every batch, including ones already triaged."""
    body = json.dumps({"results": [{"finding_id": "f1", "decision": "keep",
                                    "confidence": confidence}]})
    engine = TriageEngine(_Backend(body))
    results = engine.triage([_finding()])
    assert len(results) == 1
    assert results[0].confidence == pytest.approx(expected)


@pytest.mark.parametrize(
    "body",
    [
        '{"results": [{"finding_id": "f1", "decision": "keep", "reranked_severity": 7}]}',
        '{"results": [{"finding_id": "f1", "decision": "keep", "reasoning": null}]}',
        '{"results": "not-a-list"}',
        '[{"finding_id": "f1", "decision": "keep"}]',
        '{"results": ["a string", 42]}',
    ],
)
def test_malformed_shapes_never_lose_a_finding(body):
    engine = TriageEngine(_Backend(body))
    results = engine.triage([_finding()])
    assert len(results) == 1
    assert results[0].finding_id == "f1"


def test_duplicate_results_do_not_produce_contradictions():
    body = json.dumps({"results": [
        {"finding_id": "f1", "decision": "keep", "confidence": 0.9},
        {"finding_id": "f1", "decision": "drop_false_positive", "confidence": 0.1},
    ]})
    engine = TriageEngine(_Backend(body))
    results = engine.triage([_finding()])
    assert len(results) == 1, "one finding must not yield two verdicts"
    assert results[0].decision.value == "keep"


def test_one_bad_entry_does_not_discard_the_good_ones():
    body = json.dumps({"results": [
        {"finding_id": "f1", "decision": "keep", "confidence": 0.9},
        {"finding_id": "f2", "decision": "keep", "confidence": {"nested": "junk"}},
    ]})
    engine = TriageEngine(_Backend(body))
    results = engine.triage([_finding("f1"), _finding("f2")])
    assert len(results) == 2
    by_id = {r.finding_id: r for r in results}
    assert by_id["f1"].confidence == pytest.approx(0.9)
    # f2 is kept rather than vanishing, and its unreadable confidence coerces
    # to 0.0 - below any min_confidence_for_pr, so it fails closed at the gate
    # instead of opening a PR on a value nobody could parse.
    assert by_id["f2"].confidence == 0.0
