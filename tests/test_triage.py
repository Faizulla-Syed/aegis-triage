from __future__ import annotations

from aegis_triage.models import Finding, Location, Severity, TriageDecision
from aegis_triage.triage.engine import TriageEngine
from aegis_triage.triage.llm_client import LLMBackend, parse_json_forgiving


class FakeBackend(LLMBackend):
    def __init__(self, response: str) -> None:
        self.response = response
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        return self.response


def _finding(fid: str) -> Finding:
    return Finding(
        id=fid,
        scanner="trivy",
        rule_id="CVE-2023-99999",
        title="fake",
        severity=Severity.HIGH,
        location=Location(path="app.py", line_start=1),
    )


def test_triage_maps_llm_response_to_results():
    backend = FakeBackend(
        '{"results":[{"finding_id":"a","decision":"keep",'
        '"reranked_severity":"high","reasoning":"real","confidence":0.9}]}'
    )
    engine = TriageEngine(backend=backend, batch_size=10, repo="x")
    results = engine.triage([_finding("a")])
    assert len(results) == 1
    assert results[0].decision == TriageDecision.KEEP
    assert results[0].reranked_severity == Severity.HIGH


def test_triage_defers_when_llm_omits_finding():
    backend = FakeBackend('{"results":[]}')
    engine = TriageEngine(backend=backend, batch_size=10, repo="x")
    results = engine.triage([_finding("a"), _finding("b")])
    assert len(results) == 2
    assert all(r.decision == TriageDecision.DEFER for r in results)


def test_triage_defers_on_unparseable_response():
    backend = FakeBackend("this is not json at all")
    engine = TriageEngine(backend=backend, batch_size=10, repo="x")
    results = engine.triage([_finding("a")])
    assert results[0].decision == TriageDecision.DEFER
    assert "unparseable" in results[0].reasoning


def test_triage_batches_input():
    backend = FakeBackend('{"results":[]}')
    engine = TriageEngine(backend=backend, batch_size=2, repo="x")
    engine.triage([_finding(str(i)) for i in range(5)])
    assert len(backend.calls) == 3  # 2 + 2 + 1


def test_parse_json_forgiving_handles_markdown_fence():
    text = "Here you go:\n```json\n{\"a\": 1}\n```\nThanks!"
    assert parse_json_forgiving(text) == {"a": 1}


def test_parse_json_forgiving_handles_trailing_prose():
    text = '{"a": 1}\n\nHope this helps!'
    assert parse_json_forgiving(text) == {"a": 1}
