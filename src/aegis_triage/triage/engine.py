"""TriageEngine batches Findings through an LLM and returns TriageResults."""
from __future__ import annotations

import json
import logging
import uuid
from typing import Any

from pydantic import ValidationError

from aegis_triage.models import Finding, Severity, TriageDecision, TriageResult
from aegis_triage.triage.llm_client import LLMBackend, parse_json_forgiving
from aegis_triage.triage.prompts import TRIAGE_SYSTEM, TRIAGE_USER

log = logging.getLogger(__name__)


class TriageEngine:
    """Wraps an LLM backend with batching and result normalization."""

    def __init__(
        self,
        backend: LLMBackend,
        batch_size: int = 10,
        repo: str = "unknown",
        language: str = "mixed",
    ) -> None:
        self.backend = backend
        self.batch_size = batch_size
        self.repo = repo
        self.language = language

    def triage(self, findings: list[Finding]) -> list[TriageResult]:
        if not findings:
            return []

        all_results: list[TriageResult] = []
        for batch in self._batches(findings):
            all_results.extend(self._triage_batch(batch))
        return all_results

    def _batches(self, findings: list[Finding]) -> list[list[Finding]]:
        return [
            findings[i : i + self.batch_size]
            for i in range(0, len(findings), self.batch_size)
        ]

    def _triage_batch(self, batch: list[Finding]) -> list[TriageResult]:
        findings_json = json.dumps(
            [self._finding_to_prompt_dict(f) for f in batch],
            indent=2,
        )
        user = TRIAGE_USER.format(
            repo=self.repo,
            language=self.language,
            n=len(batch),
            findings_json=findings_json,
        )
        raw = self.backend.complete(TRIAGE_SYSTEM, user)

        try:
            parsed = parse_json_forgiving(raw)
        except ValueError:
            log.warning("triage response unparseable; deferring batch of %d", len(batch))
            return [self._defer(f, "LLM output unparseable") for f in batch]

        # A model can return a top-level list, or a "results" value that is not a
        # list of objects. Any of those used to raise AttributeError here and kill
        # the whole run, discarding every batch already triaged.
        if isinstance(parsed, list):
            raw_results: Any = parsed
        elif isinstance(parsed, dict):
            raw_results = parsed.get("results", [])
        else:
            raw_results = []
        if not isinstance(raw_results, list):
            log.warning(
                "triage 'results' was %s, not a list; deferring batch",
                type(raw_results).__name__,
            )
            return [self._defer(f, "LLM returned a malformed results field") for f in batch]

        by_id = {f.id: f for f in batch}
        results: list[TriageResult] = []
        seen: set[str] = set()
        for item in raw_results:
            if not isinstance(item, dict):
                log.warning(
                    "triage result entry was %s, not an object; skipping",
                    type(item).__name__,
                )
                continue
            fid = item.get("finding_id")
            if fid not in by_id:
                log.warning("triage returned unknown finding_id=%s; skipping", fid)
                continue
            if fid in seen:
                # Two verdicts for one finding; keep the first and drop the rest
                # rather than emitting contradictory results for the same id.
                log.warning("triage returned duplicate finding_id=%s; keeping first", fid)
                continue
            try:
                results.append(self._normalize(item))
            except (ValidationError, ValueError, TypeError, KeyError) as e:
                # One unusable entry must not cost us the rest of the batch.
                log.warning("could not normalize triage result for %s: %s", fid, e)
                continue
            seen.add(str(fid))

        # Any finding the LLM skipped becomes a deferral so we never lose one.
        returned_ids = {r.finding_id for r in results}
        for f in batch:
            if f.id not in returned_ids:
                results.append(self._defer(f, "LLM omitted from response"))
        return results

    def _finding_to_prompt_dict(self, f: Finding) -> dict[str, Any]:
        return {
            "finding_id": f.id,
            "scanner": f.scanner,
            "rule_id": f.rule_id,
            "title": f.title,
            "description": f.description[:800],  # cap to keep prompts short
            "severity": f.severity.value,
            "path": f.location.path,
            "line_start": f.location.line_start,
            "line_end": f.location.line_end,
            "cve": f.cve,
            "fixed_version": f.fixed_version,
        }

    @staticmethod
    def _coerce_confidence(raw: Any) -> float:
        """Best-effort read of a self-reported confidence.

        Models return this as 0.9, "0.9", 95 (percent), None, or "high". A bad
        value must not be fatal: falling back to 0.0 fails closed, because
        cli.py gates PR creation on confidence >= min_confidence_for_pr.
        """
        if isinstance(raw, bool) or raw is None:
            return 0.0
        if isinstance(raw, (int, float)):
            value = float(raw)
        elif isinstance(raw, str):
            try:
                value = float(raw.strip().rstrip("%"))
            except ValueError:
                return 0.0
        else:
            return 0.0
        # Models often express this as a percentage.
        if 1.0 < value <= 100.0:
            value = value / 100.0
        return min(max(value, 0.0), 1.0)

    def _normalize(self, item: dict[str, Any]) -> TriageResult:
        try:
            decision = TriageDecision(item.get("decision", "defer"))
        except ValueError:
            decision = TriageDecision.DEFER

        severity_raw = item.get("reranked_severity")
        reasoning = item.get("reasoning")
        fix = item.get("suggested_fix")
        return TriageResult(
            finding_id=str(item["finding_id"]),
            decision=decision,
            # Severity.parse expects a string; a model may send an int or null.
            reranked_severity=Severity.parse(
                severity_raw if isinstance(severity_raw, str) else None
            ),
            reasoning=reasoning if isinstance(reasoning, str) else "",
            suggested_fix=fix if isinstance(fix, str) else None,
            confidence=self._coerce_confidence(item.get("confidence")),
        )

    def _defer(self, finding: Finding, reason: str) -> TriageResult:
        return TriageResult(
            finding_id=finding.id,
            decision=TriageDecision.DEFER,
            reranked_severity=finding.severity,
            reasoning=reason,
            suggested_fix=None,
            confidence=0.0,
        )

    def run_id(self) -> str:
        return uuid.uuid4().hex[:12]
