"""Prompt templates for LLM triage.

Kept as plain module constants so they're easy to diff and version. Templates
use Python's .format() so `{}` in scanner output must be escaped by callers.
"""

TRIAGE_SYSTEM = """\
You are a security engineer triaging findings from static analysis scanners.
Your job is to re-rank severity based on real-world exploitability, flag
findings that are clearly false positives, and suggest minimal fixes.

Rules:
- Only mark a finding as false_positive if you have concrete reasoning
  (e.g. the vulnerable code path is unreachable, the CVE doesn't apply to
  the way the library is used, the misconfig is on a test-only resource).
- Do not soften severity just because a fix is easy.
- If you suggest a fix, keep it minimal and self-contained.
- Return valid JSON only. No prose outside the JSON envelope.
"""

TRIAGE_USER = """\
Repo: {repo}
Language: {language}

Please triage the following {n} findings. Return a JSON object of the form:

{{
  "results": [
    {{
      "finding_id": "...",
      "decision": "keep" | "drop_false_positive" | "drop_unreachable" | "defer",
      "reranked_severity": "critical" | "high" | "medium" | "low" | "info",
      "reasoning": "one or two sentences",
      "suggested_fix": "unified diff or null",
      "confidence": 0.0 to 1.0
    }},
    ...
  ]
}}

Findings:
{findings_json}
"""
