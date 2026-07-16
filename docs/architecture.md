# Architecture

`aegis-triage` is three small components glued by a common data model:

```
   +-----------+       +-----------+       +----------------+
   | Scanners  |  -->  |  Triage   |  -->  |  Remediation   |
   | (Trivy,   |       |  (LLM)    |       |  (GitHub PR)   |
   | Checkov,  |       +-----------+       +----------------+
   | Semgrep)  |             ^
   +-----------+             |
        |                    |
        v                    |
   +----------------------------+
   |  Common Finding schema     |
   +----------------------------+
```

## Data flow

1. **Scanners** shell out to the underlying CLIs and normalize each tool's
   JSON output into `Finding` objects. Scanner adapters live under
   `src/aegis_triage/scanners/` and inherit from `Scanner` (see
   `scanners/base.py`).
2. **TriageEngine** batches findings, sends each batch to the configured
   LLM backend with a shared system prompt, and parses the JSON envelope
   back into `TriageResult` objects. Any finding the LLM skips or returns
   malformed is deferred — never silently dropped.
3. **PROpener** looks at `TriageResult`s with `decision=keep` and a
   `suggested_fix`, applies the unified diff to the working tree, pushes
   a branch, and opens a PR annotated with the triage reasoning.

## Design decisions

**Why batch by 10?** Findings often share context (same file, same CVE class),
so batching lets the LLM correlate. But large batches blow past context
limits and lose per-finding attention. 10 is the sweet spot from what I
measured — you can tune it in config.

**Why conservative single-hunk patcher?** LLMs write plausible-looking diffs
that quietly break files if you apply them naively. Restricting to one hunk
per patch and validating the context lines means a wrong patch fails loudly
instead of silently corrupting code.

**Why defer instead of drop on parse failure?** Silent drops of security
findings are worse than false positives. Everything the LLM can't process
lands in the report with `decision=defer` and a reason.

**Why run as a CronJob, not a webhook?** Webhooks would be lower-latency but
require exposing an endpoint and doing signature verification. A weekly
CronJob covers 90% of the value with a fraction of the operational surface.

## Observability

The CLI emits structured JSON reports under `scan-results/`. In-cluster,
those reports should be shipped to whatever your team uses (BigQuery,
Elasticsearch, S3+Athena). A follow-up work item is a small exporter that
emits Prometheus counters for findings-per-severity.
