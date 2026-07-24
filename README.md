# aegis-triage

[![ci](https://github.com/Faizulla-Syed/aegis-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/Faizulla-Syed/aegis-triage/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**AI-assisted security triage for cloud-native codebases.**

`aegis-triage` runs standard security scanners (Trivy, Checkov, Semgrep)
against a repository, then uses an LLM to triage the findings — re-ranking
severity based on real-world exploitability, filtering false positives, and
generating minimal remediation patches that are opened as pull requests.

Built to run on GKE as a scheduled Kubernetes CronJob or in GitHub Actions.

## Why

A single Trivy scan on a mid-sized microservice can return 200+ CVEs, most
of which are unreachable in practice or already patched upstream. Engineering
teams either drown in tickets or start ignoring the tool. `aegis-triage` sits
between the scanner and the developer:

1. Runs the scanners and normalizes their output into a common `Finding` schema.
2. Sends batched findings to an LLM with context about the target repo.
3. Re-ranks severity based on reachability and exploitability.
4. Drops findings the LLM marks as false positives (with reasoning logged).
5. For the rest, generates a minimal patch and opens a PR annotated with
   the triage reasoning.

## Quick start

```bash
pip install aegis-triage

# Requires trivy + checkov on PATH.
export ANTHROPIC_API_KEY=...
export GITHUB_TOKEN=...

aegis-triage scan --repo ./my-service --config .aegis.yaml --open-prs
```

Sample output:

```
Running trivy...
  143 findings
Running checkov...
  27 findings

Triaging 170 findings...
        Triage summary
┌────────────────────┬───────┐
│ Decision           │ Count │
├────────────────────┼───────┤
│ drop_false_positive│    41 │
│ drop_unreachable   │    89 │
│ keep               │    24 │
│ defer              │    16 │
└────────────────────┴───────┘

Report written to scan-results/report.json
  opened #47: https://github.com/my-org/my-service/pull/47
  opened #48: https://github.com/my-org/my-service/pull/48
  ...
Opened 17 PRs
```

See [`docs/example-run.md`](docs/example-run.md) for what an individual
triage decision looks like.

## What runs where

| Component             | Where                                          |
|-----------------------|------------------------------------------------|
| Scanner CLI wrappers  | `src/aegis_triage/scanners/`                   |
| LLM triage engine     | `src/aegis_triage/triage/`                     |
| Patch + PR remediation| `src/aegis_triage/remediation/`                |
| Docker image          | `deploy/docker/Dockerfile`                     |
| Helm chart            | `deploy/helm/aegis-triage/`                    |
| Terraform (GKE)       | `deploy/terraform/`                            |
| ArgoCD Application    | `deploy/argocd/`                               |
| GitHub Actions CI     | `.github/workflows/ci.yml`                     |
| Self-scan workflow    | `.github/workflows/self-scan.yml`              |

## Docs

- [Architecture](docs/architecture.md) — how the pieces fit together.
- [Configuration](docs/configuration.md) — the full `.aegis.yaml` schema.
- [Deploying on GKE](docs/deploying-on-gke.md) — Terraform + Helm walkthrough.
- [Example run](docs/example-run.md) — annotated real-world scan output.

## Development

```bash
git clone https://github.com/Faizulla-Syed/aegis-triage.git
cd aegis-triage
pip install -e ".[dev]"

# Run the test suite.
pytest -q

# Lint.
ruff check src tests
mypy src

# Scan the repo against itself.
aegis-triage scan --repo . --no-open-prs
```

## Status

Alpha. The Trivy and Checkov scanners are stable; Semgrep is experimental.
Claude is the primary LLM backend and the more polished one; OpenAI works
but has fewer hours in production. Currently deployed on GKE against a
handful of internal repos.

## License

MIT. See [LICENSE](LICENSE).
