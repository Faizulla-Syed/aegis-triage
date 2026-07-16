# Configuration

`aegis-triage` reads a YAML file (default: `./.aegis.yaml`) or takes flags
on the command line. The full schema lives in
[`src/aegis_triage/config.py`](../src/aegis_triage/config.py).

## Example

```yaml
scan:
  enabled:
    - trivy
    - checkov
    - semgrep
  ignore_paths:
    - .git
    - node_modules
    - vendor

triage:
  backend: anthropic         # or "openai"
  model: claude-sonnet-5
  batch_size: 10
  min_confidence_for_pr: 0.75

github:
  repo: my-org/my-service
  base_branch: main
  branch_prefix: aegis/
  labels:
    - security
    - aegis-triage
  reviewers:
    - my-org/security-team
```

## Environment variables

| Variable            | Purpose                                          |
|---------------------|--------------------------------------------------|
| `ANTHROPIC_API_KEY` | Required when `triage.backend: anthropic`        |
| `OPENAI_API_KEY`    | Required when `triage.backend: openai`           |
| `GITHUB_TOKEN`      | Required when running with `--open-prs`. Needs `repo` scope. |

## Confidence threshold

`triage.min_confidence_for_pr` gates PR opening on the LLM's self-reported
confidence in its fix. Real-world experience: 0.75 keeps out most of the
speculative fixes without hiding real ones. Tune down if your repos have a
lot of well-understood misconfigs; tune up if you're seeing bad PRs.
