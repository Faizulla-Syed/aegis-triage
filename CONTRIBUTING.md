# Contributing

Thanks for your interest! A few notes to keep the process smooth.

## Local setup

```bash
pip install -e ".[dev]"
```

Install `trivy` and `checkov` on your PATH if you want to run integration
scans locally.

## Before opening a PR

- `ruff check src tests` — must pass.
- `mypy src` — must pass.
- `pytest -q` — must pass.

## Adding a new scanner

1. Subclass `aegis_triage.scanners.base.Scanner`.
2. Implement `_build_command` and `_parse_output`.
3. Add fixtures under `tests/fixtures/` and unit tests.
4. Register in `aegis_triage.scanners.__init__.ALL_SCANNERS`.

## Prompt changes

Prompts live in `src/aegis_triage/triage/prompts.py`. Any change should be
paired with a comment explaining the motivation - LLM prompt engineering
looks arbitrary from the outside, and future-you will thank you for the
context.

## Releasing

Push a `vX.Y.Z` tag. The release workflow will build the image and publish
to ghcr and PyPI.
