"""aegis-triage command-line interface."""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from aegis_triage import __version__
from aegis_triage.config import Config
from aegis_triage.models import Report, TriageDecision
from aegis_triage.scanners import ALL_SCANNERS
from aegis_triage.triage.engine import TriageEngine
from aegis_triage.triage.llm_client import default_backend

console = Console()


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


@click.group()
@click.version_option(__version__)
@click.option("-v", "--verbose", is_flag=True, help="Enable debug logging.")
@click.pass_context
def main(ctx: click.Context, verbose: bool) -> None:
    """aegis-triage: AI-assisted security triage."""
    _setup_logging(verbose)
    ctx.ensure_object(dict)


@main.command()
@click.option("--repo", "repo_path", type=click.Path(path_type=Path, exists=True), default=".")
@click.option("--config", "config_path", type=click.Path(path_type=Path))
@click.option("--output", "output_path", type=click.Path(path_type=Path), default="scan-results/report.json")
@click.option("--triage/--no-triage", default=True, help="Run LLM triage on findings.")
@click.option("--open-prs/--no-open-prs", default=False, help="Open PRs for actionable findings.")
def scan(
    repo_path: Path,
    config_path: Path | None,
    output_path: Path,
    triage: bool,
    open_prs: bool,
) -> None:
    """Scan REPO, triage findings, optionally open PRs."""
    cfg = Config.load(config_path)
    all_findings = []
    for name in cfg.scan.enabled:
        if name not in ALL_SCANNERS:
            console.print(f"[yellow]unknown scanner: {name}, skipping[/yellow]")
            continue
        scanner = ALL_SCANNERS[name]()
        console.print(f"[bold]Running {name}...[/bold]")
        findings = scanner.scan(repo_path)
        console.print(f"  {len(findings)} findings")
        all_findings.extend(findings)

    report = Report(
        run_id=datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"),
        started_at=datetime.now(timezone.utc),
        target_repo=str(repo_path.resolve()),
        findings=all_findings,
    )

    if triage and all_findings:
        console.print(f"\n[bold]Triaging {len(all_findings)} findings...[/bold]")
        engine = TriageEngine(
            backend=default_backend(),
            batch_size=cfg.triage.batch_size,
            repo=str(repo_path.name),
        )
        report.triage_results = engine.triage(all_findings)
        _print_triage_summary(report)

    report.finished_at = datetime.now(timezone.utc)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2))
    console.print(f"\nReport written to [cyan]{output_path}[/cyan]")

    if open_prs:
        _open_prs_for_report(report, cfg, repo_path)


def _print_triage_summary(report: Report) -> None:
    table = Table(title="Triage summary")
    table.add_column("Decision")
    table.add_column("Count", justify="right")
    counts: dict[str, int] = {}
    for r in report.triage_results:
        counts[r.decision.value] = counts.get(r.decision.value, 0) + 1
    for decision, count in sorted(counts.items()):
        table.add_row(decision, str(count))
    console.print(table)


def _open_prs_for_report(report: Report, cfg: Config, repo_path: Path) -> None:
    from aegis_triage.github import GithubClient
    from aegis_triage.remediation import PROpener

    if not cfg.github.repo:
        console.print("[red]No github.repo configured; skipping PRs[/red]")
        return

    client = GithubClient(repo=cfg.github.repo)
    opener = PROpener(
        client=client,
        branch_prefix=cfg.github.branch_prefix,
        labels=cfg.github.labels,
        reviewers=cfg.github.reviewers,
    )

    findings_by_id = {f.id: f for f in report.findings}
    opened = 0
    for r in report.triage_results:
        if r.decision != TriageDecision.KEEP:
            continue
        if r.confidence < cfg.triage.min_confidence_for_pr:
            continue
        finding = findings_by_id.get(r.finding_id)
        if not finding:
            continue
        pr = opener.open(finding, r, repo_path)
        if pr:
            console.print(f"  opened #{pr.number}: {pr.url}")
            opened += 1
    console.print(f"\n[green]Opened {opened} PRs[/green]")


@main.command()
def version() -> None:
    """Print version and exit."""
    click.echo(__version__)


if __name__ == "__main__":
    main()
