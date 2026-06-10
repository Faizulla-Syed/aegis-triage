"""Command-line entrypoint. Wired up as scaffolding for now."""
from __future__ import annotations

import click


@click.group()
@click.version_option()
def main() -> None:
    """aegis-triage: AI-assisted security triage."""


@main.command()
def version() -> None:
    """Print version and exit."""
    from aegis_triage import __version__
    click.echo(__version__)


if __name__ == "__main__":
    main()
