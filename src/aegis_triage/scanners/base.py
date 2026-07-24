"""Base scanner interface. New scanner backends subclass Scanner."""
from __future__ import annotations

import logging
import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path

from aegis_triage.models import Finding

log = logging.getLogger(__name__)


class ScannerError(RuntimeError):
    """Wrapped error from an underlying scanner tool."""


class ScannerNotInstalled(ScannerError):
    """The scanner binary isn't on PATH."""


class Scanner(ABC):
    """Base class for scanner adapters.

    Subclasses provide `binary` (the CLI name) and implement `_build_command`
    and `_parse_output`. Common execution + error handling lives here.
    """

    name: str
    binary: str

    def __init__(self, timeout: int = 600) -> None:
        self.timeout = timeout

    def check_installed(self) -> None:
        if shutil.which(self.binary) is None:
            raise ScannerNotInstalled(
                f"{self.binary} not found on PATH. Install it before running {self.name}."
            )

    def scan(self, target: Path) -> list[Finding]:
        self.check_installed()
        cmd = self._build_command(target)
        log.debug("running %s: %s", self.name, " ".join(cmd))
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as e:
            raise ScannerError(f"{self.name} timed out after {self.timeout}s") from e

        if proc.returncode not in self._acceptable_exit_codes():
            raise ScannerError(
                f"{self.name} exited with {proc.returncode}: {proc.stderr[:500]}"
            )

        # A non-zero exit with nothing on stdout is a failure, not a clean run.
        # Scanners that use exit codes to signal "findings present" always emit
        # their report too; a fatal error produces an empty stdout. Without this
        # the run reports zero findings and exits 0 - the worst outcome a
        # security tool can have, because it looks identical to success.
        if proc.returncode != 0 and not proc.stdout.strip():
            raise ScannerError(
                f"{self.name} exited with {proc.returncode} and produced no output "
                f"(treating as failure, not as a clean scan): {proc.stderr[:500]}"
            )

        findings = self._parse_output(proc.stdout, target)
        log.info("%s produced %d findings", self.name, len(findings))
        return findings

    def _acceptable_exit_codes(self) -> set[int]:
        return {0, 1}

    @abstractmethod
    def _build_command(self, target: Path) -> list[str]:
        ...

    @abstractmethod
    def _parse_output(self, stdout: str, target: Path) -> list[Finding]:
        ...
