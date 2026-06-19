"""Scanner adapters that normalize third-party output into Finding objects."""
from aegis_triage.scanners.base import Scanner, ScannerError, ScannerNotInstalled
from aegis_triage.scanners.checkov import CheckovScanner
from aegis_triage.scanners.semgrep import SemgrepScanner
from aegis_triage.scanners.trivy import TrivyScanner

ALL_SCANNERS: dict[str, type[Scanner]] = {
    "trivy": TrivyScanner,
    "checkov": CheckovScanner,
    "semgrep": SemgrepScanner,
}

__all__ = [
    "ALL_SCANNERS",
    "CheckovScanner",
    "Scanner",
    "ScannerError",
    "ScannerNotInstalled",
    "SemgrepScanner",
    "TrivyScanner",
]
