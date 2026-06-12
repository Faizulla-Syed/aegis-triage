"""Scanner adapters that normalize third-party output into Finding objects."""
from aegis_triage.scanners.base import Scanner, ScannerError, ScannerNotInstalled

__all__ = ["Scanner", "ScannerError", "ScannerNotInstalled"]
