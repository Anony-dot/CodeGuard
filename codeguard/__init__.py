"""CodeGuard: a lightweight static analyzer for security and quality issues in Python."""

__version__ = "0.1.0"

from .models import Finding, Severity
from .rules import RULES, RuleInfo
from .scanner import ScanResult, scan_file, scan_paths, scan_source

__all__ = [
    "Finding",
    "RULES",
    "RuleInfo",
    "ScanResult",
    "Severity",
    "__version__",
    "scan_file",
    "scan_paths",
    "scan_source",
]
