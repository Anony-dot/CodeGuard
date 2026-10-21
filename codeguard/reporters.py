"""Turn a ScanResult into text or JSON output."""

from __future__ import annotations

import json
from itertools import groupby
from typing import List

from . import __version__
from .models import Severity
from .rules import RULES
from .scanner import ScanResult

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_SEVERITY_COLORS = {
    Severity.HIGH: "\033[31m",  # red
    Severity.MEDIUM: "\033[33m",  # yellow
    Severity.LOW: "\033[36m",  # cyan
}


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_RESET}" if enabled else text


def render_text(result: ScanResult, color: bool = False, hints: bool = True) -> str:
    """Human-readable report grouped by file."""
    out: List[str] = []

    for path, group in groupby(result.findings, key=lambda f: f.path):
        out.append(_paint(path, _BOLD, color))
        for f in group:
            severity = _paint(f"{str(f.severity).upper():<6}", _SEVERITY_COLORS[f.severity], color)
            out.append(f"  {f.line}:{f.column}  {severity}  {f.rule_id}  {f.title}: {f.message}")
            if f.snippet:
                out.append(_paint(f"      > {f.snippet}", _DIM, color))
            if hints:
                out.append(_paint(f"      fix: {RULES[f.rule_id].remediation}", _DIM, color))
        out.append("")

    for error in result.errors:
        out.append(f"error: {error}")
    if result.errors:
        out.append("")

    noun = "file" if result.files_scanned == 1 else "files"
    total = len(result.findings)
    if total == 0:
        out.append(f"Scanned {result.files_scanned} {noun}: no issues found.")
    else:
        counts = result.counts_by_severity()
        breakdown = ", ".join(f"{n} {name}" for name, n in counts.items() if n)
        plural = "issue" if total == 1 else "issues"
        out.append(f"Scanned {result.files_scanned} {noun}: {total} {plural} found ({breakdown}).")
    return "\n".join(out)


def render_json(result: ScanResult) -> str:
    """Machine-readable report."""
    payload = {
        "tool": "codeguard",
        "version": __version__,
        "summary": {
            "files_scanned": result.files_scanned,
            "total": len(result.findings),
            "by_severity": result.counts_by_severity(),
        },
        "findings": [f.to_dict() for f in result.findings],
        "errors": result.errors,
    }
    return json.dumps(payload, indent=2)


def render_rules() -> str:
    """Catalogue of every rule, for `codeguard rules`."""
    out: List[str] = []
    for rule in RULES.values():
        out.append(f"{rule.id}  [{rule.severity}]  {rule.title}")
        out.append(f"    {rule.description}")
        out.append(f"    Fix: {rule.remediation}")
        out.append("")
    return "\n".join(out).rstrip()
