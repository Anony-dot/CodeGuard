"""File discovery, parsing, suppression handling and result aggregation."""

from __future__ import annotations

import ast
import fnmatch
import os
import re
import tokenize
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Union

from .models import Finding, Severity
from .rules import RULES, analyze

PathLike = Union[str, "os.PathLike[str]"]

DEFAULT_EXCLUDES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        "node_modules",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        "site-packages",
        "build",
        "dist",
        "*.egg-info",
    }
)

_IGNORE_RE = re.compile(r"#\s*codeguard:\s*ignore(?:\[(?P<ids>[^\]]*)\])?", re.IGNORECASE)


@dataclass
class ScanResult:
    """Everything produced by a scan."""

    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: List[str] = field(default_factory=list)

    def at_least(self, minimum: Severity) -> "ScanResult":
        """A copy containing only findings at or above ``minimum``."""
        return ScanResult(
            [f for f in self.findings if f.severity >= minimum],
            self.files_scanned,
            list(self.errors),
        )

    def counts_by_severity(self) -> Dict[str, int]:
        counts = {str(s): 0 for s in sorted(Severity, reverse=True)}
        for finding in self.findings:
            counts[str(finding.severity)] += 1
        return counts


def _is_suppressed(finding: Finding, lines: Sequence[str]) -> bool:
    """A ``# codeguard: ignore`` comment on the finding's line silences it."""
    if not 0 < finding.line <= len(lines):
        return False
    match = _IGNORE_RE.search(lines[finding.line - 1])
    if not match:
        return False
    ids = match.group("ids")
    if ids is None:
        return True
    return finding.rule_id in {part.strip().upper() for part in ids.split(",") if part.strip()}


def scan_source(
    source: str,
    path: str = "<string>",
    ignore_rules: Iterable[str] = (),
) -> List[Finding]:
    """Analyse a string of Python source and return its findings, sorted by position."""
    ignored = {r.upper() for r in ignore_rules}
    try:
        tree = ast.parse(source, filename=path)
    except (SyntaxError, ValueError) as exc:
        if "CG000" in ignored:
            return []
        info = RULES["CG000"]
        line = getattr(exc, "lineno", None) or 1
        column = getattr(exc, "offset", None) or 1
        message = getattr(exc, "msg", None) or str(exc)
        return [
            Finding("CG000", info.title, info.severity, path, line, column, f"could not parse file: {message}")
        ]

    lines = source.splitlines()
    findings = [
        f
        for f in analyze(tree, source, path)
        if f.rule_id not in ignored and not _is_suppressed(f, lines)
    ]
    return sorted(findings, key=lambda f: f.sort_key)


def scan_file(path: PathLike, ignore_rules: Iterable[str] = ()) -> List[Finding]:
    """Analyse one file on disk. Raises OSError/UnicodeDecodeError/SyntaxError if unreadable."""
    with tokenize.open(path) as handle:  # honours PEP 263 encoding declarations
        source = handle.read()
    return scan_source(source, str(path), ignore_rules)


def _excluded(name: str, patterns: Set[str]) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def iter_python_files(paths: Iterable[PathLike], exclude: Iterable[str] = ()) -> Iterator[Path]:
    """Yield .py files under ``paths`` (files given explicitly are always included)."""
    patterns = set(DEFAULT_EXCLUDES) | set(exclude)
    seen: Set[Path] = set()

    def fresh(candidate: Path) -> bool:
        resolved = candidate.resolve()
        if resolved in seen:
            return False
        seen.add(resolved)
        return True

    for raw in paths:
        root = Path(raw)
        if root.is_file():
            if fresh(root):
                yield root
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if not _excluded(d, patterns))
                for filename in sorted(filenames):
                    if filename.endswith(".py") and not _excluded(filename, patterns):
                        candidate = Path(dirpath) / filename
                        if fresh(candidate):
                            yield candidate


def scan_paths(
    paths: Iterable[PathLike],
    ignore_rules: Iterable[str] = (),
    exclude: Iterable[str] = (),
) -> ScanResult:
    """Scan files and directories. Raises FileNotFoundError if any path does not exist."""
    path_list = list(paths)
    missing = [str(p) for p in path_list if not Path(p).exists()]
    if missing:
        raise FileNotFoundError(f"path not found: {', '.join(missing)}")

    ignored = list(ignore_rules)
    result = ScanResult()
    for file_path in iter_python_files(path_list, exclude):
        try:
            result.findings.extend(scan_file(file_path, ignored))
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            result.errors.append(f"{file_path}: could not read file ({exc})")
            continue
        result.files_scanned += 1
    result.findings.sort(key=lambda f: f.sort_key)
    return result
