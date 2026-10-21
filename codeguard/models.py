"""Core data types shared across CodeGuard."""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Any, Dict, Tuple


class Severity(enum.IntEnum):
    """Ordered severity levels; higher values are more serious."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3

    def __str__(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from: {valid})") from None


@dataclass(frozen=True)
class Finding:
    """A single issue detected in a source file."""

    rule_id: str
    title: str
    severity: Severity
    path: str
    line: int
    column: int
    message: str
    snippet: str = ""

    @property
    def sort_key(self) -> Tuple[str, int, int, str]:
        return (self.path, self.line, self.column, self.rule_id)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": str(self.severity),
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
        }
