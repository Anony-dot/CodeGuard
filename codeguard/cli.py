"""Command-line interface: ``codeguard scan``, ``codeguard rules``."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional, Sequence

from . import __version__
from .models import Severity
from .reporters import render_json, render_rules, render_text
from .rules import RULES
from .scanner import scan_paths

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codeguard",
        description="Scan Python code for security and quality issues.",
    )
    parser.add_argument("--version", action="version", version=f"codeguard {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    scan = sub.add_parser("scan", help="scan files and directories")
    scan.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    scan.add_argument("-f", "--format", choices=("text", "json"), default="text", help="output format")
    scan.add_argument(
        "--min-severity",
        type=_severity,
        default=Severity.LOW,
        metavar="LEVEL",
        help="only report findings at or above this level: low, medium, high (default: low)",
    )
    scan.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="low",
        help="exit with status 1 if a finding at or above this level exists (default: low)",
    )
    scan.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULES",
        help="comma-separated rule IDs to skip, e.g. CG010,CG012 (repeatable)",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="file or directory name glob to skip, e.g. 'migrations' or 'test_*.py' (repeatable)",
    )
    scan.add_argument("--no-hints", action="store_true", help="omit the fix suggestions in text output")
    scan.add_argument("--no-color", action="store_true", help="disable coloured output")
    scan.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")

    sub.add_parser("rules", help="list every rule with its severity and fix")
    return parser


def _parse_ignore(values: Sequence[str], parser: argparse.ArgumentParser) -> List[str]:
    ids = [part.strip().upper() for value in values for part in value.split(",") if part.strip()]
    unknown = [i for i in ids if i not in RULES]
    if unknown:
        parser.error(f"unknown rule ID(s): {', '.join(unknown)} (see 'codeguard rules')")
    return ids


def _run_scan(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    ignore = _parse_ignore(args.ignore, parser)
    try:
        result = scan_paths(args.paths, ignore_rules=ignore, exclude=args.exclude)
    except FileNotFoundError as exc:
        print(f"codeguard: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    result = result.at_least(args.min_severity)

    if args.format == "json":
        report = render_json(result)
    else:
        use_color = (
            not args.no_color
            and not args.output
            and sys.stdout.isatty()
            and "NO_COLOR" not in os.environ
        )
        report = render_text(result, color=use_color, hints=not args.no_hints)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(report + "\n")
        except OSError as exc:
            print(f"codeguard: error: cannot write {args.output}: {exc}", file=sys.stderr)
            return EXIT_USAGE
    else:
        print(report)

    if args.fail_on != "never":
        threshold = Severity.parse(args.fail_on)
        if any(f.severity >= threshold for f in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _run_scan(args, parser)
    if args.command == "rules":
        print(render_rules())
        return EXIT_OK

    parser.print_help()
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
