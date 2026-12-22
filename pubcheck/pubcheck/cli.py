"""Command-line interface for pubcheck."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scanner import Finding, scan_directory


def _format_text(findings: list[Finding], target: Path) -> str:
    if not findings:
        return f"pubcheck: clean — no issues found in {target}"

    lines: list[str] = [f"pubcheck report for {target}", ""]
    counts = {"HIGH": 0, "MEDIUM": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        loc = f"{f.path}:{f.line}" if f.line is not None else f.path
        extra = f" ({f.snippet})" if f.snippet else ""
        lines.append(f"[{f.severity:6}] {f.rule_id}  {loc} — {f.message}{extra}")

    lines.append("")
    lines.append(
        f"Summary: {counts['HIGH']} high, {counts['MEDIUM']} medium, {counts['INFO']} info"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pubcheck",
        description="Scan a project directory for leaked secrets and open-source readiness before publishing to GitHub.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output findings as JSON.",
    )
    parser.add_argument(
        "--ignore-dir",
        action="append",
        default=[],
        help="Additional directory name to ignore (can be used multiple times).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    target = Path(args.path)

    try:
        findings = scan_directory(target, ignore_dirs=set(args.ignore_dir))
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(_format_text(findings, target))

    has_high = any(f.severity == "HIGH" for f in findings)
    return 1 if has_high else 0


if __name__ == "__main__":
    raise SystemExit(main())
