"""Command line entry point for threat-model."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import risk
from .render import to_dict, to_markdown, to_mermaid
from .schema import LEVELS, ModelError, load

__all__ = ["build_parser", "main"]

EXIT_OK = 0
EXIT_INVALID = 2
EXIT_RISK = 3
SEVERITIES = ("low", "medium", "high", "critical")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threat-model",
        description="Validate a STRIDE threat model and render it as a review document.",
    )
    parser.add_argument("model", help="path to the model YAML file")
    parser.add_argument("--markdown", metavar="PATH", help="write the Markdown report to a file")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--mermaid", action="store_true", help="emit only the data-flow diagram")
    parser.add_argument("--check", action="store_true", help="exit 3 when open threats meet --min-severity")
    parser.add_argument(
        "--min-severity",
        default="high",
        choices=SEVERITIES,
        help="severity floor for --check (default: high)",
    )
    parser.add_argument("--quiet", action="store_true", help="print nothing on success")
    return parser


def _safe_stdout() -> None:
    """Use UTF-8 where possible; the report contains emoji severity marks."""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):  # pragma: no cover
        pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _safe_stdout()

    try:
        model = load(Path(args.model))
    except ModelError as error:
        print(f"invalid model:\n{error}", file=sys.stderr)
        return EXIT_INVALID

    blocked = risk.open_risks(model.threats, args.min_severity)

    if args.mermaid:
        print(to_mermaid(model))
    elif args.json:
        print(json.dumps(to_dict(model), indent=2))
    elif not args.quiet:
        print(to_markdown(model))

    if args.markdown:
        Path(args.markdown).write_text(to_markdown(model), encoding="utf-8")
        if not args.quiet and not args.json and not args.mermaid:
            print(f"\nwrote {args.markdown}", file=sys.stderr)

    if args.check and blocked:
        print(
            f"check failed: {len(blocked)} open threat(s) at or above {args.min_severity}",
            file=sys.stderr,
        )
        for threat in blocked:
            print(f"  {threat.id}: {threat.title} [{risk.severity_of(threat)}]", file=sys.stderr)
        return EXIT_RISK

    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
