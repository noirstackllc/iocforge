"""Command-line entry point for IOCForge."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import export_csv, export_json, export_stix, extract

EXPORTERS = {"json": export_json, "csv": export_csv, "stix": export_stix}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="iocforge", description="Extract threat indicators from local text files, offline.")
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("extract", help="Extract indicators from a local report")
    cmd.add_argument("source", help="UTF-8 text file path, or - for stdin")
    cmd.add_argument("--format", choices=EXPORTERS, default="json")
    cmd.add_argument("--output", "-o", help="Write output to a file (default stdout)")
    cmd.add_argument("--include-private", action="store_true", help="Include non-global IPv4 addresses")
    args = parser.parse_args(argv)
    if args.command == "extract":
        try:
            data = sys.stdin.read() if args.source == "-" else Path(args.source).read_text(encoding="utf-8")
            indicators = extract(data, include_private=args.include_private)
            result = EXPORTERS[args.format](indicators)
            if args.output:
                Path(args.output).write_text(result, encoding="utf-8")
                print(f"Wrote {len(indicators)} indicators to {args.output}", file=sys.stderr)
            else:
                sys.stdout.write(result)
            return 0
        except (OSError, UnicodeError) as exc:
            print(f"iocforge: {exc}", file=sys.stderr)
            return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
