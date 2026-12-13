"""Command-line email header authentication summary."""
import json
import sys
from pathlib import Path
from app.parser import parse_raw_headers


def main():
    if len(sys.argv) != 2:
        print("Usage: python cli.py <header-file|->", file=sys.stderr)
        return 2
    if sys.argv[1] == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
    try:
        report = parse_raw_headers(raw)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
