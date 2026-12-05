"""Command-line interface: python -m log_sentinel <auth.log> [options]"""
from __future__ import annotations

import argparse
import gzip
import sys
from pathlib import Path

from .detectors import Config, Detector
from .parser import parse_lines
from .report import to_console, to_jsonl, to_markdown

SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _open(path: str):
    if path == "-":
        return sys.stdin
    p = Path(path)
    if p.suffix == ".gz":
        return gzip.open(p, "rt", errors="replace")
    return p.open("r", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="log-sentinel",
        description="Detect SSH brute force, password spraying, account compromise "
                    "and privilege escalation in Linux auth logs.")
    ap.add_argument("logs", nargs="+", help="auth.log file(s), .gz supported, '-' for stdin")
    ap.add_argument("-f", "--format", choices=["table", "json", "markdown"], default="table")
    ap.add_argument("-o", "--output", help="write report to file instead of stdout")
    ap.add_argument("--year", type=int, help="year for syslog timestamps (default: current)")
    ap.add_argument("--window", type=int, default=300, help="sliding window seconds (300)")
    ap.add_argument("--bf-threshold", type=int, default=10,
                    help="failed logins per IP in window for brute force (10)")
    ap.add_argument("--spray-threshold", type=int, default=5,
                    help="distinct users per IP in window for spraying (5)")
    ap.add_argument("--min-severity", choices=list(SEV_RANK), default="low")
    ap.add_argument("--no-color", action="store_true")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config(window_seconds=args.window, brute_force_threshold=args.bf_threshold,
                 spray_user_threshold=args.spray_threshold)

    events = []
    for path in args.logs:
        with _open(path) as fh:
            events.extend(parse_lines(fh, args.year))

    alerts = [a for a in Detector(cfg).run(events)
              if SEV_RANK[a.severity] >= SEV_RANK[args.min_severity]]

    if args.format == "json":
        text = to_jsonl(alerts)
    elif args.format == "markdown":
        text = to_markdown(alerts, ", ".join(args.logs))
    else:
        text = to_console(alerts, color=not args.no_color and not args.output
                          and sys.stdout.isatty())

    if args.output:
        Path(args.output).write_text(text + "\n")
        print(f"[+] {len(alerts)} alert(s) written to {args.output}", file=sys.stderr)
    else:
        print(text)
    # Non-zero exit when high/critical findings exist -> usable in cron/CI pipelines
    return 2 if any(SEV_RANK[a.severity] >= 2 for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
