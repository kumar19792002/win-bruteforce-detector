"""Command line entry point.

    python -m detector samples/security_logons_sample.csv
    python -m detector my_export.csv --threshold 8 --report report.md --json alerts.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import load_events, run_all, summary
from .report import to_markdown

COLORS = {"Critical": "\033[1;31m", "High": "\033[31m", "Medium": "\033[33m", "Low": "\033[36m"}
RESET = "\033[0m"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="detector",
        description="Find brute-force, password-spraying and suspicious successful logons "
                    "in exported Windows Security logs (Event IDs 4624/4625).")
    p.add_argument("logfile", help="CSV or JSON-lines export (see scripts/export_logons.ps1)")
    p.add_argument("--threshold", type=int, default=5,
                   help="failed logons that count as brute force (default 5)")
    p.add_argument("--spray-users", type=int, default=5,
                   help="distinct accounts from one IP that count as spraying (default 5)")
    p.add_argument("--window", type=int, default=5,
                   help="brute-force time window in minutes (spraying uses double; default 5)")
    p.add_argument("--report", help="write a Markdown incident report to this file")
    p.add_argument("--json", dest="json_out", help="write alerts as JSON to this file")
    p.add_argument("--no-color", action="store_true", help="plain text output")
    args = p.parse_args(argv)

    events = load_events(args.logfile)
    if not events:
        print("No 4624/4625 events found. Check the export columns (see README).")
        return 1

    stats = summary(events)
    alerts = run_all(events, args.threshold, args.spray_users, args.window)
    color = sys.stdout.isatty() and not args.no_color

    print(f"Analyzed {stats['total_events']} logon events "
          f"({stats['failed']} failed, {stats['successful']} successful) "
          f"from {stats['first']} to {stats['last']}\n")
    if not alerts:
        print("No suspicious activity found with the current thresholds.")
    for a in alerts:
        tag = f"[{a.severity}]"
        if color:
            tag = f"{COLORS.get(a.severity, '')}{tag}{RESET}"
        print(f"{tag} {a.rule}  ({a.mitre})")
        print(f"    {a.details}")
        print(f"    Window: {a.first_seen:%Y-%m-%d %H:%M:%S} -> {a.last_seen:%H:%M:%S}")
        for line in a.evidence[:3]:
            print(f"      {line}")
        print()

    if args.report:
        Path(args.report).write_text(to_markdown(alerts, stats, args.logfile), encoding="utf-8")
        print(f"Report written to {args.report}")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps([a.to_dict() for a in alerts], indent=2),
                                       encoding="utf-8")
        print(f"Alerts written to {args.json_out}")
    return 2 if any(a.severity in ("Critical", "High") for a in alerts) else 0


if __name__ == "__main__":
    raise SystemExit(main())
