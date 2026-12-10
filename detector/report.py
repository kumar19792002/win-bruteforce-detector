"""Markdown incident report."""
from __future__ import annotations

from datetime import datetime

from .core import Alert

NEXT_STEPS = {
    "Successful logon after repeated failures": [
        "Treat the account as possibly compromised: reset the password and end its sessions.",
        "Check what the account did after the logon (process creation, new services, file access).",
        "Block or isolate the source IP if it is not a known admin machine.",
    ],
    "Password spraying": [
        "Block the source IP at the firewall.",
        "Check whether any of the targeted accounts logged on successfully afterwards.",
        "Confirm account lockout policy and MFA are enabled for these accounts.",
    ],
    "Brute-force password guessing": [
        "Block or rate-limit the source IP.",
        "Confirm the account lockout threshold is set (for example 5 attempts).",
        "If the account is a built-in admin, rename or disable it where possible.",
    ],
}


def to_markdown(alerts: list[Alert], stats: dict, source: str) -> str:
    lines = [
        "# Logon Activity Report",
        "",
        f"*Generated {datetime.now():%Y-%m-%d %H:%M} from `{source}`*",
        "",
        "## Summary",
        "",
        f"- Events analyzed: **{stats['total_events']}** "
        f"({stats['failed']} failed, {stats['successful']} successful)",
        f"- Time range: {stats['first']} to {stats['last']}",
        f"- Alerts: **{len(alerts)}**",
        "",
    ]
    if stats["top_failed_ips"]:
        lines += ["### Top sources of failed logons", "", "| Source IP | Failed logons |", "|---|---|"]
        lines += [f"| {ip} | {n} |" for ip, n in stats["top_failed_ips"]]
        lines.append("")
    if stats["failure_reasons"]:
        lines += ["### Why logons failed", "", "| Reason | Count |", "|---|---|"]
        lines += [f"| {r} | {n} |" for r, n in stats["failure_reasons"]]
        lines.append("")

    lines += ["## Alerts", ""]
    if not alerts:
        lines.append("No suspicious activity found with the current thresholds.")
    for i, a in enumerate(alerts, 1):
        lines += [
            f"### {i}. {a.rule} ({a.severity})",
            "",
            f"- **MITRE ATT&CK:** {a.mitre}",
            f"- **Source:** {a.source_ip}",
            f"- **Account(s):** {', '.join(a.users)}",
            f"- **When:** {a.first_seen:%Y-%m-%d %H:%M:%S} to {a.last_seen:%H:%M:%S}",
            f"- **What happened:** {a.details}",
            "",
            "Evidence:",
            "```",
            *a.evidence,
            "```",
            "",
            "Recommended next steps:",
            *[f"1. {s}" for s in NEXT_STEPS.get(a.rule, [])],
            "",
        ]
    return "\n".join(lines)
