"""Render alerts as console table, JSON Lines (SIEM-ready) or Markdown."""
from __future__ import annotations

import json
from collections import Counter
from typing import List

from .detectors import Alert

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
COLORS = {"critical": "\033[1;41m", "high": "\033[1;31m", "medium": "\033[33m",
          "low": "\033[36m"}
RESET = "\033[0m"


def to_jsonl(alerts: List[Alert]) -> str:
    return "\n".join(json.dumps(a.to_dict()) for a in alerts)


def to_console(alerts: List[Alert], color: bool = True) -> str:
    if not alerts:
        return "No alerts. ✔"
    lines = [f"{'TIME':19}  {'SEVERITY':9} {'MITRE':14} {'RULE':30} SUMMARY", "-" * 110]
    for a in alerts:
        sev = a.severity.upper()
        if color:
            sev = f"{COLORS.get(a.severity, '')}{sev:9}{RESET}"
        else:
            sev = f"{sev:9}"
        lines.append(f"{a.timestamp:%Y-%m-%d %H:%M:%S}  {sev} {a.mitre:14} "
                     f"{a.rule:30} {a.summary}")
    lines.append("")
    lines.append(summary_line(alerts))
    return "\n".join(lines)


def summary_line(alerts: List[Alert]) -> str:
    c = Counter(a.severity for a in alerts)
    parts = [f"{k}={c[k]}" for k in sorted(c, key=lambda s: SEV_ORDER.get(s, 9))]
    return f"Total alerts: {len(alerts)} ({', '.join(parts)})"


def to_markdown(alerts: List[Alert], source: str) -> str:
    out = [f"# log-sentinel report", "", f"**Source:** `{source}`  ",
           f"**{summary_line(alerts)}**", ""]
    if not alerts:
        return "\n".join(out + ["No suspicious activity detected."])

    ips = Counter(a.evidence.get("src_ip") for a in alerts if a.evidence.get("src_ip"))
    if ips:
        out += ["## Top offending IPs", "", "| IP | Alerts |", "|---|---|"]
        out += [f"| `{ip}` | {n} |" for ip, n in ips.most_common(10)]
        out.append("")

    out += ["## Alerts", "", "| Time | Severity | MITRE | Rule | Summary |",
            "|---|---|---|---|---|"]
    for a in sorted(alerts, key=lambda x: (SEV_ORDER.get(x.severity, 9), x.timestamp)):
        out.append(f"| {a.timestamp:%Y-%m-%d %H:%M:%S} | **{a.severity}** | "
                   f"[{a.mitre}](https://attack.mitre.org/techniques/"
                   f"{a.mitre.split()[0].replace('.', '/')}/) | `{a.rule}` | {a.summary} |")
    return "\n".join(out) + "\n"
