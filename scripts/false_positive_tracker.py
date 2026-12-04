#!/usr/bin/env python3
"""
Track false positive rates per Sigma rule from alert logs.

Reads a CSV of alert outcomes (rule_id, timestamp, verdict) and flags rules
that exceed configurable FP thresholds. Outputs a report as text, JSON, or HTML.

Expected CSV columns: rule_id, timestamp, verdict
  verdict should be: tp (true positive), fp (false positive), or unknown

Usage:
    python scripts/false_positive_tracker.py alerts.csv
    python scripts/false_positive_tracker.py alerts.csv --threshold 0.3 --output-format json
    python scripts/false_positive_tracker.py alerts.csv --min-alerts 10 --output-format html -o report.html
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any


def load_alert_log(path: Path) -> list[dict[str, str]]:
    """Read alert CSV and return list of records."""
    records: list[dict[str, str]] = []
    with open(path, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            if "rule_id" in row and "verdict" in row:
                records.append(row)
    return records


def compute_fp_rates(
    records: list[dict[str, str]],
    min_alerts: int = 5,
) -> list[dict[str, Any]]:
    """Calculate FP rate per rule.

    Args:
        records: Parsed alert log entries.
        min_alerts: Minimum alert count before a rule is scored.

    Returns:
        List of dicts with rule stats, sorted by FP rate descending.
    """
    stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"tp": 0, "fp": 0, "unknown": 0, "total": 0}
    )

    for rec in records:
        rule_id = rec["rule_id"].strip()
        verdict = rec.get("verdict", "unknown").strip().lower()
        if verdict not in ("tp", "fp", "unknown"):
            verdict = "unknown"
        stats[rule_id][verdict] += 1
        stats[rule_id]["total"] += 1

    results: list[dict[str, Any]] = []
    for rule_id, counts in stats.items():
        if counts["total"] < min_alerts:
            continue
        classified = counts["tp"] + counts["fp"]
        fp_rate = counts["fp"] / classified if classified > 0 else 0.0
        results.append({
            "rule_id": rule_id,
            "total_alerts": counts["total"],
            "true_positives": counts["tp"],
            "false_positives": counts["fp"],
            "unclassified": counts["unknown"],
            "fp_rate": round(fp_rate, 4),
        })

    results.sort(key=lambda r: r["fp_rate"], reverse=True)
    return results


def format_text(results: list[dict[str, Any]], threshold: float) -> str:
    """Format results as a text table."""
    lines = [
        f"{'Rule ID':<42} {'Total':>6} {'TP':>5} {'FP':>5} {'FP%':>7} {'Flag':>5}",
        "-" * 75,
    ]
    flagged = 0
    for r in results:
        pct = f"{r['fp_rate'] * 100:.1f}%"
        flag = "!!!" if r["fp_rate"] >= threshold else ""
        if flag:
            flagged += 1
        lines.append(
            f"{r['rule_id']:<42} {r['total_alerts']:>6} "
            f"{r['true_positives']:>5} {r['false_positives']:>5} "
            f"{pct:>7} {flag:>5}"
        )
    lines.append(f"\n{flagged} rules above {threshold * 100:.0f}% FP threshold")
    return "\n".join(lines)


def format_html(results: list[dict[str, Any]], threshold: float) -> str:
    """Generate an HTML report with gauges per rule."""
    flagged = sum(1 for r in results if r["fp_rate"] >= threshold)

    rows = ""
    for r in results:
        pct = r["fp_rate"] * 100
        bar_color = "#e74c3c" if r["fp_rate"] >= threshold else (
            "#f1c40f" if r["fp_rate"] >= threshold * 0.5 else "#00ff88"
        )
        flag_badge = (
            '<span style="background:#e74c3c;color:#fff;padding:2px 6px;'
            'border-radius:4px;font-size:0.75rem">HIGH FP</span>'
            if r["fp_rate"] >= threshold else ""
        )
        bar_w = max(2, int(pct * 1.5))
        rows += f"""<tr>
<td style="font-family:monospace;color:#00ff88">{r['rule_id']}</td>
<td>{r['total_alerts']}</td>
<td>{r['true_positives']}</td>
<td>{r['false_positives']}</td>
<td>
  <div style="display:flex;align-items:center;gap:8px">
    <div style="background:#1a1f1a;border-radius:4px;width:150px;height:14px;overflow:hidden">
      <div style="background:{bar_color};height:100%;width:{bar_w}px;border-radius:4px"></div>
    </div>
    <span>{pct:.1f}%</span>
  </div>
</td>
<td>{flag_badge}</td>
</tr>"""

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>False Positive Tracker</title>
<style>
:root {{ --bg:#0a0f0a; --surface:#161b22; --border:#30363d; --text:#c8e6c9; }}
* {{ margin:0;padding:0;box-sizing:border-box; }}
body {{ background:var(--bg);color:var(--text);font-family:-apple-system,sans-serif;padding:2rem; }}
.wrap {{ max-width:1100px;margin:0 auto; }}
h1 {{ font-size:1.5rem;margin-bottom:0.3rem; }}
.subtitle {{ color:#8b949e;margin-bottom:2rem; }}
.cards {{ display:flex;gap:1rem;margin-bottom:2rem;flex-wrap:wrap; }}
.card {{ background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:1rem 1.5rem;text-align:center;min-width:120px; }}
.card .num {{ font-size:2rem;font-weight:700; }}
.card .label {{ color:#8b949e;font-size:0.8rem;text-transform:uppercase; }}
table {{ width:100%;border-collapse:collapse; }}
th,td {{ padding:0.5rem 0.6rem;text-align:left;border-bottom:1px solid var(--border); }}
th {{ color:#8b949e;font-size:0.8rem;text-transform:uppercase; }}
</style></head><body><div class="wrap">
<h1>False Positive Tracker</h1>
<p class="subtitle">{len(results)} rules analyzed, {flagged} above {threshold * 100:.0f}% threshold</p>
<div class="cards">
  <div class="card"><div class="num" style="color:#00ff88">{len(results)}</div><div class="label">Rules tracked</div></div>
  <div class="card"><div class="num" style="color:#e74c3c">{flagged}</div><div class="label">High FP rules</div></div>
  <div class="card"><div class="num" style="color:#f1c40f">{sum(r['false_positives'] for r in results)}</div><div class="label">Total FPs</div></div>
  <div class="card"><div class="num" style="color:#3498db">{sum(r['total_alerts'] for r in results)}</div><div class="label">Total alerts</div></div>
</div>
<table>
<tr><th>Rule ID</th><th>Alerts</th><th>TP</th><th>FP</th><th>FP Rate</th><th>Status</th></tr>
{rows}
</table>
</div></body></html>"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Track false positive rates per Sigma rule",
        epilog=(
            "examples:\n"
            "  python scripts/false_positive_tracker.py alerts.csv\n"
            "  python scripts/false_positive_tracker.py data.csv --threshold 0.3 --output-format json\n"
            "  python scripts/false_positive_tracker.py data.csv --output-format html -o fp_report.html\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("csv_file", type=Path, help="Alert log CSV file")
    parser.add_argument(
        "--threshold", type=float, default=0.25,
        help="FP rate threshold to flag a rule (default: 0.25)",
    )
    parser.add_argument(
        "--min-alerts", type=int, default=5,
        help="Minimum alerts before a rule is scored (default: 5)",
    )
    parser.add_argument(
        "--output-format", choices=["text", "json", "html"], default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "-o", "--output", type=Path, default=None,
        help="Write output to file instead of stdout",
    )
    args = parser.parse_args()

    if not args.csv_file.exists():
        print(f"Error: file not found: {args.csv_file}", file=sys.stderr)
        return 1

    records = load_alert_log(args.csv_file)
    if not records:
        print("No valid alert records found", file=sys.stderr)
        return 1

    results = compute_fp_rates(records, min_alerts=args.min_alerts)

    if args.output_format == "json":
        output = json.dumps({
            "threshold": args.threshold,
            "rules_analyzed": len(results),
            "flagged": sum(1 for r in results if r["fp_rate"] >= args.threshold),
            "rules": results,
        }, indent=2)
    elif args.output_format == "html":
        output = format_html(results, args.threshold)
    else:
        output = format_text(results, args.threshold)

    if args.output:
        args.output.write_text(output, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(output)

    return 0


if __name__ == "__main__":
    sys.exit(main())
