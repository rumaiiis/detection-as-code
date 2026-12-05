#!/usr/bin/env python3
"""
Cross-reference detection rules against attack simulation technique library.

Reads technique YAMLs from attack-simulation-framework and detection rules
from this repo, then produces an HTML report showing which attack techniques
have detection coverage and which have gaps.

Usage:
    python scripts/gap_analyzer.py \
        --techniques-dir ../attack-simulation-framework/techniques/ \
        --rules-dir ./rules/

    python scripts/gap_analyzer.py \
        --techniques-dir ../attack-simulation-framework/techniques/ \
        --rules-dir ./rules/ \
        -o gap_report.html
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml


@dataclass
class AttackTechnique:
    technique_id: str
    name: str
    tactic: str
    platform: str
    risk_level: str = "Medium"
    has_sigma: bool = False


@dataclass
class DetectionRule:
    title: str
    technique_ids: list[str] = field(default_factory=list)
    file_path: str = ""


@dataclass
class CoverageEntry:
    technique: AttackTechnique
    status: str  # "covered", "partial", "uncovered"
    matching_rules: list[str] = field(default_factory=list)


TACTIC_ORDER = [
    "initial_access", "execution", "persistence", "privilege_escalation",
    "defense_evasion", "credential_access", "discovery", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
    "advanced_bypass", "linux",
]

TACTIC_DISPLAY = {
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command & Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
    "advanced_bypass": "Advanced Bypass",
    "linux": "Linux",
}


def load_attack_techniques(techniques_dir: Path) -> list[AttackTechnique]:
    """Load all technique definitions from the attack simulation framework."""
    techniques: list[AttackTechnique] = []

    for yml_path in sorted(techniques_dir.rglob("*.yml")):
        try:
            with open(yml_path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except (yaml.YAMLError, IOError):
            continue

        if not isinstance(data, dict) or "id" not in data:
            continue

        tactic = data.get("tactic", yml_path.parent.name)
        has_sigma = bool(data.get("detection", {}).get("sigma_rule"))

        techniques.append(AttackTechnique(
            technique_id=data["id"],
            name=data.get("name", ""),
            tactic=tactic,
            platform=data.get("platform", "windows"),
            risk_level=data.get("risk_level", "Medium"),
            has_sigma=has_sigma,
        ))

    return techniques


def load_detection_rules(rules_dir: Path) -> list[DetectionRule]:
    """Load detection rules and extract mapped technique IDs."""
    rules: list[DetectionRule] = []
    technique_pattern = re.compile(r"attack\.t(\d{4}(?:\.\d{3})?)", re.IGNORECASE)

    for yml_path in sorted(rules_dir.rglob("*.yml")):
        try:
            with open(yml_path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except (yaml.YAMLError, IOError):
            continue

        if not isinstance(data, dict):
            continue

        title = data.get("title", yml_path.stem)
        tags = data.get("tags", [])
        if not isinstance(tags, list):
            continue

        tech_ids = []
        for tag in tags:
            match = technique_pattern.search(str(tag))
            if match:
                tech_ids.append(f"T{match.group(1).upper()}")

        if tech_ids:
            rules.append(DetectionRule(
                title=title,
                technique_ids=tech_ids,
                file_path=str(yml_path.relative_to(rules_dir)),
            ))

    return rules


def cross_reference(
    techniques: list[AttackTechnique],
    rules: list[DetectionRule],
) -> list[CoverageEntry]:
    """Cross-reference techniques against detection rules."""
    rule_coverage: dict[str, list[str]] = {}
    for rule in rules:
        for tid in rule.technique_ids:
            base_id = tid.split(".")[0] if "." in tid else tid
            if tid not in rule_coverage:
                rule_coverage[tid] = []
            rule_coverage[tid].append(rule.title)
            if base_id != tid and base_id not in rule_coverage:
                rule_coverage[base_id] = []
            if base_id != tid:
                rule_coverage[base_id].append(rule.title)

    entries: list[CoverageEntry] = []
    for tech in techniques:
        tid = tech.technique_id
        base_id = tid.split(".")[0] if "." in tid else tid

        exact_rules = rule_coverage.get(tid, [])
        parent_rules = rule_coverage.get(base_id, []) if base_id != tid else []

        if exact_rules:
            status = "covered"
            matching = exact_rules
        elif parent_rules:
            status = "partial"
            matching = parent_rules
        else:
            status = "uncovered"
            matching = []

        entries.append(CoverageEntry(
            technique=tech,
            status=status,
            matching_rules=list(set(matching)),
        ))

    return entries


def generate_html_report(
    entries: list[CoverageEntry],
    techniques_dir: str,
    rules_dir: str,
) -> str:
    """Generate an HTML report with ATT&CK heatmap."""
    total = len(entries)
    covered = sum(1 for e in entries if e.status == "covered")
    partial = sum(1 for e in entries if e.status == "partial")
    uncovered = sum(1 for e in entries if e.status == "uncovered")
    coverage_pct = (covered / total * 100) if total else 0

    by_tactic: dict[str, list[CoverageEntry]] = {}
    for e in entries:
        tactic = e.technique.tactic
        if tactic not in by_tactic:
            by_tactic[tactic] = []
        by_tactic[tactic].append(e)

    heatmap_rows = _render_heatmap(by_tactic)
    details_html = _render_details(by_tactic)
    summary_svg = _render_coverage_pie(covered, partial, uncovered)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Detection Gap Analysis</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 30px 20px; }}
    .header {{ background: linear-gradient(135deg, #161b22, #1a1a2e); border: 1px solid #30363d; border-radius: 8px; padding: 30px; margin-bottom: 25px; }}
    .header h1 {{ font-size: 1.6em; color: #58a6ff; margin-bottom: 10px; }}
    .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-top: 15px; }}
    .stat {{ background: #0d1117; border: 1px solid #30363d; border-radius: 6px; padding: 12px; text-align: center; }}
    .stat-value {{ font-size: 1.8em; font-weight: bold; }}
    .stat-label {{ font-size: 0.75em; color: #8b949e; text-transform: uppercase; }}
    .section {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 25px; margin-bottom: 20px; }}
    .section h2 {{ color: #58a6ff; font-size: 1.2em; margin-bottom: 15px; padding-bottom: 8px; border-bottom: 1px solid #30363d; }}
    .heatmap {{ display: flex; flex-wrap: wrap; gap: 15px; }}
    .tactic-group {{ flex: 1; min-width: 250px; }}
    .tactic-label {{ font-size: 0.85em; color: #8b949e; margin-bottom: 6px; font-weight: bold; }}
    .tech-grid {{ display: flex; flex-wrap: wrap; gap: 4px; }}
    .tech-cell {{ padding: 4px 8px; border-radius: 3px; font-size: 0.7em; font-family: monospace; cursor: default; }}
    .tech-cell.covered {{ background: #2d6a4f; color: #fff; }}
    .tech-cell.partial {{ background: #e9c46a; color: #000; }}
    .tech-cell.uncovered {{ background: #e63946; color: #fff; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th {{ background: #1a1a2e; color: #e0e0e0; padding: 8px 10px; text-align: left; font-size: 0.8em; }}
    td {{ padding: 8px 10px; border-bottom: 1px solid #21262d; font-size: 0.85em; }}
    tr:hover {{ background: #1c2333; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 0.75em; font-weight: bold; color: #fff; }}
    .badge-covered {{ background: #2d6a4f; }}
    .badge-partial {{ background: #e9c46a; color: #000; }}
    .badge-uncovered {{ background: #e63946; }}
    .legend {{ display: flex; gap: 15px; margin-top: 10px; font-size: 0.8em; }}
    .legend-item {{ display: flex; align-items: center; gap: 5px; }}
    .legend-box {{ width: 14px; height: 14px; border-radius: 2px; }}
    .chart-container {{ text-align: center; margin: 15px 0; }}
    @media print {{
        body {{ background: #fff; color: #000; }}
        .header, .section {{ background: #f8f8f8; border-color: #ccc; }}
    }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>Detection Coverage Gap Analysis</h1>
        <p style="color:#8b949e">Cross-reference: attack techniques vs detection rules</p>
        <p style="color:#8b949e;font-size:0.85em">Techniques: {techniques_dir} | Rules: {rules_dir}</p>
        <div class="stats">
            <div class="stat">
                <div class="stat-value" style="color:#58a6ff">{total}</div>
                <div class="stat-label">Total Techniques</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color:#2d6a4f">{covered}</div>
                <div class="stat-label">Covered</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color:#e9c46a">{partial}</div>
                <div class="stat-label">Partial</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color:#e63946">{uncovered}</div>
                <div class="stat-label">Uncovered</div>
            </div>
            <div class="stat">
                <div class="stat-value" style="color:#58a6ff">{coverage_pct:.0f}%</div>
                <div class="stat-label">Coverage Rate</div>
            </div>
        </div>
    </div>

    <div class="section">
        <h2>Coverage Overview</h2>
        {summary_svg}
        <div class="legend">
            <div class="legend-item"><div class="legend-box" style="background:#2d6a4f"></div> Covered (rule matches technique)</div>
            <div class="legend-item"><div class="legend-box" style="background:#e9c46a"></div> Partial (parent technique covered)</div>
            <div class="legend-item"><div class="legend-box" style="background:#e63946"></div> Uncovered (no matching rule)</div>
        </div>
    </div>

    <div class="section">
        <h2>ATT&CK Heatmap</h2>
        <div class="heatmap">
            {heatmap_rows}
        </div>
    </div>

    <div class="section">
        <h2>Technique Details</h2>
        {details_html}
    </div>

    <div class="section" style="text-align:center;color:#8b949e;font-size:0.8em">
        <p>Generated on {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')} by detection-as-code gap_analyzer</p>
    </div>
</div>
</body>
</html>"""


def _render_heatmap(by_tactic: dict[str, list[CoverageEntry]]) -> str:
    html_parts = []
    for tactic in TACTIC_ORDER:
        entries = by_tactic.get(tactic, [])
        if not entries:
            continue
        label = TACTIC_DISPLAY.get(tactic, tactic.replace("_", " ").title())
        cells = []
        for e in entries:
            css_class = e.status
            title = f"{e.technique.technique_id}: {e.technique.name} ({e.status})"
            if e.matching_rules:
                title += f" - {len(e.matching_rules)} rule(s)"
            cells.append(
                f'<span class="tech-cell {css_class}" title="{title}">'
                f'{e.technique.technique_id}</span>'
            )
        html_parts.append(f"""<div class="tactic-group">
            <div class="tactic-label">{label} ({len(entries)})</div>
            <div class="tech-grid">{"".join(cells)}</div>
        </div>""")
    return "\n".join(html_parts)


def _render_details(by_tactic: dict[str, list[CoverageEntry]]) -> str:
    rows = []
    for tactic in TACTIC_ORDER:
        entries = by_tactic.get(tactic, [])
        for e in entries:
            badge_class = f"badge-{e.status}"
            label = TACTIC_DISPLAY.get(tactic, tactic)
            rules_str = ", ".join(e.matching_rules[:3]) if e.matching_rules else "-"
            if len(e.matching_rules) > 3:
                rules_str += f" (+{len(e.matching_rules) - 3} more)"
            rows.append(f"""<tr>
                <td>{e.technique.technique_id}</td>
                <td>{e.technique.name}</td>
                <td>{label}</td>
                <td>{e.technique.platform}</td>
                <td>{e.technique.risk_level}</td>
                <td><span class="badge {badge_class}">{e.status.upper()}</span></td>
                <td style="font-size:0.8em">{rules_str}</td>
            </tr>""")

    return f"""<table>
        <thead><tr>
            <th>ID</th><th>Name</th><th>Tactic</th><th>Platform</th>
            <th>Risk</th><th>Status</th><th>Matching Rules</th>
        </tr></thead>
        <tbody>{"".join(rows)}</tbody>
    </table>"""


def _render_coverage_pie(covered: int, partial: int, uncovered: int) -> str:
    total = covered + partial + uncovered
    if total == 0:
        return ""

    # Stacked bar chart
    cov_pct = covered / total * 100
    par_pct = partial / total * 100
    unc_pct = uncovered / total * 100

    return f"""<div class="chart-container">
        <svg width="500" height="40" xmlns="http://www.w3.org/2000/svg">
            <rect x="0" y="5" width="{cov_pct * 5}" height="30" rx="3" fill="#2d6a4f"/>
            <rect x="{cov_pct * 5}" y="5" width="{par_pct * 5}" height="30" fill="#e9c46a"/>
            <rect x="{(cov_pct + par_pct) * 5}" y="5" width="{unc_pct * 5}" height="30" rx="3" fill="#e63946"/>
            <text x="{cov_pct * 2.5}" y="25" text-anchor="middle" fill="#fff" font-size="11" font-weight="bold">{covered}</text>
            <text x="{cov_pct * 5 + par_pct * 2.5}" y="25" text-anchor="middle" fill="#000" font-size="11" font-weight="bold">{partial if partial else ''}</text>
            <text x="{(cov_pct + par_pct) * 5 + unc_pct * 2.5}" y="25" text-anchor="middle" fill="#fff" font-size="11" font-weight="bold">{uncovered}</text>
        </svg>
    </div>"""


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Cross-reference attack techniques against detection rules",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python scripts/gap_analyzer.py --techniques-dir ../attack-simulation-framework/techniques/ --rules-dir ./rules/\n"
            "  python scripts/gap_analyzer.py --techniques-dir ../attack-simulation-framework/techniques/ --rules-dir ./rules/ -o report.html\n"
        ),
    )
    parser.add_argument(
        "--techniques-dir",
        type=Path,
        required=True,
        help="Path to attack-simulation-framework techniques directory",
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("rules"),
        help="Path to detection rules directory (default: rules/)",
    )
    parser.add_argument(
        "-o", "--output",
        default="gap_report.html",
        help="Output HTML report path (default: gap_report.html)",
    )
    args = parser.parse_args()

    if not args.techniques_dir.exists():
        print(f"Error: techniques directory not found: {args.techniques_dir}", file=sys.stderr)
        return 1

    if not args.rules_dir.exists():
        print(f"Error: rules directory not found: {args.rules_dir}", file=sys.stderr)
        return 1

    print(f"Loading techniques from: {args.techniques_dir}")
    techniques = load_attack_techniques(args.techniques_dir)
    print(f"  Found {len(techniques)} technique definitions")

    print(f"Loading detection rules from: {args.rules_dir}")
    rules = load_detection_rules(args.rules_dir)
    print(f"  Found {len(rules)} rules with technique mappings")

    entries = cross_reference(techniques, rules)

    covered = sum(1 for e in entries if e.status == "covered")
    partial = sum(1 for e in entries if e.status == "partial")
    uncovered = sum(1 for e in entries if e.status == "uncovered")

    print(f"\nCoverage summary:")
    print(f"  Covered:   {covered}")
    print(f"  Partial:   {partial}")
    print(f"  Uncovered: {uncovered}")
    print(f"  Rate:      {covered / len(entries) * 100:.1f}%")

    html = generate_html_report(entries, str(args.techniques_dir), str(args.rules_dir))
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"\nReport saved to: {args.output}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
