#!/usr/bin/env python3
"""
Generate a MITRE ATT&CK coverage report from Sigma rules.

Produces:
  1. A Markdown table summarizing rules by ATT&CK technique
  2. An ATT&CK Navigator layer JSON file for visual coverage mapping

Usage:
    python scripts/generate_attack_coverage.py [--rules-dir rules/] [--output-dir dist/]
"""

from __future__ import annotations

import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any

import yaml

# ATT&CK tactic short names to full names
TACTIC_MAP: dict[str, str] = {
    "reconnaissance": "Reconnaissance",
    "resource_development": "Resource Development",
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "stealth": "Stealth",
    "defense_impairment": "Defense Impairment",
    "defense_evasion": "Defense Evasion",  # pre-ATT&CK v18 name, kept for older rules
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def load_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Load all Sigma rules from the rules directory.

    Args:
        rules_dir: Root directory containing Sigma rule YAML files.

    Returns:
        List of parsed rule dictionaries.
    """
    rules: list[dict[str, Any]] = []
    for path in sorted(rules_dir.rglob("*.yml")):
        with open(path, "r", encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
            if rule:
                rule["_path"] = str(path)
                rules.append(rule)
    return rules


def extract_techniques(tags: list[str]) -> list[str]:
    """Extract ATT&CK technique IDs from Sigma tags.

    Tags follow the pattern 'attack.tNNNN' or 'attack.tNNNN.NNN'.

    Args:
        tags: List of Sigma rule tags.

    Returns:
        List of unique technique IDs in uppercase (e.g. ['T1059.001']).
    """
    technique_pattern = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
    techniques: list[str] = []
    for tag in tags:
        match = technique_pattern.match(tag)
        if match:
            tech_id = match.group(1).upper()
            if tech_id not in techniques:
                techniques.append(tech_id)
    return techniques


def extract_tactics(tags: list[str]) -> list[str]:
    """Extract ATT&CK tactic names from Sigma tags.

    Tags follow the pattern 'attack.<tactic_name>' where the tactic
    is not a technique ID.

    Args:
        tags: List of Sigma rule tags.

    Returns:
        List of tactic display names.
    """
    technique_pattern = re.compile(r"^attack\.t\d{4}", re.IGNORECASE)
    tactics: list[str] = []
    for tag in tags:
        if tag.startswith("attack.") and not technique_pattern.match(tag):
            tactic_key = tag.replace("attack.", "").replace("-", "_")
            display = TACTIC_MAP.get(tactic_key, tactic_key.replace("_", " ").title())
            if display not in tactics:
                tactics.append(display)
    return tactics


def generate_markdown_report(rules: list[dict[str, Any]]) -> str:
    """Generate a Markdown coverage table from parsed Sigma rules.

    Args:
        rules: List of parsed Sigma rule dictionaries.

    Returns:
        Markdown string with an ATT&CK coverage table.
    """
    lines: list[str] = []
    lines.append("# MITRE ATT&CK Coverage Report\n")
    lines.append(f"Total rules: **{len(rules)}**\n")

    # Collect technique -> rules mapping
    technique_rules: dict[str, list[dict[str, Any]]] = {}
    for rule in rules:
        tags = rule.get("tags", [])
        techniques = extract_techniques(tags)
        for tech in techniques:
            technique_rules.setdefault(tech, []).append(rule)

    lines.append(f"Unique techniques covered: **{len(technique_rules)}**\n")

    # Summary by tactic
    tactic_counts: dict[str, int] = {}
    for rule in rules:
        for tactic in extract_tactics(rule.get("tags", [])):
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1

    lines.append("## Coverage by Tactic\n")
    lines.append("| Tactic | Rule Count |")
    lines.append("|--------|-----------|")
    for tactic, count in sorted(tactic_counts.items()):
        lines.append(f"| {tactic} | {count} |")

    lines.append("\n## Rules by Technique\n")
    lines.append("| Technique | Rule Title | Level | Status |")
    lines.append("|-----------|-----------|-------|--------|")

    for tech_id in sorted(technique_rules.keys()):
        for rule in technique_rules[tech_id]:
            title = rule.get("title", "Untitled")
            level = rule.get("level", "unknown")
            status = rule.get("status", "unknown")
            lines.append(f"| {tech_id} | {title} | {level} | {status} |")

    return "\n".join(lines) + "\n"


def generate_navigator_layer(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate an ATT&CK Navigator layer JSON structure.

    The layer follows the ATT&CK Navigator v4.x schema and can be
    imported directly into https://mitre-attack.github.io/attack-navigator/

    Args:
        rules: List of parsed Sigma rule dictionaries.

    Returns:
        Dictionary representing the Navigator layer.
    """
    # Count rules per technique for scoring
    technique_counts: dict[str, int] = {}
    technique_comments: dict[str, list[str]] = {}

    for rule in rules:
        tags = rule.get("tags", [])
        techniques = extract_techniques(tags)
        title = rule.get("title", "Untitled")
        for tech in techniques:
            technique_counts[tech] = technique_counts.get(tech, 0) + 1
            technique_comments.setdefault(tech, []).append(title)

    # Build technique entries
    techniques_list: list[dict[str, Any]] = []
    for tech_id, count in sorted(technique_counts.items()):
        entry: dict[str, Any] = {
            "techniqueID": tech_id,
            "score": count,
            "color": "",
            "comment": "Rules: " + "; ".join(technique_comments[tech_id]),
            "enabled": True,
            "metadata": [],
            "links": [],
            "showSubtechniques": False,
        }

        # Color gradient based on count
        if count >= 3:
            entry["color"] = "#31a354"  # dark green - well covered
        elif count == 2:
            entry["color"] = "#74c476"  # medium green
        else:
            entry["color"] = "#bae4b3"  # light green - single rule

        techniques_list.append(entry)

    layer: dict[str, Any] = {
        "name": "Detection-as-Code Coverage",
        "versions": {
            "attack": "14",
            "navigator": "4.9.1",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": (
            "MITRE ATT&CK coverage for Sigma detection rules "
            "in the detection-as-code repository."
        ),
        "filters": {
            "platforms": ["Windows"],
        },
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_list,
        "gradient": {
            "colors": ["#bae4b3", "#74c476", "#31a354"],
            "minValue": 1,
            "maxValue": 3,
        },
        "legendItems": [
            {"label": "1 rule", "color": "#bae4b3"},
            {"label": "2 rules", "color": "#74c476"},
            {"label": "3+ rules", "color": "#31a354"},
        ],
        "metadata": [],
        "links": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }

    return layer


def generate_html_dashboard(rules: list[dict[str, Any]]) -> str:
    """Generate a visual HTML coverage dashboard with SVG heatmap."""
    tactic_counts: dict[str, int] = {}
    technique_rules: dict[str, list[str]] = {}
    level_counts: dict[str, int] = {}

    for rule in rules:
        tags = rule.get("tags", [])
        level = rule.get("level", "unknown")
        level_counts[level] = level_counts.get(level, 0) + 1
        for tactic in extract_tactics(tags):
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
        for tech in extract_techniques(tags):
            technique_rules.setdefault(tech, []).append(rule.get("title", ""))

    ordered_tactics = [
        "Reconnaissance", "Initial Access", "Execution", "Persistence",
        "Privilege Escalation", "Defense Evasion", "Credential Access",
        "Discovery", "Lateral Movement", "Collection",
        "Command and Control", "Exfiltration", "Impact",
    ]

    cell_w, cell_h, gap = 80, 60, 4
    cols = len(ordered_tactics)
    heatmap_w = cols * (cell_w + gap) + 20
    heatmap_h = cell_h + 50

    max_count = max(tactic_counts.values()) if tactic_counts else 1
    cells = []
    x = 10
    for tactic in ordered_tactics:
        count = tactic_counts.get(tactic, 0)
        intensity = count / max_count if max_count > 0 else 0
        r = int(10 + intensity * 0)
        g = int(15 + intensity * 240)
        b = int(10 + intensity * 126)
        color = f"#{r:02x}{g:02x}{b:02x}" if count > 0 else "#1a1f1a"
        short = tactic.split()[-1] if len(tactic) > 10 else tactic
        cells.append(
            f'<rect x="{x}" y="5" width="{cell_w}" height="{cell_h}" '
            f'rx="4" fill="{color}" stroke="#30363d" stroke-width="1"/>'
            f'<text x="{x + cell_w // 2}" y="{cell_h // 2 + 2}" text-anchor="middle" '
            f'font-family="monospace" font-size="18" font-weight="bold" fill="#e6edf3">'
            f'{count}</text>'
            f'<text x="{x + cell_w // 2}" y="{cell_h + 20}" text-anchor="middle" '
            f'font-family="sans-serif" font-size="9" fill="#8b949e">{short}</text>'
        )
        x += cell_w + gap

    heatmap_svg = (
        f'<svg width="{heatmap_w}" height="{heatmap_h}" '
        f'xmlns="http://www.w3.org/2000/svg">\n' + "\n".join(cells) + "\n</svg>"
    )

    level_colors = {
        "critical": "#e74c3c", "high": "#e67e22",
        "medium": "#f1c40f", "low": "#3498db",
    }
    summary_cards = ""
    for level in ("critical", "high", "medium", "low"):
        c = level_colors.get(level, "#666")
        cnt = level_counts.get(level, 0)
        summary_cards += (
            f'<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;'
            f'padding:1rem 1.5rem;text-align:center;min-width:100px">'
            f'<div style="font-size:2rem;font-weight:700;color:{c}">{cnt}</div>'
            f'<div style="color:#8b949e;font-size:0.8rem;text-transform:uppercase">'
            f'{level}</div></div>\n'
        )

    tech_rows = ""
    for tech_id in sorted(technique_rules.keys()):
        rule_names = technique_rules[tech_id]
        tech_rows += (
            f'<tr><td style="font-family:monospace;color:#00ff88">{tech_id}</td>'
            f'<td>{len(rule_names)}</td>'
            f'<td style="color:#8b949e;font-size:0.85rem">'
            f'{"; ".join(rule_names[:3])}'
            f'{"..." if len(rule_names) > 3 else ""}</td></tr>\n'
        )

    # Build technique detail rows with expandable rule lists
    tech_detail_rows = ""
    for tech_id in sorted(technique_rules.keys()):
        rule_names = technique_rules[tech_id]
        rule_list = "".join(
            f'<div style="padding:2px 0;color:#8b949e;font-size:0.85rem">{n}</div>'
            for n in rule_names
        )
        bar_w = min(200, len(rule_names) * 40)
        tech_detail_rows += (
            f'<tr class="sortable-row" data-tech="{tech_id}" '
            f'data-count="{len(rule_names)}">'
            f'<td style="font-family:monospace;color:#00ff88">{tech_id}</td>'
            f'<td><div style="display:flex;align-items:center;gap:8px">'
            f'<div style="background:#1a2f1a;border-radius:3px;height:12px;'
            f'width:{bar_w}px;overflow:hidden">'
            f'<div style="background:#00ff88;height:100%;width:100%;'
            f'border-radius:3px"></div></div>'
            f'<span>{len(rule_names)}</span></div></td>'
            f'<td>{rule_list}</td></tr>\n'
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Detection Coverage Dashboard</title>
<style>
:root {{ --bg:#0a0f0a; --surface:#161b22; --border:#30363d; --text:#c8e6c9; }}
* {{ margin:0;padding:0;box-sizing:border-box; }}
body {{ background:var(--bg);color:var(--text);font-family:-apple-system,sans-serif;padding:2rem; }}
.wrap {{ max-width:1200px;margin:0 auto; }}
h1 {{ font-size:1.6rem;margin-bottom:0.3rem; }}
h2 {{ font-size:1.2rem;margin:2rem 0 1rem;padding-bottom:0.4rem;border-bottom:1px solid var(--border); }}
table {{ width:100%;border-collapse:collapse;margin:1rem 0; }}
th,td {{ padding:0.5rem 0.6rem;text-align:left;border-bottom:1px solid var(--border); }}
th {{ color:#8b949e;font-size:0.8rem;text-transform:uppercase;cursor:pointer;user-select:none; }}
th:hover {{ color:#c8e6c9; }}
th .sort-arrow {{ margin-left:4px;opacity:0.4; }}
th.sorted .sort-arrow {{ opacity:1; }}
.filter-bar {{ margin:1rem 0;display:flex;gap:0.5rem;align-items:center; }}
.filter-bar input {{ background:#161b22;border:1px solid #30363d;border-radius:6px;padding:0.4rem 0.8rem;
  color:#c8e6c9;font-size:0.9rem;width:260px;outline:none; }}
.filter-bar input:focus {{ border-color:#00ff88; }}
</style></head><body><div class="wrap">
<h1>Detection-as-Code Coverage</h1>
<p style="color:#8b949e;margin-bottom:2rem">{len(rules)} rules, {len(technique_rules)} techniques, {len(tactic_counts)} tactics</p>

<h2>ATT&CK Tactic Heatmap</h2>
<div style="overflow-x:auto;margin:1rem 0">{heatmap_svg}</div>

<h2>Rule Severity Distribution</h2>
<div style="display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0">{summary_cards}</div>

<h2>Technique Coverage</h2>
<div class="filter-bar">
  <input type="text" id="techFilter" placeholder="Filter by technique ID..." oninput="filterTable()">
</div>
<table id="techTable">
<thead>
<tr>
  <th onclick="sortTable(0, 'str')" class="sorted">Technique <span class="sort-arrow">&#9650;</span></th>
  <th onclick="sortTable(1, 'num')">Rules <span class="sort-arrow">&#9650;</span></th>
  <th>Rule Names</th>
</tr>
</thead>
<tbody>
{tech_detail_rows}
</tbody>
</table>
</div>

<script>
function sortTable(col, type) {{
  var table = document.getElementById('techTable');
  var tbody = table.querySelector('tbody');
  var rows = Array.from(tbody.querySelectorAll('tr'));
  var ths = table.querySelectorAll('th');
  var th = ths[col];
  var asc = !th.classList.contains('asc');

  ths.forEach(function(t) {{ t.classList.remove('sorted','asc','desc'); }});
  th.classList.add('sorted', asc ? 'asc' : 'desc');
  th.querySelector('.sort-arrow').innerHTML = asc ? '&#9650;' : '&#9660;';

  rows.sort(function(a, b) {{
    var va, vb;
    if (type === 'num') {{
      va = parseInt(a.getAttribute('data-count')) || 0;
      vb = parseInt(b.getAttribute('data-count')) || 0;
    }} else {{
      va = a.getAttribute('data-tech') || '';
      vb = b.getAttribute('data-tech') || '';
    }}
    if (va < vb) return asc ? -1 : 1;
    if (va > vb) return asc ? 1 : -1;
    return 0;
  }});
  rows.forEach(function(r) {{ tbody.appendChild(r); }});
}}

function filterTable() {{
  var val = document.getElementById('techFilter').value.toUpperCase();
  var rows = document.querySelectorAll('#techTable tbody tr');
  rows.forEach(function(r) {{
    var tech = r.getAttribute('data-tech') || '';
    r.style.display = tech.toUpperCase().indexOf(val) >= 0 ? '' : 'none';
  }});
}}
</script>
</body></html>"""


def main() -> int:
    """Generate ATT&CK coverage report and Navigator layer.

    Returns:
        Exit code: 0 on success.
    """
    import argparse

    parser = argparse.ArgumentParser(
        description="Generate ATT&CK coverage report"
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("rules"),
        help="Directory containing Sigma rules (default: rules/)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("dist"),
        help="Output directory (default: dist/)",
    )
    args = parser.parse_args()

    rules = load_rules(args.rules_dir)
    if not rules:
        print("No rules found", file=sys.stderr)
        return 1

    print(f"Loaded {len(rules)} rules")

    # Generate Markdown report
    markdown = generate_markdown_report(rules)
    md_path = args.output_dir / "attack_coverage.md"
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(markdown, encoding="utf-8")
    print(f"Markdown report written to: {md_path}")

    # Generate Navigator layer
    layer = generate_navigator_layer(rules)
    layer_path = args.output_dir / "attack_navigator_layer.json"
    layer_path.write_text(
        json.dumps(layer, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Navigator layer written to: {layer_path}")

    # Generate HTML visual dashboard
    dashboard = generate_html_dashboard(rules)
    html_path = args.output_dir / "coverage_dashboard.html"
    html_path.write_text(dashboard, encoding="utf-8")
    print(f"HTML dashboard written to: {html_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
