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

    return 0


if __name__ == "__main__":
    sys.exit(main())
