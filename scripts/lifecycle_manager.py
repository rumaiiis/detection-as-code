#!/usr/bin/env python3
"""
Detection rule lifecycle manager.

Track rules through states: draft -> review -> active -> deprecated.
Manage rule metadata, ownership, and state transitions.

Usage:
    python scripts/lifecycle_manager.py status
    python scripts/lifecycle_manager.py promote --rule credential-access-brute-force
    python scripts/lifecycle_manager.py deprecate --rule old-detection-rule
    python scripts/lifecycle_manager.py report
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


VALID_STATES = ["draft", "review", "active", "deprecated"]
VALID_TRANSITIONS = {
    "draft": ["review"],
    "review": ["active", "draft"],
    "active": ["deprecated"],
    "deprecated": [],
}


@dataclass
class RuleLifecycle:
    rule_id: str = ""
    title: str = ""
    state: str = "draft"
    author: str = ""
    created_at: str = ""
    last_modified: str = ""
    review_notes: str = ""
    deprecation_reason: str = ""


def _load_state_file(state_file: Path) -> dict[str, Any]:
    if state_file.exists():
        return json.loads(state_file.read_text(encoding="utf-8"))
    return {"rules": {}}


def _save_state_file(state_file: Path, data: dict[str, Any]) -> None:
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps(data, indent=2), encoding="utf-8")


def scan_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Scan rule directory and extract metadata from YAML frontmatter."""
    rules = []
    patterns = list(rules_dir.glob("**/*.yaml")) + list(rules_dir.glob("**/*.yml"))

    for rule_file in sorted(patterns):
        content = rule_file.read_text(encoding="utf-8")
        rule_id = rule_file.stem

        title = rule_id
        status = "experimental"
        for line in content.split("\n"):
            stripped = line.strip()
            if stripped.startswith("title:"):
                title = stripped.split(":", 1)[1].strip().strip("'\"")
            elif stripped.startswith("status:"):
                status = stripped.split(":", 1)[1].strip().strip("'\"")

        state = "active"
        if status == "experimental":
            state = "draft"
        elif status == "test":
            state = "review"
        elif status in ("deprecated", "unsupported"):
            state = "deprecated"

        rules.append({
            "rule_id": rule_id,
            "title": title,
            "state": state,
            "file": str(rule_file.relative_to(rules_dir.parent)),
            "status_field": status,
        })

    return rules


def get_state_summary(rules: list[dict[str, Any]]) -> dict[str, int]:
    """Count rules by lifecycle state."""
    summary: dict[str, int] = {s: 0 for s in VALID_STATES}
    for r in rules:
        state = r.get("state", "draft")
        summary[state] = summary.get(state, 0) + 1
    return summary


def promote_rule(
    rules_dir: Path,
    rule_id: str,
    state_file: Path,
) -> str:
    """Promote a rule to the next lifecycle state."""
    rule_files = list(rules_dir.glob(f"**/{rule_id}.yaml")) + list(rules_dir.glob(f"**/{rule_id}.yml"))
    if not rule_files:
        return f"Rule not found: {rule_id}"

    rule_file = rule_files[0]
    content = rule_file.read_text(encoding="utf-8")

    current_status = "experimental"
    for line in content.split("\n"):
        if line.strip().startswith("status:"):
            current_status = line.strip().split(":", 1)[1].strip().strip("'\"")
            break

    status_map = {
        "experimental": "test",
        "test": "stable",
        "draft": "test",
    }
    new_status = status_map.get(current_status)
    if not new_status:
        return f"Cannot promote from status '{current_status}'"

    new_content = content.replace(f"status: {current_status}", f"status: {new_status}")
    rule_file.write_text(new_content, encoding="utf-8")

    state_data = _load_state_file(state_file)
    state_data["rules"][rule_id] = {
        "last_transition": datetime.now(timezone.utc).isoformat(),
        "previous_status": current_status,
        "current_status": new_status,
    }
    _save_state_file(state_file, state_data)

    return f"Promoted {rule_id}: {current_status} -> {new_status}"


def deprecate_rule(
    rules_dir: Path,
    rule_id: str,
    reason: str,
    state_file: Path,
) -> str:
    """Mark a rule as deprecated."""
    rule_files = list(rules_dir.glob(f"**/{rule_id}.yaml")) + list(rules_dir.glob(f"**/{rule_id}.yml"))
    if not rule_files:
        return f"Rule not found: {rule_id}"

    rule_file = rule_files[0]
    content = rule_file.read_text(encoding="utf-8")

    for status in ["experimental", "test", "stable"]:
        content = content.replace(f"status: {status}", "status: deprecated")

    rule_file.write_text(content, encoding="utf-8")

    state_data = _load_state_file(state_file)
    state_data["rules"][rule_id] = {
        "last_transition": datetime.now(timezone.utc).isoformat(),
        "current_status": "deprecated",
        "deprecation_reason": reason,
    }
    _save_state_file(state_file, state_data)

    return f"Deprecated {rule_id}: {reason}"


def format_lifecycle_report(rules: list[dict[str, Any]]) -> str:
    """Format lifecycle report as terminal text."""
    summary = get_state_summary(rules)

    lines = [
        "Detection Rule Lifecycle Report",
        "=" * 60,
        f"Total rules: {len(rules)}",
        f"  Draft:      {summary.get('draft', 0)}",
        f"  Review:     {summary.get('review', 0)}",
        f"  Active:     {summary.get('active', 0)}",
        f"  Deprecated: {summary.get('deprecated', 0)}",
        "",
        f"{'Rule ID':<40s} {'State':<12s} {'Status'}",
        "-" * 65,
    ]

    for r in sorted(rules, key=lambda x: VALID_STATES.index(x.get("state", "draft"))):
        lines.append(f"{r['rule_id']:<40s} {r['state']:<12s} {r.get('status_field', '')}")

    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Detection rule lifecycle manager")
    parser.add_argument("action", choices=["status", "promote", "deprecate", "report"],
                        help="Action to perform")
    parser.add_argument("--rule", type=str, help="Rule ID for promote/deprecate")
    parser.add_argument("--reason", type=str, default="Superseded by newer detection",
                        help="Deprecation reason")
    parser.add_argument("--rules-dir", type=Path, default=Path("rules"),
                        help="Rules directory (default: rules/)")
    parser.add_argument("--state-file", type=Path, default=Path(".lifecycle-state.json"),
                        help="State tracking file")
    parser.add_argument("--output-format", choices=["text", "json"], default="text")
    args = parser.parse_args()

    if not args.rules_dir.exists():
        alt = Path("detections")
        if alt.exists():
            args.rules_dir = alt

    if args.action == "status" or args.action == "report":
        rules = scan_rules(args.rules_dir)
        if args.output_format == "json":
            print(json.dumps({"rules": rules, "summary": get_state_summary(rules)}, indent=2))
        else:
            print(format_lifecycle_report(rules))

    elif args.action == "promote":
        if not args.rule:
            print("--rule required for promote")
            return 1
        result = promote_rule(args.rules_dir, args.rule, args.state_file)
        print(result)

    elif args.action == "deprecate":
        if not args.rule:
            print("--rule required for deprecate")
            return 1
        result = deprecate_rule(args.rules_dir, args.rule, args.reason, args.state_file)
        print(result)

    return 0


if __name__ == "__main__":
    sys.exit(main())
