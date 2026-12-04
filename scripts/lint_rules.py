#!/usr/bin/env python3
"""
Lint and validate Sigma rules.

Checks each rule for:
  - Valid YAML syntax
  - Required fields (title, id, status, logsource, detection, level)
  - Valid UUID format for the id field
  - Detection section has a condition
  - Tags follow ATT&CK naming convention
  - Level is one of the allowed values

Usage:
    python scripts/lint_rules.py [--rules-dir rules/]
"""

from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path
from typing import Any

import yaml

REQUIRED_FIELDS = ["title", "id", "status", "logsource", "detection", "level"]
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}


def validate_uuid(value: str) -> bool:
    """Check if a string is a valid UUID.

    Args:
        value: The string to validate.

    Returns:
        True if the string is a valid UUID.
    """
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, AttributeError):
        return False


def validate_tags(tags: list[str]) -> list[str]:
    """Validate ATT&CK tags follow the expected format.

    Args:
        tags: List of tag strings from the Sigma rule.

    Returns:
        List of warning messages for invalid tags.
    """
    warnings: list[str] = []
    attack_pattern = re.compile(
        r"^attack\.(t\d{4}(\.\d{3})?|[a-z]+(-[a-z]+)*)$", re.IGNORECASE
    )
    for tag in tags:
        if tag.startswith("attack.") and not attack_pattern.match(tag):
            warnings.append(f"Tag '{tag}' does not match ATT&CK convention")
    return warnings


def lint_rule(path: Path) -> list[str]:
    """Lint a single Sigma rule file.

    Args:
        path: Path to the YAML rule file.

    Returns:
        List of error/warning messages. Empty list means the rule passed.
    """
    issues: list[str] = []

    try:
        with open(path, "r", encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        return [f"YAML parse error: {exc}"]

    if not isinstance(rule, dict):
        return ["File does not contain a valid YAML mapping"]

    # Check required fields
    for field in REQUIRED_FIELDS:
        if field not in rule:
            issues.append(f"Missing required field: {field}")

    # Validate UUID
    rule_id = rule.get("id", "")
    if rule_id and not validate_uuid(rule_id):
        issues.append(f"Invalid UUID format: {rule_id}")

    # Validate level
    level = rule.get("level", "")
    if level and level not in VALID_LEVELS:
        issues.append(f"Invalid level '{level}', must be one of: {VALID_LEVELS}")

    # Validate status
    status = rule.get("status", "")
    if status and status not in VALID_STATUSES:
        issues.append(f"Invalid status '{status}', must be one of: {VALID_STATUSES}")

    # Check detection has condition
    detection = rule.get("detection", {})
    if isinstance(detection, dict) and "condition" not in detection:
        issues.append("Detection section missing 'condition' field")

    # Validate tags
    tags = rule.get("tags", [])
    if isinstance(tags, list):
        issues.extend(validate_tags(tags))

    # Check logsource has product or category
    logsource = rule.get("logsource", {})
    if isinstance(logsource, dict):
        if "product" not in logsource and "category" not in logsource:
            issues.append("Logsource missing both 'product' and 'category'")

    return issues


def main() -> int:
    """Run the linter on all rules.

    Returns:
        Exit code: 0 if all rules pass, 1 if any have issues.
    """
    import argparse
    import json

    parser = argparse.ArgumentParser(
        description="Lint Sigma rules",
        epilog=(
            "examples:\n"
            "  python scripts/lint_rules.py\n"
            "  python scripts/lint_rules.py --rules-dir custom/rules/\n"
            "  python scripts/lint_rules.py --output-format json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("rules"),
        help="Directory containing Sigma rules (default: rules/)",
    )
    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    args = parser.parse_args()

    rule_files = sorted(args.rules_dir.rglob("*.yml"))
    if not rule_files:
        print(f"No .yml files found in '{args.rules_dir}'")
        return 1

    total_errors = 0
    json_results: list[dict[str, Any]] = []

    for path in rule_files:
        issues = lint_rule(path)
        if args.output_format == "json":
            json_results.append({
                "path": str(path),
                "status": "fail" if issues else "pass",
                "issues": issues,
            })
        if issues:
            if args.output_format == "text":
                print(f"FAIL {path}")
                for issue in issues:
                    print(f"     {issue}")
            total_errors += 1
        else:
            if args.output_format == "text":
                print(f"OK   {path}")

    if args.output_format == "json":
        print(json.dumps({
            "total": len(rule_files),
            "passed": len(rule_files) - total_errors,
            "failed": total_errors,
            "results": json_results,
        }, indent=2))
    else:
        print(f"\nChecked {len(rule_files)} rules: "
              f"{len(rule_files) - total_errors} passed, {total_errors} failed")

    return 1 if total_errors > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
