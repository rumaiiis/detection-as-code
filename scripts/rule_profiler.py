#!/usr/bin/env python3
"""
Profile detection rule performance characteristics.

Estimates query cost, complexity, and resource usage for each Sigma rule
based on detection logic analysis. Helps prioritize optimization efforts.

Usage:
    python scripts/rule_profiler.py [--rules-dir rules/]
    python scripts/rule_profiler.py --output-format json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class RuleProfile:
    rule_path: str
    title: str
    rule_id: str
    complexity_score: int = 0
    estimated_cost: str = "low"
    field_count: int = 0
    condition_operators: int = 0
    wildcard_count: int = 0
    regex_count: int = 0
    negation_count: int = 0
    selection_count: int = 0
    timeframe: str = ""
    aggregation: bool = False
    warnings: list[str] = field(default_factory=list)


COST_THRESHOLDS = {
    "low": 15,
    "medium": 35,
    "high": 60,
}


def _count_wildcards(detection: dict) -> int:
    count = 0
    for key, value in detection.items():
        if key == "condition":
            continue
        if isinstance(value, dict):
            for v in value.values():
                if isinstance(v, str) and "*" in v:
                    count += 1
                elif isinstance(v, list):
                    count += sum(1 for item in v if isinstance(item, str) and "*" in item)
        elif isinstance(value, list):
            count += sum(1 for item in value if isinstance(item, str) and "*" in item)
    return count


def _count_regex(detection: dict) -> int:
    count = 0
    for key, value in detection.items():
        if key == "condition":
            continue
        if isinstance(value, dict):
            for k in value:
                if k.endswith("|re"):
                    count += 1
    return count


def _count_fields(detection: dict) -> int:
    fields = set()
    for key, value in detection.items():
        if key == "condition":
            continue
        if isinstance(value, dict):
            fields.update(value.keys())
    return len(fields)


def _count_condition_ops(condition: str) -> int:
    ops = re.findall(r'\b(and|or|not|near|1 of|all of)\b', condition.lower())
    return len(ops)


def _has_aggregation(condition: str) -> bool:
    agg_patterns = ["|count", "|min", "|max", "|avg", "|sum", "| count", "| near"]
    return any(p in condition.lower() for p in agg_patterns)


def profile_rule(path: Path) -> RuleProfile:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
    except (yaml.YAMLError, IOError) as e:
        return RuleProfile(
            rule_path=str(path),
            title="<parse error>",
            rule_id="",
            warnings=[str(e)],
        )

    if not isinstance(rule, dict):
        return RuleProfile(
            rule_path=str(path),
            title="<invalid>",
            rule_id="",
            warnings=["Not a valid YAML mapping"],
        )

    detection = rule.get("detection", {})
    condition = detection.get("condition", "") if isinstance(detection, dict) else ""

    wildcards = _count_wildcards(detection) if isinstance(detection, dict) else 0
    regex_count = _count_regex(detection) if isinstance(detection, dict) else 0
    field_count = _count_fields(detection) if isinstance(detection, dict) else 0
    condition_ops = _count_condition_ops(condition)
    negations = condition.lower().count("not ")
    selection_count = sum(1 for k in detection if k not in ("condition", "timeframe")) if isinstance(detection, dict) else 0
    timeframe = detection.get("timeframe", "") if isinstance(detection, dict) else ""
    has_agg = _has_aggregation(condition)

    complexity = (
        field_count * 2
        + wildcards * 5
        + regex_count * 10
        + condition_ops * 3
        + negations * 4
        + selection_count * 2
        + (15 if has_agg else 0)
        + (10 if timeframe else 0)
    )

    if complexity >= COST_THRESHOLDS["high"]:
        cost = "high"
    elif complexity >= COST_THRESHOLDS["medium"]:
        cost = "medium"
    else:
        cost = "low"

    warnings = []
    if wildcards > 5:
        warnings.append(f"Heavy wildcard usage ({wildcards} wildcards) may cause slow scans")
    if regex_count > 2:
        warnings.append(f"Multiple regex patterns ({regex_count}) increase query time")
    if has_agg and timeframe:
        warnings.append("Aggregation with timeframe requires windowed evaluation")
    if negations > 2:
        warnings.append("Multiple negations can produce broad result sets")

    return RuleProfile(
        rule_path=str(path),
        title=rule.get("title", "<untitled>"),
        rule_id=rule.get("id", ""),
        complexity_score=complexity,
        estimated_cost=cost,
        field_count=field_count,
        condition_operators=condition_ops,
        wildcard_count=wildcards,
        regex_count=regex_count,
        negation_count=negations,
        selection_count=selection_count,
        timeframe=timeframe,
        aggregation=has_agg,
        warnings=warnings,
    )


def profile_all(rules_dir: Path) -> list[RuleProfile]:
    rule_files = sorted(rules_dir.rglob("*.yml"))
    return [profile_rule(f) for f in rule_files]


def print_profiles(profiles: list[RuleProfile]) -> None:
    print("=" * 90)
    print("  DETECTION RULE PERFORMANCE PROFILE")
    print("=" * 90)
    print(
        f"  {'Title':<40} {'Cost':>6} {'Score':>6} "
        f"{'Fields':>7} {'Wilds':>6} {'Regex':>6}"
    )
    print("  " + "-" * 80)

    sorted_profiles = sorted(profiles, key=lambda p: p.complexity_score, reverse=True)

    for p in sorted_profiles:
        cost_indicator = {"high": "!!!", "medium": "!!", "low": "."}
        print(
            f"  {p.title[:40]:<40} {cost_indicator.get(p.estimated_cost, ''):>6} "
            f"{p.complexity_score:>6} {p.field_count:>7} "
            f"{p.wildcard_count:>6} {p.regex_count:>6}"
        )
        for w in p.warnings:
            print(f"    [!] {w}")

    high = sum(1 for p in profiles if p.estimated_cost == "high")
    medium = sum(1 for p in profiles if p.estimated_cost == "medium")
    low = sum(1 for p in profiles if p.estimated_cost == "low")
    print(f"\n  Summary: {len(profiles)} rules profiled")
    print(f"    High cost: {high}  |  Medium cost: {medium}  |  Low cost: {low}")
    print("=" * 90)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Profile detection rule performance characteristics",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python scripts/rule_profiler.py\n"
            "  python scripts/rule_profiler.py --rules-dir custom/rules/\n"
            "  python scripts/rule_profiler.py --output-format json\n"
        ),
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

    profiles = profile_all(args.rules_dir)

    if args.output_format == "json":
        output = {
            "total": len(profiles),
            "profiles": [
                {
                    "path": p.rule_path,
                    "title": p.title,
                    "id": p.rule_id,
                    "complexity_score": p.complexity_score,
                    "estimated_cost": p.estimated_cost,
                    "field_count": p.field_count,
                    "wildcard_count": p.wildcard_count,
                    "regex_count": p.regex_count,
                    "aggregation": p.aggregation,
                    "warnings": p.warnings,
                }
                for p in profiles
            ],
        }
        print(json.dumps(output, indent=2))
    else:
        print_profiles(profiles)

    return 0


if __name__ == "__main__":
    sys.exit(main())
