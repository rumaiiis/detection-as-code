#!/usr/bin/env python3
"""
Compare Sigma rule coverage between two git refs (branches, tags, commits).

Shows added, removed, and changed rules along with the technique coverage
delta. Useful for reviewing detection coverage changes before merging.

Usage:
    python scripts/rule_diff.py main feature/new-rules
    python scripts/rule_diff.py HEAD~5 HEAD --rules-dir rules/
    python scripts/rule_diff.py v1.0 v2.0 --output-format json
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


def git_ls_tree(ref: str, rules_dir: str) -> dict[str, str]:
    """Get rule file paths and their blob hashes at a given git ref."""
    try:
        result = subprocess.run(
            ["git", "ls-tree", "-r", ref, "--", rules_dir],
            capture_output=True, text=True, check=True,
        )
    except subprocess.CalledProcessError:
        return {}

    files: dict[str, str] = {}
    for line in result.stdout.strip().splitlines():
        parts = line.split("\t", 1)
        if len(parts) == 2:
            blob_hash = parts[0].split()[2]
            path = parts[1]
            if path.endswith(".yml"):
                files[path] = blob_hash
    return files


def git_show_blob(blob_hash: str) -> str:
    """Read file content from a git blob."""
    result = subprocess.run(
        ["git", "show", blob_hash],
        capture_output=True, text=True, check=True,
    )
    return result.stdout


def extract_rule_meta(content: str) -> dict[str, Any]:
    """Pull key fields from raw YAML content without a full parser."""
    import yaml
    try:
        rule = yaml.safe_load(content)
        if not isinstance(rule, dict):
            return {}
        tags = rule.get("tags", [])
        techniques = []
        pattern = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
        for tag in (tags or []):
            m = pattern.match(str(tag))
            if m:
                techniques.append(m.group(1).upper())
        return {
            "title": rule.get("title", ""),
            "level": rule.get("level", ""),
            "status": rule.get("status", ""),
            "techniques": techniques,
        }
    except Exception:
        return {}


def diff_rules(
    ref_a: str, ref_b: str, rules_dir: str
) -> dict[str, Any]:
    """Compute the diff between two refs' rule sets."""
    files_a = git_ls_tree(ref_a, rules_dir)
    files_b = git_ls_tree(ref_b, rules_dir)

    added_paths = set(files_b.keys()) - set(files_a.keys())
    removed_paths = set(files_a.keys()) - set(files_b.keys())
    common_paths = set(files_a.keys()) & set(files_b.keys())

    changed_paths = {
        p for p in common_paths
        if files_a[p] != files_b[p]
    }

    added: list[dict[str, Any]] = []
    for p in sorted(added_paths):
        content = git_show_blob(files_b[p])
        meta = extract_rule_meta(content)
        added.append({"path": p, **meta})

    removed: list[dict[str, Any]] = []
    for p in sorted(removed_paths):
        content = git_show_blob(files_a[p])
        meta = extract_rule_meta(content)
        removed.append({"path": p, **meta})

    changed: list[dict[str, Any]] = []
    for p in sorted(changed_paths):
        old_meta = extract_rule_meta(git_show_blob(files_a[p]))
        new_meta = extract_rule_meta(git_show_blob(files_b[p]))
        changed.append({
            "path": p,
            "before": old_meta,
            "after": new_meta,
        })

    # Technique coverage delta
    techs_a: set[str] = set()
    for p in files_a:
        content = git_show_blob(files_a[p])
        meta = extract_rule_meta(content)
        techs_a.update(meta.get("techniques", []))

    techs_b: set[str] = set()
    for p in files_b:
        content = git_show_blob(files_b[p])
        meta = extract_rule_meta(content)
        techs_b.update(meta.get("techniques", []))

    return {
        "ref_a": ref_a,
        "ref_b": ref_b,
        "rules_a": len(files_a),
        "rules_b": len(files_b),
        "added": added,
        "removed": removed,
        "changed": changed,
        "techniques_added": sorted(techs_b - techs_a),
        "techniques_removed": sorted(techs_a - techs_b),
        "techniques_a": len(techs_a),
        "techniques_b": len(techs_b),
    }


def print_text_report(diff: dict[str, Any]) -> None:
    """Print a human-readable diff report."""
    print(f"Rule diff: {diff['ref_a']} -> {diff['ref_b']}")
    print(f"Rules: {diff['rules_a']} -> {diff['rules_b']} "
          f"({diff['rules_b'] - diff['rules_a']:+d})")
    print(f"Techniques: {diff['techniques_a']} -> {diff['techniques_b']} "
          f"({diff['techniques_b'] - diff['techniques_a']:+d})")
    print()

    if diff["added"]:
        print(f"ADDED ({len(diff['added'])} rules):")
        for r in diff["added"]:
            techs = ", ".join(r.get("techniques", []))
            print(f"  + {r['path']}")
            print(f"    {r.get('title', '?')} [{r.get('level', '?')}] {techs}")
        print()

    if diff["removed"]:
        print(f"REMOVED ({len(diff['removed'])} rules):")
        for r in diff["removed"]:
            techs = ", ".join(r.get("techniques", []))
            print(f"  - {r['path']}")
            print(f"    {r.get('title', '?')} [{r.get('level', '?')}] {techs}")
        print()

    if diff["changed"]:
        print(f"MODIFIED ({len(diff['changed'])} rules):")
        for r in diff["changed"]:
            print(f"  ~ {r['path']}")
            before, after = r["before"], r["after"]
            if before.get("level") != after.get("level"):
                print(f"    level: {before.get('level')} -> {after.get('level')}")
            if before.get("techniques") != after.get("techniques"):
                print(f"    techniques: {before.get('techniques')} -> {after.get('techniques')}")
        print()

    if diff["techniques_added"]:
        print(f"New technique coverage: {', '.join(diff['techniques_added'])}")
    if diff["techniques_removed"]:
        print(f"Lost technique coverage: {', '.join(diff['techniques_removed'])}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare Sigma rule coverage between two git refs",
        epilog=(
            "examples:\n"
            "  python scripts/rule_diff.py main feature/new-rules\n"
            "  python scripts/rule_diff.py v1.0 v2.0 --output-format json\n"
            "  python scripts/rule_diff.py HEAD~3 HEAD\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("ref_a", help="Base ref (branch, tag, or commit)")
    parser.add_argument("ref_b", help="Target ref to compare against")
    parser.add_argument(
        "--rules-dir", default="rules",
        help="Path to rules directory (default: rules/)",
    )
    parser.add_argument(
        "--output-format", choices=["text", "json"], default="text",
        help="Output format (default: text)",
    )
    args = parser.parse_args()

    diff = diff_rules(args.ref_a, args.ref_b, args.rules_dir)

    if args.output_format == "json":
        print(json.dumps(diff, indent=2))
    else:
        print_text_report(diff)

    return 0


if __name__ == "__main__":
    sys.exit(main())
