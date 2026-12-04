#!/usr/bin/env python3
"""
Convert Sigma rules to multiple SIEM query languages.

Uses pySigma backends to generate:
  - KQL  (Microsoft Sentinel / Microsoft 365 Defender)
  - SPL  (Splunk)
  - Lucene (Elasticsearch)

Output is written to dist/<backend>/ with one file per rule.
The dist/ directory is a build artefact and is gitignored.

Usage:
    python scripts/convert_rules.py [--rules-dir rules/] [--output-dir dist/]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml
from sigma.collection import SigmaCollection
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.backends.elasticsearch import LuceneBackend
from sigma.pipelines.microsoft365defender import microsoft_365_defender_pipeline
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline


def find_rules(rules_dir: Path) -> list[Path]:
    """Recursively find all .yml files under the rules directory.

    Args:
        rules_dir: Root directory containing Sigma rules.

    Returns:
        Sorted list of paths to YAML rule files.
    """
    return sorted(rules_dir.rglob("*.yml"))


def load_rule_yaml(path: Path) -> str:
    """Read a Sigma rule file as raw YAML text.

    Args:
        path: Path to the YAML file.

    Returns:
        The file contents as a string.
    """
    return path.read_text(encoding="utf-8")


def convert_single_rule(
    rule_yaml: str,
    backend: Any,
) -> str | None:
    """Convert a single Sigma rule to a query string.

    Args:
        rule_yaml: Raw YAML text of the Sigma rule.
        backend: An initialized pySigma backend instance.

    Returns:
        The converted query string, or None if conversion failed.
    """
    try:
        collection = SigmaCollection.from_yaml(rule_yaml)
        results = backend.convert(collection)
        if results:
            return "\n".join(results)
    except Exception as exc:
        print(f"  Warning: conversion error: {exc}", file=sys.stderr)
    return None


def write_query(output_path: Path, query: str) -> None:
    """Write a converted query to a file.

    Args:
        output_path: Destination file path.
        query: The query string to write.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(query + "\n", encoding="utf-8")


def build_backends() -> dict[str, tuple[Any, str]]:
    """Create and return configured backend instances.

    Returns:
        Dictionary mapping backend name to (backend_instance, file_extension).
    """
    return {
        "sentinel_kql": (
            KustoBackend(processing_pipeline=microsoft_365_defender_pipeline()),
            ".kql",
        ),
        "splunk_spl": (
            SplunkBackend(processing_pipeline=sysmon_pipeline()),
            ".spl",
        ),
        "elasticsearch": (
            LuceneBackend(processing_pipeline=sysmon_pipeline()),
            ".lucene",
        ),
    }


def main() -> int:
    """Run the conversion pipeline.

    Returns:
        Exit code: 0 on success, 1 if any conversions failed.
    """
    parser = argparse.ArgumentParser(
        description="Convert Sigma rules to SIEM queries",
        epilog=(
            "examples:\n"
            "  python scripts/convert_rules.py\n"
            "  python scripts/convert_rules.py --rules-dir custom/rules/\n"
            "  python scripts/convert_rules.py --output-format json\n"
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
        "--output-dir",
        type=Path,
        default=Path("dist"),
        help="Output directory for converted queries (default: dist/)",
    )
    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format for summary (default: text)",
    )
    args = parser.parse_args()

    rules_dir = args.rules_dir
    output_dir = args.output_dir

    if not rules_dir.exists():
        print(f"Error: rules directory '{rules_dir}' does not exist", file=sys.stderr)
        return 1

    rule_files = find_rules(rules_dir)
    if not rule_files:
        print(f"No .yml files found in '{rules_dir}'", file=sys.stderr)
        return 1

    backends = build_backends()
    total_converted = 0
    total_failed = 0

    print(f"Found {len(rule_files)} Sigma rules")
    print(f"Converting to: {', '.join(backends.keys())}")
    print()

    json_results: list[dict[str, Any]] = []

    for rule_path in rule_files:
        rule_yaml = load_rule_yaml(rule_path)
        relative = rule_path.relative_to(rules_dir)

        for backend_name, (backend, extension) in backends.items():
            query = convert_single_rule(rule_yaml, backend)
            if query:
                out_path = output_dir / backend_name / relative.with_suffix(extension)
                write_query(out_path, query)
                total_converted += 1
                if args.output_format == "json":
                    json_results.append({
                        "rule": str(relative),
                        "backend": backend_name,
                        "status": "ok",
                        "output": str(out_path),
                    })
            else:
                if args.output_format == "text":
                    print(
                        f"  FAILED: {rule_path.name} -> {backend_name}",
                        file=sys.stderr,
                    )
                else:
                    json_results.append({
                        "rule": str(relative),
                        "backend": backend_name,
                        "status": "failed",
                    })
                total_failed += 1

    if args.output_format == "json":
        print(json.dumps({
            "total_rules": len(rule_files),
            "backends": list(backends.keys()),
            "converted": total_converted,
            "failed": total_failed,
            "results": json_results,
        }, indent=2))
    else:
        print(f"\nConversion complete: {total_converted} succeeded, {total_failed} failed")
        print(f"Output written to: {output_dir}/")

    return 1 if total_failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
