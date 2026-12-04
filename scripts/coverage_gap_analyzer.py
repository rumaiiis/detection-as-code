#!/usr/bin/env python3
"""
Analyze detection coverage gaps against the MITRE ATT&CK framework.

Compares existing Sigma rules against a prioritized list of ATT&CK
techniques to identify missing detections. Produces a prioritized
remediation plan based on technique prevalence and impact.

Usage:
    python scripts/coverage_gap_analyzer.py [--rules-dir rules/]
    python scripts/coverage_gap_analyzer.py --output-format json
    python scripts/coverage_gap_analyzer.py --min-priority high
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
class TechniqueInfo:
    technique_id: str
    name: str
    tactic: str
    priority: str
    platforms: list[str] = field(default_factory=list)
    data_sources: list[str] = field(default_factory=list)


@dataclass
class GapEntry:
    technique: TechniqueInfo
    covered: bool
    rule_count: int = 0
    rule_names: list[str] = field(default_factory=list)
    recommendation: str = ""


HIGH_PRIORITY_TECHNIQUES: list[TechniqueInfo] = [
    TechniqueInfo("T1059.001", "PowerShell", "Execution", "critical",
                  ["Windows"], ["Process Creation", "Script Execution"]),
    TechniqueInfo("T1053.005", "Scheduled Task", "Persistence", "critical",
                  ["Windows"], ["Process Creation", "Windows Event Logs"]),
    TechniqueInfo("T1021.001", "Remote Desktop Protocol", "Lateral Movement", "critical",
                  ["Windows"], ["Network Traffic", "Logon Events"]),
    TechniqueInfo("T1055", "Process Injection", "Defense Evasion", "critical",
                  ["Windows", "Linux"], ["Process Creation", "API Monitoring"]),
    TechniqueInfo("T1110.003", "Password Spraying", "Credential Access", "critical",
                  ["Windows", "Linux", "macOS"], ["Authentication Logs"]),
    TechniqueInfo("T1486", "Data Encrypted for Impact", "Impact", "critical",
                  ["Windows", "Linux"], ["File Modification", "Process Creation"]),
    TechniqueInfo("T1071.001", "Web Protocols C2", "Command and Control", "high",
                  ["Windows", "Linux", "macOS"], ["Network Traffic"]),
    TechniqueInfo("T1078", "Valid Accounts", "Initial Access", "high",
                  ["Windows", "Linux", "macOS"], ["Authentication Logs"]),
    TechniqueInfo("T1036.005", "Match Legitimate Name", "Defense Evasion", "high",
                  ["Windows"], ["Process Creation"]),
    TechniqueInfo("T1547.001", "Registry Run Keys", "Persistence", "high",
                  ["Windows"], ["Registry Modification"]),
    TechniqueInfo("T1003.001", "LSASS Memory", "Credential Access", "critical",
                  ["Windows"], ["Process Access", "API Monitoring"]),
    TechniqueInfo("T1560.001", "Archive via Utility", "Collection", "medium",
                  ["Windows", "Linux"], ["Process Creation"]),
    TechniqueInfo("T1218.011", "Rundll32", "Defense Evasion", "high",
                  ["Windows"], ["Process Creation"]),
    TechniqueInfo("T1543.003", "Windows Service", "Persistence", "high",
                  ["Windows"], ["Windows Event Logs", "Process Creation"]),
    TechniqueInfo("T1572", "Protocol Tunneling", "Command and Control", "high",
                  ["Windows", "Linux"], ["Network Traffic"]),
    TechniqueInfo("T1204.002", "User Execution: Malicious File", "Execution", "high",
                  ["Windows", "macOS"], ["Process Creation", "File Creation"]),
    TechniqueInfo("T1070.004", "File Deletion", "Defense Evasion", "medium",
                  ["Windows", "Linux"], ["File Modification"]),
    TechniqueInfo("T1082", "System Information Discovery", "Discovery", "medium",
                  ["Windows", "Linux", "macOS"], ["Process Creation"]),
    TechniqueInfo("T1105", "Ingress Tool Transfer", "Command and Control", "high",
                  ["Windows", "Linux"], ["Network Traffic", "Process Creation"]),
    TechniqueInfo("T1048.003", "Exfiltration over Unencrypted Protocol", "Exfiltration", "high",
                  ["Windows", "Linux"], ["Network Traffic"]),
]


RECOMMENDATIONS: dict[str, str] = {
    "T1059.001": "Monitor powershell.exe with -EncodedCommand, script block logging events (4104)",
    "T1053.005": "Track schtasks.exe /create and Event ID 4698 for new scheduled tasks",
    "T1021.001": "Monitor Event ID 4624 Type 10 and network connections to port 3389",
    "T1055": "Track cross-process access patterns and VirtualAllocEx/WriteProcessMemory calls",
    "T1110.003": "Alert on multiple failed logins across distinct accounts from same source",
    "T1486": "Monitor bulk file rename/extension changes and vssadmin shadow copy deletion",
    "T1071.001": "Profile HTTP/S beacon patterns with consistent intervals and small payloads",
    "T1078": "Detect impossible travel and off-hours logins for privileged accounts",
    "T1036.005": "Flag processes running from non-standard paths with system binary names",
    "T1547.001": "Monitor registry key writes to Run/RunOnce keys",
    "T1003.001": "Detect lsass.exe access with PROCESS_VM_READ from non-standard processes",
    "T1560.001": "Track 7z.exe, rar.exe, zip.exe execution with archive creation parameters",
    "T1218.011": "Monitor rundll32.exe with unusual DLL paths or export functions",
    "T1543.003": "Track sc.exe create and new service installation events (7045)",
    "T1572": "Detect DNS-over-HTTPS, SSH tunnels, and unusually long DNS queries",
    "T1204.002": "Monitor child processes of Office apps and PDF readers",
    "T1070.004": "Track file deletions in sensitive directories and event log clearing",
    "T1082": "Flag systematic execution of systeminfo, hostname, ipconfig commands",
    "T1105": "Detect certutil, bitsadmin, curl downloads from external IPs",
    "T1048.003": "Monitor large outbound transfers over FTP, HTTP, or DNS",
}


def extract_techniques(rules_dir: Path) -> dict[str, list[str]]:
    technique_to_rules: dict[str, list[str]] = {}
    technique_pattern = re.compile(r"attack\.t(\d{4}(?:\.\d{3})?)", re.IGNORECASE)

    for path in sorted(rules_dir.rglob("*.yml")):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                rule = yaml.safe_load(fh)
        except (yaml.YAMLError, IOError):
            continue

        if not isinstance(rule, dict):
            continue

        title = rule.get("title", path.stem)
        tags = rule.get("tags", [])
        if not isinstance(tags, list):
            continue

        for tag in tags:
            match = technique_pattern.search(tag)
            if match:
                tech_id = f"T{match.group(1).upper()}"
                if tech_id not in technique_to_rules:
                    technique_to_rules[tech_id] = []
                technique_to_rules[tech_id].append(title)

    return technique_to_rules


def analyze_gaps(
    rules_dir: Path,
    min_priority: str = "medium",
) -> list[GapEntry]:
    technique_coverage = extract_techniques(rules_dir)

    priority_order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    min_level = priority_order.get(min_priority, 0)

    gaps: list[GapEntry] = []
    for tech in HIGH_PRIORITY_TECHNIQUES:
        tech_level = priority_order.get(tech.priority, 0)
        if tech_level < min_level:
            continue

        rule_names = technique_coverage.get(tech.technique_id, [])
        gaps.append(GapEntry(
            technique=tech,
            covered=len(rule_names) > 0,
            rule_count=len(rule_names),
            rule_names=rule_names,
            recommendation=RECOMMENDATIONS.get(tech.technique_id, ""),
        ))

    gaps.sort(key=lambda g: (
        0 if not g.covered else 1,
        -priority_order.get(g.technique.priority, 0),
    ))

    return gaps


def print_gap_report(gaps: list[GapEntry]) -> None:
    covered = sum(1 for g in gaps if g.covered)
    total = len(gaps)
    pct = (covered / total * 100) if total > 0 else 0

    print("=" * 80)
    print("  DETECTION COVERAGE GAP ANALYSIS")
    print("=" * 80)
    print(f"  Coverage: {covered}/{total} tracked techniques ({pct:.0f}%)")
    print()

    uncovered = [g for g in gaps if not g.covered]
    if uncovered:
        print("  MISSING DETECTIONS:")
        print(f"  {'Technique':<15} {'Name':<35} {'Priority':<10} {'Tactic':<20}")
        print("  " + "-" * 75)
        for g in uncovered:
            print(
                f"  {g.technique.technique_id:<15} {g.technique.name:<35} "
                f"{g.technique.priority.upper():<10} {g.technique.tactic:<20}"
            )
            if g.recommendation:
                print(f"    -> {g.recommendation}")
        print()

    existing = [g for g in gaps if g.covered]
    if existing:
        print("  COVERED TECHNIQUES:")
        print(f"  {'Technique':<15} {'Name':<35} {'Rules':>6}")
        print("  " + "-" * 55)
        for g in existing:
            print(
                f"  {g.technique.technique_id:<15} {g.technique.name:<35} "
                f"{g.rule_count:>6}"
            )

    print("=" * 80)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Analyze detection coverage gaps against MITRE ATT&CK",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python scripts/coverage_gap_analyzer.py\n"
            "  python scripts/coverage_gap_analyzer.py --min-priority critical\n"
            "  python scripts/coverage_gap_analyzer.py --output-format json\n"
        ),
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=Path("rules"),
        help="Directory containing Sigma rules (default: rules/)",
    )
    parser.add_argument(
        "--min-priority",
        choices=["low", "medium", "high", "critical"],
        default="medium",
        help="Minimum technique priority to include (default: medium)",
    )
    parser.add_argument(
        "--output-format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    args = parser.parse_args()

    gaps = analyze_gaps(args.rules_dir, args.min_priority)

    if args.output_format == "json":
        output = {
            "total_techniques": len(gaps),
            "covered": sum(1 for g in gaps if g.covered),
            "uncovered": sum(1 for g in gaps if not g.covered),
            "gaps": [
                {
                    "technique_id": g.technique.technique_id,
                    "name": g.technique.name,
                    "tactic": g.technique.tactic,
                    "priority": g.technique.priority,
                    "covered": g.covered,
                    "rule_count": g.rule_count,
                    "rules": g.rule_names,
                    "recommendation": g.recommendation,
                    "data_sources": g.technique.data_sources,
                }
                for g in gaps
            ],
        }
        print(json.dumps(output, indent=2))
    else:
        print_gap_report(gaps)

    return 0


if __name__ == "__main__":
    sys.exit(main())
