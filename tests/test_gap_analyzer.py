"""Tests for gap_analyzer cross-reference tool."""

import os
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
from gap_analyzer import (
    AttackTechnique,
    DetectionRule,
    cross_reference,
    load_attack_techniques,
    load_detection_rules,
    generate_html_report,
)


@pytest.fixture
def technique_dir(tmp_path):
    """Create a temp directory with technique YAMLs."""
    tactic_dir = tmp_path / "discovery"
    tactic_dir.mkdir()
    t1 = {
        "id": "T1082",
        "name": "System Info Discovery",
        "tactic": "discovery",
        "platform": "windows",
        "risk_level": "Low",
        "detection": {"sigma_rule": "title: Test"},
    }
    with open(tactic_dir / "T1082.yml", "w") as f:
        yaml.dump(t1, f)

    t2 = {
        "id": "T1059.001",
        "name": "PowerShell",
        "tactic": "execution",
        "platform": "windows",
        "risk_level": "High",
        "detection": {"sigma_rule": "title: PS"},
    }
    exec_dir = tmp_path / "execution"
    exec_dir.mkdir()
    with open(exec_dir / "T1059_001.yml", "w") as f:
        yaml.dump(t2, f)

    return tmp_path


@pytest.fixture
def rules_dir(tmp_path):
    """Create a temp directory with detection rules."""
    rule = {
        "title": "PowerShell Encoded Command",
        "tags": ["attack.execution", "attack.t1059.001"],
        "logsource": {"product": "windows"},
        "detection": {"selection": {"CommandLine": "*-enc*"}, "condition": "selection"},
    }
    with open(tmp_path / "ps_encoded.yml", "w") as f:
        yaml.dump(rule, f)

    return tmp_path


def test_load_attack_techniques(technique_dir):
    techniques = load_attack_techniques(technique_dir)
    assert len(techniques) == 2
    ids = {t.technique_id for t in techniques}
    assert "T1082" in ids
    assert "T1059.001" in ids


def test_load_detection_rules(rules_dir):
    rules = load_detection_rules(rules_dir)
    assert len(rules) == 1
    assert rules[0].title == "PowerShell Encoded Command"
    assert "T1059.001" in rules[0].technique_ids


def test_cross_reference_covered():
    techniques = [
        AttackTechnique("T1059.001", "PowerShell", "execution", "windows", "High"),
    ]
    rules = [
        DetectionRule("PS Rule", ["T1059.001"]),
    ]
    entries = cross_reference(techniques, rules)
    assert len(entries) == 1
    assert entries[0].status == "covered"


def test_cross_reference_uncovered():
    techniques = [
        AttackTechnique("T1082", "System Info", "discovery", "windows", "Low"),
    ]
    rules = [
        DetectionRule("PS Rule", ["T1059.001"]),
    ]
    entries = cross_reference(techniques, rules)
    assert len(entries) == 1
    assert entries[0].status == "uncovered"


def test_cross_reference_partial():
    techniques = [
        AttackTechnique("T1059.001", "PowerShell", "execution", "windows", "High"),
    ]
    rules = [
        DetectionRule("Exec Rule", ["T1059"]),
    ]
    entries = cross_reference(techniques, rules)
    assert len(entries) == 1
    assert entries[0].status == "partial"


def test_generate_html_report():
    techniques = [
        AttackTechnique("T1059.001", "PowerShell", "execution", "windows"),
        AttackTechnique("T1082", "System Info", "discovery", "windows"),
    ]
    rules = [DetectionRule("PS Rule", ["T1059.001"])]
    entries = cross_reference(techniques, rules)
    html = generate_html_report(entries, "/techniques", "/rules")
    assert "<!DOCTYPE html>" in html
    assert "T1059.001" in html
    assert "T1082" in html
    assert "COVERED" in html
    assert "UNCOVERED" in html


def test_full_pipeline(technique_dir, rules_dir):
    techniques = load_attack_techniques(technique_dir)
    rules = load_detection_rules(rules_dir)
    entries = cross_reference(techniques, rules)
    assert len(entries) == 2

    covered = [e for e in entries if e.status == "covered"]
    uncovered = [e for e in entries if e.status == "uncovered"]
    assert len(covered) == 1
    assert len(uncovered) == 1
    assert covered[0].technique.technique_id == "T1059.001"
