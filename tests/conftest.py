"""Pytest configuration and shared fixtures for the detection test suite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_MAP_PATH = REPO_ROOT / "tests" / "rule_sample_map.yaml"


def _load_yaml(path: Path) -> dict[str, Any]:
    """Load and parse a YAML file.

    Args:
        path: Absolute path to the YAML file.

    Returns:
        Parsed YAML content as a dictionary.
    """
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _load_json(path: Path) -> dict[str, Any]:
    """Load and parse a JSON file.

    Args:
        path: Absolute path to the JSON file.

    Returns:
        Parsed JSON content as a dictionary.
    """
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _load_test_cases() -> list[dict[str, Any]]:
    """Load the rule-to-sample mapping and build parametrized test cases.

    Returns:
        A list of dicts, each with keys:
            rule_path, rule, sample_path, sample, expect_match, test_id
    """
    mapping = _load_yaml(SAMPLE_MAP_PATH)
    cases: list[dict[str, Any]] = []

    for entry in mapping:
        rule_path = REPO_ROOT / entry["rule"]
        rule = _load_yaml(rule_path)

        for positive_sample in entry.get("positive", []):
            sample_path = REPO_ROOT / positive_sample
            sample = _load_json(sample_path)
            test_id = f"{rule_path.stem}__positive__{sample_path.stem}"
            cases.append(
                {
                    "rule_path": str(rule_path),
                    "rule": rule,
                    "sample_path": str(sample_path),
                    "sample": sample,
                    "expect_match": True,
                    "test_id": test_id,
                }
            )

        for negative_sample in entry.get("negative", []):
            sample_path = REPO_ROOT / negative_sample
            sample = _load_json(sample_path)
            test_id = f"{rule_path.stem}__negative__{sample_path.stem}"
            cases.append(
                {
                    "rule_path": str(rule_path),
                    "rule": rule,
                    "sample_path": str(sample_path),
                    "sample": sample,
                    "expect_match": False,
                    "test_id": test_id,
                }
            )

    return cases


# Build test cases at collection time so pytest can parametrize
_TEST_CASES = _load_test_cases()


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """Dynamically parametrize tests that request the 'test_case' fixture."""
    if "test_case" in metafunc.fixturenames:
        ids = [c["test_id"] for c in _TEST_CASES]
        metafunc.parametrize("test_case", _TEST_CASES, ids=ids)
