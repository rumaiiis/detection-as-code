"""
Test suite for Sigma detection rules.

Each Sigma rule is evaluated against its mapped positive and negative
samples. A test fails if:
  - A positive sample does NOT trigger the rule (missed detection)
  - A negative sample DOES trigger the rule (false positive)

The test harness uses the lightweight sigma_matcher engine, which
evaluates the Sigma detection condition directly against raw JSON
event data. This validates the detection logic itself, independent
of any SIEM-specific conversion.
"""

from __future__ import annotations

from typing import Any

from tests.sigma_matcher import evaluate_rule


def test_rule_matches_sample(test_case: dict[str, Any]) -> None:
    """Verify a Sigma rule correctly matches or rejects a test sample.

    Args:
        test_case: A dict containing:
            rule: Parsed Sigma rule (dict)
            sample: Parsed JSON event (dict)
            expect_match: True if the rule should fire on this sample
            rule_path: Path to the rule file (for error messages)
            sample_path: Path to the sample file (for error messages)
    """
    rule = test_case["rule"]
    sample = test_case["sample"]
    expect_match = test_case["expect_match"]

    result = evaluate_rule(rule, sample)

    if expect_match:
        assert result, (
            f"MISSED DETECTION: Rule '{rule.get('title', 'unknown')}' "
            f"did not fire on positive sample.\n"
            f"  Rule:   {test_case['rule_path']}\n"
            f"  Sample: {test_case['sample_path']}"
        )
    else:
        assert not result, (
            f"FALSE POSITIVE: Rule '{rule.get('title', 'unknown')}' "
            f"incorrectly fired on negative sample.\n"
            f"  Rule:   {test_case['rule_path']}\n"
            f"  Sample: {test_case['sample_path']}"
        )
