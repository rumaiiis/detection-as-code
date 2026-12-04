# API Reference

## Scripts

### `lint_rules.py`

Validates all Sigma rules in `rules/` directory.

- Checks YAML syntax
- Validates Sigma schema (title, logsource, detection required)
- Reports errors per file
- `--output-format json` for machine-readable output

### `convert_rules.py`

Converts Sigma rules to SIEM query languages via pySigma.

- Generates KQL (Microsoft Sentinel)
- Generates SPL (Splunk)
- Generates Lucene (Elasticsearch)
- Output to `dist/<backend>/`
- `--output-format json` for structured output

### `generate_attack_coverage.py`

Builds coverage reports from rule ATT&CK tags.

- Parses `tags:` field from every rule
- Maps to MITRE tactics and techniques
- Generates ATT&CK Navigator layer JSON
- Produces HTML coverage dashboard

### `rule_diff.py`

Compares rule coverage between git refs.

- `rule_diff.py main feature-branch`
- Shows techniques added/removed between refs
- Useful for PR reviews

### `false_positive_tracker.py`

Tracks false positive rates from alert data.

- Reads alert CSV with rule_name and fp_flag columns
- Computes FP rate per rule
- Flags rules above configurable threshold
- HTML report with per-rule bar charts

## Test utilities

### `sigma_matcher.py`

Lightweight Sigma rule evaluator for testing.

- Parses Sigma detection blocks
- Supports field modifiers: contains, startswith, endswith, all
- Returns True/False for event matching
