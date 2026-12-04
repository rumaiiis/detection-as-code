# Usage

## Core pipeline scripts

### Lint rules

```bash
python scripts/lint_rules.py [--output-format json]
```

Validates YAML syntax and Sigma schema on every rule in `rules/`.

### Test rules

```bash
python -m pytest tests/test_rules.py -v
```

Runs each rule against synthetic event samples in `tests/samples/`. Build fails if a rule doesn't match its test case.

### Convert rules

```bash
python scripts/convert_rules.py [--output-format json]
```

Generates KQL (Sentinel), SPL (Splunk), and Lucene (Elasticsearch) queries into `dist/`.

### Coverage report

```bash
python scripts/generate_attack_coverage.py
```

Builds a MITRE ATT&CK Navigator layer and coverage report.

## Additional tools

### Rule diff

```bash
python scripts/rule_diff.py <ref_a> <ref_b>
```

Compare rule coverage between two git refs (branches, tags, commits). Shows added/removed techniques.

### False positive tracker

```bash
python scripts/false_positive_tracker.py --csv alerts.csv --threshold 15
```

Track FP rates per rule from alert CSV. Flags rules above threshold. Generates HTML report with bar charts.

### Coverage gap analyzer

```bash
python scripts/coverage_gap_analyzer.py
```

Checks rules against priority technique lists and identifies gaps.
