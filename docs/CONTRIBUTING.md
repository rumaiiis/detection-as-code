# Contributing Guide

Thank you for your interest in contributing to the Detection-as-Code project.
This guide explains how to add or improve detection rules.

## Getting Started

1. Fork the repository
2. Clone your fork:
   ```bash
   git clone https://github.com/<your-username>/detection-as-code.git
   cd detection-as-code
   ```
3. Create a virtual environment and install dependencies:
   ```bash
   python -m venv venv
   source venv/bin/activate  # Linux/macOS
   pip install -r requirements.txt
   ```

## Adding a New Rule

### 1. Write the Sigma Rule

Create a new `.yml` file in the appropriate `rules/<tactic>/` directory.
Follow the conventions in [rule-writing-guide.md](rule-writing-guide.md).

Generate a unique UUID for the rule:
```bash
python -c "import uuid; print(uuid.uuid4())"
```

### 2. Create Test Samples

For each new rule, add at least two JSON event files to `tests/samples/`:

- `<rule_short_name>_positive.json` - must trigger the rule
- `<rule_short_name>_benign.json` - must not trigger the rule

### 3. Update the Sample Map

Add an entry to `tests/rule_sample_map.yaml`:

```yaml
- rule: rules/<tactic>/<rule_filename>.yml
  positive:
    - tests/samples/<rule_short_name>_positive.json
  negative:
    - tests/samples/<rule_short_name>_benign.json
```

### 4. Run Tests

```bash
python -m pytest tests/test_rules.py -v
```

All tests must pass before submitting a pull request.

### 5. Run the Linter

```bash
python scripts/lint_rules.py
```

### 6. Test Conversion

```bash
python scripts/convert_rules.py
```

Verify the generated queries in `dist/` make sense for each SIEM.

### 7. Submit a Pull Request

- Use a descriptive branch name: `add-rule/<technique-id>-<short-name>`
- Write a clear PR description explaining what the rule detects
- Reference the MITRE ATT&CK technique and any public sources

## Improving Existing Rules

When modifying an existing rule:

1. Update the `modified` date field
2. Verify existing test samples still pass
3. Add new test samples if the detection logic changed
4. Run the full test suite

## Code Style

- Python code follows PEP 8
- Use type hints for all function signatures
- Include docstrings for all public functions
- YAML files use 4-space indentation

## Data Policy

- **Never** include real organisational data, customer information, or
  proprietary detection content
- Test data must be synthetic, generated in a personal lab
- Use `LAB\\` domain and `YOURLAB-` hostname prefixes
- Reference only publicly available Atomic Red Team tests

## Review Checklist

Before submitting, verify:

- [ ] Rule has all required fields (title, id, status, description,
      references, tags, logsource, detection, falsepositives, level)
- [ ] UUID is unique (not duplicated from another rule)
- [ ] At least one positive and one negative test sample exist
- [ ] All tests pass (`python -m pytest tests/test_rules.py -v`)
- [ ] Linter passes (`python scripts/lint_rules.py`)
- [ ] Conversion succeeds (`python scripts/convert_rules.py`)
- [ ] No real organisational data in samples or rules
