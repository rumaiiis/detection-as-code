# Contributing to Detection as Code

Contributions welcome. New Sigma rules, pipeline improvements, conversion targets, and test cases all appreciated.

## Setup

```bash
git clone https://github.com/rumaiiis/detection-as-code.git
cd detection-as-code
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running Tests

```bash
pytest
```

Tests validate rule syntax, field mappings, and conversion output. No SIEM access required.

## Code Style

- Sigma rules follow the [Sigma specification](https://sigmahq.io)
- Python scripts formatted with **black** (line length 100)
- Lint with **ruff**

```bash
black --line-length 100 scripts/ tests/
ruff check scripts/ tests/
```

## What to Contribute

- **New Sigma rules** -- add YAML files in `rules/` following the directory structure by category
- **Conversion targets** -- support for additional SIEM platforms
- **Pipeline improvements** -- better field mapping, log source resolution
- **Test samples** -- synthetic log samples for rule validation
- **CI enhancements** -- additional validation steps in the pipeline

## Adding a Sigma Rule

1. Create a YAML rule file in the appropriate `rules/` subdirectory
2. Follow the Sigma specification for fields (title, status, logsource, detection)
3. Include a MITRE ATT&CK technique tag
4. Add a matching test sample in `tests/samples/`
5. Run the test suite to validate syntax and conversion

## Rule Quality

- Rules must have a clear title and description
- Set appropriate `level` (low, medium, high, critical)
- Include `falsepositives` section
- Tag with relevant MITRE ATT&CK techniques
- Use `status: test` for new rules until validated in production

## Submitting a PR

1. Fork the repo and create a feature branch
2. Validate rules pass syntax checks
3. Run `pytest` and confirm all tests pass
4. Keep commits focused -- one rule or one change per commit
5. Open a PR with context on what the rule detects and why

## Data Rules

- All sample data must be synthetic
- No real hostnames, IPs, or usernames from production environments
- Use .test domains and RFC 5737 IPs for examples

## Questions

Open an issue for bugs, rule requests, or questions.
