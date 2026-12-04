# Getting Started

## Requirements

- Python 3.9+
- pySigma (for rule conversion)

## Installation

```bash
git clone https://github.com/rumaiiis/detection-as-code.git
cd detection-as-code
pip install -r requirements.txt
```

## Run the pipeline

```bash
python scripts/lint_rules.py                    # validate all rules
python -m pytest tests/test_rules.py -v         # test against attack samples
python scripts/convert_rules.py                 # generate SIEM queries
python scripts/generate_attack_coverage.py      # ATT&CK coverage report
```

Or use the Makefile:

```bash
make all    # lint + test + convert + coverage
```

## Output

Converted queries go to `dist/sentinel_kql/`, `dist/splunk_spl/`, `dist/elasticsearch/`. The Navigator layer goes to `dist/attack_navigator_layer.json`.
