# Changelog

## 0.3.0

- Added ATT&CK Navigator layer export for visual coverage mapping
- Added HTML coverage dashboard with tactic heatmap and severity distribution
- Expanded rule set to 20 Sigma rules covering 18 ATT&CK techniques across 9 tactics
- Added "1 of" and "all of" condition pattern support in the Sigma matcher

## 0.2.0

- Added pySigma-based conversion to KQL (Sentinel), SPL (Splunk), and Lucene (Elasticsearch)
- Added Markdown coverage report generator grouped by technique and tactic
- Added rule linter with UUID, schema, and ATT&CK tag validation
- Synthetic test samples modelled on Atomic Red Team for each detection rule

## 0.1.0

- Initial release
- CI pipeline structure for lint, test, convert, and coverage stages
- Lightweight Sigma matcher supporting field modifiers (contains, startswith, endswith, all)
- Recursive-descent condition parser with AND/OR/NOT and selection references
- Pytest-based rule testing against JSON event samples
