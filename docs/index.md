# Detection-as-Code

CI/CD pipeline for Sigma detection rules. Lint, test against attack samples, convert to SIEM queries, and measure ATT&CK coverage on every push.

## Pipeline stages

1. **Lint** -- validate YAML syntax and Sigma schema
2. **Test** -- match rules against synthetic event samples
3. **Convert** -- generate KQL, SPL, and Lucene queries
4. **Coverage** -- build ATT&CK Navigator layer and coverage report

## What's included

- 20 Sigma rules across 18 ATT&CK techniques
- Rule diff tool for branch comparisons
- False positive tracker with HTML reports
- Coverage gap analyzer with priority lists

## Quick links

- [Getting Started](getting-started.md) -- install and run the pipeline
- [Usage](usage.md) -- all scripts and their flags
- [Architecture](architecture.md) -- how the pipeline fits together
- [API Reference](api.md) -- script internals
