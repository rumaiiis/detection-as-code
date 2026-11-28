# Detection-as-Code Pipeline

> **Status:** In development

A CI/CD pipeline that treats detection rules like software: every Sigma rule is validated, converted to multiple SIEM query languages and tested against real attack telemetry on every commit.

## Overview

Detection content often breaks silently: a field name changes, a rule stops matching, or a "fix" creates a flood of false positives. This project applies software engineering practice to detection engineering. Rules live in Git, changes go through automated checks, and a rule is only accepted if it fires on the attack it is meant to catch.

## Objectives

- Store detections as vendor-neutral Sigma rules under version control
- Automatically lint and validate every rule on each push and pull request
- Convert rules to Microsoft Sentinel (KQL), Splunk (SPL) and Elastic queries with pySigma
- Test each rule against recorded Atomic Red Team telemetry, with a clear pass or fail result
- Publish an up-to-date MITRE ATT&CK coverage report

## Planned pipeline

| Stage | What happens |
| --- | --- |
| Lint | Schema and style checks on every Sigma rule |
| Convert | pySigma backends generate KQL, SPL and Elastic queries |
| Test | Each rule runs against recorded attack log samples; a rule that does not fire fails the build |
| Report | ATT&CK coverage matrix and test summary generated as build artefacts |
| Release | Converted rule packs published for each supported SIEM |

## Planned repository structure

```
rules/            Sigma rules grouped by ATT&CK tactic
tests/samples/    Recorded Atomic Red Team telemetry used as test data
tests/            Test runner and expected results
pipelines/        pySigma conversion configuration
.github/workflows CI workflows
docs/             Coverage report and contribution guide
```

## Tech stack

Sigma, pySigma, Python, GitHub Actions, Atomic Red Team, MITRE ATT&CK, KQL, SPL

## Roadmap

- [ ] Repository structure and rule conventions
- [ ] Lint and validation workflow
- [ ] Multi-SIEM conversion
- [ ] Test harness with recorded attack telemetry
- [ ] ATT&CK coverage report
- [ ] Contribution guide

## Data and ethics

Test telemetry is generated in an isolated personal lab using publicly available Atomic Red Team tests. The repository contains no real organisational data, customer information or proprietary detection content.

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)
