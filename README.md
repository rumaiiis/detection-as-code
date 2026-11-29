# Detection-as-Code Pipeline

[![Detection Pipeline](https://github.com/rumaiiis/detection-as-code/actions/workflows/detection-pipeline.yml/badge.svg)](https://github.com/rumaiiis/detection-as-code/actions/workflows/detection-pipeline.yml)

> **Status:** Active

A CI/CD pipeline that treats detection rules like software: every Sigma rule is validated, converted to multiple SIEM query languages, and tested against real attack telemetry on every commit.

## Overview

Detection content often breaks silently: a field name changes, a rule stops matching, or a "fix" creates a flood of false positives. This project applies software engineering practice to detection engineering. Rules live in Git, changes go through automated checks, and a rule is only accepted if it fires on the attack it is meant to catch.

## Pipeline

```mermaid
graph LR
    A[Push / PR] --> B[Lint]
    B --> C[Test]
    C --> D[Convert]
    C --> E[Coverage Report]
    D --> F["dist/ artefacts<br/>KQL | SPL | Lucene"]
    E --> G["ATT&CK Navigator Layer<br/>+ Markdown Report"]
```

| Stage | What happens |
| --- | --- |
| **Lint** | YAML syntax validation and schema checks on every Sigma rule |
| **Test** | Each rule runs against synthetic log samples modelled on Atomic Red Team tests; a rule that does not fire fails the build |
| **Convert** | pySigma backends generate KQL (Sentinel), SPL (Splunk), and Lucene (Elasticsearch) queries |
| **Report** | ATT&CK coverage matrix and Navigator layer JSON generated as build artefacts |

## Repository Structure

```
rules/                   Sigma rules grouped by ATT&CK tactic
  execution/             Process creation, script execution
  persistence/           Scheduled tasks, registry, services, startup
  privilege_escalation/  UAC bypass
  defense_evasion/       Defender tampering, timestomping, LOLBins
  credential_access/     LSASS dump, Mimikatz, NTDS.dit
  discovery/             System and user enumeration
  lateral_movement/      PsExec, WMI remote execution
  command_and_control/   Download cradles
tests/
  samples/               Synthetic events modelled on Atomic Red Team tests (JSON)
  test_rules.py          Pytest test suite
  sigma_matcher.py       Lightweight Sigma evaluation engine
  conftest.py            Test fixtures and parametrization
  rule_sample_map.yaml   Maps each rule to its positive and negative samples
scripts/
  convert_rules.py       pySigma conversion to KQL, SPL, Lucene
  generate_attack_coverage.py  ATT&CK coverage report generator
  lint_rules.py          Sigma rule linter and validator
pipelines/               pySigma pipeline configuration (future)
.github/workflows/       CI/CD workflow definitions
docs/                    Rule-writing guide and contribution instructions
```

## Rules

20 Sigma detection rules tagged with 18 unique ATT&CK techniques across 9 tactics. Tags follow MITRE ATT&CK v20, where Defense Evasion is split into Stealth and Defense Impairment. The table lists the primary technique for each rule:

| Technique | Rule | Level |
|-----------|------|-------|
| T1003.001 | LSASS Memory Dump via Procdump | critical |
| T1003.001 | Mimikatz Command Line Indicators | critical |
| T1003.003 | NTDS.dit Access via Ntdsutil or Volume Shadow Copy | high |
| T1021.002 | PsExec Service Installation and Execution | medium |
| T1047 | WMIC Remote Process Creation | medium |
| T1047 | Remote Execution via WMI Provider Host | high |
| T1053.005 | Scheduled Task Created via Schtasks | medium |
| T1059.001 | PowerShell Encoded Command Execution | medium |
| T1059.001 | PowerShell Download Cradle Detected | medium |
| T1070.006 | Timestomping via PowerShell | high |
| T1082 | System Information Discovery via Systeminfo | low |
| T1087.001 | User and Group Enumeration via Net Commands | low |
| T1105 | Certutil Used to Download File | high |
| T1218.005 | Mshta Executing Script Content | high |
| T1218.011 | Rundll32 Executing DLL from Suspicious Location | high |
| T1543.003 | New Service Installed via sc.exe | medium |
| T1547.001 | Registry Run Key Modification for Persistence | medium |
| T1547.001 | Suspicious File Written to Startup Folder | high |
| T1548.002 | UAC Bypass via Fodhelper | high |
| T1685 | Windows Defender Real-Time Protection Disabled | high |

## Running Locally

### Prerequisites

- Python 3.10 or later
- pip

### Setup

```bash
git clone https://github.com/rumaiiis/detection-as-code.git
cd detection-as-code
python -m venv venv
source venv/bin/activate    # Linux/macOS
pip install -r requirements.txt
```

### Lint Rules

```bash
python scripts/lint_rules.py
```

### Run Tests

```bash
python -m pytest tests/test_rules.py -v
```

### Convert to SIEM Queries

```bash
python scripts/convert_rules.py
```

Converted queries are written to `dist/` with subdirectories for each SIEM:
- `dist/sentinel_kql/` - Microsoft Sentinel (KQL)
- `dist/splunk_spl/` - Splunk (SPL)
- `dist/elasticsearch/` - Elasticsearch (Lucene)

### Generate ATT&CK Coverage Report

```bash
python scripts/generate_attack_coverage.py
```

Outputs:
- `dist/attack_coverage.md` - Markdown coverage table
- `dist/attack_navigator_layer.json` - ATT&CK Navigator layer (import at [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/))

## Tech Stack

- **[Sigma](https://sigmahq.io/)** - Vendor-neutral detection rule format
- **[pySigma](https://github.com/SigmaHQ/pySigma)** - Rule conversion framework
- **[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)** - Attack simulation test library
- **[MITRE ATT&CK](https://attack.mitre.org/)** - Threat framework for technique mapping
- **GitHub Actions** - CI/CD pipeline
- **pytest** - Test framework

## Roadmap

- [x] Repository structure and rule conventions
- [x] Lint and validation workflow
- [x] Multi-SIEM conversion (KQL, SPL, Lucene)
- [x] Test harness with synthetic attack telemetry
- [x] ATT&CK coverage report
- [x] Contribution guide
- [ ] Additional rules (expand to 50+ techniques)
- [ ] Custom pySigma pipeline configurations
- [ ] Automated rule tuning from false positive feedback

## Contributing

See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) for the contribution guide
and [docs/rule-writing-guide.md](docs/rule-writing-guide.md) for rule
authoring conventions.

## Data and Ethics

Test samples are synthetic events modelled on publicly available Atomic Red Team tests, not captured from any real environment. The repository contains no real organisational data, customer information, or proprietary detection content.

## See Also

- [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) -- Sigma rules for detecting LLM-driven offensive agents
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- MITRE ATT&CK coverage mapping and gap analysis for Sentinel
- [evtx-triage](https://github.com/rumaiiis/evtx-triage) -- DFIR triage tool for Windows event log analysis

## Author

**Rumais PP** - Cyber Threat Detection Engineer - [rumaiiis.github.io](https://rumaiiis.github.io) - [LinkedIn](https://www.linkedin.com/in/rumais-pp)
