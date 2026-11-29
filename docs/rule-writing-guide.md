# Rule Writing Guide

This document describes the conventions and standards for writing Sigma
detection rules in this repository.

## File Naming

Rules follow this naming pattern:

```
<logsource_category>_<product>_<short_description>.yml
```

Examples:
- `proc_creation_win_powershell_encoded_command.yml`
- `registry_win_run_key_persistence.yml`

## Directory Structure

Rules are organized by primary MITRE ATT&CK tactic:

```
rules/
  execution/
  persistence/
  privilege_escalation/
  defense_evasion/
  credential_access/
  discovery/
  lateral_movement/
  command_and_control/
```

If a rule maps to multiple tactics, place it under the **primary** tactic
(the one most central to the detection logic).

## Required Fields

Every rule must include the following fields:

| Field | Description |
|-------|-------------|
| `title` | Short, descriptive title (sentence case) |
| `id` | Unique UUID v4 |
| `status` | One of: `experimental`, `test`, `stable`, `deprecated`, `unsupported` |
| `description` | Multi-line explanation of what the rule detects and why it matters |
| `references` | At least one public reference (ATT&CK page, Atomic Red Team test, blog post) |
| `author` | Attribution string |
| `date` | Creation date in YYYY/MM/DD format |
| `modified` | Last modification date in YYYY/MM/DD format |
| `tags` | ATT&CK tactic and technique tags |
| `logsource` | Category and product |
| `detection` | Selection(s), optional filter(s), and a condition |
| `falsepositives` | Known false positive scenarios |
| `level` | One of: `informational`, `low`, `medium`, `high`, `critical` |

## ATT&CK Tags

Tags must follow the Sigma convention:

```yaml
tags:
    - attack.execution          # Tactic (lowercase, hyphenated, e.g. attack.credential-access)
    - attack.t1059.001          # Technique or sub-technique (lowercase)
```

## Detection Logic

### Selections

Name selections descriptively:

```yaml
detection:
    selection_img:
        Image|endswith: '\powershell.exe'
    selection_encoded:
        CommandLine|contains: '-encodedcommand'
    condition: selection_img and selection_encoded
```

Conventions:
- Use `selection_` prefix for positive matches
- Use `filter_` prefix for exclusions
- Keep selections focused on a single aspect (image, command line, registry path)

### Supported Modifiers

| Modifier | Meaning |
|----------|---------|
| `contains` | Substring match (case-insensitive) |
| `endswith` | Suffix match |
| `startswith` | Prefix match |
| `all` | Combined with another modifier; every listed value must match |
| (none) | Exact match (case-insensitive) |

### Conditions

Write conditions using named selections:

```yaml
# AND between selections
condition: selection_img and selection_cmd

# OR between selections
condition: selection_img or selection_service

# Negation for filters
condition: selection and not filter_legitimate
```

## Severity Levels

| Level | Use When |
|-------|----------|
| `informational` | Activity that is suspicious in context but not inherently malicious |
| `low` | Common admin or recon commands that may indicate early-stage intrusion |
| `medium` | Techniques commonly used by attackers but also by legitimate tools |
| `high` | Activity that is rarely legitimate and strongly associated with attacks |
| `critical` | Known attack tool signatures or techniques with very high confidence |

## Test Samples

Every rule **must** have at least:

1. **One positive sample** - a JSON event that must trigger the rule
2. **One negative sample** - a benign JSON event that must not trigger the rule

Samples live in `tests/samples/` and are mapped to rules in
`tests/rule_sample_map.yaml`.

### Sample Format

Samples are JSON files representing a single Sysmon or Windows Security
event. Use realistic but synthetic data:

```json
{
    "_comment": "Atomic Red Team T1059.001 - PowerShell with encoded command",
    "atomic_test": "T1059.001 Test #1",
    "EventID": 1,
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -encodedcommand <base64>",
    "ParentImage": "C:\\Windows\\explorer.exe",
    "User": "LAB\\testuser",
    "Computer": "YOURLAB-PC01"
}
```

Important:
- Use `LAB\\` as the domain prefix
- Use `YOURLAB-` as the computer name prefix
- Reference the specific Atomic Red Team test in `atomic_test`
- Never use real organisational data, hostnames, or usernames

## Running Tests Locally

```bash
pip install -r requirements.txt
python -m pytest tests/test_rules.py -v
```

## Generating SIEM Queries

```bash
python scripts/convert_rules.py
```

Output is written to `dist/` with subdirectories for each backend.
