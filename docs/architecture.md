# Architecture

## Pipeline flow

```
rules/           Sigma rules grouped by ATT&CK tactic
    |
    v
lint_rules.py    YAML + Sigma schema validation
    |
    v
test_rules.py    Match rules against tests/samples/ events
    |
    v
convert_rules.py pySigma conversion to KQL, SPL, Lucene
    |
    v
coverage.py      ATT&CK Navigator layer + coverage report
    |
    v
dist/            Output: SIEM queries + Navigator layer
```

## Directory layout

```
rules/              Sigma rules grouped by ATT&CK tactic
tests/samples/      Synthetic events per rule (JSON)
tests/              Pytest suite + lightweight Sigma matcher
scripts/            Lint, convert, coverage, diff, FP tracker
docs/               Documentation
dist/               Generated output (queries, layers)
```

## Rule format

Standard Sigma format with ATT&CK tags:

```yaml
title: LSASS Memory Dump via Procdump
status: test
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        CommandLine|contains|all:
            - 'procdump'
            - 'lsass'
    condition: selection
tags:
    - attack.credential_access
    - attack.t1003.001
```

## Test format

Each rule has a matching test event in `tests/samples/`:

```json
{
    "EventID": 1,
    "CommandLine": "procdump.exe -ma lsass.exe lsass.dmp",
    "Image": "C:\\Tools\\procdump.exe"
}
```

The Sigma matcher in `tests/sigma_matcher.py` evaluates rules against events using field-level matching with Sigma modifiers.
