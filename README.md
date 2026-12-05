# Detection-as-Code

[![Pipeline](https://github.com/rumaiiis/detection-as-code/actions/workflows/detection-pipeline.yml/badge.svg)](https://github.com/rumaiiis/detection-as-code/actions/workflows/detection-pipeline.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square) [![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/detection-as-code)
[![CodeQL](https://github.com/rumaiiis/detection-as-code/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/detection-as-code/actions/workflows/codeql.yml)

Detection rules break silently. A field name changes upstream, a rule stops matching, someone "fixes" a threshold and creates a false-positive storm. Nobody notices until an incident gets missed.

This repo treats Sigma rules like code. Every push triggers lint, test, convert, and coverage checks. A rule only merges if it actually fires on the attack it claims to detect.

## How it works

**Lint** -- validates YAML syntax and Sigma schema on every rule.

**Test** -- runs each rule against synthetic event samples modelled on Atomic Red Team tests. If the rule doesn't match its test case, the build fails.

**Convert** -- pySigma generates KQL (Sentinel), SPL (Splunk), and Lucene (Elasticsearch) queries into `dist/`.

**Coverage** -- generates a MITRE ATT&CK Navigator layer and coverage report showing which techniques have rules and which don't.

## Rules

20 Sigma rules, 18 ATT&CK techniques, 9 tactics. The highlights:

- LSASS dumps (Procdump, Mimikatz) -- T1003.001
- NTDS.dit access via ntdsutil/shadow copy -- T1003.003
- PsExec, WMI remote exec -- T1021.002, T1047
- Encoded PowerShell, download cradles -- T1059.001
- UAC bypass via Fodhelper -- T1548.002
- Registry run keys, startup folder persistence -- T1547.001
- Defender real-time protection disabled -- T1685
- LOLBins: certutil downloads, mshta, rundll32 from temp paths

## Quick start

```bash
git clone https://github.com/rumaiiis/detection-as-code.git
cd detection-as-code
pip install -r requirements.txt

python scripts/lint_rules.py                    # validate all rules
python -m pytest tests/test_rules.py -v         # test against attack samples
python scripts/convert_rules.py                 # generate SIEM queries
python scripts/generate_attack_coverage.py      # ATT&CK coverage report
```

Converted queries land in `dist/sentinel_kql/`, `dist/splunk_spl/`, `dist/elasticsearch/`. The Navigator layer goes to `dist/attack_navigator_layer.json`.


## Docker

```bash
docker build -t rumaiiis/detection-as-code .
docker run --rm rumaiiis/detection-as-code
```

## Sample output

```text
$ python scripts/lint_rules.py
[+] Validating 20 rules...
[+] rules/credential_access/lsass_memory_dump.yml          OK
[+] rules/credential_access/ntds_dit_access.yml            OK
[+] rules/execution/encoded_powershell.yml                 OK
[+] rules/persistence/registry_run_keys.yml                OK
[+] rules/lateral_movement/psexec_remote_exec.yml          OK
... (15 more)
[*] 20/20 rules passed validation

$ python -m pytest tests/test_rules.py -v
tests/test_rules.py::test_lsass_dump_procdump PASSED
tests/test_rules.py::test_lsass_dump_mimikatz PASSED
tests/test_rules.py::test_encoded_powershell PASSED
tests/test_rules.py::test_psexec_service_install PASSED
tests/test_rules.py::test_uac_bypass_fodhelper PASSED
... (15 more)
20 passed in 1.84s

$ python scripts/convert_rules.py
[+] Converting 20 rules to 3 backends...
    sentinel_kql/   20 queries written
    splunk_spl/     20 queries written
    elasticsearch/  20 queries written
[*] Done. Output in dist/

$ python scripts/generate_attack_coverage.py
[+] Techniques covered: 18/201 (8.9%)
[+] Tactics covered:    9/14  (64.3%)
[!] Priority gaps:      T1486 (Encryption), T1078 (Valid Accounts)
[*] Navigator layer  -> dist/attack_navigator_layer.json
[*] Coverage report  -> dist/coverage_report.html
```

## Repo layout

```
rules/              Sigma rules grouped by ATT&CK tactic
tests/samples/      Synthetic events per rule (JSON)
tests/              Pytest suite + lightweight Sigma matcher
scripts/            Lint, convert, coverage report generators
docs/               Rule writing guide + contribution guide
```

## Contributing

See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) for the process and [docs/rule-writing-guide.md](docs/rule-writing-guide.md) for rule conventions.

All test data is synthetic. No real org data or proprietary detection content.

## See also

- [ai-agent-detection-pack](https://github.com/rumaiiis/ai-agent-detection-pack) -- Sigma rules for LLM-driven attack agents
- [sigma-rule-generator](https://github.com/rumaiiis/sigma-rule-generator) -- auto-generate Sigma rules from event samples
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- ATT&CK coverage mapping for Sentinel
- [attack-simulation-framework](https://github.com/rumaiiis/attack-simulation-framework) -- validate detections with adversary emulation

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)
