# Suspicious Scheduled Task

| | |
|---|---|
| **MITRE ATT&CK** | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) — Persistence |
| **Windows events** | 4698 (a scheduled task was created) |
| **Wazuh rule id** | `100016` |
| **Sigma rule** | [`rules/sigma/suspicious_scheduled_task.yml`](../../rules/sigma/suspicious_scheduled_task.yml) |

## What it detects

A scheduled task whose action runs from a user-writable path (`AppData`, `Temp`, `ProgramData`, `Users\Public`) or launches an encoded PowerShell payload — common persistence and execution.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

Atomic Red Team **T1053.005**, or `schtasks /create /tn Updater /tr "powershell -enc <b64>" /sc minute /mo 5`.

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k suspicious_scheduled_task

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

Some installers stage helpers under ProgramData. Baseline your environment and allow-list known-good tasks.

## Sample events

Positive and negative examples live in [`samples/suspicious_scheduled_task/`](../../samples/suspicious_scheduled_task/).
