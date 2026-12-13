# Security Log Cleared

| | |
|---|---|
| **MITRE ATT&CK** | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) — Defense Evasion |
| **Windows events** | 1102 (the audit log was cleared) |
| **Wazuh rule id** | `100015` |
| **Sigma rule** | [`rules/sigma/security_log_cleared.yml`](../../rules/sigma/security_log_cleared.yml) |

## What it detects

The Windows Security event log being cleared — a classic anti-forensics step to destroy evidence after an intrusion.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

Atomic Red Team **T1070.001**, or `wevtutil cl Security` from an elevated prompt in the lab.

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k security_log_cleared

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

Administrators clearing logs during maintenance. Should still be alerted and justified.

## Sample events

Positive and negative examples live in [`samples/security_log_cleared/`](../../samples/security_log_cleared/).
