# Active Directory Reconnaissance

| | |
|---|---|
| **MITRE ATT&CK** | [T1087.002](https://attack.mitre.org/techniques/T1087/002/) — Discovery |
| **Windows events** | Sysmon 1 (process creation) |
| **Wazuh rule id** | `100018` |
| **Sigma rule** | [`rules/sigma/domain_recon.yml`](../../rules/sigma/domain_recon.yml) |

## What it detects

Built-in discovery commands that enumerate domain groups, users and domain controllers: `net group ... /domain`, `net user /domain`, `nltest /dclist`. Requires Sysmon.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

`net group "Domain Admins" /domain` and `nltest /dclist:lab.local` from a domain host.

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k domain_recon

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

Admins running inventory scripts. Baseline known admin / jump hosts.

## Sample events

Positive and negative examples live in [`samples/domain_recon/`](../../samples/domain_recon/).
