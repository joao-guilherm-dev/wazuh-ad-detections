# AS-REP Roasting

| | |
|---|---|
| **MITRE ATT&CK** | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) — Credential Access |
| **Windows events** | 4768 (Kerberos authentication ticket requested) |
| **Wazuh rule id** | `100011` |
| **Sigma rule** | [`rules/sigma/asrep_roasting.yml`](../../rules/sigma/asrep_roasting.yml) |

## What it detects

Accounts with *Kerberos pre-authentication disabled* (`PreAuthType 0`) let anyone request an AS-REP encrypted with the account password, which can be cracked offline. Machine accounts (`$`) are excluded.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

Atomic Red Team **T1558.004**, or enumerate with Rubeus / `Get-DomainUser -PreauthNotRequired` (PowerView). To create a test target: `Set-ADAccountControl -Identity victim -DoesNotRequirePreAuth $true`.

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k asrep_roasting

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

A few legacy accounts are intentionally configured without pre-auth; document and allow-list them.

## Sample events

Positive and negative examples live in [`samples/asrep_roasting/`](../../samples/asrep_roasting/).
