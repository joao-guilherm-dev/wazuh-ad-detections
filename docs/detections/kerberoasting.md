# Kerberoasting

| | |
|---|---|
| **MITRE ATT&CK** | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) — Credential Access |
| **Windows events** | 4769 (Kerberos service ticket requested) |
| **Wazuh rule id** | `100010` |
| **Sigma rule** | [`rules/sigma/kerberoasting.yml`](../../rules/sigma/kerberoasting.yml) |

## What it detects

An attacker requests a service ticket (TGS) with RC4 encryption (`TicketEncryptionType 0x17`) for a user account that has an SPN, then cracks the ticket offline to recover the service account password. The rule ignores computer accounts (`$`) and `krbtgt`.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

Atomic Red Team **T1558.003-1**, or from a domain host:

```powershell
Add-Type -AssemblyName System.IdentityModel
New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'MSSQLSvc/dc01.lab.local:1433'
```

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k kerberoasting

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

Legacy services that still negotiate RC4 instead of AES. Baseline which service accounts normally request RC4.

## Sample events

Positive and negative examples live in [`samples/kerberoasting/`](../../samples/kerberoasting/).
