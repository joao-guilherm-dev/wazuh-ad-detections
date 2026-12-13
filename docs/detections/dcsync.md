# DCSync

| | |
|---|---|
| **MITRE ATT&CK** | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) — Credential Access |
| **Windows events** | 4662 (operation performed on an AD object) |
| **Wazuh rule id** | `100012` |
| **Sigma rule** | [`rules/sigma/dcsync.yml`](../../rules/sigma/dcsync.yml) |

## What it detects

Directory replication access rights (`DS-Replication-Get-Changes` GUIDs) used by an account that is **not** a domain controller — the DCSync technique to pull password hashes without touching a DC's disk.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

Atomic Red Team **T1003.006**, or `mimikatz lsadump::dcsync /domain:lab.local /user:krbtgt` from a host with delegated rights.

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k dcsync

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

Azure AD Connect / `MSOL_` sync accounts legitimately replicate. Add them to a filter list in the rule.

## Sample events

Positive and negative examples live in [`samples/dcsync/`](../../samples/dcsync/).
