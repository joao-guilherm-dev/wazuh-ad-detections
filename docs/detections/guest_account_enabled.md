# Guest Account Enabled

| | |
|---|---|
| **MITRE ATT&CK** | [T1078.001](https://attack.mitre.org/techniques/T1078/001/) — Persistence |
| **Windows events** | 4722 (user account enabled) |
| **Wazuh rule id** | `100014` |
| **Sigma rule** | [`rules/sigma/guest_account_enabled.yml`](../../rules/sigma/guest_account_enabled.yml) |

## What it detects

The built-in Guest account (RID `501`) being enabled. Attackers re-enable Guest for quiet, low-privilege access that is easy to overlook.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

`net user Guest /active:yes` on a domain-joined host (use the lab, never production).

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k guest_account_enabled

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

Rare legitimate use — it should still be reviewed every time.

## Sample events

Positive and negative examples live in [`samples/guest_account_enabled/`](../../samples/guest_account_enabled/).
