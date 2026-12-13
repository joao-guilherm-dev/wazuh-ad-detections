# Privileged Group Addition

| | |
|---|---|
| **MITRE ATT&CK** | [T1098](https://attack.mitre.org/techniques/T1098/) — Persistence |
| **Windows events** | 4728 / 4732 / 4756 (member added to a security-enabled group) |
| **Wazuh rule id** | `100013` |
| **Sigma rule** | [`rules/sigma/privileged_group_addition.yml`](../../rules/sigma/privileged_group_addition.yml) |

## What it detects

A member is added to a highly privileged group — Domain Admins (`-512`), Enterprise Admins (`-519`), Schema Admins (`-518`), GPO Creator Owners (`-520`) or builtin Administrators (`S-1-5-32-544`). Matching by RID/SID works on non-English domains too.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

Atomic Red Team **T1098**, or `net group "Domain Admins" attacker /add /domain`.

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k privileged_group_addition

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

Legitimate administrative onboarding. Correlate with a change ticket / approval.

## Sample events

Positive and negative examples live in [`samples/privileged_group_addition/`](../../samples/privileged_group_addition/).
