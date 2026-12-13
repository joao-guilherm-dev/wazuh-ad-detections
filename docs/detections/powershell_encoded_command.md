# PowerShell Encoded Command

| | |
|---|---|
| **MITRE ATT&CK** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) — Execution |
| **Windows events** | Sysmon 1 (process creation) |
| **Wazuh rule id** | `100017` |
| **Sigma rule** | [`rules/sigma/powershell_encoded_command.yml`](../../rules/sigma/powershell_encoded_command.yml) |

## What it detects

`powershell.exe` / `pwsh.exe` launched with `-EncodedCommand` (`-enc` / `-ec`), a common way to hide a payload from casual log review. Requires Sysmon on the endpoints.

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

`powershell -enc VwByAGkAdABlAC0ASABvAHMAdAAgAGgAaQA=` (prints `hi`).

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k powershell_encoded_command

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

SCCM / Intune and some management tooling use encoded commands. Allow-list those parent processes.

## Sample events

Positive and negative examples live in [`samples/powershell_encoded_command/`](../../samples/powershell_encoded_command/).
