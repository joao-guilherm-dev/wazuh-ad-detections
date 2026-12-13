#!/usr/bin/env python3
"""Generate docs/detections/<name>.md, one page per detection."""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs" / "detections"

DETECTIONS = [
    dict(
        name="kerberoasting", title="Kerberoasting", wazuh=100010,
        tech="T1558.003", tactic="Credential Access",
        events="4769 (Kerberos service ticket requested)",
        what="An attacker requests a service ticket (TGS) with RC4 encryption "
             "(`TicketEncryptionType 0x17`) for a user account that has an SPN, "
             "then cracks the ticket offline to recover the service account "
             "password. The rule ignores computer accounts (`$`) and `krbtgt`.",
        simulate="Atomic Red Team **T1558.003-1**, or from a domain host:\n\n"
                 "```powershell\n"
                 "Add-Type -AssemblyName System.IdentityModel\n"
                 "New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken "
                 "-ArgumentList 'MSSQLSvc/dc01.lab.local:1433'\n"
                 "```",
        fp="Legacy services that still negotiate RC4 instead of AES. Baseline "
           "which service accounts normally request RC4.",
    ),
    dict(
        name="asrep_roasting", title="AS-REP Roasting", wazuh=100011,
        tech="T1558.004", tactic="Credential Access",
        events="4768 (Kerberos authentication ticket requested)",
        what="Accounts with *Kerberos pre-authentication disabled* "
             "(`PreAuthType 0`) let anyone request an AS-REP encrypted with the "
             "account password, which can be cracked offline. Machine accounts "
             "(`$`) are excluded.",
        simulate="Atomic Red Team **T1558.004**, or enumerate with Rubeus / "
                 "`Get-DomainUser -PreauthNotRequired` (PowerView). To create a "
                 "test target: `Set-ADAccountControl -Identity victim "
                 "-DoesNotRequirePreAuth $true`.",
        fp="A few legacy accounts are intentionally configured without "
           "pre-auth; document and allow-list them.",
    ),
    dict(
        name="dcsync", title="DCSync", wazuh=100012,
        tech="T1003.006", tactic="Credential Access",
        events="4662 (operation performed on an AD object)",
        what="Directory replication access rights "
             "(`DS-Replication-Get-Changes` GUIDs) used by an account that is "
             "**not** a domain controller — the DCSync technique to pull "
             "password hashes without touching a DC's disk.",
        simulate="Atomic Red Team **T1003.006**, or `mimikatz "
                 "lsadump::dcsync /domain:lab.local /user:krbtgt` from a host "
                 "with delegated rights.",
        fp="Azure AD Connect / `MSOL_` sync accounts legitimately replicate. "
           "Add them to a filter list in the rule.",
    ),
    dict(
        name="privileged_group_addition", title="Privileged Group Addition",
        wazuh=100013, tech="T1098", tactic="Persistence",
        events="4728 / 4732 / 4756 (member added to a security-enabled group)",
        what="A member is added to a highly privileged group — Domain Admins "
             "(`-512`), Enterprise Admins (`-519`), Schema Admins (`-518`), "
             "GPO Creator Owners (`-520`) or builtin Administrators "
             "(`S-1-5-32-544`). Matching by RID/SID works on non-English "
             "domains too.",
        simulate="Atomic Red Team **T1098**, or "
                 "`net group \"Domain Admins\" attacker /add /domain`.",
        fp="Legitimate administrative onboarding. Correlate with a change "
           "ticket / approval.",
    ),
    dict(
        name="guest_account_enabled", title="Guest Account Enabled",
        wazuh=100014, tech="T1078.001", tactic="Persistence",
        events="4722 (user account enabled)",
        what="The built-in Guest account (RID `501`) being enabled. Attackers "
             "re-enable Guest for quiet, low-privilege access that is easy to "
             "overlook.",
        simulate="`net user Guest /active:yes` on a domain-joined host "
                 "(use the lab, never production).",
        fp="Rare legitimate use — it should still be reviewed every time.",
    ),
    dict(
        name="security_log_cleared", title="Security Log Cleared",
        wazuh=100015, tech="T1070.001", tactic="Defense Evasion",
        events="1102 (the audit log was cleared)",
        what="The Windows Security event log being cleared — a classic "
             "anti-forensics step to destroy evidence after an intrusion.",
        simulate="Atomic Red Team **T1070.001**, or `wevtutil cl Security` "
                 "from an elevated prompt in the lab.",
        fp="Administrators clearing logs during maintenance. Should still be "
           "alerted and justified.",
    ),
    dict(
        name="suspicious_scheduled_task", title="Suspicious Scheduled Task",
        wazuh=100016, tech="T1053.005", tactic="Persistence",
        events="4698 (a scheduled task was created)",
        what="A scheduled task whose action runs from a user-writable path "
             "(`AppData`, `Temp`, `ProgramData`, `Users\\Public`) or launches "
             "an encoded PowerShell payload — common persistence and execution.",
        simulate="Atomic Red Team **T1053.005**, or "
                 "`schtasks /create /tn Updater /tr "
                 "\"powershell -enc <b64>\" /sc minute /mo 5`.",
        fp="Some installers stage helpers under ProgramData. Baseline your "
           "environment and allow-list known-good tasks.",
    ),
    dict(
        name="powershell_encoded_command", title="PowerShell Encoded Command",
        wazuh=100017, tech="T1059.001", tactic="Execution",
        events="Sysmon 1 (process creation)",
        what="`powershell.exe` / `pwsh.exe` launched with `-EncodedCommand` "
             "(`-enc` / `-ec`), a common way to hide a payload from casual log "
             "review. Requires Sysmon on the endpoints.",
        simulate="`powershell -enc "
                 "VwByAGkAdABlAC0ASABvAHMAdAAgAGgAaQA=` (prints `hi`).",
        fp="SCCM / Intune and some management tooling use encoded commands. "
           "Allow-list those parent processes.",
    ),
    dict(
        name="domain_recon", title="Active Directory Reconnaissance",
        wazuh=100018, tech="T1087.002", tactic="Discovery",
        events="Sysmon 1 (process creation)",
        what="Built-in discovery commands that enumerate domain groups, users "
             "and domain controllers: `net group ... /domain`, "
             "`net user /domain`, `nltest /dclist`. Requires Sysmon.",
        simulate="`net group \"Domain Admins\" /domain` and "
                 "`nltest /dclist:lab.local` from a domain host.",
        fp="Admins running inventory scripts. Baseline known admin / jump "
           "hosts.",
    ),
]

TEMPLATE = """# {title}

| | |
|---|---|
| **MITRE ATT&CK** | [{tech}](https://attack.mitre.org/techniques/{tech_path}/) — {tactic} |
| **Windows events** | {events} |
| **Wazuh rule id** | `{wazuh}` |
| **Sigma rule** | [`rules/sigma/{name}.yml`](../../rules/sigma/{name}.yml) |

## What it detects

{what}

## How to simulate (lab only)

> Only run these against the isolated lab — never production.

{simulate}

## Validate the detection

```bash
# Logic test (no SIEM needed)
cd tests && python -m pytest -q -k {name}

# Real Wazuh engine (inside a wazuh-manager container)
python tests/run_logtest.py
```

## False positives

{fp}

## Sample events

Positive and negative examples live in [`samples/{name}/`](../../samples/{name}/).
"""


def main():
    DOCS.mkdir(parents=True, exist_ok=True)
    for d in DETECTIONS:
        d = dict(d)
        d["tech_path"] = d["tech"].replace(".", "/")
        (DOCS / f"{d['name']}.md").write_text(TEMPLATE.format(**d))
    # index table for the README
    rows = "\n".join(
        f"| [{d['title']}](docs/detections/{d['name']}.md) | "
        f"[{d['tech']}](https://attack.mitre.org/techniques/{d['tech'].replace('.', '/')}/) | "
        f"{d['tactic']} | `{d['wazuh']}` |"
        for d in DETECTIONS
    )
    (ROOT / "docs" / "_index_table.md").write_text(rows + "\n")
    print(f"wrote {len(DETECTIONS)} detection pages")


if __name__ == "__main__":
    main()
