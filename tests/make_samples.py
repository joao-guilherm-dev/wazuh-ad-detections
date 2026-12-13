#!/usr/bin/env python3
"""Generate the sample event files (Sigma-native flat JSON) for every detection.

Each sample is one Windows event expressed with Sigma field names as keys, so the
same file feeds both the Python detection test and (after conversion) the real
wazuh-logtest job. Samples live in samples/<detection>/{positive,negative}_*.json
"""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"

BASE_SID = "S-1-5-21-1111111111-2222222222-3333333333"

# detection -> list of (filename, expected_fire, event_dict)
CASES = {
    "kerberoasting": [
        ("positive_rc4.json", True, {
            "EventID": 4769, "Channel": "Security",
            "ServiceName": "svc_sql", "TargetUserName": "svc_sql@LAB.LOCAL",
            "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000",
            "Status": "0x0"}),
        ("negative_aes.json", False, {
            "EventID": 4769, "Channel": "Security",
            "ServiceName": "svc_sql", "TicketEncryptionType": "0x12",
            "TicketOptions": "0x40810000", "Status": "0x0"}),
        ("negative_machine.json", False, {
            "EventID": 4769, "Channel": "Security",
            "ServiceName": "DC01$", "TicketEncryptionType": "0x17",
            "TicketOptions": "0x40810000", "Status": "0x0"}),
    ],
    "asrep_roasting": [
        ("positive_nopreauth.json", True, {
            "EventID": 4768, "Channel": "Security",
            "TargetUserName": "jdoe", "PreAuthType": "0",
            "TicketEncryptionType": "0x17"}),
        ("negative_preauth.json", False, {
            "EventID": 4768, "Channel": "Security",
            "TargetUserName": "jdoe", "PreAuthType": "2"}),
        ("negative_machine.json", False, {
            "EventID": 4768, "Channel": "Security",
            "TargetUserName": "WS01$", "PreAuthType": "0"}),
    ],
    "dcsync": [
        ("positive_user.json", True, {
            "EventID": 4662, "Channel": "Security",
            "SubjectUserName": "attacker",
            "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
            "AccessMask": "0x100"}),
        ("negative_dc.json", False, {
            "EventID": 4662, "Channel": "Security",
            "SubjectUserName": "DC01$",
            "Properties": "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"}),
        ("negative_other_guid.json", False, {
            "EventID": 4662, "Channel": "Security",
            "SubjectUserName": "attacker",
            "Properties": "{19195a5b-6da0-11d0-afd3-00c04fd930c9}"}),
    ],
    "privileged_group_addition": [
        ("positive_domain_admins.json", True, {
            "EventID": 4728, "Channel": "Security",
            "TargetUserName": "Domain Admins", "TargetSid": BASE_SID + "-512",
            "MemberName": "CN=attacker,CN=Users,DC=lab,DC=local"}),
        ("positive_builtin_admins.json", True, {
            "EventID": 4732, "Channel": "Security",
            "TargetUserName": "Administrators", "TargetSid": "S-1-5-32-544",
            "MemberName": "CN=attacker,CN=Users,DC=lab,DC=local"}),
        ("negative_helpdesk.json", False, {
            "EventID": 4728, "Channel": "Security",
            "TargetUserName": "Helpdesk", "TargetSid": BASE_SID + "-1108"}),
    ],
    "guest_account_enabled": [
        ("positive_guest.json", True, {
            "EventID": 4722, "Channel": "Security",
            "TargetUserName": "Guest", "TargetSid": BASE_SID + "-501"}),
        ("negative_newuser.json", False, {
            "EventID": 4722, "Channel": "Security",
            "TargetUserName": "bob", "TargetSid": BASE_SID + "-1120"}),
    ],
    "powershell_encoded_command": [
        ("positive_enc.json", True, {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4A"}),
        ("negative_script.json", False, {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -File C:\\scripts\\backup.ps1"}),
    ],
    "suspicious_scheduled_task": [
        ("positive_temp.json", True, {
            "EventID": 4698, "Channel": "Security",
            "TaskName": "\\Updater",
            "TaskContent": "<Exec><Command>C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe</Command></Exec>"}),
        ("positive_enc.json", True, {
            "EventID": 4698, "Channel": "Security",
            "TaskName": "\\WindowsUpdate",
            "TaskContent": "<Exec><Command>powershell.exe</Command><Arguments>-enc SQBFAFgA</Arguments></Exec>"}),
        ("negative_program_files.json", False, {
            "EventID": 4698, "Channel": "Security",
            "TaskName": "\\VendorUpdater",
            "TaskContent": "<Exec><Command>C:\\Program Files\\App\\svc.exe</Command></Exec>"}),
    ],
    "security_log_cleared": [
        ("positive_1102.json", True, {"EventID": 1102, "Channel": "Security"}),
        ("negative_logon.json", False, {"EventID": 4624, "Channel": "Security"}),
    ],
    "domain_recon": [
        ("positive_netgroup.json", True, {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\System32\\net.exe",
            "CommandLine": "net group \"domain admins\" /domain"}),
        ("positive_nltest.json", True, {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\System32\\nltest.exe",
            "CommandLine": "nltest /dclist:lab.local"}),
        ("negative_netuse.json", False, {
            "EventID": 1,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Image": "C:\\Windows\\System32\\net.exe",
            "CommandLine": "net use Z: \\\\fs01\\share"}),
    ],
}


def main():
    for detection, cases in CASES.items():
        d = SAMPLES / detection
        d.mkdir(parents=True, exist_ok=True)
        for fname, fires, event in cases:
            event = dict(event)
            event["_meta"] = {"detection": detection, "should_fire": fires}
            (d / fname).write_text(json.dumps(event, indent=2) + "\n")
    print("samples written under", SAMPLES)


if __name__ == "__main__":
    main()
