#!/usr/bin/env python3
"""Convert a Sigma-native flat sample event into the Windows eventchannel JSON
that a Wazuh agent forwards, so wazuh-logtest decodes it the same way production
does. EventData names keep Wazuh's convention of lower-casing the first letter.
"""
import json
from typing import Any, Dict

SYSTEM_FIELDS = {
    "EventID": "eventID",
    "Channel": "channel",
    "Computer": "computer",
    "ProviderName": "providerName",
}

DEFAULT_PROVIDER = {
    "Security": "Microsoft-Windows-Security-Auditing",
    "Microsoft-Windows-Sysmon/Operational": "Microsoft-Windows-Sysmon",
}


def _lcfirst(name: str) -> str:
    return name[:1].lower() + name[1:] if name else name


def to_eventchannel(event: Dict[str, Any]) -> str:
    system: Dict[str, Any] = {"computer": "DC01.lab.local"}
    eventdata: Dict[str, Any] = {}
    for key, value in event.items():
        if key == "_meta":
            continue
        if key in SYSTEM_FIELDS:
            system[SYSTEM_FIELDS[key]] = str(value)
        else:
            eventdata[_lcfirst(key)] = value
    channel = system.get("channel", "Security")
    system.setdefault("providerName", DEFAULT_PROVIDER.get(channel, "Manual"))
    doc = {"win": {"system": system, "eventdata": eventdata}}
    return json.dumps(doc, separators=(",", ":"))


if __name__ == "__main__":
    import sys
    print(to_eventchannel(json.loads(sys.stdin.read())))
