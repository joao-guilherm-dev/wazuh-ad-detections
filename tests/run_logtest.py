#!/usr/bin/env python3
"""Run every sample event through the real Wazuh engine with wazuh-logtest and
assert the right rule fires (positive samples) or does not (negative samples).

Intended to run inside a wazuh/wazuh-manager container where
/var/ossec/bin/wazuh-logtest is available and local_rules.xml is already loaded.
"""
import json
import pathlib
import re
import subprocess
import sys

from eventchannel import to_eventchannel

ROOT = pathlib.Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
LOGTEST = "/var/ossec/bin/wazuh-logtest"
RULE_ID_RE = re.compile(r"id:\s*'?(\d+)'?")


def load_cases(path: pathlib.Path) -> dict:
    """Minimal 'key: value' parser so this script needs no third-party modules."""
    mapping = {}
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        mapping[key.strip()] = value.strip()
    return mapping


def fired_rule_ids(event_json: str) -> set:
    proc = subprocess.run(
        [LOGTEST],
        input=event_json + "\n",
        text=True,
        capture_output=True,
        timeout=30,
    )
    out = proc.stdout + proc.stderr
    return set(RULE_ID_RE.findall(out))


def main() -> int:
    mapping = load_cases(ROOT / "tests" / "cases.yml")
    failures = []
    total = 0
    for detection, rule_id in mapping.items():
        rule_id = str(rule_id)
        for sample in sorted((SAMPLES / detection).glob("*.json")):
            total += 1
            event = json.loads(sample.read_text())
            should_fire = event.get("_meta", {}).get(
                "should_fire", sample.name.startswith("positive")
            )
            ids = fired_rule_ids(to_eventchannel(event))
            hit = rule_id in ids
            ok = hit == should_fire
            status = "OK  " if ok else "FAIL"
            print(f"{status} {detection}/{sample.name} "
                  f"(expect {'fire' if should_fire else 'silent'}, got {sorted(ids) or 'none'})")
            if not ok:
                failures.append(f"{detection}/{sample.name}")
    print(f"\n{total - len(failures)}/{total} logtest cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
