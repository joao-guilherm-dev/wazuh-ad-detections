#!/usr/bin/env python3
"""Validate every Sigma rule with pySigma and prove it compiles to a backend query.

Checks, per rule:
  * it parses as a valid Sigma rule;
  * it carries at least one MITRE ATT&CK technique tag (attack.tXXXX);
  * it converts cleanly to a Splunk query (proves the detection is well-formed).
Exits non-zero if any rule fails, so it can gate CI.
"""
import pathlib
import sys

from sigma.collection import SigmaCollection
from sigma.backends.splunk import SplunkBackend

SIGMA_DIR = pathlib.Path(__file__).resolve().parent.parent / "rules" / "sigma"


def main() -> int:
    backend = SplunkBackend()
    failures = []
    rules = sorted(SIGMA_DIR.glob("*.yml"))
    if not rules:
        print("no Sigma rules found", file=sys.stderr)
        return 1

    for path in rules:
        try:
            collection = SigmaCollection.from_yaml(path.read_text())
            rule = collection.rules[0]
            technique_tags = [
                str(t) for t in rule.tags
                if str(t).lower().startswith("attack.t")
            ]
            if not technique_tags:
                raise ValueError("missing an attack.tXXXX technique tag")
            queries = backend.convert(collection)
            if not queries or not queries[0].strip():
                raise ValueError("backend produced an empty query")
            print(f"OK   {path.name:38} -> {queries[0]}")
        except Exception as exc:  # noqa: BLE001 - report and continue
            failures.append((path.name, exc))
            print(f"FAIL {path.name:38} -> {exc}")

    print(f"\n{len(rules) - len(failures)}/{len(rules)} rules valid")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
