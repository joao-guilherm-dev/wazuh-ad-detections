#!/usr/bin/env python3
"""Verify every Sigma detection against its positive and negative sample events.

For each rules/sigma/<name>.yml there must be a samples/<name>/ folder with
positive_*.json (must fire) and negative_*.json (must not fire). This proves the
detection logic is right without needing a running SIEM.
"""
import json
import pathlib

import pytest
import yaml

from sigma_eval import rule_matches

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "rules" / "sigma"
SAMPLES_DIR = ROOT / "samples"


def _load_cases():
    cases = []
    for rule_path in sorted(SIGMA_DIR.glob("*.yml")):
        name = rule_path.stem
        detection = yaml.safe_load(rule_path.read_text())["detection"]
        sample_dir = SAMPLES_DIR / name
        assert sample_dir.is_dir(), f"no samples for detection {name}"
        for sample_path in sorted(sample_dir.glob("*.json")):
            event = json.loads(sample_path.read_text())
            should_fire = event.get("_meta", {}).get("should_fire")
            if should_fire is None:
                should_fire = sample_path.name.startswith("positive")
            cases.append(
                pytest.param(detection, event, should_fire,
                             id=f"{name}/{sample_path.name}")
            )
    return cases


@pytest.mark.parametrize("detection,event,should_fire", _load_cases())
def test_detection(detection, event, should_fire):
    fired = rule_matches(detection, event)
    assert fired == should_fire


def test_every_rule_has_positive_and_negative():
    for rule_path in SIGMA_DIR.glob("*.yml"):
        sample_dir = SAMPLES_DIR / rule_path.stem
        names = [p.name for p in sample_dir.glob("*.json")]
        assert any(n.startswith("positive") for n in names), rule_path.stem
        assert any(n.startswith("negative") for n in names), rule_path.stem
