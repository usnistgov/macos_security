"""Regression coverage for benchmark values in generated SCAP content."""

from __future__ import annotations

import argparse
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from mscp.classes import Macsecurityrule
from mscp.common_utils import config
from mscp.generate.scap import generate_scap

XCCDF = "{http://checklists.nist.gov/xccdf/1.2}"
RULE_ID_PREFIX = "xccdf_gov.nist.mscp.content_rule_"
OS_NAME = "macos"
OS_VERSION = 27.0


def _xccdf_rules(
    monkeypatch: pytest.MonkeyPatch, output_dir: Path, baseline: str
) -> dict[str, ET.Element]:
    """Generate XCCDF for *baseline* and return its rules keyed by short ID."""
    monkeypatch.setitem(config, "output_dir", str(output_dir))
    monkeypatch.setattr("mscp.generate.scap.time.sleep", lambda _: None)
    generate_scap(
        argparse.Namespace(
            os_name=OS_NAME,
            os_version=OS_VERSION,
            baseline=baseline,
            list_tags=None,
            oval=None,
            xccdf=True,
            disa_stig=None,
        )
    )
    (xccdf_file,) = output_dir.glob("*.xml")
    return {
        rule.attrib["id"].removeprefix(RULE_ID_PREFIX): rule
        for rule in ET.parse(xccdf_file).iter(f"{XCCDF}Rule")
    }


@pytest.mark.parametrize("baseline", ["disa_stig", "all_rules"])
def test_xccdf_uses_the_odv_of_each_benchmark(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, baseline: str
) -> None:
    generated = _xccdf_rules(monkeypatch, tmp_path, baseline)
    stig_rules = Macsecurityrule.collect_platform_rules(
        OS_NAME, OS_VERSION, parent_values="disa_stig"
    )
    checked = 0

    for rule in stig_rules:
        key = f"{rule.rule_id}_disa_stig"
        if key not in generated:
            continue
        title = generated[key].findtext(f"{XCCDF}title")
        description = generated[key].findtext(f"{XCCDF}description")
        result = re.search(r"Expected Result: (.*)", description)

        assert title == rule.title, key
        assert result and result[1] == str(rule.result_value), key
        checked += 1

    assert checked


def test_xccdf_uses_the_severity_of_the_selected_benchmark(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    generated = _xccdf_rules(monkeypatch, tmp_path, "disa_stig")
    severities = {
        rule.rule_id: rule.severity or "unknown"
        for rule in Macsecurityrule.collect_platform_rules(
            OS_NAME, OS_VERSION, parent_values="disa_stig"
        )
    }

    assert "medium" in severities.values()
    for key, rule in generated.items():
        rule_id = key.removesuffix("_disa_stig").removesuffix("_recommended")
        assert rule.attrib["severity"] == severities[rule_id], key
