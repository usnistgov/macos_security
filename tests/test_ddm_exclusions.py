"""Regression proof for excluded rules leaking into DDM declarations (#881)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mscp.classes import Baseline
from mscp.generate.guidance_support import generate_ddm

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "ddm_with_excluded_rules.yaml"
BASELINE_NAME = "ddm_exclusions"


@pytest.fixture(scope="module")
def baseline_with_excluded_ddm_rules() -> Baseline:
    """Load a baseline with one included and two excluded DDM rules."""
    return Baseline.from_yaml(FIXTURE_PATH)


@pytest.fixture
def declarative_path(
    tmp_path: Path, baseline_with_excluded_ddm_rules: Baseline
) -> Path:
    generate_ddm(tmp_path, baseline_with_excluded_ddm_rules, BASELINE_NAME)
    return tmp_path / "declarative"


def test_fixture_classifies_excluded_rules(
    baseline_with_excluded_ddm_rules: Baseline,
) -> None:
    sections = {
        rule.rule_id: rule.section
        for profile in baseline_with_excluded_ddm_rules.profile
        for rule in profile.rules
    }

    assert "Excluded" not in sections["system_settings_siri_disable"]
    assert sections["os_writing_tools_disable"] == "Excluded Rules"
    assert sections["auth_ssh_password_authentication_disable"] == "Excluded Rules"


def test_ddm_keeps_included_declaration(declarative_path: Path) -> None:
    siri = (
        declarative_path
        / "configurations"
        / f"org.mscp.{BASELINE_NAME}.config.siri.settings.json"
    )

    assert siri.is_file()
    assert json.loads(siri.read_text())["Payload"] == {"Enabled": False}
    assert (
        declarative_path
        / "activations"
        / f"org.mscp.{BASELINE_NAME}.activation.siri.settings.json"
    ).is_file()


def test_ddm_omits_excluded_declarations(declarative_path: Path) -> None:
    generated = sorted(
        path.relative_to(declarative_path).as_posix()
        for path in declarative_path.rglob("*")
        if path.is_file()
    )

    assert not any("intelligence" in path for path in generated), generated
    assert not any("sshd" in path for path in generated), generated
