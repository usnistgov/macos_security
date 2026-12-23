"""The 800-53_baselines.yaml lists must be the SP 800-53B (Rev 5) baselines.

`mscp baseline --controls` compares these lists with the rules' 800-53r5 references.
The file held the Rev 4 baselines (124, 261 and 343 controls) until this test was added.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from mscp.common_utils import config, open_file


@pytest.fixture(scope="module")
def baselines() -> dict[str, list[str]]:
    return open_file(Path(config["includes_dir"], "800-53_baselines.yaml"))


@pytest.mark.parametrize("level, count", [("low", 149), ("moderate", 287), ("high", 370)])
def test_control_count_matches_sp_800_53b(baselines, level: str, count: int) -> None:
    """NIST's Rev 5 baseline profiles select this many controls."""
    assert len(baselines[level]) == len(set(baselines[level])) == count


def test_each_baseline_contains_the_one_below(baselines) -> None:
    assert set(baselines["low"]) < set(baselines["moderate"]) < set(baselines["high"])


@pytest.mark.parametrize("level", ["low", "moderate", "high"])
def test_revision_5_changes_are_present(baselines, level: str) -> None:
    """The supply chain family is new in Rev 5; IA-8(3) and IA-5(11) were withdrawn."""
    assert "SR-1" in baselines[level]
    assert not {"IA-8(3)", "IA-5(11)"} & set(baselines[level])
