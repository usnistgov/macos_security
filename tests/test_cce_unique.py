"""A CCE names one configuration setting, so no two rules may share one.

Other macOS 27 and iOS 27 rules reused CCE-97265-3 to CCE-97281-0, which iOS 27 rules already had.
"""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

import pytest

from mscp.common_utils import config, open_file

# Shared when this test was added: CCE -> number of rules. Delete a line once it is fixed.
KNOWN_SHARED = {
    "CCE-94468-6": 5,
    "CCE-94514-7": 2,
    "CCE-94515-4": 2,
    "CCE-94516-2": 2,
    "CCE-94517-0": 2,
    "CCE-94518-8": 2,
    "CCE-94520-4": 2,
    "CCE-94521-2": 2,
    "CCE-94522-0": 2,
    "CCE-94523-8": 2,
    "CCE-94524-6": 2,
    "CCE-94525-3": 2,
    "CCE-94526-1": 2,
    "CCE-94527-9": 2,
    "CCE-94528-7": 2,
    "CCE-94529-5": 2,
    "CCE-94530-3": 2,
    "CCE-94531-1": 2,
    "CCE-95627-6": 2,
    "CCE-95631-8": 2,
    "CCE-97265-3": 2,
    "CCE-97266-1": 2,
    "CCE-97267-9": 2,
    "CCE-97268-7": 2,
    "CCE-97269-5": 2,
    "CCE-97270-3": 2,
    "CCE-97271-1": 2,
    "CCE-97272-9": 2,
    "CCE-97273-7": 2,
    "CCE-97274-5": 2,
    "CCE-97275-2": 2,
    "CCE-97276-0": 2,
    "CCE-97277-8": 2,
    "CCE-97278-6": 2,
    "CCE-97279-4": 2,
    "CCE-97280-2": 2,
    "CCE-97281-0": 2,
}


@pytest.fixture(scope="module")
def rules_by_cce() -> dict[str, set[str]]:
    owners: dict[str, set[str]] = defaultdict(set)
    for path in Path(config["rules_dir"]).rglob("*.y*ml"):
        rule = open_file(path)
        by_platform = (rule["references"].get("nist") or {}).get("cce") or {}
        for numbers in by_platform.values():
            for number in numbers or []:
                if number != "N/A":
                    owners[number].add(rule["id"])
    return owners


def test_no_two_rules_share_a_cce(rules_by_cce) -> None:
    assert rules_by_cce
    shared = {
        cce: sorted(rules)
        for cce, rules in rules_by_cce.items()
        if len(rules) > KNOWN_SHARED.get(cce, 1)
    }
    assert not shared, f"CCEs used by more than one rule: {shared}"


def test_known_shared_numbers_are_still_shared(rules_by_cce) -> None:
    fixed = [cce for cce in KNOWN_SHARED if len(rules_by_cce.get(cce, ())) < 2]
    assert not fixed, f"no longer shared, delete from KNOWN_SHARED: {fixed}"
