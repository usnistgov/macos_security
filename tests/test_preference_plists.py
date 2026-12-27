"""Regression coverage for the per-domain plists in ``mobileconfigs/preferences``.

A preference domain can be set by a standard payload and by one or more
``com.apple.ManagedClient.preferences`` payloads in the same baseline. All of
them have to end up in the same ``<domain>.plist``.
"""

from __future__ import annotations

import plistlib
from pathlib import Path

import pytest

from mscp.classes import Baseline
from mscp.classes.payload import Payload
from mscp.common_utils import config
from mscp.generate.guidance_support import generate_profiles

DOMAIN = "com.apple.loginwindow"


def _payload() -> Payload:
    return Payload(
        identifier="mscp.test", organization="test", description="", displayname="test"
    )


def _read(plist: Path) -> dict:
    with plist.open("rb") as plist_file:
        return plistlib.load(plist_file)


@pytest.mark.parametrize("standard_first", [True, False])
def test_standard_and_mcx_settings_share_one_plist(
    tmp_path: Path, standard_first: bool
) -> None:
    standard = _payload()
    standard.add_payload(DOMAIN, {"SHOWFULLNAME": True})
    mcx = _payload()
    mcx.add_mcx_payload(DOMAIN, {"AdminHostInfo": "HostName"})
    mcx.add_mcx_payload(DOMAIN, {"showInputMenu": False})

    writes = [
        (standard, tmp_path / f"{DOMAIN}.plist"),
        (mcx, tmp_path / "com.apple.ManagedClient.preferences.plist"),
    ]
    for payload, plist in writes if standard_first else reversed(writes):
        payload.finalize_and_save_plist(plist)

    assert _read(tmp_path / f"{DOMAIN}.plist") == {
        "SHOWFULLNAME": True,
        "AdminHostInfo": "HostName",
        "showInputMenu": False,
    }


def test_disa_stig_loginwindow_plist_matches_the_profiles(tmp_path: Path) -> None:
    baseline_file = next(
        Path(config["baseline_dir"], "macos").glob("disa_stig_macos_*.yaml")
    )
    generate_profiles(tmp_path, "test", Baseline.from_yaml(baseline_file))

    expected: set[str] = set()
    for profile in (tmp_path / "mobileconfigs" / "unsigned").glob("*.mobileconfig"):
        for payload in _read(profile)["PayloadContent"]:
            if payload["PayloadType"] == DOMAIN:
                expected |= {k for k in payload if not k.startswith("Payload")}
            elif DOMAIN in payload.get("PayloadContent", {}):
                forced = payload["PayloadContent"][DOMAIN]["Forced"]
                expected |= forced[0]["mcx_preference_settings"].keys()

    preferences = tmp_path / "mobileconfigs" / "preferences" / f"{DOMAIN}.plist"
    assert expected
    assert _read(preferences).keys() == expected
