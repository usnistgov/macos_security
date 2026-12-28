"""Regression coverage for the FIPS algorithm comparison in the SSHD rule."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

RULE = (
    Path(__file__).parent.parent / "src/mscp/data/rules/os/os_sshd_fips_compliant.yaml"
)
# The options of each grep that looks for an approved line in the `sshd -G` output.
GREP_OPTIONS = re.findall(
    r'\| /usr/bin/grep ([-\w ]+) "\$config"', RULE.read_text(encoding="utf-8")
)


def test_check_and_fix_both_search_the_sshd_output() -> None:
    assert len(GREP_OPTIONS) == 2


@pytest.mark.parametrize("options", GREP_OPTIONS)
@pytest.mark.parametrize(
    ("ciphers", "compliant"),
    [
        ("ciphers aes128-gcm@openssh.com", True),
        ("Ciphers aes128-gcm@openssh.com", True),
        ("ciphers aes128-gcm@openssh.com,3des-cbc", False),
        ("ciphers 3des-cbc,aes128-gcm@openssh.com", False),
    ],
)
def test_extra_algorithms_do_not_match(
    options: str, ciphers: str, compliant: bool
) -> None:
    result = subprocess.run(
        ["grep", *options.split(), "Ciphers aes128-gcm@openssh.com"],
        input=f"port 22\n{ciphers}\n".encode(),
        env={**os.environ, "LC_ALL": "C"},
        capture_output=True,
        check=False,
    )
    # grep exits with 0 for a match and 1 for no match; anything else is an error.
    assert result.returncode == (0 if compliant else 1), result.stderr
