"""Regression coverage for SSH fixes that process user-controlled config paths."""

from __future__ import annotations

from pathlib import Path

import pytest


REPOSITORY_ROOT = Path(__file__).parent.parent
SSH_RULES = (
    (
        "src/mscp/data/rules/os/os_ssh_server_alive_interval_configure.yaml",
        "ServerAliveInterval $ODV",
    ),
    (
        "src/mscp/data/rules/os/os_ssh_server_alive_count_max_configure.yaml",
        "ServerAliveCountMax $ODV",
    ),
    (
        "src/mscp/data/rules/os/os_ssh_fips_compliant.yaml",
        "Ciphers aes128-gcm@openssh.com",
    ),
)


@pytest.mark.parametrize(("relative_path", "expected_setting"), SSH_RULES)
def test_user_ssh_config_writes_run_as_the_user(
    relative_path: str, expected_setting: str
) -> None:
    """Every selectable fix must drop root before writing user-discovered paths."""
    source = (REPOSITORY_ROOT / relative_path).read_text(encoding="utf-8")
    lines = source.splitlines()

    discovered_path_writes = [
        line
        for line in lines
        if '/usr/bin/sed -i ""' in line and '"$c"' in line
    ]
    user_config_reads = [
        line for line in lines if '/bin/cat "$user_ssh_config"' in line
    ]
    user_config_writes = [
        line for line in lines if '/usr/bin/tee "$user_ssh_config"' in line
    ]
    preserved_user_content = [
        line for line in lines if line.strip() == 'echo "$old_file"'
    ]

    assert len(discovered_path_writes) == 3
    assert all(
        '&& /usr/bin/sudo -u "$u" /usr/bin/sed' in line
        for line in discovered_path_writes
    )
    assert len(user_config_reads) == 3
    assert all('/usr/bin/sudo -u "$u" /bin/cat' in line for line in user_config_reads)
    assert len(user_config_writes) == 3
    assert all(
        '/usr/bin/sudo -u "$u" /usr/bin/tee' in line
        for line in user_config_writes
    )
    assert len(preserved_user_content) == 3
    assert "old_file=$(cat ~$u/.ssh/config)" not in source
    assert 'echo "$ssh_config" > ~$u/.ssh/config' not in source

    global_config_updates = [
        line for line in lines if '"${include_dir}01-mscp-ssh.conf"' in line
    ]
    assert len(global_config_updates) == 3
    assert all('/usr/bin/sed -i ""' in line for line in global_config_updates)
    assert source.count(expected_setting) >= 3
