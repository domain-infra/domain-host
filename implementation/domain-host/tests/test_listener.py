"""Exercise the same service policy independently of any deployment."""

import subprocess
from unittest.mock import patch

import pytest

from domain_host.listener import Listener


@pytest.mark.parametrize(
    "unit", ["", "x.socket", "../x.service", "--help.service", "x@.service", "x.service\n"]
)
def test_service_name(unit: str):
    with pytest.raises(ValueError):
        Listener(unit, 64, 1, 1)


@pytest.mark.parametrize("value", [True, False, -1, 0])
def test_limits(value: int):
    for limits in ((value, 1, 1), (64, value, 1), (64, 1, value)):
        with pytest.raises(ValueError):
            Listener("example.service", *limits)


def test_only_canonical_profiles():
    profile = Listener("example.service", 128, 11, 1)
    wire = profile.encode()
    assert Listener.decode(wire) == profile
    for invalid in (
        b"{}",
        b"[]",
        b"{",
        b" " + wire,
        b'{"tasks":11,' + wire[1:],
        wire.replace(b"128", b"false"),
    ):
        with pytest.raises(ValueError):
            Listener.decode(invalid)


@pytest.mark.parametrize(
    "profile", [Listener("example.service", 64, 1, 1), Listener("other-2.service", 1024, 64, 2)]
)
def test_every_property_is_required_once(profile: Listener):
    expected = {
        "FragmentPath": f"/etc/systemd/system/{profile.unit}",
        "NeedDaemonReload": "no",
        "UnitFileState": "enabled",
        "ActiveState": "active",
        "MemoryMax": str(profile.memory_bytes),
        "TasksMax": str(profile.tasks),
        "CPUQuotaPerSecUSec": f"{profile.cpu_seconds}s",
    }
    lines = [f"{name}={value}" for name, value in reversed(expected.items())]
    with patch.object(subprocess, "run") as query:
        query.return_value.stdout = "\n".join(lines) + "\n"
        assert profile.healthy()
        query.assert_called_once_with(
            ["/usr/bin/systemctl", "show", profile.unit, "--property=" + ",".join(expected)],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=5,
            text=True,
            check=True,
        )
        for line in lines:
            for replacement in ([], [line, line], [line + "-changed"]):
                query.return_value.stdout = "\n".join(
                    [row for row in lines if row != line] + replacement
                )
                assert not profile.healthy()
        query.side_effect = subprocess.TimeoutExpired("show", 5)
        with pytest.raises(subprocess.TimeoutExpired):
            profile.healthy()
