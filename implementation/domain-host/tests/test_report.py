"""Exercise the actual publisher and its release manifest on synthetic data."""

import time
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest
from domain_health import Directory, Policy, Status, Unavailable
from domain_health.contracts import check_publication

from domain_host import report
from domain_host.listener import Listener

PROFILE = Listener("example.service", 1024, 12, 1)
REV = "a" * 40
POLICY = Policy(UUID(int=900), REV, 100, report.CADENCE, report.DELAY)


def test_host_assessment_survives_failure_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    store = Directory(tmp_path)
    clock = 100
    monkeypatch.setattr(time, "time", lambda: clock)
    report.run("activate", POLICY, store, PROFILE)
    with patch.object(Listener, "healthy", return_value=True) as probe:
        for status in (Status.HEALTHY, Status.UNHEALTHY, Status.HEALTHY):
            clock += report.CADENCE
            probe.side_effect = OSError() if status == Status.UNHEALTHY else None
            report.run("report", POLICY, store, PROFILE)
            check_publication(store, POLICY, expected=status, now=clock)
            if status == Status.HEALTHY:
                before = store.read()
                report.run("observe", POLICY, store, PROFILE)
                assert store.read() == before
            else:
                with pytest.raises(AssertionError):
                    report.run("observe", POLICY, store, PROFILE)
        assert probe.call_count == 3
        clock += report.CADENCE + report.DELAY + 1
        check_publication(store, POLICY, now=clock, expected=Status.STALE)
        with pytest.raises(Unavailable):
            report.run("report", POLICY, Directory(tmp_path / "missing"), PROFILE)
