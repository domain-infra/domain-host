"""Synthetic identities and mount properties for credential delivery."""

import os
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from domain_host.credentials import credential, service_acl


@pytest.mark.parametrize(
    "case", ["systemd", "owner", "group", "different-user", "extra", "writable", "link", "outside"]
)
def test_private_credential_delivery(monkeypatch: pytest.MonkeyPatch, case: str):
    monkeypatch.setenv(
        "CREDENTIALS_DIRECTORY", "/tmp/unit" if case == "outside" else "/run/credentials/unit"
    )
    path = Path("/run/credentials/unit/storage")
    owner = case == "owner"
    acl = service_acl(501 if case == "different-user" else 500)
    if case == "extra":
        acl += acl[-8:]
    if case == "group":
        acl = b""
    info = os.stat_result(
        (
            stat.S_IFREG | (0o400 if owner else 0o440),
            0,
            0,
            2 if case == "link" else 1,
            500 if owner else 0,
            0,
            100,
            0,
            0,
            0,
        )
    )
    with (
        patch("os.geteuid", return_value=500),
        patch.object(Path, "lstat", return_value=info),
        patch.object(Path, "resolve", return_value=path),
        patch(
            "os.statvfs",
            return_value=SimpleNamespace(f_flag=0 if case == "writable" else os.ST_RDONLY),
        ),
        patch("os.getxattr", return_value=acl),
    ):
        if case in ("systemd", "owner"):
            assert credential("storage") == path
        else:
            with pytest.raises(PermissionError):
                credential("storage")
