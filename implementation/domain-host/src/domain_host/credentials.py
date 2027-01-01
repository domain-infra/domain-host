"""Verify a systemd credential supplied to an unprivileged Linux service."""

import os
import stat
import struct
from pathlib import Path


def check(condition: bool) -> None:
    if not condition:
        raise PermissionError("Private service credential required")


def service_acl(uid: int) -> bytes:
    """Exact Linux POSIX ACL on the read-only systemd credential mount."""
    # Version 2, little-endian (tag, permissions, optional ID).
    unset = 0xFFFFFFFF
    entries = (
        (1, 4, unset),  # root owner, read
        (2, 4, uid),  # named service account, read
        (4, 0, unset),  # owning group, none
        (16, 4, unset),  # effective mask, read
        (32, 0, unset),  # other, none
    )
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *row) for row in entries)


def credential(name: str) -> Path:
    path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / name
    uid = os.geteuid()
    check(uid > 0 and path.parent.parent == Path("/run/credentials") and path.name == name)
    info = path.lstat()
    check(
        path.resolve(strict=True) == path
        and os.statvfs(path).f_flag & os.ST_RDONLY != 0
        and info.st_nlink == 1
        and 0 < info.st_size <= 4096
        and (
            (info.st_uid == uid and info.st_mode == stat.S_IFREG | 0o400)
            or (
                info.st_uid == info.st_gid == 0
                and info.st_mode == stat.S_IFREG | 0o440
                and os.getxattr(path, "system.posix_acl_access") == service_acl(uid)
            )
        )
    )
    return path
