"""Local checks for a quiescent, dedicated workspace volume on Linux."""

import hashlib
import os
import re
import shutil
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO, cast

from domain_archive import Description, Limits
from domain_archive.format import inventory

from domain_host.leases import require
from domain_host.workspaces import private


def beneath_mount(root: Path) -> None:
    """Reject mounts at or below a deletion candidate, including same-device binds."""
    seen = False
    with Path("/proc/self/mountinfo").open("rb") as table:
        for line in table:
            value = line.split(b" ")[4]
            raw = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), value)
            path = Path(os.fsdecode(raw))
            seen |= path == Path("/")
            require(not path.is_relative_to(root))
    require(seen)


def stable(path: Path, expected: tuple[int, int]) -> None:
    info = private(path)
    require((info.st_dev, info.st_ino) == expected)
    beneath_mount(path)


def sync(parent: Path) -> None:
    fd = os.open(parent, os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove(path: Path, expected: tuple[int, int]) -> None:
    stable(path, expected)
    require(shutil.rmtree.avoids_symlink_attacks)
    shutil.rmtree(path)
    sync(path.parent)


def fingerprint(source: Path, description: Description, limits: Limits, work: Path) -> str:
    """Hash the same bounded inventory for the selection and independently recovered tree."""
    with TemporaryFile(dir=work) as output:
        inventory(source, description, limits, cast(BinaryIO, output))
        output.seek(0)
        return hashlib.file_digest(output, "sha256").hexdigest()
