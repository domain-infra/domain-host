"""Workspace preservation shared by the owner, recovery reader and expiry service."""

import re
from dataclasses import dataclass

from domain_host.leases import require


@dataclass(frozen=True, repr=False)
class Retention:
    """One dedicated, versioned archive destination and its lifetime in seconds."""

    bucket: str
    prefix: str
    seconds: int

    def __post_init__(self) -> None:
        require(
            type(self.bucket) is str
            and ".." not in self.bucket
            and re.fullmatch("[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.bucket) is not None
            and type(self.prefix) is str
            and len(self.prefix) <= 992
            and re.fullmatch("([a-z0-9][a-z0-9-]{0,62}/)+", self.prefix) is not None
            and type(self.seconds) is int
            and self.seconds > 0
        )


PRESERVATION = """
CREATE TABLE preservation(
 allocation TEXT PRIMARY KEY,
 archive TEXT UNIQUE NOT NULL,
 created INTEGER NOT NULL,
 phase TEXT NOT NULL,
 attempts INTEGER NOT NULL,
 due INTEGER NOT NULL,
 device INTEGER NOT NULL,
 inode INTEGER NOT NULL,
 bucket TEXT NOT NULL,
 prefix TEXT NOT NULL,
 retention INTEGER NOT NULL,
 inventory TEXT NOT NULL,
 size INTEGER NOT NULL,
 digest TEXT NOT NULL,
 version TEXT NOT NULL
) STRICT;
"""
