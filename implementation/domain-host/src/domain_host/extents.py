"""Leased extents on a private Linux filesystem. All mutations hold the grantor lock."""

import os
import stat
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_delegation import decode, encode
from domain_delegation.ledger import Effect
from domain_delegation.schema import check, key, natural

MIB = 1024 * 1024
ATTRIBUTE = "user.reservation"


@dataclass(frozen=True, slots=True)
class Reservation:
    ticket: UUID
    effect: Effect
    size: int

    def packet(self, owner: UUID) -> bytes:
        effect = self.effect
        check(effect.purpose == "lease" and self.size > 0 and self.size % MIB == 0)
        return encode(
            {
                "version": 1,
                "owner": str(owner),
                "ticket": str(self.ticket),
                "reference": str(effect.reference),
                "fingerprint": effect.fingerprint,
                "consumer": str(effect.consumer),
                "deadline": effect.deadline,
                "size": self.size,
            }
        )


@dataclass(frozen=True, slots=True)
class Pool:
    owner: UUID
    root: Path

    @contextmanager
    def directory(self) -> Generator[int]:
        check(self.root.is_absolute() and self.root.resolve(strict=True) == self.root)
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            check(info.st_mode == stat.S_IFDIR | 0o700 and info.st_uid == os.geteuid())
            yield fd
        finally:
            os.close(fd)

    def inspect(self, fd: int, reference: UUID, *, published: bool = True) -> Reservation:
        info = os.fstat(fd)
        check(info.st_mode == stat.S_IFREG | 0o600 and info.st_uid == os.geteuid())
        check(info.st_nlink == int(published) and info.st_blocks * 512 >= info.st_size)
        raw = os.getxattr(fd, ATTRIBUTE)
        data = decode(raw)
        item = Reservation(
            key(data["ticket"]),
            Effect(
                reference,
                str(data["fingerprint"]),
                key(data["consumer"]),
                natural(data["deadline"]),
                "lease",
            ),
            info.st_size,
        )
        check(item.packet(self.owner) == raw)
        return item

    @contextmanager
    def opened(self, folder: int, reference: UUID) -> Generator[tuple[int, Reservation]]:
        fd = os.open(str(reference), os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        try:
            yield fd, self.inspect(fd, reference)
        finally:
            os.close(fd)

    def inventory(self) -> tuple[Reservation, ...]:
        items: list[Reservation] = []
        with self.directory() as folder:
            for name in os.listdir(folder):
                with self.opened(folder, key(name)) as (_, item):
                    items.append(item)
        return tuple(items)

    def reserve(self, item: Reservation, capacity: int) -> None:
        """Allocate first, then publish without replacement. A crash cannot leak a staging name."""
        check(sum(r.size for r in self.inventory()) + item.size <= capacity)
        with self.directory() as folder:
            fd = os.open(".", os.O_RDWR | os.O_TMPFILE, 0o600, dir_fd=folder)
            try:
                os.posix_fallocate(fd, 0, item.size)
                os.setxattr(fd, ATTRIBUTE, item.packet(self.owner), os.XATTR_CREATE)
                os.fsync(fd)
                check(self.inspect(fd, item.effect.reference, published=False) == item)
                os.link(
                    f"/proc/self/fd/{fd}",
                    str(item.effect.reference),
                    dst_dir_fd=folder,
                    follow_symlinks=True,
                )
                os.fsync(folder)
            finally:
                os.close(fd)

    def observe(self, reference: UUID) -> Effect | None:
        with self.directory() as folder:
            try:
                with self.opened(folder, reference) as (_, item):
                    return item.effect
            except FileNotFoundError:
                return None

    def reclaim(self, expected: Reservation) -> None:
        with self.directory() as folder:
            name = str(expected.effect.reference)
            with self.opened(folder, expected.effect.reference) as (fd, current):
                check(current == expected)
                check(
                    os.path.samestat(
                        os.fstat(fd), os.stat(name, dir_fd=folder, follow_symlinks=False)
                    )
                )
                os.unlink(name, dir_fd=folder)
                os.fsync(folder)
