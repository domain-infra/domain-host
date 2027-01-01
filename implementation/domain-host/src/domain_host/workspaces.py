"""Host owner of one valuable workspace slot, independent of execution sessions."""

import os
import sqlite3
import stat
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from domain_host import leases
from domain_host.leases import (
    Binding,
    Queue,
    Refused,
    State,
    Ticket,
    identifier,
    login_guard,
    require,
)

SCHEMA = """
CREATE TABLE workspaces(
 allocation TEXT PRIMARY KEY, admitted INTEGER NOT NULL, revision INTEGER NOT NULL,
 device INTEGER, inode INTEGER,
 retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1))
) STRICT;

CREATE TRIGGER admit AFTER UPDATE OF state ON requests
WHEN NEW.state='provisioning' AND OLD.state!='provisioning'
BEGIN
 INSERT INTO workspaces(allocation,admitted,revision)
 VALUES(NEW.allocation,(SELECT observed FROM clock WHERE slot=1),1);
END;

CREATE TRIGGER extend AFTER UPDATE OF deadline ON requests
WHEN OLD.state='active' AND NEW.state='active' AND NEW.deadline>OLD.deadline
BEGIN
 UPDATE workspaces SET revision=revision+1 WHERE allocation=OLD.allocation AND retired=0;
 SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'Missing active workspace') END;
END;

CREATE TRIGGER hold BEFORE UPDATE OF state ON requests
WHEN OLD.state='reclaiming' AND NEW.state!='reclaiming'
 AND NOT EXISTS(SELECT 1 FROM workspaces WHERE allocation=OLD.allocation AND retired=1)
BEGIN
 SELECT RAISE(ABORT,'Workspace retirement incomplete');
END;
"""


def private(path: Path) -> os.stat_result:
    info = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path)
    require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFDIR | 0o700)
    return info


def volume(path: Path) -> None:
    require(path.is_mount() and private(path).st_dev != path.parent.stat().st_dev)


@dataclass(frozen=True, repr=False)
class Reservation:
    ticket: Ticket
    revision: int
    admitted: int | None


def reservation(q: Queue, ticket: Ticket) -> Reservation:
    row = q.db.execute(
        "SELECT revision,admitted FROM workspaces WHERE allocation=?", (ticket.allocation,)
    ).fetchone()
    if row is None:
        require(ticket.state not in leases.HELD)
        return Reservation(ticket, 0, None)
    return Reservation(ticket, row["revision"], row["admitted"])


def generation(q: Queue, item: Ticket) -> tuple[int, int]:
    row = q.db.execute(
        "SELECT device,inode FROM workspaces WHERE allocation=? AND retired=0", (item.allocation,)
    ).fetchone()
    if row is None or row["device"] is None or row["inode"] is None:
        raise Refused
    return row["device"], row["inode"]


@dataclass(frozen=True, repr=False)
class Pool:
    """The owner supplies authenticated grants and a dedicated quota-limited volume.

    Only trusted owner code gets a path. Every execution must hold use() for
    its full lifetime. No leases or authorizations are inferred from files.
    """

    root: Path
    grants: Callable[[], frozenset[Binding]]
    clock: Callable[[], float] = field(default=time.time)
    reviewer: Callable[[Path, Queue], None] | None = None
    limits: leases.Limits = leases.DEFAULT_LIMITS

    @property
    def slots(self) -> Path:
        return self.root / "workspaces"

    def initialize(self, *, extra_schema: str = "") -> None:
        private(self.root)
        leases.initialize(self.root, extra_schema=SCHEMA + extra_schema)
        self.slots.mkdir(mode=0o700)

    @staticmethod
    def reviewed(db: sqlite3.Connection) -> bool:
        return (
            db.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='lease_policy'"
            ).fetchone()
            is not None
        )

    def bindings(self, db: sqlite3.Connection) -> frozenset[Binding]:
        # The maintenance worker must see the same admissions after a restart.
        standing = self.grants()
        if not self.reviewed(db):
            require(self.reviewer is None)
            return standing
        require(all(not binding.approval for binding in standing))
        # Policy replacement withdraws these rows atomically. Maintenance
        # may expire and drain them but has no approval or execution path.
        return standing | frozenset(
            Binding(row[0], row[1], approval=True)
            for row in db.execute(
                "SELECT principal,grant_id FROM bindings WHERE approval=1 AND revoked=0"
            )
        )

    @contextmanager
    def transaction(self, *, inspect_only: bool = False) -> Generator[Queue, None, None]:
        private(self.root)
        private(self.slots)

        def validate(q: Queue) -> None:
            if self.reviewer is not None:
                self.reviewer(self.root, q)

        with leases.transaction(
            self.root,
            self.bindings,
            clock=self.clock,
            rolling=True,
            limits=self.limits,
            validate=None if inspect_only else validate,
            inspect_only=inspect_only,
        ) as q:
            require(
                q.db.execute(
                    "SELECT count(*) FROM sqlite_schema WHERE type='trigger' AND name IN ('admit','extend','hold')"
                ).fetchone()[0]
                == 3
            )
            if q.db.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='preservation'"
            ).fetchone():
                volume(self.slots)
            yield q

    def request(self, caller: Binding, request: str, duration: int) -> Reservation:
        # Only standing grants may bypass the separate review interface.
        require(not caller.approval)
        with self.transaction() as q:
            return reservation(q, q.request(caller, request, duration, automatic=True))

    def status(self, caller: Binding, request: str) -> Reservation:
        with self.transaction() as q:
            return reservation(q, q.status(caller, request))

    def renew(self, caller: Binding, request: str, revision: int, until: int) -> Reservation:
        with self.transaction() as q:
            current = reservation(q, q.status(caller, request))
            require(type(revision) is int and current.revision == revision)
            require(type(until) is int and until > current.ticket.deadline)
            item = q.renew(caller, request, until)
            return reservation(q, item)

    def release(self, caller: Binding, request: str) -> Reservation:
        with self.transaction() as q:
            return reservation(q, q.relinquish(caller, request))

    def path(self, allocation: str) -> Path:
        identifier(allocation)
        return self.slots / allocation

    def provision(self) -> None:
        """Persist the selected directory generation before allowing execution."""
        with login_guard(self.root), self.transaction() as q:
            item = q.head()
            if item is None or item.state != State.PROVISIONING:
                return
            if item.approval and self.reviewer is None:
                return
            path = self.path(item.allocation)
            if not any(self.slots.iterdir()):
                path.mkdir(mode=0o700)
            # A crash after mkdir can leave only the expected empty directory.
            require(all(p == path for p in self.slots.iterdir()))
            info = private(path)
            require(not any(path.iterdir()) and info.st_dev == private(self.slots).st_dev)
            changed = q.db.execute(
                "UPDATE workspaces SET device=?,inode=? WHERE allocation=? AND inode IS NULL AND retired=0",
                (info.st_dev, info.st_ino, item.allocation),
            )
            require(changed.rowcount == 1)
            q.provisioned(item)

    def _access(self, caller: Binding, request: str) -> tuple[Path, int]:
        """Verify the current generation and report seconds left under the use lock."""
        with self.transaction() as q:
            item = q.status(caller, request)
            require(item.permits(q.now) and (not item.approval or self.reviewer is not None))
            path = self.path(item.allocation)
            info = private(path)
            require(generation(q, item) == (info.st_dev, info.st_ino))
            return path, item.deadline - q.now

    @contextmanager
    def hold(
        self, caller: Binding, request: str
    ) -> Generator[tuple[Path, Callable[[], int]], None, None]:
        """Hold off reclamation and provide a live check for each bounded action."""
        with login_guard(self.root):
            path, _ = self._access(caller, request)
            opened = True

            def remaining() -> int:
                require(opened)
                current, seconds = self._access(caller, request)
                require(current == path)
                return seconds

            try:
                yield path, remaining
            finally:
                opened = False

    @contextmanager
    def use(self, caller: Binding, request: str) -> Generator[Path, None, None]:
        """Refuse new work on expiry or revocation. Drain existing holders under the lock."""
        with self.hold(caller, request) as (path, _):
            yield path
