"""Fenced, restartable retirement of a single owner-managed workspace."""

import os
import sqlite3
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from tempfile import TemporaryDirectory

from domain_archive import Record, Tools
from domain_archive import Refused as ArchiveRefused
from domain_archive.s3 import Reader, Version, Writer

from domain_host import preservation as ledger
from domain_host.leases import Refused, State, Ticket, login_guard, require
from domain_host.preservation import ATTEMPTS, Job, Phase
from domain_host.retention import Retention
from domain_host.workspace_files import beneath_mount, fingerprint, remove, stable, sync
from domain_host.workspaces import Pool, generation, private, volume


class Outcome(StrEnum):
    IDLE = "idle"
    BUSY = "busy"
    RETRY = "retry"
    INTERVENTION = "intervention"
    RETIRED = "retired"
    UNPROVISIONED = "unprovisioned"


def idle(slots: Path) -> None:
    """A private dedicated source volume plus the execution lock protect all writers."""
    volume(slots)
    result = subprocess.run(
        ["/usr/bin/fuser", "-m", "-M", str(slots)],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=10,
    )
    require(result.returncode == 1 and not result.stdout and not result.stderr)


@dataclass(frozen=True, repr=False)
class Recovery:
    """Run in the recovery reader's context. Keep the identity away from the writer."""

    reader: Reader
    tools: Tools
    work: Path
    identity: Path

    def verify(self, version: Version, record: Record, expected: str) -> bool:
        volume(self.work)
        require(not any(self.work.iterdir()))
        require(record.receipt == version.target.pin)
        with TemporaryDirectory(dir=self.work) as directory:
            scratch = Path(directory)
            sealed = scratch / "sealed"
            extracted = scratch / "extracted"
            version.download(self.reader, sealed)
            info = self.tools.extract(
                sealed,
                record.receipt,
                extracted,
                identity=self.identity,
                description=record.description,
            )
            return fingerprint(extracted, info, self.tools.limits, scratch) == expected


@dataclass(frozen=True, repr=False)
class Worker:
    pool: Pool
    outbox: Path
    tools: Tools
    recipients: Path
    writer: Writer
    confirm: Callable[[Version, Record, str], bool]
    policy: Retention

    def run(self) -> Outcome:
        try:
            with self.pool.transaction() as q:
                item = q.head()
                if item is None or item.state != State.RECLAIMING:
                    return Outcome.IDLE
            with login_guard(self.pool.root):
                idle(self.pool.slots)
                return self._drain(item)
        except BlockingIOError:
            return Outcome.BUSY
        except (
            Refused,
            OSError,
            sqlite3.Error,
            subprocess.SubprocessError,
            ValueError,
        ):
            return Outcome.INTERVENTION

    def resume(self, allocation: str) -> None:
        """An operator may rearm only an exhausted, identified pending allocation."""
        with login_guard(self.pool.root), self.pool.transaction() as q:
            item = q.head()
            if item is None or item.allocation != allocation:
                raise Refused
            job = ledger.lookup(q, item)
            if job is None or job.policy != self.policy or job.attempts != ATTEMPTS:
                raise Refused
            ledger.save(q, item, job, replace(job, attempts=0, due=0))

    def _drain(self, item: Ticket) -> Outcome:
        path = self.pool.path(item.allocation)
        hidden = self.pool.slots / (".retiring-" + item.allocation)
        volume(self.outbox)
        require(
            not self.outbox.is_relative_to(self.pool.root)
            and not self.pool.root.is_relative_to(self.outbox)
        )
        folder = self.outbox / item.allocation
        require(all(entry == folder for entry in self.outbox.iterdir()))
        with self.pool.transaction() as q:
            ledger.pending(q, item)
            row = q.db.execute(
                "SELECT device,inode FROM workspaces WHERE allocation=?", (item.allocation,)
            ).fetchone()
            if row is None:
                raise Refused
            if row["device"] is None and row["inode"] is None:
                # Never published an execution grant. Permit only the exact empty mkdir.
                require(
                    not any(self.outbox.iterdir())
                    and all(p == path for p in self.pool.slots.iterdir())
                )
                if os.path.lexists(path):
                    private(path)
                    beneath_mount(path)
                    path.rmdir()
                    sync(path.parent)
                ledger.finish(q, item, None)
                return Outcome.UNPROVISIONED
            expected = generation(q, item)
            job = ledger.lookup(q, item)
            if job is None:
                stable(path, expected)
                require(all(p == path for p in self.pool.slots.iterdir()))
                folder.mkdir(mode=0o700, exist_ok=True)
                info = private(folder)
                require(not any(folder.iterdir()) and info.st_dev == private(self.outbox).st_dev)
                sync(self.outbox)
                job = ledger.start(q, item, (info.st_dev, info.st_ino), self.policy)
            require(job.policy == self.policy)
        for _ in range(6):
            with self.pool.transaction() as q:
                if job.attempts >= ATTEMPTS or q.now >= job.created + job.retention:
                    return Outcome.INTERVENTION
                if job.due > q.now:
                    return Outcome.RETRY
                charged = replace(job, attempts=job.attempts + 1, due=q.now + (5 << job.attempts))
                job = ledger.save(q, item, job, charged)
            try:
                update = self._step(item, job, path, hidden, folder, expected)
            except (ArchiveRefused, OSError, subprocess.SubprocessError):
                return Outcome.INTERVENTION if job.attempts >= ATTEMPTS else Outcome.RETRY
            if update is None:
                return Outcome.RETIRED
            job = update
        raise Refused

    def _step(
        self,
        item: Ticket,
        job: Job,
        path: Path,
        hidden: Path,
        folder: Path,
        expected: tuple[int, int],
    ) -> Job | None:
        require(all(p in (path, hidden) for p in self.pool.slots.iterdir()))
        require(not (os.path.lexists(path) and os.path.lexists(hidden)))
        if job.phase != Phase.CLEANING:
            stable(folder, job.spool)
        work = folder / "work"
        sealed = work / "sealed"
        checkpoint = work / "upload"
        if job.phase in (Phase.SEALING, Phase.SENDING, Phase.CHECKING):
            stable(path, expected)
        if job.phase == Phase.SEALING:
            # No remote work may begin until the local pin and prepared job commit.
            require(all(p == work for p in folder.iterdir()))
            if os.path.lexists(work):
                info = private(work)
                remove(work, (info.st_dev, info.st_ino))
            work.mkdir(mode=0o700)
            sync(folder)
            manifest = fingerprint(path, job.description, self.tools.limits, work)
            pin = self.tools.create(path, sealed, job.description, recipients=self.recipients)
            ready = replace(job, inventory=manifest, size=pin.size, digest=pin.sha256)
            ready.target.prepare(checkpoint)
            return ledger.advance(self.pool, item, job, Phase.SENDING, pin=pin, inventory=manifest)
        if job.phase == Phase.SENDING:
            result = job.target.upload(self.writer, sealed, checkpoint)
            return ledger.advance(self.pool, item, job, Phase.CHECKING, version=result.version_id)
        if job.phase == Phase.CHECKING:
            record = Record(job.description, job.target.pin)
            if self.confirm(job.stored, record, job.inventory) is not True:
                raise ArchiveRefused("Recovery proof refused")
            return ledger.advance(self.pool, item, job, Phase.VERIFIED)
        if job.phase == Phase.VERIFIED:
            # A prior process may have exited after the same-volume rename.
            job.stored.verify(self.writer)
            idle(self.pool.slots)
            original = path if os.path.lexists(path) else hidden
            stable(original, expected)
            require(
                fingerprint(original, job.description, self.tools.limits, work) == job.inventory
            )
            if original == path:
                path.rename(hidden)
                sync(path.parent)
            stable(hidden, expected)
            return ledger.advance(self.pool, item, job, Phase.REMOVING)
        require(not os.path.lexists(path))
        if job.phase == Phase.REMOVING:
            if os.path.lexists(hidden):
                if job.attempts > 1:
                    job.stored.verify(self.writer)
                idle(self.pool.slots)
                remove(hidden, expected)
            sync(self.pool.slots)
            return ledger.advance(self.pool, item, job, Phase.CLEANING)
        require(job.phase == Phase.CLEANING and not any(self.pool.slots.iterdir()))
        if os.path.lexists(folder):
            remove(folder, job.spool)
        sync(self.outbox)
        require(not any(self.outbox.iterdir()))
        with self.pool.transaction() as q:
            ledger.finish(q, item, job)
        return None
