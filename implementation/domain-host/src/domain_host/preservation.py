"""Owner recovery journal. Never hold a lease transaction across storage calls."""

from dataclasses import astuple, dataclass, replace
from enum import StrEnum
from uuid import UUID, uuid4

from domain_archive import Description, Receipt, Record
from domain_archive.s3 import Target, Version

from domain_host.leases import Queue, State, Ticket, require
from domain_host.retention import Retention
from domain_host.workspaces import Pool

ATTEMPTS = 5


def archive_target(policy: Retention, record: Record) -> Target:
    """The same dedicated store and object naming rule for every workspace."""
    return Target(
        "workspace-archives",
        policy.bucket,
        policy.prefix + record.description.archive.hex,
        record.receipt,
    )


class Phase(StrEnum):
    SEALING = "sealing"
    SENDING = "sending"
    CHECKING = "checking"
    VERIFIED = "verified"
    REMOVING = "removing"
    CLEANING = "cleaning"
    RETIRED = "retired"


@dataclass(frozen=True, repr=False)
class Job:
    allocation: str
    archive: str
    created: int
    phase: Phase
    attempts: int
    due: int
    device: int
    inode: int
    bucket: str
    prefix: str
    retention: int
    inventory: str = ""
    size: int = 0
    digest: str = ""
    version: str = ""

    @property
    def policy(self) -> Retention:
        return Retention(self.bucket, self.prefix, self.retention)

    @property
    def description(self) -> Description:
        return Description(
            UUID(self.archive),
            "workspace",
            self.allocation,
            self.created,
            self.created + self.retention,
        )

    @property
    def target(self) -> Target:
        return archive_target(
            self.policy, Record(self.description, Receipt(self.size, self.digest))
        )

    @property
    def stored(self) -> Version:
        return Version(self.target, self.version)

    @property
    def spool(self) -> tuple[int, int]:
        return self.device, self.inode


def lookup(q: Queue, item: Ticket) -> Job | None:
    row = q.db.execute(
        "SELECT * FROM preservation WHERE allocation=?", (item.allocation,)
    ).fetchone()
    if row is None:
        return None
    return Job(
        row["allocation"],
        row["archive"],
        row["created"],
        Phase(row["phase"]),
        row["attempts"],
        row["due"],
        row["device"],
        row["inode"],
        row["bucket"],
        row["prefix"],
        row["retention"],
        row["inventory"],
        row["size"],
        row["digest"],
        row["version"],
    )


def pending(q: Queue, item: Ticket) -> None:
    require(q.head() == item and item.state == State.RECLAIMING)


def start(q: Queue, item: Ticket, spool: tuple[int, int], policy: Retention) -> Job:
    pending(q, item)
    job = Job(
        item.allocation,
        str(uuid4()),
        q.now,
        Phase.SEALING,
        0,
        0,
        *spool,
        policy.bucket,
        policy.prefix,
        policy.seconds,
    )
    q.db.execute("INSERT INTO preservation VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", astuple(job))
    return job


def save(q: Queue, item: Ticket, old: Job, updated: Job) -> Job:
    pending(q, item)
    require(
        old == lookup(q, item)
        and old.allocation == updated.allocation == item.allocation
        and old.archive == updated.archive
        and old.policy == updated.policy
    )
    q.db.execute(
        "UPDATE preservation SET phase=?,attempts=?,due=?,inventory=?,size=?,digest=?,version=? WHERE allocation=?",
        (
            updated.phase,
            updated.attempts,
            updated.due,
            updated.inventory,
            updated.size,
            updated.digest,
            updated.version,
            item.allocation,
        ),
    )
    return updated


def advance(
    pool: Pool,
    item: Ticket,
    job: Job,
    phase: Phase,
    *,
    pin: Receipt | None = None,
    inventory: str | None = None,
    version: str | None = None,
) -> Job:
    required = {
        Phase.SEALING: Phase.SENDING,
        Phase.SENDING: Phase.CHECKING,
        Phase.CHECKING: Phase.VERIFIED,
        Phase.VERIFIED: Phase.REMOVING,
        Phase.REMOVING: Phase.CLEANING,
    }
    require(required.get(job.phase) == phase)
    require((pin is not None) == (inventory is not None) == (phase == Phase.SENDING))
    require((version is not None) == (phase == Phase.CHECKING))
    update = replace(job, phase=phase, attempts=0, due=0)
    if pin is not None and inventory is not None:
        update = replace(update, inventory=inventory, size=pin.size, digest=pin.sha256)
    if version is not None:
        update = replace(update, version=version)
    with pool.transaction() as q:
        return save(q, item, job, update)


def finish(q: Queue, item: Ticket, job: Job | None) -> None:
    pending(q, item)
    if job is None:
        require(lookup(q, item) is None)
        ready = q.db.execute(
            "UPDATE workspaces SET retired=1 WHERE allocation=? AND device IS NULL AND inode IS NULL AND retired=0",
            (item.allocation,),
        )
    else:
        require(job.phase == Phase.CLEANING)
        save(q, item, job, replace(job, phase=Phase.RETIRED, attempts=0, due=0))
        ready = q.db.execute(
            "UPDATE workspaces SET retired=1 WHERE allocation=? AND retired=0", (item.allocation,)
        )
    require(ready.rowcount == 1)
    q.reclaimed(item)
