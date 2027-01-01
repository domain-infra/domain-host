"""The synthetic store and codec isolate durable owner transitions from the live VM trial."""

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import cast
from uuid import UUID

import pytest
from domain_archive import Record, Tools
from domain_archive.s3 import Version
from host_fixtures import Codec, ObjectStore

from domain_host import preservation as ledger
from domain_host import retirement as retirement
from domain_host import workspaces
from domain_host.leases import Binding, Refused, State
from domain_host.retention import PRESERVATION, Retention
from domain_host.retirement import Outcome, Recovery, Worker
from domain_host.workspaces import Pool

POLICY = Retention("example-archive", "saved/", 90 * 86400)

A, B = (Binding(str(UUID(int=i)), str(UUID(int=i + 5))) for i in (1, 2))
FIRST, SECOND = (str(UUID(int=i)) for i in (10, 11))


class Fixture:
    now = 100

    def __init__(self, root: Path):
        root.chmod(0o700)
        for name in ("pool", "pending", "reader"):
            (root / name).mkdir(mode=0o700)
        self.store = ObjectStore(POLICY.bucket)
        self.pool = Pool(root / "pool", lambda: frozenset((A, B)), lambda: self.now)
        self.pool.initialize(extra_schema=PRESERVATION)
        tools = cast(Tools, Codec())
        self.recovery = Recovery(self.store, tools, root / "reader", root / "identity")
        self.worker = Worker(
            self.pool,
            root / "pending",
            tools,
            root / "public",
            self.store,
            self.recovery.verify,
            POLICY,
        )
        self.first = self.pool.request(A, FIRST, 10).ticket
        self.source = self.pool.path(self.first.allocation)
        self.next = self.pool.request(B, SECOND, 10)
        self.selected = self.source / "selected"

    def start(self) -> None:
        self.pool.provision()
        with self.pool.use(A, FIRST) as path:
            (path / "selected").write_bytes(b"valuable")
        assert self.worker.run() == Outcome.IDLE
        self.now += 10

    def held(self) -> None:
        assert self.selected.read_bytes() == b"valuable"
        assert self.pool.status(A, FIRST).ticket.state == State.RECLAIMING
        assert self.pool.status(B, SECOND) == self.next

    def done(self) -> None:
        assert not self.source.exists() and not any(self.worker.outbox.iterdir())
        assert self.pool.status(A, FIRST).ticket.state == State.EXPIRED
        assert self.pool.status(B, SECOND).ticket.state == State.PROVISIONING
        with self.pool.transaction() as q:
            job = ledger.lookup(q, self.first)
            assert job is not None and job.phase == ledger.Phase.RETIRED
            assert (
                job.stored.version_id == "exact"
                and job.description.retain_until == job.created + 90 * 86400
            )
        self.pool.provision()
        with self.pool.use(B, SECOND) as path:
            assert not any(path.iterdir())
            (path / "new").touch()
        assert self.worker.run() == Outcome.IDLE and (path / "new").exists()


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Fixture:
    def allow_directory(path: Path):
        assert path.is_relative_to(tmp_path)

    monkeypatch.setattr(retirement, "idle", allow_directory)
    monkeypatch.setattr(retirement, "volume", allow_directory)
    monkeypatch.setattr(workspaces, "volume", allow_directory)
    return Fixture(tmp_path)


@pytest.mark.parametrize("fault", ["lost", "wrong", "outage"])
def test_storage_interruption(lab: Fixture, fault: str):
    lab.start()
    lab.store.fault = fault
    assert lab.worker.run() == Outcome.RETRY
    lab.held()
    lab.store.fault = ""
    assert lab.worker.run() == Outcome.RETRY
    lab.now += 5
    assert replace(lab.worker).run() == Outcome.RETIRED
    assert lab.store.commits == 1 and lab.store.parts == 1 + (fault == "outage")
    lab.done()


def test_custody_failure_and_bounded_retries(lab: Fixture):
    lab.start()

    def refused(version: Version, record: Record, manifest: str) -> bool:
        return False

    failed = replace(lab.worker, confirm=refused)
    for attempt in range(ledger.ATTEMPTS):
        assert failed.run() == (
            Outcome.INTERVENTION if attempt + 1 == ledger.ATTEMPTS else Outcome.RETRY
        )
        lab.held()
        lab.now += 5 << attempt
    assert lab.worker.run() == Outcome.INTERVENTION
    with pytest.raises(Refused):
        lab.worker.resume(lab.next.ticket.allocation)
    lab.worker.resume(lab.first.allocation)
    assert lab.worker.run() == Outcome.RETIRED and lab.store.commits == 1
    lab.done()


def test_writer_prevents_retirement(lab: Fixture):
    lab.pool.provision()
    with lab.pool.use(A, FIRST) as path:
        (path / "selected").write_bytes(b"valuable")
        lab.now += 12
        assert lab.worker.run() == Outcome.BUSY and not lab.store.parts
    lab.held()
    assert lab.worker.run() == Outcome.RETIRED
    lab.done()


def test_conflicting_entry(lab: Fixture):
    lab.start()
    unknown = lab.pool.path(lab.next.ticket.allocation)
    unknown.mkdir()
    assert lab.worker.run() == Outcome.INTERVENTION and not lab.store.parts
    lab.held()
    assert unknown.is_dir()


def test_change_after_recovery(lab: Fixture):
    lab.start()

    def changed(version: Version, record: Record, manifest: str) -> bool:
        assert lab.recovery.verify(version, record, manifest)
        lab.selected.write_bytes(b"additional")
        return True

    assert replace(lab.worker, confirm=changed).run() == Outcome.INTERVENTION
    assert lab.selected.read_bytes() == b"additional" and lab.pool.status(B, SECOND) == lab.next


@pytest.mark.parametrize(
    "after",
    [
        ledger.Phase.SEALING,
        ledger.Phase.SENDING,
        ledger.Phase.CHECKING,
        ledger.Phase.VERIFIED,
        ledger.Phase.REMOVING,
    ],
)
def test_crash_before_phase_commit(
    lab: Fixture, after: ledger.Phase, monkeypatch: pytest.MonkeyPatch
):
    lab.start()
    original = ledger.advance

    def interrupt(
        pool: Pool, item: object, job: ledger.Job, phase: ledger.Phase, **kwargs: object
    ) -> ledger.Job:
        if job.phase == after:
            raise InterruptedError
        return cast(Callable[..., ledger.Job], original)(pool, item, job, phase, **kwargs)

    with monkeypatch.context() as ctx:
        ctx.setattr(ledger, "advance", interrupt)
        assert lab.worker.run() == Outcome.RETRY
        assert lab.pool.status(B, SECOND) == lab.next
    lab.now += 6
    assert lab.worker.run() == Outcome.RETIRED
    assert lab.store.commits == 1
    lab.done()


@pytest.mark.parametrize("empty", [False, True])
def test_never_admitted_to_execution(lab: Fixture, empty: bool):
    if empty:
        lab.source.mkdir(mode=0o700)
    lab.now += 10
    assert lab.worker.run() == Outcome.UNPROVISIONED
    assert not lab.source.exists() and not lab.store.parts
    assert lab.pool.status(B, SECOND).ticket.state == State.PROVISIONING


def test_nonempty_unassigned_directory(lab: Fixture):
    lab.source.mkdir(mode=0o700)
    lab.selected.write_bytes(b"valuable")
    lab.now += 10
    assert lab.worker.run() == Outcome.INTERVENTION
    lab.held()


def test_ordinary_directory_not_allowed(tmp_path: Path):
    with pytest.raises(Refused):
        retirement.idle(tmp_path)


@pytest.mark.parametrize(
    "changed",
    [
        replace(POLICY, bucket="other-archive"),
        replace(POLICY, prefix="other/"),
        replace(POLICY, seconds=86400),
    ],
)
def test_interrupted_retirement_refuses_policy_change(lab: Fixture, changed: Retention):
    lab.start()
    lab.store.fault = "outage"
    assert lab.worker.run() == Outcome.RETRY
    lab.store.fault = ""
    lab.now += 6
    assert replace(lab.worker, policy=changed).run() == Outcome.INTERVENTION
    assert lab.store.parts == 1 and not lab.store.commits
    lab.held()
    assert lab.worker.run() == Outcome.RETIRED
    lab.done()
