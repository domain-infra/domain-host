"""Probe the storage owner across independent transactions and process boundaries."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from uuid import UUID

import pytest

from domain_host.leases import MAX_SESSION, Binding, Refused, State, login_guard
from domain_host.workspaces import Pool


def uid(n: int) -> str:
    return str(UUID(int=n))


A = Binding(uid(1), uid(2))
B = Binding(uid(3), uid(4))
C = Binding(uid(5), uid(6), True)
FIRST, SECOND = uid(10), uid(11)


class Authority:
    now = 100
    grants = frozenset((A, B, C))

    def open(self, root: Path) -> Pool:
        return Pool(root, lambda: self.grants, lambda: self.now)


@pytest.fixture
def auth() -> Authority:
    return Authority()


@pytest.fixture
def pool(tmp_path: Path, auth: Authority) -> Pool:
    tmp_path.chmod(0o700)
    owner = auth.open(tmp_path)
    owner.initialize()
    return owner


def test_independent_deadline_and_waiting(pool: Pool, auth: Authority):
    issued = pool.request(A, FIRST, 12)
    assert issued.admitted == 100 and issued.revision == 1 and issued.ticket.deadline == 112
    waiting = pool.request(B, SECOND, 12)
    assert waiting.admitted is None and waiting.revision == 0
    with pytest.raises(Refused), pool.use(A, FIRST):
        pytest.fail()
    pool.provision()
    auth.now = 104
    active = pool.status(A, FIRST)
    assert active.ticket.state == State.ACTIVE and active.ticket.deadline == 112
    with pool.use(A, FIRST) as path:
        (path / "value").write_bytes(b"preserve")
    auth.now = 111
    assert pool.request(A, FIRST, 12) == active
    for revision, deadline in (
        (True, 117),
        (0, 117),
        (2, 117),
        (1, 112),
        (1, 111),
        (1, 111 + MAX_SESSION + 1),
    ):
        with pytest.raises(Refused):
            pool.renew(A, FIRST, revision, deadline)
    changed = pool.renew(A, FIRST, 1, 111 + MAX_SESSION)
    assert changed.revision == 2 and changed.admitted == 100
    auth.now = 112
    assert auth.open(pool.root).status(A, FIRST) == changed
    assert pool.status(B, SECOND) == waiting
    assert pool.renew(A, FIRST, 2, 112 + MAX_SESSION).revision == 3


def test_expiry_fences_but_waits_for_exact_holder(pool: Pool, auth: Authority):
    pool.request(A, FIRST, 3)
    pool.request(B, SECOND, 30)
    pool.provision()
    with pool.use(A, FIRST) as path:
        (path / "valuable").touch()
        auth.now = 103
        with pytest.raises(Refused):
            pool.renew(A, FIRST, 1, 200)
        with pytest.raises(BlockingIOError), login_guard(pool.root):
            pytest.fail()
    owner = auth.open(pool.root)
    fenced = owner.status(A, FIRST)
    assert fenced.ticket.outcome == State.EXPIRED and fenced.ticket.state == State.RECLAIMING
    with pytest.raises(Refused), owner.use(A, FIRST):
        pytest.fail()
    with pytest.raises(sqlite3.IntegrityError), owner.transaction() as q:
        q.reclaimed(fenced.ticket)
    assert pool.status(B, SECOND).ticket.state == State.QUEUED
    assert (path / "valuable").is_file()


def test_only_one_renewal_wins(pool: Pool, auth: Authority):
    pool.request(A, FIRST, 10)
    pool.provision()
    auth.now = 109
    barrier = Barrier(2)

    def race(end: int) -> bool:
        barrier.wait(timeout=3)
        try:
            pool.renew(A, FIRST, 1, end)
        except Refused:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(race, [120, 130])) == [False, True]
    assert pool.status(A, FIRST).revision == 2


def test_grant_and_generation_are_required(pool: Pool, auth: Authority):
    with pytest.raises(Refused):
        pool.request(C, FIRST, 10)
    pool.request(A, FIRST, 10)
    pool.provision()
    with pytest.raises(Refused), pool.use(B, FIRST):
        pytest.fail()
    with pool.use(A, FIRST) as path:
        path.rename(pool.root / "original")
        path.mkdir(mode=0o700)
    with pytest.raises(Refused), pool.use(A, FIRST):
        pytest.fail()
    auth.grants = frozenset([B])
    with pytest.raises(Refused), pool.use(A, FIRST):
        pytest.fail()
    with pool.transaction() as q:
        tip = q.head()
        assert tip and tip.state == State.RECLAIMING and tip.outcome == State.REVOKED
    assert path.is_dir() and (pool.root / "original").is_dir()


def test_waiter_cancellation_and_explicit_release(pool: Pool):
    pool.request(A, FIRST, 10)
    pool.request(B, SECOND, 10)
    pool.provision()
    assert pool.release(B, SECOND).ticket.state == State.CANCELLED
    released = pool.release(A, FIRST)
    assert released.ticket.state == State.RECLAIMING and released.ticket.outcome == State.RELEASED
    assert pool.release(A, FIRST) == released
    with pytest.raises(Refused):
        pool.renew(A, FIRST, 1, 150)


def test_two_owner_budgets_separate_renewal_and_admission(tmp_path: Path, auth: Authority):
    from domain_host.leases import Limits

    left, right = tmp_path / "left", tmp_path / "right"
    for path in (left, right):
        path.mkdir(mode=0o700)
    first = Pool(
        left, lambda: auth.grants, lambda: auth.now, limits=Limits(max_session=8, max_open=1)
    )
    second = Pool(
        right, lambda: auth.grants, lambda: auth.now, limits=Limits(max_session=30, max_open=2)
    )
    first.initialize()
    second.initialize()
    with pytest.raises(Refused):
        first.request(A, FIRST, 12)
    first.request(A, FIRST, 7)
    second.request(A, FIRST, 12)
    with pytest.raises(Refused):
        first.request(B, SECOND, 3)
    assert second.request(B, SECOND, 12).ticket.state == State.QUEUED
    first.provision()
    second.provision()
    auth.now += 1
    with pytest.raises(Refused):
        first.renew(A, FIRST, 1, auth.now + 9)
    assert second.renew(A, FIRST, 1, auth.now + 29).revision == 2
    assert first.status(A, FIRST).revision == 1
