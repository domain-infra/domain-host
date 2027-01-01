"""A separate database transaction models each caller or owner operation."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from uuid import UUID

import pytest

from domain_host import leases
from domain_host.leases import Binding, Refused, State, Ticket, initialize, transaction


def ident(number: int) -> str:
    return str(UUID(int=number))


A = Binding(ident(1), ident(11))
B = Binding(ident(2), ident(12))
C = Binding(ident(3), ident(13), True)
GRANTS = frozenset([A, B, C])
FIRST, SECOND, THIRD = ident(21), ident(22), ident(23)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    tmp_path.chmod(0o700)
    initialize(tmp_path)
    return tmp_path


def owner(root: Path, now: int, bindings: frozenset[Binding] = GRANTS):
    return transaction(root, bindings, clock=lambda: now)


def test_fifo_cleanup_and_recovery(root: Path):
    with owner(root, 0) as q:
        offer = q.request(A, FIRST, 60)
        assert offer.state == State.OFFERED and offer.deadline == leases.CLAIM_WINDOW
        assert q.request(B, SECOND, 90, True).state == State.QUEUED
        assert q.request(C, THIRD, 30).state == State.QUEUED
        assert q.request(A, FIRST, 60) == offer
    with pytest.raises(Refused), owner(root, 1) as q:
        q.claim(B, SECOND)
    with owner(root, 2) as q:
        reserved = q.claim(A, FIRST)
        assert reserved.state == State.PROVISIONING and not reserved.permits(2)
    with owner(root, 3) as q:
        assert q.head() == q.claim(A, FIRST) == reserved
        q.provisioned(reserved)
    with owner(root, 4) as q:
        active = q.status(A, FIRST)
        assert active.permits(61) and not active.permits(62)
        assert q.claim(A, FIRST) == active
        assert q.renew(A, FIRST, 100) == q.renew(A, FIRST, 100)
    with pytest.raises(Refused), owner(root, 100) as q:
        q.renew(A, FIRST, 125)
    with owner(root, 101) as q:
        retiring = q.status(A, FIRST)
        assert retiring.state == State.RECLAIMING and retiring.outcome == State.EXPIRED
        assert q.status(B, SECOND).state == State.QUEUED
    with owner(root, 102) as q:
        assert q.head() == retiring
        q.reclaimed(retiring)
        assert q.status(A, FIRST).state == State.EXPIRED
        pending = q.status(B, SECOND)
        assert pending.state == State.PROVISIONING and pending.allocation != reserved.allocation
    with pytest.raises(Refused), owner(root, 102) as q:
        q.reclaimed(retiring)
    with owner(root, 103) as q:
        q.provisioned(pending)
        assert q.status(B, SECOND).permits(103)
        released = q.relinquish(B, SECOND)
        assert not released.permits(103)
        q.reclaimed(released)
        assert q.relinquish(B, SECOND).state == State.RELEASED
        assert q.status(C, THIRD).state == State.PENDING


def test_bounded_queue_and_automatic_claim(root: Path):
    with owner(root, 12) as q:
        offer = q.request(A, FIRST, 10)
        q.request(B, SECOND, 30, True)
    with pytest.raises(Refused), owner(root, offer.deadline) as q:
        q.claim(A, FIRST)
    with owner(root, offer.deadline) as q:
        assert q.status(A, FIRST).state == State.EXPIRED
        assert q.status(B, SECOND).state == State.PROVISIONING
        assert q.relinquish(B, SECOND).outcome == State.RELEASED
        q.request(C, THIRD, 10)
    with owner(root, offer.deadline + leases.WAIT_LIMIT) as q:
        assert q.status(C, THIRD).state == State.EXPIRED
        assert q.status(B, SECOND).state == State.RECLAIMING


def test_explicit_cancellation_and_owner_veto(root: Path):
    with owner(root, 1) as q:
        pending = q.request(C, FIRST, 15, True)
        q.request(B, SECOND, 30)
        assert q.relinquish(B, SECOND).state == State.CANCELLED
        q.request(A, THIRD, 20, True)
        q.decide(pending, approved=False, valid_until=20)
        assert q.status(C, FIRST).state == State.DENIED
        proposal = q.status(A, THIRD)
        q.revoke(proposal)
    with pytest.raises(Refused), owner(root, 1) as q:
        q.provisioned(proposal)
    with owner(root, 1) as q:
        item = q.status(A, THIRD)
        assert item.outcome == State.REVOKED
        q.reclaimed(item)
        assert q.request(A, THIRD, 20, True).state == State.REVOKED


def test_pending_decision_is_bound_and_does_not_grant_access(root: Path):
    with owner(root, 5) as q:
        pending = q.request(C, FIRST, 50)
        assert pending.state == State.PENDING
    for invalid in (
        replace(pending, duration=51),
        replace(pending, principal=A.principal),
        replace(pending, request=SECOND),
        replace(pending, allocation=SECOND),
    ):
        with pytest.raises(Refused), owner(root, 5) as q:
            q.decide(invalid, approved=True, valid_until=40)
    with pytest.raises(Refused), owner(root, 5) as q:
        q.decide(pending, approved=True, valid_until=5)
    with owner(root, 6) as q:
        assert q.head() == pending
        q.decide(pending, approved=True, valid_until=40)
        offer = q.status(C, FIRST)
        assert offer.deadline == 40 and not offer.permits(6)
    with pytest.raises(Refused), owner(root, 7) as q:
        q.decide(pending, approved=True, valid_until=80)
    with owner(root, 7) as q:
        provisioning = q.claim(C, FIRST)
        assert provisioning.deadline == 40
        q.provisioned(provisioning)
    with pytest.raises(Refused), owner(root, 8) as q:
        q.renew(C, FIRST, 41)
    with owner(root, 40) as q:
        assert not q.status(C, FIRST).permits(40)


def test_binding_withdrawal_and_lost_transaction(root: Path):
    with owner(root, 2) as q:
        proposal = q.request(A, FIRST, 60, True)
    with pytest.raises(InterruptedError), owner(root, 3) as q:
        q.provisioned(proposal)
        raise InterruptedError
    with owner(root, 4) as q:
        assert q.head() == proposal
        q.provisioned(proposal)
    replacement = Binding(A.principal, ident(78))
    updated = frozenset([replacement, B, C])
    with pytest.raises(Refused), owner(root, 5, updated) as q:
        q.status(A, FIRST)
    with pytest.raises(Refused), owner(root, 6, updated) as q:
        q.status(replacement, FIRST)
    with owner(root, 7, updated) as q:
        item = q.head()
        assert item and item.state == State.RECLAIMING and item.outcome == State.REVOKED
        q.reclaimed(item)
        assert q.request(replacement, SECOND, 10).allocation != proposal.allocation


def test_no_revival_or_request_retargeting(root: Path):
    with owner(root, 15) as q:
        q.request(A, FIRST, 10)
    with pytest.raises(Refused), owner(root, 14):
        pytest.fail("clock regressed")
    with owner(root, 15) as q:
        with pytest.raises(Refused):
            q.status(B, FIRST)
        with pytest.raises(Refused):
            q.request(B, FIRST, 10)
        with pytest.raises(Refused):
            q.request(A, FIRST, 11)
        with pytest.raises(Refused):
            q.request(A, FIRST, 10, True)
        with pytest.raises(Refused):
            q.request(A, SECOND, 10)
        with pytest.raises(Refused):
            q.request(B, "not-a-uuid", 10)


@pytest.mark.parametrize("duration", [0, -1, True, leases.MAX_SESSION + 1])
def test_duration(root: Path, duration: int):
    with pytest.raises(Refused), owner(root, 0) as q:
        q.request(A, FIRST, duration)


def test_competing_automatic_requests(root: Path):
    barrier = Barrier(12)
    callers = tuple(Binding(ident(100 + i), ident(200 + i)) for i in range(12))
    grants = frozenset(callers)

    def request(index: int) -> Ticket:
        barrier.wait(timeout=5)
        with owner(root, 1, grants) as q:
            return q.request(callers[index], ident(300 + index), 30, True)

    with ThreadPoolExecutor(max_workers=12) as workers:
        results = list(workers.map(request, range(12)))
    assert sum(r.state == State.PROVISIONING for r in results) == 1
    assert sum(r.state == State.QUEUED for r in results) == 11
    with owner(root, 2, grants) as q:
        assert q.head() in results


def test_unknown_or_unsafe_state(root: Path):
    with pytest.raises(FileExistsError):
        initialize(root)
    root.chmod(0o755)
    with pytest.raises(Refused), owner(root, 0):
        pytest.fail("unsafe directory")
    root.chmod(0o700)
    (root / "leases.sqlite3").unlink()
    with pytest.raises(FileNotFoundError), owner(root, 0):
        pytest.fail("silently recreated ledger")


def test_retired_binding_cannot_reappear_or_change_principal(root: Path):
    with owner(root, 5) as q:
        q.request(A, FIRST, 10)
    with pytest.raises(Refused), owner(root, 5, frozenset([replace(A, principal=B.principal)])):
        pytest.fail("grant retargeted")
    with owner(root, 6, frozenset([B, C])) as q:
        assert q.head() is None
    with pytest.raises(Refused), owner(root, 7):
        pytest.fail("withdrawn grant returned")


def test_reserve_space_for_cleanup(root: Path):
    with owner(root, 0) as q:
        q.provisioned(q.request(A, FIRST, 45, True))
        size = q.db.execute("PRAGMA page_size").fetchone()[0]
        pages = q.db.execute("PRAGMA page_count").fetchone()[0]
    limits = leases.Limits(ledger_bytes=pages * size)
    with pytest.raises(Refused), transaction(root, GRANTS, clock=lambda: 1, limits=limits) as q:
        q.request(B, SECOND, 30)
    with transaction(root, GRANTS, clock=lambda: 45, limits=limits) as q:
        obligation = q.status(A, FIRST)
        q.reclaimed(obligation)
        assert q.head() is None
        assert q.status(A, FIRST).state == State.EXPIRED


def test_renewal_cannot_grow_beyond_original_ceiling(root: Path):
    with owner(root, 0) as q:
        q.provisioned(q.request(A, FIRST, 60, True))
    with pytest.raises(Refused), owner(root, 10) as q:
        q.renew(A, FIRST, leases.MAX_SESSION + 1)
    with owner(root, 10) as q:
        assert q.renew(A, FIRST, leases.MAX_SESSION).deadline == leases.MAX_SESSION
        assert q.relinquish(A, FIRST).state == State.RECLAIMING


def test_cancel_head_advances_and_wait_limit_survives_polling(root: Path):
    with owner(root, 0) as q:
        q.request(A, FIRST, 60)
        q.request(C, SECOND, 20, True)
        q.request(B, THIRD, 20)
        assert q.relinquish(A, FIRST).state == State.CANCELLED
    with owner(root, leases.WAIT_LIMIT - 1) as q:
        assert q.status(C, SECOND).state == State.PENDING
        assert q.status(B, THIRD).state == State.QUEUED
    with owner(root, leases.WAIT_LIMIT) as q:
        assert q.head() is None
        assert q.status(C, SECOND).state == q.status(B, THIRD).state == State.EXPIRED


@pytest.mark.parametrize("value", [False, 0, -1, 2**63])
def test_budget_rejects_invalid_limits(value: int):
    with pytest.raises(Refused):
        leases.Limits(max_open=value)
    with pytest.raises(Refused):
        leases.Limits(ledger_bytes=value)


def test_owner_limits_and_fifo_across_reopen(root: Path):
    limits = leases.Limits(claim_window=3, wait_limit=9, max_session=8, max_open=2)
    with transaction(root, GRANTS, clock=lambda: 5, limits=limits) as q:
        with pytest.raises(Refused):
            q.request(A, FIRST, 9)
        assert q.request(A, FIRST, 8).deadline == 8
        queued = q.request(B, SECOND, 6)
        assert queued.deadline == 14 and queued.ceiling == 22
        with pytest.raises(Refused):
            q.request(C, THIRD, 3)
    with transaction(root, GRANTS, clock=lambda: 8, limits=limits) as q:
        assert q.status(A, FIRST).state == State.EXPIRED
        assert q.status(B, SECOND).deadline == 11
        current = q.claim(B, SECOND)
        assert current.deadline == 14 and current.ceiling == 16
        q.provisioned(current)
        with pytest.raises(Refused):
            q.renew(B, SECOND, 17)
        assert q.renew(B, SECOND, 16).deadline == 16
    with transaction(root, GRANTS, clock=lambda: 9, limits=limits, inspect_only=True) as q:
        assert q.limits == limits
        assert q.status(B, SECOND).deadline == 16


def test_unusable_file_budget_fails_before_request(root: Path):
    with pytest.raises(Refused), transaction(root, GRANTS, limits=leases.Limits(ledger_bytes=1)):
        pytest.fail("Sub-page database budget accepted")
    with owner(root, 1) as q:
        assert q.head() is None
