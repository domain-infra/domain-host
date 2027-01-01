"""Time a real claim window and interrupt disposable owner transactions on Linux."""

import os
import time
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from domain_host.leases import (
    CLAIM_WINDOW,
    Binding,
    State,
    Ticket,
    initialize,
    require,
    transaction,
)


def key(number: int) -> str:
    return str(UUID(int=number))


A, B, C = (Binding(key(i), key(i + 10)) for i in (1, 2, 3))
POLICY = frozenset([A, B, C])


def interrupt(root: Path, expected: Ticket) -> None:
    """Exit only this disposable child between a state change and COMMIT."""
    with transaction(root, POLICY) as queue:
        queue.db.execute("PRAGMA cache_size=1")
        if expected.state == State.PROVISIONING:
            queue.provisioned(expected)
        else:
            queue.reclaimed(expected)
        os._exit(65)


def crash(root: Path, expected: Ticket) -> None:
    child = get_context("spawn").Process(target=interrupt, args=(root, expected))
    child.start()
    child.join(timeout=10)
    try:
        require(child.exitcode == 65)
    finally:
        if child.is_alive():
            child.kill()
            child.join()
        child.close()


def wait_until(deadline: int) -> None:
    delay = deadline - time.time()
    if delay > 0:
        time.sleep(delay + 0.1)


def exercise(root: Path) -> None:
    initialize(root)
    with transaction(root, POLICY) as q:
        offer = q.request(A, key(21), 30)
        require(offer.deadline - q.now == CLAIM_WINDOW and offer.state == State.OFFERED)
        require(q.request(B, key(22), 15, True).state == State.QUEUED)
        require(q.request(C, key(23), 20, True).state == State.QUEUED)
    wait_until(offer.deadline - 5)
    with transaction(root, POLICY) as q:
        require(q.head() == offer)
    wait_until(offer.deadline)
    with transaction(root, POLICY) as q:
        require(q.status(A, key(21)).state == State.EXPIRED)
        proposed = q.status(B, key(22))
        require(proposed.state == State.PROVISIONING)
    crash(root, proposed)
    with transaction(root, POLICY) as q:
        require(q.head() == proposed)
        q.provisioned(proposed)
    with transaction(root, POLICY) as q:
        require(q.status(B, key(22)).permits(q.now))
    wait_until(proposed.deadline)
    with transaction(root, POLICY) as q:
        retiring = q.status(B, key(22))
        require(retiring.state == State.RECLAIMING and retiring.outcome == State.EXPIRED)
    crash(root, retiring)
    with transaction(root, POLICY) as q:
        require(q.head() == retiring and q.status(C, key(23)).state == State.QUEUED)
        q.reclaimed(retiring)
        third = q.status(C, key(23))
        require(third.state == State.PROVISIONING)
        q.revoke(third)
        q.reclaimed(q.status(C, key(23)))
    with transaction(root, POLICY) as q:
        require(q.head() is None)
        require(q.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok")


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory() as directory:
        exercise(Path(directory))
    print("verified elapsed claim window, expiration, both interrupted transactions and FIFO")
