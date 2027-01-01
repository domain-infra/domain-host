"""Elapsed storage expiry with a live writer in a separate process on Linux."""

import os
from multiprocessing import get_context
from multiprocessing.connection import Connection
from pathlib import Path
from tempfile import TemporaryDirectory

from domain_host.leases import Refused, State, login_guard, require
from domain_host.workspaces import Pool

from .leases import POLICY, A, B, key, wait_until


def writer(root: Path, channel: Connection) -> None:
    with channel, Pool(root, lambda: POLICY).use(A, key(31)) as source:
        (source / "selected").write_bytes(b"synthetic")
        channel.send_bytes(b"ready")
        require(channel.poll(40) and channel.recv_bytes() == b"end")
        # Exit before releasing the lock in Python.
        os._exit(65)


def exercise(root: Path) -> None:
    pool = Pool(root, lambda: POLICY)
    pool.initialize()
    first = pool.request(A, key(31), 12)
    second = pool.request(B, key(32), 30)
    require(first.admitted is not None and second.admitted is None)
    pool.provision()
    context = get_context("spawn")
    parent, endpoint = context.Pipe()
    child = context.Process(target=writer, args=(root, endpoint))
    child.start()
    endpoint.close()
    try:
        with parent:
            require(parent.poll(8) and parent.recv_bytes() == b"ready")
            expiry = first.ticket.deadline + 5
            changed = pool.renew(A, key(31), 1, expiry)
            require(changed.revision == 2 and changed.ticket.deadline == expiry)
            wait_until(first.ticket.deadline)
            require(pool.status(A, key(31)) == changed)
            wait_until(expiry)
            try:
                pool.renew(A, key(31), 2, expiry + 4)
            except Refused:
                pass
            else:
                raise ValueError
            fenced = pool.status(A, key(31))
            require(
                fenced.ticket.outcome == State.EXPIRED and fenced.ticket.state == State.RECLAIMING
            )
            try:
                with login_guard(root):
                    raise ValueError
            except BlockingIOError:
                pass
            require(pool.status(B, key(32)) == second)
            parent.send_bytes(b"end")
            child.join(timeout=5)
            require(child.exitcode == 65)
    finally:
        if child.is_alive():
            child.kill()
            child.join()
        child.close()
    reopened = Pool(root, lambda: POLICY)
    try:
        with reopened.use(A, key(31)):
            raise ValueError
    except Refused:
        pass
    with login_guard(root):
        require(reopened.status(A, key(31)) == fenced and reopened.status(B, key(32)) == second)
        require((reopened.path(first.ticket.allocation) / "selected").read_bytes() == b"synthetic")


if __name__ == "__main__":
    os.umask(0o077)
    with TemporaryDirectory(dir="/dev/shm") as directory:
        exercise(Path(directory))
    print("verified independent renewal, elapsed fencing, writer exit and held admission")
