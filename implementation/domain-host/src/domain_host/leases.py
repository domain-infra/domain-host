"""The host's durable FIFO for one bounded allocation. All times are UTC seconds."""

import fcntl
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Generator
from contextlib import closing, contextmanager
from dataclasses import astuple, dataclass, replace
from enum import StrEnum
from pathlib import Path
from uuid import UUID, uuid4

CLAIM_WINDOW = 120
WAIT_LIMIT = 3600
MAX_SESSION = 14400


class Refused(Exception):
    """Do not disclose whether another principal has a request."""


def require(ok: bool) -> None:
    if not ok:
        raise Refused


def identifier(value: str) -> None:
    try:
        require(type(value) is str and str(UUID(value)) == value and UUID(value).int > 0)
    except ValueError:
        raise Refused from None


@contextmanager
def login_guard(root: Path) -> Generator[None]:
    """Hold the private state directory while sshd or reclamation owns the slot."""
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


class State(StrEnum):
    QUEUED = "queued"
    PENDING = "pending"
    OFFERED = "offered"
    PROVISIONING = "provisioning"
    ACTIVE = "active"
    RECLAIMING = "reclaiming"
    CANCELLED = "cancelled"
    DENIED = "denied"
    RELEASED = "released"
    REVOKED = "revoked"
    EXPIRED = "expired"


WAITING = (State.QUEUED, State.PENDING, State.OFFERED)
HELD = (State.PROVISIONING, State.ACTIVE, State.RECLAIMING)
OPEN = (*WAITING, *HELD)


@dataclass(frozen=True)
class Binding:
    """Owner authorization for one stable principal. A changed grant needs a fresh ID."""

    principal: str
    grant: str
    approval: bool = False

    def __post_init__(self) -> None:
        identifier(self.principal)
        identifier(self.grant)
        require(type(self.approval) is bool)


@dataclass(frozen=True)
class Ticket:
    request: str
    principal: str
    grant: str
    approval: bool
    duration: int
    automatic: bool
    created: int
    allocation: str
    state: State
    deadline: int
    ceiling: int
    outcome: State | None = None

    def matches(self, binding: Binding) -> bool:
        return (self.principal, self.grant, self.approval) == astuple(binding)

    def permits(self, now: int) -> bool:
        return self.state is State.ACTIVE and self.created <= now < self.deadline


@dataclass(frozen=True, slots=True)
class Limits:
    """Apply one owner-selected budget consistently across a ledger's users."""

    claim_window: int = CLAIM_WINDOW
    wait_limit: int = WAIT_LIMIT
    max_session: int = MAX_SESSION
    max_open: int = 256
    ledger_bytes: int = 16 * 1024 * 1024

    def __post_init__(self) -> None:
        for value in astuple(self):
            require(type(value) is int and 0 < value < 2**63)


DEFAULT_LIMITS = Limits()


@dataclass
class Queue:
    """One short owner transaction. Only authenticated caller operations use a Binding."""

    db: sqlite3.Connection
    now: int
    bindings: frozenset[Binding]
    rolling: bool = False
    limits: Limits = DEFAULT_LIMITS

    @staticmethod
    def _ticket(row: sqlite3.Row) -> Ticket:
        result = Ticket(
            row["request"],
            row["principal"],
            row["grant_id"],
            bool(row["approval"]),
            row["duration"],
            bool(row["automatic"]),
            row["created"],
            row["allocation"],
            State(row["state"]),
            row["deadline"],
            row["ceiling"],
            State(row["outcome"]) if row["outcome"] else None,
        )
        require((result.state == State.RECLAIMING) == (result.outcome is not None))
        return result

    def _load(self, request: str) -> Ticket | None:
        row = self.db.execute("SELECT * FROM requests WHERE request=?", (request,)).fetchone()
        return self._ticket(row) if row else None

    def _open(self) -> list[Ticket]:
        rows = self.db.execute(
            "SELECT * FROM requests WHERE state IN (?,?,?,?,?,?) ORDER BY sequence", OPEN
        )
        return [self._ticket(row) for row in rows]

    def _save(self, ticket: Ticket) -> None:
        self.db.execute(
            "UPDATE requests SET state=?,deadline=?,ceiling=?,outcome=? WHERE request=?",
            (ticket.state, ticket.deadline, ticket.ceiling, ticket.outcome, ticket.request),
        )

    def _end(self, item: Ticket, outcome: State) -> None:
        if item.state in (State.PROVISIONING, State.ACTIVE):
            self._save(replace(item, state=State.RECLAIMING, deadline=self.now, outcome=outcome))
        elif item.state in WAITING:
            self._save(replace(item, state=outcome, deadline=self.now))

    def advance_to(self, observed: int) -> None:
        """Record the latest clock sample before advancing this transaction's queue."""
        last = self.db.execute("SELECT observed FROM clock").fetchone()
        require(observed >= self.now >= 0 and (last is None or observed >= last[0]))
        if last is None or last[0] != observed:
            self.db.execute("INSERT OR REPLACE INTO clock VALUES(1,?)", (observed,))
        self.now = observed
        self.advance()

    def advance(self) -> None:
        """Expire before admitting anyone. A cleanup obligation continues to hold the slot."""
        for item in self._open():
            if item.state == State.RECLAIMING:
                continue
            if item.deadline <= self.now:
                self._end(item, State.EXPIRED)
            elif Binding(item.principal, item.grant, item.approval) not in self.bindings:
                self._end(item, State.REVOKED)
        rows = self._open()
        if not rows or rows[0].state != State.QUEUED:
            return
        first = rows[0]
        if first.approval:
            self._save(replace(first, state=State.PENDING))
        else:
            self._offer(first)

    def _offer(self, item: Ticket) -> None:
        if item.automatic:
            self._provision(item)
        else:
            self._save(
                replace(
                    item,
                    state=State.OFFERED,
                    deadline=min(item.deadline, self.now + self.limits.claim_window, item.ceiling),
                )
            )

    def _provision(self, item: Ticket) -> None:
        # A preauthorized storage owner may allow explicit rolling renewal.
        # Reviewed access grants and ordinary executions retain their original cap.
        ceiling = (
            2**63 - 1
            if self.rolling and not item.approval
            else min(self.now + self.limits.max_session, item.ceiling)
        )
        deadline = min(self.now + item.duration, ceiling)
        self._save(
            replace(
                item,
                state=State.PROVISIONING,
                deadline=deadline,
                ceiling=deadline if item.approval else ceiling,
            )
        )

    def receipt(self, principal: str, request: str) -> Ticket:
        """An authenticated applicant may inspect its own terminal outcome after revocation."""
        identifier(request)
        item = self._load(request)
        if item is None or item.principal != principal:
            raise Refused
        return item

    def status(self, caller: Binding, request: str) -> Ticket:
        identifier(request)
        item = self._load(request)
        if item is None or caller not in self.bindings or not item.matches(caller):
            raise Refused
        return item

    def require_capacity(self) -> None:
        pages = self.db.execute("PRAGMA page_count").fetchone()[0]
        limit = self.db.execute("PRAGMA max_page_count").fetchone()[0]
        require(pages < limit * 3 // 4)  # Keep room for expiry and teardown.

    def request(
        self, caller: Binding, request: str, duration: int, automatic: bool = False
    ) -> Ticket:
        identifier(request)
        require(caller in self.bindings and type(automatic) is bool)
        require(type(duration) is int and 1 <= duration <= self.limits.max_session)
        if self._load(request) is not None:
            item = self.status(caller, request)
            require((item.duration, item.automatic) == (duration, automatic))
            return item
        self.require_capacity()
        rows = self._open()
        require(
            len(rows) < self.limits.max_open and all(i.principal != caller.principal for i in rows)
        )
        item = Ticket(
            request,
            caller.principal,
            caller.grant,
            caller.approval,
            duration,
            automatic,
            self.now,
            str(uuid4()),
            State.QUEUED,
            self.now + self.limits.wait_limit,
            self.now + self.limits.wait_limit + self.limits.max_session,
        )
        self.db.execute(
            "INSERT INTO requests VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?,?)", astuple(item)
        )
        self.advance()
        return self.status(caller, request)

    def claim(self, caller: Binding, request: str) -> Ticket:
        item = self.status(caller, request)
        if item.state == State.OFFERED:
            self._provision(item)
        else:
            require(item.state in (State.PROVISIONING, State.ACTIVE))
        return self.status(caller, request)

    def renew(self, caller: Binding, request: str, until: int) -> Ticket:
        item = self.status(caller, request)
        require(item.permits(self.now) and type(until) is int)
        require(item.deadline <= until <= min(item.ceiling, self.now + self.limits.max_session))
        self._save(replace(item, deadline=until))
        return self.status(caller, request)

    def relinquish(self, caller: Binding, request: str) -> Ticket:
        item = self.status(caller, request)
        self._end(item, State.CANCELLED if item.state in WAITING else State.RELEASED)
        self.advance()
        return self.status(caller, request)

    def position(self, item: Ticket) -> int:
        """One-based order for waiting callers. Do not expose other tickets."""
        if item.state not in WAITING:
            return 0
        return self._open().index(item) + 1

    def head(self) -> Ticket | None:
        return next(iter(self._open()), None)

    def _current(self, expected: Ticket) -> None:
        require(self.head() == expected)

    def decide(self, expected: Ticket, *, approved: bool, valid_until: int) -> None:
        """Owner-only. The authenticated decision must cover this exact pending request."""
        self._current(expected)
        require(expected.state == State.PENDING and type(approved) is bool)
        require(type(valid_until) is int and valid_until > self.now)
        if approved:
            self._offer(replace(expected, ceiling=min(expected.ceiling, valid_until)))
        else:
            self._end(expected, State.DENIED)
            self.advance()

    def provisioned(self, expected: Ticket) -> None:
        """Commit only after the owner's quota and access setup checks succeed."""
        self._current(expected)
        require(expected.state == State.PROVISIONING)
        self._save(replace(expected, state=State.ACTIVE))

    def revoke(self, expected: Ticket) -> None:
        self._current(expected)
        self._end(expected, State.REVOKED)
        self.advance()

    def reclaimed(self, expected: Ticket) -> None:
        """Require independent teardown confirmation before capacity is reusable."""
        self._current(expected)
        if expected.state != State.RECLAIMING or expected.outcome is None:
            raise Refused
        self._save(replace(expected, state=expected.outcome, outcome=None))
        self.advance()


SCHEMA = """
CREATE TABLE requests(
 sequence INTEGER PRIMARY KEY, request TEXT UNIQUE NOT NULL, principal TEXT NOT NULL, grant_id TEXT NOT NULL,
 approval INTEGER NOT NULL, duration INTEGER NOT NULL, automatic INTEGER NOT NULL,
 created INTEGER NOT NULL, allocation TEXT UNIQUE NOT NULL, state TEXT NOT NULL,
 deadline INTEGER NOT NULL, ceiling INTEGER NOT NULL, outcome TEXT
) STRICT;
CREATE INDEX by_state ON requests(state);
CREATE UNIQUE INDEX one_slot ON requests((1)) WHERE state IN
 ('pending','offered','provisioning','active','reclaiming');
CREATE UNIQUE INDEX one_request ON requests(principal) WHERE state IN
 ('queued','pending','offered','provisioning','active','reclaiming');
CREATE TABLE bindings(
 grant_id TEXT PRIMARY KEY, principal TEXT NOT NULL, approval INTEGER NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE clock(slot INTEGER PRIMARY KEY CHECK(slot=1), observed INTEGER NOT NULL) STRICT;
"""


def reconcile(db: sqlite3.Connection, current: frozenset[Binding]) -> None:
    """The complete owner policy is authoritative. Never reassign a withdrawn grant."""
    active = {row[0] for row in db.execute("SELECT grant_id FROM bindings WHERE revoked=0")}
    for entry in current:
        row = db.execute(
            "SELECT principal,approval,revoked FROM bindings WHERE grant_id=?", (entry.grant,)
        ).fetchone()
        if row is None:
            db.execute(
                "INSERT INTO bindings(principal,grant_id,approval) VALUES(?,?,?)", astuple(entry)
            )
        else:
            require(tuple(row) == (entry.principal, entry.approval, 0))
        active.discard(entry.grant)
    db.executemany("UPDATE bindings SET revoked=1 WHERE grant_id=?", ((k,) for k in active))


def initialize(root: Path, *, extra_schema: str = "") -> None:
    """First provisioning only. Never silently replace a missing or damaged ledger."""
    info = root.lstat()
    require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFDIR | 0o700)
    path = root / "leases.sqlite3"
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        db.executescript(
            "BEGIN IMMEDIATE;" + SCHEMA + extra_schema + "PRAGMA user_version=1;COMMIT;"
        )


@contextmanager
def transaction(
    root: Path,
    bindings: frozenset[Binding] | Callable[[sqlite3.Connection], frozenset[Binding]],
    *,
    clock: Callable[[], float] = time.time,
    rolling: bool = False,
    limits: Limits = DEFAULT_LIMITS,
    validate: Callable[[Queue], None] | None = None,
    inspect_only: bool = False,
) -> Generator[Queue]:
    """Serialize admission, reconciliation and owner receipts in a private directory."""
    info = root.lstat()
    require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFDIR | 0o700)
    path = root / "leases.sqlite3"
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(
            info.st_uid == os.geteuid()
            and info.st_mode == stat.S_IFREG | 0o600
            and info.st_nlink == 1
        )
    finally:
        os.close(fd)
    with closing(sqlite3.connect(path, timeout=3, isolation_level=None)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        require(db.execute("PRAGMA user_version").fetchone() == (1,))
        pages = limits.ledger_bytes // db.execute("PRAGMA page_size").fetchone()[0]
        require(pages > 0)
        require(db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] == pages)
        if inspect_only:
            require(validate is None)
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
        else:
            db.execute("BEGIN IMMEDIATE")
        db.row_factory = sqlite3.Row
        if callable(bindings):
            bindings = bindings(db)
        require(len({item.grant for item in bindings}) == len(bindings))
        if inspect_only:
            # A proposed administrative change must never advance a queue or a clock.
            yield Queue(db, int(clock()), bindings, rolling, limits)
            return
        reconcile(db, bindings)
        queue = Queue(db, int(clock()), bindings, rolling, limits)
        queue.advance_to(queue.now)
        if validate is not None:
            validate(queue)
        db.execute("SAVEPOINT command")
        try:
            yield queue
        except Refused:
            # Reject that command without losing already-observed expiry or revocation.
            db.execute("ROLLBACK TO command")
            db.execute("COMMIT")
            raise
        db.execute("COMMIT")
