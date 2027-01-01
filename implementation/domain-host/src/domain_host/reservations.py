"""Grant a bounded temporary block allocation to the authenticated caller."""

import fcntl
import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid5

from domain_approvals import canonical, identity
from domain_delegation import Caller, Invocation, Operation, Ticket
from domain_delegation.coverage import check_coverage
from domain_delegation.fulfillment import Grantor, Reviewers
from domain_delegation.ledger import Effect, State, initialize, write
from domain_delegation.roster import Duties, Roster
from domain_delegation.schema import Message, Refused, check, key, natural

from domain_host.extents import MIB, Pool, Reservation


@dataclass(frozen=True, slots=True)
class Limits:
    mib: int
    seconds: int

    def __post_init__(self) -> None:
        check(0 < natural(self.mib) < 2**43 and natural(self.seconds) > 0)


@dataclass(frozen=True, slots=True)
class Policy:
    duties: Duties
    responsible: UUID
    administrators: frozenset[UUID]
    applicants: frozenset[UUID]
    standing: frozenset[UUID]
    budget_mib: int
    maximum: Limits
    automatic: Limits

    def __post_init__(self) -> None:
        check(self.responsible in self.duties.individuals | self.duties.groups)
        for group in (self.administrators, self.applicants, self.standing):
            check(type(group) is frozenset)
            for person in group:
                identity(person)
                check(person != self.duties.route.owner and person not in self.duties.groups)
        check(bool(self.administrators) and self.administrators.isdisjoint(self.standing))
        check(self.automatic.mib <= self.maximum.mib <= natural(self.budget_mib) < 2**43)
        check(self.automatic.seconds <= self.maximum.seconds)
        check(self.automatic != self.maximum)

    @property
    def revision(self) -> UUID:
        return uuid5(
            self.duties.route.owner,
            canonical(
                [
                    "storage-v2",
                    self.duties.route.envelope(),
                    str(self.responsible),
                    sorted(map(str, self.duties.individuals)),
                    sorted(map(str, self.duties.groups)),
                    sorted(map(str, self.administrators)),
                    sorted(map(str, self.applicants)),
                    sorted(map(str, self.standing)),
                    self.budget_mib,
                    self.maximum.mib,
                    self.maximum.seconds,
                    self.automatic.mib,
                    self.automatic.seconds,
                ]
            ),
        )

    def offer(self, person: UUID) -> Operation:
        admin = person in self.administrators
        automatic = person in self.standing
        limits = self.automatic if automatic else self.maximum
        eligible = admin or automatic or person in self.applicants
        return Operation(
            {
                "operation": "lease",
                "revision": str(self.revision),
                "description": "Reserve temporary host storage in MiB for this caller. Reclaim all bytes on revocation or expiry. No filesystem or shell access.",
                "responsible": {
                    "kind": "user" if self.responsible in self.duties.individuals else "group",
                    "id": str(self.responsible),
                },
                "eligibility": "requestable" if eligible else "ineligible",
                "approval": "standing" if admin or automatic else "required",
                "lifetime": "lease",
                "renewable": False,
                "inputs": {
                    "scope": {"type": "fixed", "value": "host-storage"},
                    "mib": {"type": "integer", "min": 1, "max": limits.mib},
                    "seconds": {"type": "integer", "min": 1, "max": limits.seconds},
                },
                "requires": [],
            }
        )


@dataclass(frozen=True, slots=True)
class Storage:
    """The host fixes the account, directory, clock, enrollment reader and System channels."""

    owner: UUID
    directory: Path
    current: Callable[[], Policy | None]
    active: Callable[[UUID], bool]
    roster: Callable[[Duties], Roster]
    clock: Callable[[], int]
    ttl: int

    @property
    def pool(self) -> Pool:
        return Pool(self.owner, self.directory / "extents")

    @property
    def grantor(self) -> Grantor:
        return _StorageGrantor(
            self.owner, self.directory / "requests.sqlite", self, self.clock, self.ttl
        )

    def enroll(self) -> None:
        initialize(self.grantor.path, self.owner)
        self.pool.root.mkdir(mode=0o700)

    def policy(self, caller: Caller) -> Policy | None:
        p = self.current()
        if (
            p is None
            or caller.route.owner != self.owner
            or p.duties.route != caller.route
            or self.active(caller.identity) is not True
        ):
            return None
        return p

    def describe(self, caller: Caller) -> tuple[Operation, ...]:
        p = self.policy(caller)
        return () if p is None else (p.offer(caller.identity),)

    def require(self, inv: Invocation) -> Policy:
        caller = inv.ticket.caller
        p = self.policy(caller)
        if p is None or inv.consumer != caller.identity or inv.offer != p.offer(inv.consumer):
            raise Refused
        check(inv.offer.bind(dict(inv.terms)) == inv.terms)
        return p

    def authorize(self, invocation: Invocation) -> bool:
        try:
            self.require(invocation)
        except ValueError:
            return False
        return True

    def administrator(self, actor: UUID, invocation: Invocation) -> bool:
        p = self.policy(Caller(invocation.ticket.caller.route, actor))
        return p is not None and actor in p.administrators

    def reviewers(self, invocation: Invocation) -> Reviewers:
        duties = self.require(invocation).duties
        observed = self.roster(duties)
        check(observed.duties == duties)
        return observed.agents_only().reviewers(invocation, duties)

    def coverage(self, packet: Message) -> Message:
        """Check a System proposal without calling back into its publication lock."""
        policy = self.current()
        if policy is None:
            raise Refused
        # Storage admits all assigned direct reviewers with a verified agent route.
        reply = check_coverage(
            self.grantor, policy.duties, packet, lambda _who, _uid: True, agents_only=True
        )
        check(self.current() == policy)
        return reply

    def purpose(self, invocation: Invocation) -> str:
        self.require(invocation)
        return "lease"

    def provision(self, invocation: Invocation, effect: Effect) -> None:
        p = self.require(invocation)
        check(
            effect.consumer == invocation.consumer
            and effect.deadline is not None
            and self.clock() < effect.deadline
        )
        size = natural(dict(invocation.terms)["mib"]) * MIB
        self.pool.reserve(
            Reservation(invocation.ticket.identifier, effect, size), p.budget_mib * MIB
        )

    def observe(self, reference: UUID) -> Effect | None:
        return self.pool.observe(reference)

    def direct(self, ticket: Ticket, mib: int, seconds: int) -> Message:
        """Authenticated administrators use the same bounds, readback and accounting."""
        p = self.policy(ticket.caller)
        if p is None or ticket.caller.identity not in p.administrators:
            raise Refused
        offer = p.offer(ticket.caller.identity)
        terms = offer.bind({"scope": "host-storage", "mib": mib, "seconds": seconds})
        self.grantor.request(Invocation(ticket, ticket.caller.identity, offer, terms))
        return self.grantor.fulfill(ticket)

    def transfer(self, caller: Caller, reference: UUID, offset: int, data: bytes | int) -> bytes:
        """An integer reads that many bytes. A bytes object writes in place. No handles escape."""
        check(type(data) in (bytes, int))
        length = len(data) if isinstance(data, bytes) else natural(data)
        check(0 < length <= MIB)
        start = natural(offset)
        result = b""

        def use(inv: Invocation, effect: Effect) -> None:
            nonlocal result
            check(inv.ticket.caller == caller and effect.reference == reference)
            with (
                self.pool.directory() as folder,
                self.pool.opened(folder, reference) as (fd, item),
            ):
                check(item.effect == effect and item.ticket == inv.ticket.identifier)
                check(
                    item.size == natural(dict(inv.terms)["mib"]) * MIB
                    and start + length <= item.size
                )
                check(effect.deadline is not None and self.clock() < effect.deadline)
                if isinstance(data, bytes):
                    check(os.pwrite(fd, data, start) == length)
                    os.fdatasync(fd)
                else:
                    result = os.pread(fd, length, start)
                    check(len(result) == length)

        self.grantor.use(caller.identity, reference, use)
        return result

    def run(self, caller: Caller, packet: Message) -> Message:
        """The CLI can verify the allocation without receiving its contents."""
        reference = key(packet["id"])
        check(
            natural(packet["version"]) == 1
            and packet
            == {
                "version": 1,
                "command": "admin",
                "action": "run",
                "identity": str(caller.identity),
                "resource": caller.route.resource,
                "id": str(reference),
                "operation": "verify-storage",
            }
        )
        self.transfer(caller, reference, 0, 1)
        return packet | {"result": True}

    def reclaim(self) -> int:
        """Only terminal leases with matching independent host evidence can be removed."""
        released = 0
        unavailable = False
        with write(self.grantor.path, self.owner, self.clock) as tx:
            for item in self.pool.inventory():
                record = tx.lookup(item.ticket)
                if record is None or record.effect != item.effect:
                    raise Refused
                check(item.size == natural(dict(record.invocation.terms)["mib"]) * MIB)
                try:
                    state = self.grantor.refresh(tx, record).state
                except OSError:
                    # A live account lookup may be down. Expired and revoked leases
                    # can still be reclaimed locally without consulting the System.
                    unavailable = True
                    continue
                if state in (State.REVOKED, State.EXPIRED):
                    self.pool.reclaim(item)
                    released += item.size
        if unavailable:
            raise OSError("Incomplete allocation review")
        return released


class _StorageGrantor(Grantor):
    __slots__ = ()

    def fulfill(self, ticket: Ticket) -> Message:
        # Serialize capacity checks with grant consumption across all host workers.
        # A full pool must not consume an approval or create an uncertain effect.
        host = self.authority
        if not isinstance(host, Storage):
            raise Refused
        with host.pool.directory() as folder:
            fcntl.flock(folder, fcntl.LOCK_EX)
            with write(self.path, self.owner, self.clock) as tx:
                item = self.refresh(tx, tx.get(ticket))
                if item.state != State.APPROVED:
                    return item.result()
                policy = host.require(item.invocation)
                requested = natural(dict(item.invocation.terms)["mib"]) * MIB
                if (
                    sum(r.size for r in host.pool.inventory()) + requested
                    > policy.budget_mib * MIB
                ):
                    return item.result()
            return super().fulfill(ticket)
