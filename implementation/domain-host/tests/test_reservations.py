"""A real Linux block allocation through the installed, optional grantor."""

import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_approvals import Group, Outcome, Respondent
from domain_delegation import Caller, Invocation, Route, Ticket
from domain_delegation.roster import Duties, Roster
from domain_delegation.schema import Message, key

from domain_host.extents import ATTRIBUTE, MIB, Pool
from domain_host.reservations import Limits, Policy, Storage

OWNER, GROUP, REVIEWER, APPLICANT, AUTO, ADMIN, OTHER = (UUID(int=i) for i in range(1, 8))
ROUTE = Route(OWNER, uuid4(), "disk", "storage")
DUTIES = Duties(ROUTE, frozenset({REVIEWER}), frozenset({GROUP}))
POLICY = Policy(
    DUTIES,
    GROUP,
    frozenset({ADMIN}),
    frozenset({APPLICANT}),
    frozenset({AUTO}),
    3,
    Limits(3, 30),
    Limits(1, 10),
)
ACTOR = Caller(ROUTE, APPLICANT)
OPERATOR = Caller(ROUTE, ADMIN)


class Site:
    def __init__(self, path: Path):
        self.policy: Policy | None = POLICY
        self.now = 100
        self.disabled: set[UUID] = set()
        self.agents = frozenset({APPLICANT, REVIEWER})
        self.storage = Storage(
            OWNER,
            path,
            lambda: self.policy,
            lambda who: who not in self.disabled,
            self.roster,
            lambda: self.now,
            90,
        )
        self.storage.enroll()
        self.grantor = self.storage.grantor

    def roster(self, duties: Duties) -> Roster:
        group = Group(GROUP, frozenset({APPLICANT, REVIEWER}) - self.disabled)
        return Roster(
            duties,
            frozenset((who, 1000 + who.int) for who in group.members),
            frozenset({group}),
            group.members,
            agents=group.members & self.agents,
        )

    def request(self, actor: UUID = APPLICANT, mib: int = 2, seconds: int = 10) -> Invocation:
        caller = Caller(ROUTE, actor)
        (offer,) = self.grantor.describe(caller)
        terms = offer.bind({"scope": "host-storage", "mib": mib, "seconds": seconds})
        inv = Invocation(Ticket(caller, uuid4()), actor, offer, terms)
        self.grantor.request(inv)
        return inv

    def decide(self, inv: Invocation, outcome: Outcome = Outcome.APPROVED) -> None:
        who = Respondent(REVIEWER)
        item = self.grantor.inspect(inv.ticket.identifier, who)
        self.grantor.decide(item.identifier, who, item.fingerprint, outcome, self.now + 50)

    def provision(self) -> tuple[Ticket, UUID]:
        inv = self.request()
        self.decide(inv)
        return inv.ticket, key(self.grantor.fulfill(inv.ticket)["reference"])


@pytest.fixture
def site(tmp_path: Path) -> Site:
    tmp_path.chmod(0o700)
    return Site(tmp_path)


def test_lease(site: Site):
    inv = site.request()
    grantor = site.grantor
    host = site.storage
    ticket = inv.ticket
    assert grantor.recipients(ticket) == (REVIEWER,)
    assert grantor.fulfill(ticket)["state"] == "pending"
    assert not host.pool.inventory()
    site.decide(inv)
    result = grantor.fulfill(ticket)
    assert grantor.request(inv) == result == grantor.fulfill(ticket)
    ref = key(result["reference"])
    (item,) = host.pool.inventory()
    assert item.size == 2 * MIB and item.effect.deadline == 110
    path = host.pool.root / str(ref)
    assert path.stat().st_blocks * 512 >= 2 * MIB
    assert host.transfer(ACTOR, ref, item.size - 4, 4) == bytes(4)
    assert host.transfer(ACTOR, ref, item.size - 4, b"test") == b""
    assert host.transfer(ACTOR, ref, item.size - 4, 4) == b"test"
    packet: Message = {
        "version": 1,
        "command": "admin",
        "action": "run",
        "resource": ROUTE.resource,
        "operation": "verify-storage",
        "identity": str(APPLICANT),
        "id": str(ref),
    }
    assert host.run(ACTOR, packet) == packet | {"result": True}
    with pytest.raises(ValueError):
        host.run(ACTOR, packet | {"operation": "other"})
    with pytest.raises(ValueError):
        grantor.revoke(ticket, APPLICANT)
    assert grantor.revoke(ticket, ADMIN)["state"] == "revoked"
    with pytest.raises(ValueError):
        host.transfer(ACTOR, ref, 0, 1)
    assert host.reclaim() == item.size
    assert not path.exists() and not host.pool.inventory()
    assert host.reclaim() == 0
    assert grantor.fulfill(ticket)["state"] == "revoked"


def test_expiry_without_directory(site: Site):
    ticket, ref = site.provision()
    site.now += 10

    def unavailable() -> Policy:
        raise OSError

    host = replace(site.storage, current=unavailable)
    assert host.reclaim() == 2 * MIB and host.observe(ref) is None
    assert host.grantor.status(ticket)["state"] == "expired"


@pytest.mark.parametrize("fault", ["disabled", "generation", "consumer", "budget"])
def test_reauthorize_on_use(site: Site, fault: str):
    ticket, ref = site.provision()
    if fault == "disabled":
        site.policy = None
    elif fault == "consumer":
        site.disabled.add(APPLICANT)
    elif fault == "budget":
        site.policy = replace(POLICY, budget_mib=4)
    else:
        site.policy = replace(
            POLICY, duties=replace(DUTIES, route=replace(ROUTE, generation=uuid4()))
        )
    with pytest.raises(ValueError):
        site.storage.transfer(ACTOR, ref, 0, b"x")
    assert site.grantor.status(ticket)["state"] == "revoked"
    assert site.storage.reclaim() == 2 * MIB


def test_membership_change(site: Site):
    inv = site.request()
    site.decide(inv)
    site.disabled.add(REVIEWER)
    assert site.grantor.fulfill(inv.ticket)["state"] == "revoked"
    assert not site.storage.pool.inventory()


def test_human_member_cannot_cover_or_approve_directly(site: Site):
    inv = site.request()
    assert site.grantor.recipients(inv.ticket) == (REVIEWER,)
    site.agents = frozenset({APPLICANT})
    assert site.grantor.recipients(inv.ticket) == ()
    with pytest.raises(ValueError):
        site.decide(inv)
    assert not site.storage.pool.inventory()
    assert site.grantor.status(inv.ticket)["state"] == "blocked"
    assert site.grantor.first_notice(ROUTE, REVIEWER) is None
    site.agents = frozenset({REVIEWER})
    notice = site.grantor.first_notice(ROUTE, REVIEWER)
    assert notice is not None and notice.identifier == inv.ticket.identifier
    site.decide(inv)
    site.agents = frozenset()
    assert site.grantor.fulfill(inv.ticket)["state"] == "revoked"
    assert not site.storage.pool.inventory()


@pytest.mark.parametrize(
    "agents", [frozenset[UUID](), frozenset({APPLICANT}), frozenset({REVIEWER})]
)
def test_review_coverage_uses_proposed_account_kinds(site: Site, agents: frozenset[UUID]):
    site.request()
    proposal = replace(site.roster(DUTIES), proposed=True, agents=agents)
    raw = proposal.encode(uuid4().bytes)
    packet: Message = {"version": 1, "command": "check-reviewers", "projection": json.loads(raw)}
    with patch.object(Site, "roster", side_effect=AssertionError):
        isolated = replace(site.storage, roster=site.roster)
        assert isolated.coverage(packet) == {
            "version": 1,
            "projection_sha256": hashlib.sha256(raw).hexdigest(),
            "covered": REVIEWER in agents,
        }
    assert not site.storage.pool.inventory()
    site.policy = None
    with pytest.raises(ValueError):
        site.storage.coverage(packet)


def test_denial(site: Site):
    inv = site.request()
    site.decide(inv, Outcome.DENIED)
    assert site.grantor.fulfill(inv.ticket)["state"] == "denied"
    assert not site.storage.pool.inventory()


def test_standing_and_administrator(site: Site):
    small = site.request(AUTO, 1)
    assert site.grantor.status(small.ticket)["state"] == "approved"
    assert site.grantor.fulfill(small.ticket)["state"] == "active"
    host = site.storage
    direct = Ticket(OPERATOR, uuid4())
    with pytest.raises(ValueError):
        host.direct(small.ticket, 1, 5)
    with pytest.raises(ValueError):
        host.direct(direct, 4, 10)
    result = host.direct(direct, 2, 20)
    assert result == host.direct(direct, 2, 20)
    assert sum(r.size for r in host.pool.inventory()) == 3 * MIB
    ref = key(result["reference"])
    host.transfer(OPERATOR, ref, 0, b"ok")
    assert host.transfer(OPERATOR, ref, 0, 2) == b"ok"
    site.now += 10
    assert host.reclaim() == MIB
    site.now += 10
    assert host.reclaim() == 2 * MIB


@pytest.mark.parametrize(
    ("person", "mib", "seconds"),
    [
        (AUTO, 2, 5),
        (AUTO, 1, 11),
        (APPLICANT, 0, 4),
        (OTHER, 1, 5),
        (APPLICANT, 2, 31),
        (APPLICANT, True, 10),
    ],
)
def test_reject_request(site: Site, person: UUID, mib: int, seconds: int):
    with pytest.raises(ValueError):
        site.request(person, mib, seconds)
    assert not site.storage.pool.inventory()


@pytest.mark.parametrize(
    ("offset", "data"),
    [(-1, 2), (0, False), (0, MIB + 1), (0, b""), (2 * MIB - 1, b"xx"), (2 * MIB, 1)],
)
def test_bounds(site: Site, offset: int, data: int | bytes):
    _, ref = site.provision()
    with pytest.raises(ValueError):
        site.storage.transfer(ACTOR, ref, offset, data)
    assert site.storage.transfer(ACTOR, ref, 2 * MIB - 1, 1) == bytes(1)


def test_caller_scope(site: Site):
    _, ref = site.provision()
    for who in (OPERATOR, replace(ACTOR, route=replace(ROUTE, target="other"))):
        with pytest.raises(ValueError):
            site.storage.transfer(who, ref, 0, 1)
    assert site.storage.transfer(ACTOR, ref, 0, 1) == bytes(1)


def test_race_for_capacity(site: Site):
    tickets = [Ticket(OPERATOR, uuid4()) for _ in range(2)]

    def allocate(ticket: Ticket) -> str:
        return str(site.storage.direct(ticket, 2, 10)["state"])

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(allocate, tickets)) == ["active", "approved"]
    assert sum(r.size for r in site.storage.pool.inventory()) == 2 * MIB
    (waiting,) = (t for t in tickets if site.grantor.status(t)["state"] == "approved")
    site.now += 10
    assert site.storage.reclaim() == 2 * MIB
    assert site.grantor.fulfill(waiting)["state"] == "active"


def test_full_pool_does_not_consume_approval(site: Site):
    held = Ticket(OPERATOR, uuid4())
    site.storage.direct(held, 2, 10)
    inv = site.request()
    site.decide(inv)
    assert site.grantor.fulfill(inv.ticket)["state"] == "approved"
    site.disabled.add(REVIEWER)
    site.now += 10
    assert site.storage.reclaim() == 2 * MIB
    assert site.grantor.fulfill(inv.ticket)["state"] == "revoked"
    assert not site.storage.pool.inventory()


def test_active_outage_cannot_prevent_local_expiry(site: Site):
    site.storage.direct(Ticket(OPERATOR, uuid4()), 1, 30)
    site.provision()
    site.now += 10

    def unavailable() -> Policy:
        raise OSError

    with pytest.raises(OSError):
        replace(site.storage, current=unavailable).reclaim()
    (retained,) = site.storage.pool.inventory()
    assert retained.size == MIB and retained.effect.consumer == ADMIN


def test_lost_reply(site: Site):
    inv = site.request()
    site.decide(inv)
    with (
        patch.object(type(site.grantor), "reconcile", side_effect=OSError),
        pytest.raises(OSError),
    ):
        site.grantor.fulfill(inv.ticket)
    before = site.storage.pool.inventory()
    assert len(before) == 1
    assert site.grantor.fulfill(inv.ticket)["state"] == "reconcile"
    assert site.grantor.reconcile(inv.ticket)["state"] == "active"
    assert site.storage.pool.inventory() == before


def test_interrupted_allocation(site: Site):
    inv = site.request()
    site.decide(inv)
    with patch.object(os, "link", side_effect=OSError), pytest.raises(OSError):
        site.grantor.fulfill(inv.ticket)
    assert not site.storage.pool.inventory()
    assert site.grantor.reconcile(inv.ticket)["state"] == "reconcile"


@pytest.mark.parametrize(
    "fault", ["permissions", "attribute", "symlink", "link", "truncated", "foreign"]
)
def test_retain_uncertain_storage(site: Site, fault: str):
    ticket, ref = site.provision()
    pool = site.storage.pool
    path = pool.root / str(ref)
    if fault == "permissions":
        path.chmod(0o644)
    elif fault == "attribute":
        os.removexattr(path, ATTRIBUTE)
    elif fault == "symlink":
        original = pool.root.parent / "original"
        path.rename(original)
        path.symlink_to(original)
    elif fault == "link":
        (pool.root.parent / "copy").hardlink_to(path)
    elif fault == "truncated":
        with path.open("r+b") as stream:
            stream.truncate(MIB)
    else:
        pool = Pool(uuid4(), pool.root)
    assert site.grantor.revoke(ticket, ADMIN)["state"] == "revoked"
    with pytest.raises((ValueError, OSError)):
        pool.inventory()
    if fault != "foreign":
        with pytest.raises((ValueError, OSError)):
            site.storage.reclaim()
    assert path.exists()
