"""Run with the storage extra installed. The application supplies authenticated identities."""

from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID, uuid4

from domain_approvals import Outcome, Respondent
from domain_delegation import Caller, Invocation, Route, Ticket
from domain_delegation.roster import Duties, Roster
from domain_delegation.schema import key

from domain_host.extents import MIB
from domain_host.reservations import Limits, Policy, Storage


def exercise(root: Path) -> None:
    owner, applicant, reviewer, administrator, standing = (uuid4() for _ in range(5))
    route = Route(owner, uuid4(), "disk", "storage")
    duties = Duties(route, frozenset({reviewer}), frozenset())
    policy = Policy(
        duties,
        reviewer,
        frozenset({administrator}),
        frozenset({applicant}),
        frozenset({standing}),
        8,
        Limits(4, 60),
        Limits(1, 10),
    )

    def active(person: UUID) -> bool:
        return person in {applicant, reviewer, administrator, standing}

    def roster(expected: Duties) -> Roster:
        return Roster(
            expected,
            frozenset({(reviewer, 1501)}),
            frozenset(),
            frozenset({reviewer}),
            agents=frozenset({reviewer}),
        )

    service = Storage(owner, root, lambda: policy, active, roster, lambda: 100, 90)
    service.enroll()
    grantor = service.grantor
    caller = Caller(route, applicant)
    (offer,) = grantor.describe(caller)
    ticket = Ticket(caller, uuid4())
    terms = offer.bind({"scope": "host-storage", "mib": 2, "seconds": 30})
    result = grantor.request(Invocation(ticket, applicant, offer, terms))
    assert result["state"] == "pending"
    agent = Respondent(reviewer)
    inspection = grantor.inspect(ticket.identifier, agent)
    grantor.decide(ticket.identifier, agent, inspection.fingerprint, Outcome.APPROVED, 130)
    reference = key(grantor.fulfill(ticket)["reference"])
    service.transfer(caller, reference, 0, b"demonstration")
    assert service.transfer(caller, reference, 0, 13) == b"demonstration"
    assert grantor.status(ticket)["state"] == "active"
    grantor.revoke(ticket, administrator)
    released = service.reclaim()
    assert released == 2 * MIB and not service.pool.inventory()


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        exercise(Path(directory).resolve())
    print("verified storage allocation and reclamation")
