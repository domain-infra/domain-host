"""Native assessment job shared by deployment and the owner timer."""

import json
import os
import sys
import time
from pathlib import Path
from uuid import UUID

from domain_health import Directory, Policy, Status, assess, deploy, publish
from domain_health.contracts import check_publication

from domain_host.listener import Listener

BASE = Path("/usr/local/lib/domain-report")
STORE = Directory(Path("/var/lib/domain-reports/host"))
CADENCE = 30
DELAY = 10


def listener(profile: Listener) -> tuple[Status, str]:
    if not profile.healthy():
        raise ValueError("Unhealthy listener")
    return Status.HEALTHY, "listener-ready"


def run(action: str, policy: Policy, store: Directory, profile: Listener) -> None:
    now = int(time.time())
    if action == "activate":
        deploy(store, policy, now=now)
    elif action == "report":
        sample = assess(lambda: listener(profile), now=now)
        publish(store, policy, sample, now=int(time.time()))
    elif action == "observe":
        check_publication(store, policy, now=now, expected=Status.HEALTHY)
    else:
        raise ValueError


def main() -> None:
    os.umask(0o077)
    try:
        if not __debug__ or os.geteuid() == 0 or len(sys.argv) != 2:
            raise ValueError
        entity, revision, activated = json.loads((BASE / "deployment.json").read_text())
        policy = Policy(UUID(entity), revision, activated, CADENCE, DELAY)
        profile = Listener.decode((BASE / "listener.json").read_bytes())
        run(sys.argv[1], policy, STORE, profile)
    except Exception:
        raise SystemExit("Host assessment unavailable") from None
