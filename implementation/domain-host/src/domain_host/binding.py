"""Carry one binding operation between the two enrolled placements."""

import json
import os
import re
import signal
import socket
import ssl
import stat
import struct
import sys
import zipfile
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address
from pathlib import Path

from domain_delegation import (
    LIMIT,
    REQUEST_LIMIT,
    Caller,
    Operation,
    Route,
    decode,
    encode,
    validate,
)
from domain_delegation.schema import Message, check, key, mapping, name, sequence
from domain_delegation.transport import credentials, receive

REFUSAL = encode({"version": 1, "error": "refused"})
SIZE = struct.Struct("!I")


@dataclass(frozen=True, slots=True)
class Binding:
    """A single deployed route. No part of it is supplied by a caller."""

    owner: str
    generation: str
    resource: str
    target: str
    operation: str
    revision: str
    publisher: int
    controller: int
    service: str
    endpoint: str
    address: str
    port: int
    server_name: str

    def __post_init__(self) -> None:
        for identifier in (self.owner, self.generation, self.revision):
            key(identifier)
        for label in (self.resource, self.target, self.operation):
            name(label)
        for uid in (self.publisher, self.controller):
            check(type(uid) is int and 0 < uid < 2**32 - 1 and uid != 65534)
        check(self.publisher != self.controller)
        check(type(self.port) is int and 0 < self.port < 65536)
        check(type(self.address) is str and str(IPv4Address(self.address)) == self.address)
        check(type(self.server_name) is str and len(self.server_name) <= 253)
        for label in self.server_name.split("."):
            check(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is not None)
        check(
            type(self.service) is str
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*\.service", self.service) is not None
        )
        check(
            type(self.endpoint) is str
            and re.fullmatch(r"/run/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\.sock", self.endpoint)
            is not None
        )
        check(len(self.endpoint.encode()) < 108)

    @classmethod
    def load(cls, raw: bytes) -> "Binding":
        try:
            profile = cls(**json.loads(raw))
            check(encode(asdict(profile)) == raw)
            return profile
        except (ValueError, TypeError, RecursionError):
            raise ValueError("Invalid binding profile") from None

    @property
    def route(self) -> Route:
        return Route(key(self.owner), key(self.generation), self.resource, self.target)

    def controller_service(self, group: str) -> bool:
        prefix = f"0::/user.slice/user-{self.controller}.slice/user@{self.controller}.service/"
        return (
            group.startswith(prefix) and group.endswith("/" + self.service) and "\n" not in group
        )

    def request(self, raw: bytes) -> Message:
        """Restrict even the authenticated peer to this allocation and self-binding policy."""
        data = decode(raw, REQUEST_LIMIT)
        actor = Caller(self.route, key(data["identity"]))
        action = data["action"]
        check(isinstance(action, str) and action in ("show", "request", "status"))
        expected = actor.query(str(action), None if action == "show" else key(data["id"]))
        if action == "request":
            expected.update(
                operation=self.operation,
                revision=self.revision,
                consumer=str(actor.identity),
                terms={},
            )
        check(encode(expected, REQUEST_LIMIT) == raw)
        return data

    def response(self, sent: Message, raw: bytes) -> bytes:
        if raw == REFUSAL:
            return raw
        value = validate(sent, raw)["result"]
        if sent["action"] == "show":
            (entry,) = sequence(value, 1)
            offer = Operation(mapping(entry))
            check(offer.operation == self.operation and str(offer.revision) == self.revision)
        else:
            item = mapping(value)
            check(item["operation"] == self.operation and item["revision"] == self.revision)
            check(item["consumer"] == sent["identity"] and item["use"] == "binding")
        return raw


def context(folder: Path, server: bool) -> tuple[ssl.SSLContext, bytes]:
    # Trust only the provisioned peer. A second leaf issued by that peer is not enrolled.
    peer = folder / "peer.crt"
    cert = folder / "local.crt"
    pin = ssl.PEM_cert_to_DER_cert(peer.read_text("ascii"))
    check(pin != ssl.PEM_cert_to_DER_cert(cert.read_text("ascii")))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=peer)
    ctx.load_cert_chain(cert, folder / "local.key", password=b"")
    return ctx, pin


def frame(link: socket.socket, limit: int) -> bytes:
    with link.makefile("rb") as stream:
        (length,) = SIZE.unpack(stream.read(SIZE.size))
        check(0 < length <= limit)
        data = stream.read(length)
        check(len(data) == length)
        return data


def send(link: socket.socket, raw: bytes) -> None:
    link.sendall(SIZE.pack(len(raw)) + raw)


def publish(profile: Binding, peer: socket.socket, ctx: ssl.SSLContext, pin: bytes) -> None:
    check(credentials(peer)[1] == profile.publisher)
    raw = receive(peer, REQUEST_LIMIT, server=True)
    sent = profile.request(raw)
    with (
        socket.create_connection((profile.address, profile.port), timeout=2) as transport,
        ctx.wrap_socket(transport, server_hostname=profile.server_name) as remote,
    ):
        check(remote.getpeercert(binary_form=True) == pin)
        send(remote, raw)
        reply = profile.response(sent, frame(remote, LIMIT))
    check(peer.send(reply) == len(reply))


def local(profile: Binding, raw: bytes) -> bytes:
    sent = profile.request(raw)
    endpoint = Path(profile.endpoint)
    allocated = endpoint.lstat()
    check(endpoint.resolve(strict=True) == endpoint and allocated.st_uid == profile.controller)
    check(allocated.st_nlink == 1 and stat.S_ISSOCK(allocated.st_mode))
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(2)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        peer.connect(str(endpoint))
        pid, uid, _ = credentials(peer)
        check(uid == profile.controller and os.path.samestat(allocated, endpoint.lstat()))
        group = Path(f"/proc/{pid}/cgroup").read_text("ascii").strip()
        check(profile.controller_service(group))
        check(peer.send(raw) == len(raw))
        return profile.response(sent, receive(peer, LIMIT, server=False))


def serve(profile: Binding, peer: socket.socket, ctx: ssl.SSLContext, pin: bytes) -> None:
    with ctx.wrap_socket(peer, server_side=True) as remote:
        check(remote.getpeercert(binary_form=True) == pin)
        send(remote, local(profile, frame(remote, REQUEST_LIMIT)))


def drop_to_publisher(publisher: int) -> None:
    """Use the reserved subordinate ID without creating a login or granting a group."""
    os.setgroups([])
    os.setresgid(publisher, publisher, publisher)
    os.setresuid(publisher, publisher, publisher)
    check(os.getresgid() == os.getresuid() == (publisher,) * 3 and not os.getgroups())
    status = dict(
        line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
    )
    check(all(int(status[key], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")))
    check(status["NoNewPrivs"].strip() == "1")


def run(profile: Binding, role: str) -> None:
    check(role in ("publisher", "controller"))
    signal.setitimer(signal.ITIMER_REAL, 2.8)
    # Load private service credentials first. Drop privileges before any peer I/O.
    ctx, pin = context(Path(os.environ["CREDENTIALS_DIRECTORY"]), role == "controller")
    if role == "controller":
        drop_to_publisher(profile.publisher)
    else:
        check(os.geteuid() not in (0, profile.publisher, profile.controller))
    with socket.socket(fileno=0) as peer:
        peer.settimeout(2)
        if role == "publisher":
            publish(profile, peer, ctx, pin)
        else:
            serve(profile, peer, ctx, pin)


def main() -> None:
    try:
        check(len(sys.argv) == 2)
        with zipfile.ZipFile(sys.argv[0]) as bundle:
            profile = Binding.load(bundle.read("binding.json"))
        run(profile, sys.argv[1])
    except (
        zipfile.BadZipFile,
        OSError,
        KeyError,
        ValueError,
        TypeError,
        RecursionError,
        struct.error,
    ):
        # Closing an uncertain exchange is not an authoritative owner refusal.
        raise SystemExit(1) from None
