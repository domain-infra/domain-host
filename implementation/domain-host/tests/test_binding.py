"""One binding operation, one authenticated delivery, no automatic retry."""

import os
import shutil
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest
from domain_delegation import LIMIT, REQUEST_LIMIT, Caller, encode
from domain_delegation.schema import Message, Refused

from domain_host import binding as wire

PROFILE = wire.Binding(
    owner=str(UUID(int=101)),
    generation=str(UUID(int=102)),
    operation="check-binding",
    revision=str(UUID(int=103)),
    resource="app",
    target="example",
    publisher=12001,
    controller=12002,
    service="example.service",
    endpoint="/run/example/controller.sock",
    address="192.0.2.12",
    port=1443,
    server_name="controller.example.invalid",
)
ACTOR = Caller(PROFILE.route, UUID(int=10))
TICKET = UUID(int=20)
SHOW = ACTOR.query()
STATUS = ACTOR.query("status", TICKET)
REQUEST: Message = ACTOR.query("request", TICKET) | {
    "operation": PROFILE.operation,
    "revision": PROFILE.revision,
    "consumer": str(ACTOR.identity),
    "terms": dict[str, object](),
}
RESULT: Message = {
    "operation": PROFILE.operation,
    "revision": PROFILE.revision,
    "consumer": str(ACTOR.identity),
    "state": "active",
    "use": "binding",
    "reference": str(UUID(int=21)),
    "deadline": None,
}


@pytest.mark.parametrize("packet", [SHOW, STATUS, REQUEST])
def test_closed_route(packet: Message):
    assert PROFILE.request(encode(packet)) == packet
    assert PROFILE.response(packet, wire.REFUSAL) == wire.REFUSAL


@pytest.mark.parametrize(
    ("field", "change"),
    [
        ("owner", str(UUID(int=1))),
        ("generation", str(UUID(int=2))),
        ("version", 2),
        ("resource", "host"),
        ("target", "different"),
        ("action", "cancel"),
        ("consumer", str(UUID(int=11))),
        ("operation", "run"),
        ("terms", {"seconds": 10}),
        ("revision", str(UUID(int=22))),
        ("extra", True),
    ],
)
def test_no_unapproved_operation(field: str, change: object):
    with pytest.raises(Refused):
        PROFILE.request(encode(REQUEST | {field: change}))


def test_response_matches_ticket_policy_and_consumer():
    raw = encode(STATUS | {"result": RESULT})
    assert PROFILE.response(STATUS, raw) == raw
    assert PROFILE.response(REQUEST, encode(STATUS | {"action": "request", "result": RESULT}))
    for wrong in (
        STATUS | {"id": str(UUID(int=3)), "result": RESULT},
        STATUS | {"result": RESULT | {"consumer": str(UUID(int=3))}},
        STATUS | {"result": RESULT | {"revision": str(UUID(int=3))}},
        STATUS | {"result": RESULT | {"operation": "other"}},
    ):
        with pytest.raises(Refused):
            PROFILE.response(STATUS, encode(wrong))


@pytest.mark.parametrize("size", [0, REQUEST_LIMIT + 1, 2])
def test_invalid_frame(size: int):
    source, drain = socket.socketpair()
    with source, drain, pytest.raises(Refused):
        source.sendall(wire.SIZE.pack(size) + b"x")
        source.shutdown(socket.SHUT_WR)
        wire.frame(drain, REQUEST_LIMIT)


def identity(folder: Path, name: str):
    folder.mkdir(mode=0o700)
    subprocess.run(
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=" + name,
            "-addext",
            "subjectAltName=DNS:" + name,
            "-keyout",
            "local.key",
            "-out",
            "local.crt",
        ],
        cwd=folder,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=8,
        check=True,
    )


@pytest.fixture
def pair(tmp_path: Path) -> tuple[Path, Path]:
    client = tmp_path / "publisher"
    server = tmp_path / "controller"
    identity(client, "publisher.binding.invalid")
    identity(server, PROFILE.server_name)
    for own, peer in ((client, server), (server, client)):
        shutil.copyfile(peer / "local.crt", own / "peer.crt")
    return client, server


@pytest.mark.parametrize(
    "mode",
    ["healthy", "client-pin", "server-pin", "issuer", "interrupted", "foreign", "wrong-request"],
)
def test_authenticated_exchange(pair: tuple[Path, Path], mode: str):
    profile = replace(PROFILE, publisher=os.getuid() + int(mode == "foreign"))
    client, server = pair
    if mode == "issuer":
        wrong = client.parent / "other"
        identity(wrong, "other.binding.invalid")
        shutil.copyfile(wrong / "local.crt", server / "peer.crt")
    client_ctx, server_pin = wire.context(client, False)
    server_ctx, client_pin = wire.context(server, True)
    if mode == "client-pin":
        client_pin = b"other"
    if mode == "server-pin":
        server_pin = b"other"
    incoming, outgoing = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    tls_client, tls_server = socket.socketpair()
    incoming.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    for sock in (incoming, outgoing, tls_client, tls_server):
        sock.settimeout(2)
    raw = encode(STATUS if mode != "wrong-request" else STATUS | {"forward": True})
    answer = encode(STATUS | {"result": RESULT})
    with (
        incoming,
        outgoing,
        tls_client,
        tls_server,
        patch.object(wire, "local", return_value=answer) as local,
        patch.object(socket, "create_connection", return_value=tls_client) as dial,
        ThreadPoolExecutor(1) as pool,
    ):
        outgoing.send(raw)
        if mode in ("foreign", "wrong-request"):
            with pytest.raises(Refused):
                wire.publish(profile, incoming, client_ctx, server_pin)
            dial.assert_not_called()
            return
        if mode == "interrupted":
            local.side_effect = OSError
        future = pool.submit(wire.serve, profile, tls_server, server_ctx, client_pin)
        if mode == "healthy":
            wire.publish(profile, incoming, client_ctx, server_pin)
            future.result()
            assert outgoing.recv(LIMIT) == answer
        else:
            with pytest.raises((Refused, OSError, struct.error)):
                wire.publish(profile, incoming, client_ctx, server_pin)
            with pytest.raises((Refused, OSError, struct.error)):
                future.result()
        dial.assert_called_once_with((profile.address, profile.port), timeout=2)
        if mode in ("healthy", "interrupted"):
            local.assert_called_once_with(profile, raw)
        else:
            local.assert_not_called()


def test_no_reflection(pair: tuple[Path, Path]):
    own, _ = pair
    shutil.copyfile(own / "local.crt", own / "peer.crt")
    with pytest.raises(Refused):
        wire.context(own, False)


def test_exact_controller_service():
    group = "0::/user.slice/user-12002.slice/user@12002.service/app.slice/example.service"
    assert PROFILE.controller_service(group)
    assert not PROFILE.controller_service(group.replace("12002", "12003"))
    assert not PROFILE.controller_service(group.replace("example", "other"))
    assert not PROFILE.controller_service(group + "\n" + group)


def test_isolated_routes_and_canonical_profile():
    raw = encode(asdict(PROFILE))
    assert wire.Binding.load(raw) == PROFILE
    for invalid in (b"{}", b"[]", b" " + raw, b'{"publisher":12001,' + raw[1:]):
        with pytest.raises(ValueError):
            wire.Binding.load(invalid)
    other = replace(
        PROFILE,
        owner=str(UUID(int=502)),
        generation=str(UUID(int=503)),
        publisher=18001,
        controller=18002,
        endpoint="/run/other/instance.sock",
        port=9000,
    )
    other_actor = Caller(other.route, ACTOR.identity)
    for profile, own, foreign in ((PROFILE, ACTOR, other_actor), (other, other_actor, ACTOR)):
        assert profile.request(encode(own.query())) == own.query()
        with pytest.raises(Refused):
            profile.request(encode(foreign.query()))


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("publisher", 0),
        ("publisher", PROFILE.controller),
        ("controller", False),
        ("publisher", 2**32 - 1),
        ("port", True),
        ("port", 65536),
        ("port", 0),
        ("address", "example.invalid"),
        ("address", 0),
        ("endpoint", "/run/../other.sock"),
        ("endpoint", "/run/foreign\n.sock"),
        ("endpoint", "/tmp/client.sock"),
        ("server_name", "localhost/other"),
        ("service", "../wrong.service"),
        ("owner", str(UUID(int=0))),
        ("operation", "unknown!"),
        ("revision", None),
        ("extra", "ignored"),
    ],
)
def test_invalid_deployment(key: str, bad: object):
    with pytest.raises(ValueError):
        wire.Binding.load(encode(asdict(PROFILE) | {key: bad}))
