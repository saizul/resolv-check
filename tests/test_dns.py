from __future__ import annotations

import socket

import pytest

from conftest import DnsServer
from resolv_check.dns import ask, question


@pytest.mark.parametrize("tcp", [False, True])
@pytest.mark.parametrize(
    ("server", "expected"),
    [
        ({}, "answer"),
        ({"answers": 0}, "nodata"),
        ({"rcode": 2}, "servfail"),
        ({"rcode": 3, "answers": 0}, "nxdomain"),
        ({"rcode": 5}, "refused"),
        ({"rcode": 4}, "error"),
        ({"wrong_id": True}, "bad-reply"),
    ],
    indirect=["server"],
)
def test_replies(server: DnsServer, expected: str, tcp: bool) -> None:
    result, ms = ask("127.0.0.1", "example.com", 2, tcp=tcp, port=server.port)
    assert result == expected
    assert ms < 2000


@pytest.mark.parametrize("tcp", [False, True])
def test_nobody_listens(tcp: bool) -> None:
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    assert ask("127.0.0.1", "example.com", 2, tcp=tcp, port=port)[0] == "closed"


@pytest.mark.parametrize("tcp", [False, True])
def test_silent_server(tcp: bool) -> None:
    with socket.create_server(("127.0.0.1", 0)) as s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.bind(("127.0.0.1", s.getsockname()[1]))
        assert ask("127.0.0.1", "example.com", 0.2, tcp=tcp, port=s.getsockname()[1])[0] == "timeout"


def test_bad_address() -> None:
    assert ask("dns.google", "example.com", 1)[0] == "bad-address"


def test_question_bytes() -> None:
    assert question("Bücher.example.", 7) == (
        b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0dxn--bcher-kva\x07example\x00\x00\x01\x00\x01"
    )
