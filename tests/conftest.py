from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

ROUTES = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
DEFAULT = "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"


class Root:
    """A small file system tree with resolver settings."""

    def __init__(self, path: Path) -> None:
        self.path = path
        for d in ("etc", "proc/net", "run/systemd/resolve"):
            (path / d).mkdir(parents=True)
        self.write("etc/nsswitch.conf", "passwd: files\nhosts:          files dns  # comment\n")
        self.write("proc/net/route", ROUTES + DEFAULT)
        self.write("proc/version", "Linux version 6.8.0-generic\n")

    def write(self, name: str, text: str) -> None:
        (self.path / name).write_text(text)

    def resolv(self, *servers: str) -> None:
        self.write("etc/resolv.conf", "".join(f"nameserver {s}\n" for s in servers))


@pytest.fixture
def root(tmp_path: Path) -> Root:
    return Root(tmp_path)


class DnsServer:
    """Answers every question on 127.0.0.1 over UDP and TCP with a fixed code."""

    def __init__(self, rcode: int = 0, answers: int = 1, wrong_id: bool = False) -> None:
        self.rcode, self.answers, self.wrong_id = rcode, answers, wrong_id
        self.tcp = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.tcp.getsockname()[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.port))
        self.seen: list[bytes] = []
        for target in (self._udp, self._tcp):
            threading.Thread(target=target, daemon=True).start()

    def _reply(self, query: bytes) -> bytes:
        self.seen.append(query)
        number = struct.unpack(">H", query[:2])[0]
        number = (number + 1) % 65536 if self.wrong_id else number
        return struct.pack(">HHHHHH", number, 0x8180 | self.rcode, 1, self.answers, 0, 0) + query[12:]

    def _udp(self) -> None:
        while True:
            try:
                data, peer = self.udp.recvfrom(4096)
                self.udp.sendto(self._reply(data), peer)
            except OSError:
                return

    def _tcp(self) -> None:
        while True:
            try:
                conn, _ = self.tcp.accept()
                with conn:
                    reply = self._reply(conn.recv(4096)[2:])
                    conn.sendall(struct.pack(">H", len(reply)) + reply)
            except OSError:
                return

    def close(self) -> None:
        self.udp.close()
        self.tcp.close()


@pytest.fixture
def server(request: pytest.FixtureRequest) -> Iterator[DnsServer]:
    s = DnsServer(**getattr(request, "param", {}))
    yield s
    s.close()
