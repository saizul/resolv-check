"""One plain DNS question over UDP or TCP. Enough to see whether a server answers."""

from __future__ import annotations

import errno
import secrets
import socket
import struct
import time

RCODES = {2: "servfail", 3: "nxdomain", 5: "refused"}


def question(name: str, number: int) -> bytes:
    labels = name.rstrip(".").encode("idna").split(b".")
    body = b"".join(bytes([len(x)]) + x for x in labels if x) + b"\0"
    return struct.pack(">HHHHHH", number, 0x0100, 1, 0, 0, 0) + body + struct.pack(">HH", 1, 1)


def verdict(reply: bytes, number: int) -> str:
    if len(reply) < 12:
        return "bad-reply"
    got, flags, _, answers, _, _ = struct.unpack(">HHHHHH", reply[:12])
    if got != number or not flags & 0x8000:
        return "bad-reply"
    code = flags & 0xF
    if code:
        return RCODES.get(code, "error")
    return "answer" if answers else "nodata"


def failure(e: OSError) -> str:
    if isinstance(e, TimeoutError):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "closed"
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EADDRNOTAVAIL):
        return "unreachable"
    if e.errno in (errno.EPERM, errno.EACCES):
        return "blocked"
    return "error-" + errno.errorcode.get(e.errno or 0, "unknown").lower()


def _read(s: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        part = s.recv(size - len(data))
        if not part:
            break
        data += part
    return data


def ask(server: str, name: str, timeout: float, tcp: bool = False, port: int = 53) -> tuple[str, int]:
    """Return (result, milliseconds)."""
    start = time.monotonic()
    number = secrets.randbelow(65536)
    packet = question(name, number)
    try:
        info = socket.getaddrinfo(
            server, port, type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM, flags=socket.AI_NUMERICHOST
        )[0]
    except (socket.gaierror, UnicodeError):
        return "bad-address", 0
    try:
        with socket.socket(info[0], info[1]) as s:
            s.settimeout(timeout)
            s.connect(info[4])
            if tcp:
                s.sendall(struct.pack(">H", len(packet)) + packet)
                size = _read(s, 2)
                reply = _read(s, struct.unpack(">H", size)[0]) if len(size) == 2 else b""
            else:
                s.send(packet)
                reply = s.recv(4096)
        result = verdict(reply, number)
    except OSError as e:
        result = failure(e)
    return result, round((time.monotonic() - start) * 1000)
