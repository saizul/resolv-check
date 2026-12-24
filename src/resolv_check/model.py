from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Probe:
    """One DNS question to one server."""

    server: str
    udp: str = ""  # answer, nxdomain, nodata, servfail, refused, timeout, unreachable, closed, bad-address, ...
    tcp: str = ""
    ms: int | None = None
    role: str = "configured"  # configured, upstream (behind a local stub) or public

    @property
    def talks(self) -> bool:
        """The server sent any DNS reply at all."""
        return any(r in REPLIES for r in (self.udp, self.tcp))

    @property
    def works(self) -> bool:
        return self.best in USEFUL

    @property
    def best(self) -> str:
        for group in (USEFUL, REPLIES):
            for r in (self.udp, self.tcp):
                if r in group:
                    return r
        return self.udp or self.tcp


USEFUL = ("answer", "nxdomain", "nodata")
REPLIES = (*USEFUL, "servfail", "refused", "error")


@dataclass
class Config:
    path: str
    link: str = ""  # target of the symlink
    problem: str = ""  # missing, dangling, unreadable
    servers: list[str] = field(default_factory=list)
    ignored: list[str] = field(default_factory=list)  # nameserver lines that glibc does not use
    search: list[str] = field(default_factory=list)
    options: list[str] = field(default_factory=list)
    docker_upstreams: list[str] = field(default_factory=list)
    world_readable: bool = True


@dataclass
class Cause:
    kind: str
    title: str
    why: str
    check: list[str] = field(default_factory=list)


@dataclass
class Report:
    name: str
    ok: bool = True
    verdict: str = ""
    lookup: str = ""  # what programs get: ok, temporary, unknown-name, no-address, failed
    addresses: list[str] = field(default_factory=list)
    lookup_ms: int = 0
    config: Config | None = None
    hosts_line: str = ""
    route: bool | None = None
    container: str = ""
    probes: list[Probe] = field(default_factory=list)
    causes: list[Cause] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
