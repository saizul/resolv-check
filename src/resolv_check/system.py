"""Read the resolver settings of a Linux system. Paths are below `root` so that tests can use a folder."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import stat
import time
from pathlib import Path

from resolv_check.model import Config

MAXNS = 3  # glibc uses the first three nameserver lines


def is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    return True


def read_config(path: Path) -> Config:
    c = Config(str(path))
    if path.is_symlink():
        c.link = os.readlink(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        c.world_readable = bool(path.stat().st_mode & stat.S_IROTH)
    except FileNotFoundError:
        c.problem = "dangling" if c.link else "missing"
        return c
    except OSError:
        c.problem = "unreadable"
        return c
    found: list[str] = []
    for line in text.splitlines():
        m = re.match(r"#\s*ExtServers:\s*\[(.*)\]", line)
        if m:
            c.docker_upstreams = [re.sub(r"^host\((.*)\)$", r"\1", s) for s in m[1].split()]
        words = line.split()
        if len(words) < 2 or words[0][0] in "#;":
            continue
        if words[0] == "nameserver":
            found.append(words[1])
        elif words[0] in ("search", "domain"):
            c.search = words[1:]
        elif words[0] == "options":
            c.options += words[1:]
    good = [s for s in found if is_address(s)]
    c.servers = good[:MAXNS]
    c.ignored = [s for s in found if not is_address(s)] + good[MAXNS:]
    return c


def hosts_line(root: Path) -> str:
    """Sources on the hosts line of nsswitch.conf, or '' if there is no such line."""
    try:
        text = (root / "etc/nsswitch.conf").read_text(errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        m = re.match(r"\s*hosts:\s*([^#]*)", line)
        if m:
            return " ".join(m[1].split())
    return ""


def default_route(root: Path) -> bool | None:
    """True if a default route exists (IPv4 or IPv6); None if the tables cannot be read."""
    known = False
    try:
        rows = (root / "proc/net/route").read_text().splitlines()[1:]
        known = True
        if any(r.split()[1] == "00000000" and r.split()[7] == "00000000" for r in rows if len(r.split()) > 7):
            return True
    except OSError:
        pass
    try:
        for r in (root / "proc/net/ipv6_route").read_text().splitlines():
            f = r.split()
            if len(f) == 10 and f[0] == "0" * 32 and f[1] == "00" and f[9] != "lo":
                return True
        known = True
    except OSError:
        pass
    return False if known else None


def container(root: Path) -> str:
    if (root / ".dockerenv").exists():
        return "docker"
    if (root / "run/.containerenv").exists():
        return "podman"
    try:
        if "microsoft" in (root / "proc/version").read_text().lower():
            return "wsl"
    except OSError:
        pass
    return ""


def lookup(name: str) -> tuple[str, list[str], int]:
    """Ask the way every normal program asks: through getaddrinfo()."""
    start = time.monotonic()
    addresses: list[str] = []
    try:
        for info in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM):
            address = str(info[4][0])
            if address not in addresses:
                addresses.append(address)
        result = "ok"
    except socket.gaierror as e:
        names = {
            socket.EAI_AGAIN: "temporary",
            socket.EAI_NONAME: "unknown-name",
            getattr(socket, "EAI_NODATA", -5): "no-address",
        }
        result = names.get(e.errno or 0, "failed")
    except UnicodeError:
        result = "failed"
    return result, addresses, round((time.monotonic() - start) * 1000)
