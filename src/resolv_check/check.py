"""Collect the facts, then name the cause."""

from __future__ import annotations

import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from resolv_check import dns, system
from resolv_check.model import REPLIES, USEFUL, Cause, Config, Probe, Report

STUBS = ("127.0.0.53", "127.0.0.54")
DOCKER = "127.0.0.11"
PUBLIC = ("1.1.1.1", "8.8.8.8")
RESOLVED_CONF = "run/systemd/resolve/resolv.conf"

Ask = Callable[..., tuple[str, int]]


def probe(servers: list[tuple[str, str]], name: str, timeout: float, ask: Ask) -> list[Probe]:
    def one(item: tuple[str, str]) -> Probe:
        server, role = item
        udp, ms = ask(server, name, timeout)
        tcp, tcp_ms = ask(server, name, timeout, tcp=True)
        good = ms if udp in REPLIES else tcp_ms
        p = Probe(server, udp, tcp, role=role)
        p.ms = good if p.talks else None
        return p

    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(one, servers))


def web_port_open(timeout: float) -> bool:
    """Can this machine reach the internet by address, without DNS?"""
    for address in PUBLIC:
        try:
            with socket.create_connection((address, 443), timeout):
                return True
        except OSError:
            continue
    return False


def run(
    name: str,
    resolv_conf: Path | None = None,
    timeout: float = 3.0,
    public: bool = True,
    root: Path = Path("/"),
    ask: Ask = dns.ask,
    lookup: Callable[[str], tuple[str, list[str], int]] = system.lookup,
    online: Callable[[float], bool] = web_port_open,
) -> Report:
    r = Report(name)
    other_file = resolv_conf is not None
    c = r.config = system.read_config(resolv_conf or root / "etc/resolv.conf")
    r.hosts_line = system.hosts_line(root)
    r.route = system.default_route(root)
    r.container = system.container(root)
    if other_file:
        r.lookup = "skipped"
    else:
        r.lookup, r.addresses, r.lookup_ms = lookup(name)

    todo = [(s, "configured") for s in c.servers]
    if any(s in STUBS for s in c.servers):
        up = system.read_config(root / RESOLVED_CONF)
        todo += [(s, "upstream") for s in up.servers if s not in c.servers]
    if DOCKER in c.servers:
        todo += [(s, "upstream") for s in c.docker_upstreams if system.is_address(s) and not s.startswith("127.")]
    r.probes = probe(todo, name, timeout, ask)
    mine = [p for p in r.probes if p.role == "configured"]
    healthy = bool(mine) and all(p.udp in USEFUL for p in mine)
    if public and not healthy:
        r.probes += probe([(s, "public") for s in PUBLIC if s not in c.servers], name, timeout, ask)
    explain(r, c, timeout, online if public else None)
    r.ok = not r.causes
    return r


def explain(r: Report, c: Config, timeout: float, online: Callable[[float], bool] | None) -> None:
    mine = [p for p in r.probes if p.role == "configured"]
    upstream = [p for p in r.probes if p.role == "upstream"]
    outside = [p for p in r.probes if p.role == "public"]
    add = r.causes.append
    edit = who_writes(c, r.container)
    wrong = "A file you edited by hand can be overwritten, so change the setting where it comes from."

    if c.problem in ("missing", "dangling"):
        why = f"{c.path} does not exist, so the system asks a DNS server on this machine, and there is none."
        steps = ["ls -l " + c.path, "getent hosts example.com   # test again after you restored it"]
        if c.problem == "dangling":
            why = f"{c.path} is a link to {c.link}, and that file does not exist."
            if "systemd/resolve" in c.link:
                why += " systemd-resolved creates it, so the service is probably not running or not installed."
                steps = ["systemctl status systemd-resolved", "sudo systemctl enable --now systemd-resolved"]
        add(Cause("no-config", "The resolver settings are missing", why, steps))
    elif c.problem == "unreadable" or not c.world_readable:
        why = "Programs that do not run as root cannot read the DNS settings, so only root can look up names."
        add(
            Cause(
                "permissions",
                f"{c.path} is not readable for everybody",
                why,
                [f"ls -lL {c.path}", f"sudo chmod 644 {c.path}"],
            )
        )
    elif not c.servers:
        add(
            Cause(
                "no-nameserver", f"{c.path} names no DNS server", "There is no usable nameserver line. " + wrong, edit
            )
        )

    sources = [w for w in r.hosts_line.split() if not w.startswith("[")]
    if r.hosts_line and not {"dns", "resolve"} & set(sources):
        why = f"The line is 'hosts: {r.hosts_line}'. Without dns or resolve, programs never ask a DNS server."
        add(
            Cause(
                "nsswitch",
                "/etc/nsswitch.conf does not use DNS",
                why,
                ["grep ^hosts /etc/nsswitch.conf   # normal: hosts: files dns"],
            )
        )

    if mine and not any(p.works for p in mine):
        servers_fail(r, c, mine, upstream, outside, timeout, online, edit)
    elif mine:
        partly(r, mine)
        if not r.causes and r.lookup in ("temporary", "failed"):
            why = "The DNS servers answer this tool, but the system lookup still fails. The fault is between them."
            steps = [
                "getent hosts " + r.name,
                "systemctl status nscd systemd-resolved",
                "grep ^hosts /etc/nsswitch.conf",
            ]
            add(Cause("library", "The servers work, the system lookup does not", why, steps))

    answers = {p.best for p in mine}
    if not r.causes and mine and answers <= {"nxdomain"}:
        r.notes.append(
            f"The DNS servers work. They say that {r.name} does not exist, so check the spelling or the domain itself "
            "(https://github.com/saizul/nxdomain-check)."
        )
    if c.ignored:
        r.notes.append(
            "Not used by glibc (only the first 3 addresses count, names are not allowed): " + ", ".join(c.ignored)
        )
    r.verdict = words(r)


def servers_fail(
    r: Report,
    c: Config,
    mine: list[Probe],
    upstream: list[Probe],
    outside: list[Probe],
    timeout: float,
    online: Callable[[float], bool] | None,
    edit: list[str],
) -> None:
    add = r.causes.append
    results = {x for p in mine for x in (p.udp, p.tcp)}
    stub = next((p for p in mine if p.server in STUBS), None)
    outside_works = any(p.works for p in outside)
    offline = r.route is False

    if offline and all(p.server.startswith("127.") or p.best == "unreachable" for p in mine):
        why = "There is no default route, so this machine cannot reach any address outside its own network."
        steps = ["ip route", "ip addr"]
        if r.container == "docker":
            why += " A container started with --network none looks like this."
            steps = ["docker inspect -f '{{.HostConfig.NetworkMode}}' CONTAINER   # on the host"]
        add(Cause("no-network", "This is a network problem, not a DNS problem", why, steps))
        return
    if stub and not stub.talks:
        why = f"Programs ask systemd-resolved at {stub.server}, but it does not answer there."
        add(
            Cause(
                "stub-down",
                "systemd-resolved is not running",
                why,
                ["systemctl status systemd-resolved", "sudo systemctl restart systemd-resolved"],
            )
        )
        return
    if stub and upstream and not any(p.works for p in upstream):
        listed = ", ".join(p.server for p in upstream)
        blame_upstream(
            r,
            f"systemd-resolved runs, but the servers behind it do not answer ({listed}).",
            outside_works,
            timeout,
            online,
            ["resolvectl status", *edit],
        )
        return
    if stub:
        why = "systemd-resolved answers with an error" + (
            ", while its servers answer directly." if upstream else ". It may have no server to ask."
        )
        steps = ["resolvectl status", "resolvectl query " + r.name, "journalctl -u systemd-resolved -n 30"]
        add(Cause("stub-error", "systemd-resolved cannot look the name up", why, steps))
        return
    if any(p.server == DOCKER for p in mine):
        listed = ", ".join(c.docker_upstreams) or "the servers of the host"
        why = (
            f"{DOCKER} is the DNS server inside Docker. It passes questions on to {listed}, and gets no useful answer. "
            "So look at the host, or at the dns setting of the container."
        )
        steps = [
            "docker exec CONTAINER cat /etc/resolv.conf   # on the host",
            "docker run --rm --dns 1.1.1.1 alpine nslookup example.com",
            '/etc/docker/daemon.json: {"dns": ["10.0.0.2", "1.1.1.1"]}   # restart Docker afterwards',
        ]
        add(Cause("docker-upstream", "Docker cannot reach the DNS servers behind it", why, steps))
        return
    if "refused" in results:
        why = "It does not answer questions from your address. Many servers only serve their own network."
        add(Cause("refused", "The DNS server refuses to answer you", why, edit))
        return
    if results & {"servfail", "error"}:
        why = "The server is reachable but could not find the answer."
        why += (
            " Another server can, so the configured one is broken."
            if outside_works
            else " The domain itself may be broken."
        )
        add(
            Cause(
                "servfail",
                "The DNS server answers with an error",
                why,
                [f"dig {r.name} @{mine[0].server}", f"dig {r.name} @1.1.1.1", *edit],
            )
        )
        return
    listed = ", ".join(p.server for p in mine)
    if results <= {"closed", "unreachable", "timeout"} and "closed" in results:
        local = all(p.server.startswith("127.") or p.server == "::1" for p in mine)
        why = f"Nothing listens on port 53 at {listed}."
        steps = ["sudo ss -lunp 'sport = :53'"] if local else []
        if local:
            why += " A local DNS server (dnsmasq, unbound, bind) was here or is expected, and does not run."
        add(Cause("closed", "No DNS server at that address", why, [*steps, *edit]))
        return
    blame_upstream(r, f"No reply from {listed}.", outside_works, timeout, online, edit)


def blame_upstream(
    r: Report, start: str, outside_works: bool, timeout: float, online: Callable[[float], bool] | None, edit: list[str]
) -> None:
    add = r.causes.append
    if outside_works:
        why = (
            f"{start} A public server does answer from here, so the network is fine and the address is wrong, down "
            "or only reachable from another network (a VPN, for example)."
        )
        add(Cause("wrong-server", "The configured DNS server does not answer", why, edit))
    elif online is None:
        why = (
            f"{start} The comparison with a public server was switched off, "
            "so the server and the network are both possible."
        )
        add(Cause("no-reply", "The configured DNS server does not answer", why, ["ip route", *edit]))
    elif online(timeout):
        why = (
            f"{start} Public DNS servers do not answer either, but an HTTPS connection by address works. "
            "So something drops port 53."
        )
        steps = [
            "sudo nft list ruleset   # or: sudo iptables -L -n",
            "check the firewall or security group of your provider for outgoing UDP and TCP 53",
        ]
        add(Cause("port-53", "A firewall blocks DNS", why, steps))
    else:
        why = (
            f"{start} Public servers and HTTPS by address fail too, so the machine has no working internet connection."
        )
        add(
            Cause(
                "no-network",
                "This is a network problem, not a DNS problem",
                why,
                ["ip route", "ip addr", "ping -c 3 1.1.1.1"],
            )
        )


def partly(r: Report, mine: list[Probe]) -> None:
    dead = [p for p in mine if not p.works]
    udp_broken = [p for p in mine if p.works and p.udp not in USEFUL]
    if dead:
        first = mine[0] in dead
        listed = ", ".join(f"{p.server} ({p.best})" for p in dead)
        why = f"{listed} does not help, another server does."
        if not first:
            why += " It hurts only when the first one fails."
        elif mine[0].best == "timeout":
            why += " It is asked first, so every lookup waits for it, 5 seconds by default, and some programs give up."
        else:
            why += " It is asked first, so every lookup makes a useless detour."
        if first:
            r.causes.append(Cause("first-server", "The first DNS server fails", why, who_writes(r.config, r.container)))
        else:
            r.notes.append(why)
    if udp_broken:
        listed = ", ".join(p.server for p in udp_broken)
        why = f"{listed} answers over TCP, but not over UDP, which programs use first. A firewall drops UDP port 53."
        r.causes.append(
            Cause("udp-blocked", "DNS over UDP is blocked", why, ["sudo nft list ruleset   # or: sudo iptables -L -n"])
        )


def who_writes(c: Config | None, container: str) -> list[str]:
    """Where to change the DNS server, judged by who manages resolv.conf."""
    link = c.link if c else ""
    if container == "wsl":
        return ["/etc/wsl.conf: [network] generateResolvConf   # then, in Windows: wsl --shutdown"]
    if container in ("docker", "podman"):
        return [f"{container} run --dns 1.1.1.1 ...   # or dns: in compose.yaml"]
    if "systemd/resolve" in link or (c and any(s in STUBS for s in c.servers)):
        return [
            "resolvectl status   # the network settings (netplan, NetworkManager) decide",
            "resolvectl dns eth0 1.1.1.1   # a test, until the next restart of the network",
        ]
    if "NetworkManager" in link:
        return ["nmcli dev show | grep DNS", "nmcli con mod NAME ipv4.dns 1.1.1.1 && nmcli con up NAME"]
    if "resolvconf" in link:
        return ["resolvconf -l", "/etc/network/interfaces: dns-nameservers 1.1.1.1"]
    return ["head -3 /etc/resolv.conf   # a comment often names the program that writes it", "ls -l /etc/resolv.conf"]


def words(r: Report) -> str:
    if r.causes:
        return r.causes[0].title + "."
    if r.lookup == "ok":
        return f"Name resolution works: {r.name} is {', '.join(r.addresses[:3])}."
    if r.lookup == "skipped":
        return "The DNS servers in this file answer."
    return f"The DNS servers work, but {r.name} has no address."
