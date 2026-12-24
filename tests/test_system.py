from __future__ import annotations

from conftest import ROUTES, Root
from resolv_check import system


def test_resolv_conf(root: Root) -> None:
    root.write(
        "etc/resolv.conf",
        "# made by hand\n; old\nnameserver 10.0.0.2\nnameserver dns.google\nnameserver fe80::1%eth0\n"
        "nameserver 1.1.1.1\nnameserver 8.8.8.8\nsearch corp.example lan\noptions ndots:5 timeout:1\nnameserver\n",
    )
    c = system.read_config(root.path / "etc/resolv.conf")
    assert c.servers == ["10.0.0.2", "fe80::1%eth0", "1.1.1.1"]
    assert c.ignored == ["dns.google", "8.8.8.8"]
    assert (c.search, c.options) == (["corp.example", "lan"], ["ndots:5", "timeout:1"])


def test_docker_comment(root: Root) -> None:
    root.write("etc/resolv.conf", "nameserver 127.0.0.11\n# ExtServers: [host(127.0.0.53) 10.0.0.2]\n")
    assert system.read_config(root.path / "etc/resolv.conf").docker_upstreams == ["127.0.0.53", "10.0.0.2"]


def test_missing_and_dangling(root: Root) -> None:
    path = root.path / "etc/resolv.conf"
    assert system.read_config(path).problem == "missing"
    path.symlink_to("../run/systemd/resolve/stub-resolv.conf")
    c = system.read_config(path)
    assert (c.problem, c.link) == ("dangling", "../run/systemd/resolve/stub-resolv.conf")


def test_hosts_line(root: Root) -> None:
    assert system.hosts_line(root.path) == "files dns"
    root.write("etc/nsswitch.conf", "passwd: files\n")
    assert system.hosts_line(root.path) == ""


def test_default_route(root: Root) -> None:
    assert system.default_route(root.path) is True
    root.write("proc/net/route", ROUTES + "eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
    assert system.default_route(root.path) is False
    zero = "0" * 32
    root.write("proc/net/ipv6_route", f"{zero} 00 {zero} 00 fe800000 00000400 0 0 00000003 eth0\n")
    assert system.default_route(root.path) is True
    root.write("proc/net/ipv6_route", f"{zero} 00 {zero} 00 {zero} ffffffff 1 0 00200200 lo\n")
    assert system.default_route(root.path) is False


def test_container(root: Root) -> None:
    assert system.container(root.path) == ""
    root.write("proc/version", "Linux version 5.15.0-microsoft-standard-WSL2\n")
    assert system.container(root.path) == "wsl"
    root.write(".dockerenv", "")
    assert system.container(root.path) == "docker"


def test_lookup_of_localhost_and_an_invalid_name() -> None:
    assert system.lookup("localhost")[0] == "ok"
    assert system.lookup("no-such-host.invalid")[0] != "ok"
