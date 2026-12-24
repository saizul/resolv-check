from __future__ import annotations

import json
from typing import Any

import pytest

from conftest import ROUTES, Root
from resolv_check import cli
from resolv_check.check import run
from resolv_check.model import Report

DEAD = "timeout"


def go(root: Root, replies: dict[str, Any], lookup: str = "temporary", online: bool = True, **kw: Any) -> Report:
    """Run with fixed replies: {server: result} or {server: (udp, tcp)}; other servers are silent."""

    def ask(server: str, name: str, timeout: float, tcp: bool = False) -> tuple[str, int]:
        r = replies.get(server, DEAD)
        return (r[tcp] if isinstance(r, tuple) else r), 5

    return run(
        "example.com",
        root=root.path,
        ask=ask,
        lookup=lambda _: (lookup, ["192.0.2.80"] if lookup == "ok" else [], 1),
        online=lambda _: online,
        **kw,
    )


def kinds(r: Report) -> list[str]:
    return [c.kind for c in r.causes]


PUBLIC_OK = {"1.1.1.1": "answer", "8.8.8.8": "answer"}


def test_all_good_and_no_public_server_is_asked(root: Root) -> None:
    root.resolv("10.0.0.2")
    r = go(root, {"10.0.0.2": "answer"}, lookup="ok")
    assert r.ok
    assert [p.server for p in r.probes] == ["10.0.0.2"]
    assert "192.0.2.80" in r.verdict


@pytest.mark.parametrize(
    ("server", "replies", "online", "expected"),
    [
        ("10.0.0.2", PUBLIC_OK, True, "wrong-server"),
        ("10.0.0.2", {}, True, "port-53"),
        ("10.0.0.2", {}, False, "no-network"),
        ("10.0.0.2", {"10.0.0.2": "refused"}, True, "refused"),
        ("10.0.0.2", {"10.0.0.2": "servfail", **PUBLIC_OK}, True, "servfail"),
        ("10.0.0.2", {"10.0.0.2": ("timeout", "answer")}, True, "udp-blocked"),
        ("127.0.0.1", {"127.0.0.1": "closed", **PUBLIC_OK}, True, "closed"),
        ("127.0.0.53", {"127.0.0.53": "closed", **PUBLIC_OK}, True, "stub-down"),
        ("127.0.0.53", {"127.0.0.53": "servfail"}, True, "stub-error"),
        ("127.0.0.11", {"127.0.0.11": "servfail", **PUBLIC_OK}, True, "docker-upstream"),
    ],
)
def test_one_server(root: Root, server: str, replies: dict[str, Any], online: bool, expected: str) -> None:
    root.resolv(server)
    assert kinds(go(root, replies, online=online)) == [expected]


def test_stub_runs_but_its_servers_are_silent(root: Root) -> None:
    root.resolv("127.0.0.53")
    root.write("run/systemd/resolve/resolv.conf", "nameserver 10.0.0.2\n")
    r = go(root, {"127.0.0.53": "servfail", **PUBLIC_OK})
    assert kinds(r) == ["wrong-server"]
    assert "10.0.0.2" in r.causes[0].why


def test_first_server_dead_and_second_dead(root: Root) -> None:
    root.resolv("10.0.0.2", "10.0.0.3")
    r = go(root, {"10.0.0.3": "answer"}, lookup="ok")
    assert kinds(r) == ["first-server"]
    assert "5 seconds" in r.causes[0].why
    r = go(root, {"10.0.0.2": "answer"}, lookup="ok")
    assert r.ok
    assert "10.0.0.3" in r.notes[0]


def test_no_route(root: Root) -> None:
    root.resolv("10.0.0.2")
    root.write("proc/net/route", ROUTES)
    root.write(".dockerenv", "")
    r = go(root, dict.fromkeys(("10.0.0.2", "1.1.1.1", "8.8.8.8"), "unreachable"), online=False)
    assert kinds(r) == ["no-network"]
    assert "--network none" in r.causes[0].why


def test_settings(root: Root) -> None:
    assert kinds(go(root, PUBLIC_OK)) == ["no-config"]
    conf = root.path / "etc/resolv.conf"
    conf.symlink_to("../run/systemd/resolve/stub-resolv.conf")
    r = go(root, PUBLIC_OK)
    assert "sudo systemctl enable --now systemd-resolved" in r.causes[0].check
    conf.unlink()
    root.write("etc/resolv.conf", "# nothing\n")
    assert kinds(go(root, PUBLIC_OK)) == ["no-nameserver"]
    root.resolv("10.0.0.2")
    conf.chmod(0o600)
    assert kinds(go(root, {"10.0.0.2": "answer"}, lookup="ok")) == ["permissions"]


def test_nsswitch_without_dns(root: Root) -> None:
    root.resolv("10.0.0.2")
    root.write("etc/nsswitch.conf", "hosts: files mdns4_minimal [NOTFOUND=return]\n")
    assert kinds(go(root, {"10.0.0.2": "answer"}, lookup="unknown-name")) == ["nsswitch"]


def test_library_problem_and_unknown_name(root: Root) -> None:
    root.resolv("10.0.0.2")
    assert kinds(go(root, {"10.0.0.2": "answer"})) == ["library"]
    r = go(root, {"10.0.0.2": "nxdomain"}, lookup="unknown-name")
    assert r.ok
    assert "does not exist" in r.notes[0]


def test_no_public(root: Root) -> None:
    root.resolv("10.0.0.2")
    r = go(root, PUBLIC_OK, public=False)
    assert kinds(r) == ["no-reply"]
    assert [p.server for p in r.probes] == ["10.0.0.2"]


def test_other_file_skips_the_system_lookup(root: Root) -> None:
    root.write("mine", "nameserver 10.0.0.9\n")
    r = go(root, {"10.0.0.9": "answer"}, resolv_conf=root.path / "mine")
    assert (r.ok, r.lookup) == (True, "skipped")


def test_render_and_json(root: Root) -> None:
    root.resolv("10.0.0.2")
    r = go(root, PUBLIC_OK)
    text = cli.render(r)
    assert "Temporary failure in name resolution" in text
    assert "PROBLEM  The configured DNS server does not answer." in text
    assert "(public, to compare)" in text
    assert json.loads(json.dumps(r.to_dict()))["causes"][0]["kind"] == "wrong-server"


def test_cli_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.platform", "darwin")
    assert cli.main([]) == 2
    monkeypatch.setattr("sys.platform", "linux")
    for bad in (["a..b"], ["--timeout", "0"], ["--timeout", "x"]):
        with pytest.raises(SystemExit) as e:
            cli.main(bad)
        assert e.value.code == 2
