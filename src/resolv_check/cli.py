"""Command line interface: resolv-check [NAME] [options]."""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path

from resolv_check import __version__
from resolv_check.check import run
from resolv_check.model import Report

LOOKUP = {
    "ok": "works",
    "temporary": "Temporary failure in name resolution",
    "unknown-name": "Name or service not known",
    "no-address": "No address associated with hostname",
    "failed": "fails",
    "skipped": "not tested, because you gave another file",
}
ROLES = {"configured": "", "upstream": "  (behind the local one)", "public": "  (public, to compare)"}


def seconds(text: str) -> float:
    value = float(text)
    if not 0 < value <= 30:
        raise argparse.ArgumentTypeError("must be between 0 and 30")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="resolv-check",
        description="Find out why Linux says 'Temporary failure in name resolution'. Read-only: it asks questions and "
        "changes nothing.",
    )
    p.add_argument("name", nargs="?", default="example.com", help="name to look up (default: example.com)")
    p.add_argument("--resolv-conf", type=Path, metavar="FILE", help="test the servers in this file instead")
    p.add_argument("--timeout", type=seconds, default=3.0, metavar="SEC", help="wait per question (default: 3)")
    p.add_argument("--no-public", action="store_true", help="do not contact 1.1.1.1 and 8.8.8.8 to compare")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def render(r: Report) -> str:
    c = r.config
    assert c is not None
    out = [f"resolv-check {__version__}: {r.name}", ""]
    took = f" ({r.lookup_ms} ms)" if r.lookup != "skipped" else ""
    out.append(f"  system lookup   {LOOKUP[r.lookup]}{took}")
    out.append(
        f"  resolv.conf     {c.path}" + (f" -> {c.link}" if c.link else "") + (f"  [{c.problem}]" if c.problem else "")
    )
    if c.search and c.search != ["."]:
        out.append(f"  search          {' '.join(c.search)}")
    if c.options:
        out.append(f"  options         {' '.join(c.options)}")
    out.append(f"  nsswitch hosts  {r.hosts_line or 'no such line'}")
    if r.route is not None:
        out.append(f"  default route   {'yes' if r.route else 'none'}")
    if r.container:
        out.append(f"  running in      {r.container}")
    if r.probes:
        width = max(len(p.server) for p in r.probes)
        out += ["", "  DNS servers, port 53:"]
        for p in r.probes:
            ms = f"  {p.ms} ms" if p.ms is not None else ""
            out.append(f"    {p.server:<{width}}  UDP {p.udp:<11} TCP {p.tcp:<11}{ms}{ROLES[p.role]}".rstrip())
    out += ["", ("OK  " if r.ok else "PROBLEM  ") + r.verdict]
    if r.causes:
        out += ["", "What is going on, and what to do:"]
        for i, cause in enumerate(r.causes, 1):
            out.append(f"  {i}. {cause.title}")
            out += textwrap.wrap(cause.why, 100, initial_indent=" " * 5, subsequent_indent=" " * 5)
            out += [f"       {cmd}" for cmd in cause.check]
    for n in r.notes:
        out += ["", *textwrap.wrap("Note: " + n, 100)]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not sys.platform.startswith("linux"):
        print("resolv-check: only Linux is supported", file=sys.stderr)
        return 2
    try:
        labels = args.name.rstrip(".").encode("idna").split(b".")
    except UnicodeError:
        labels = [b""]
    if not all(labels):
        parser.error(f"'{args.name}' is not a host name")
    report = run(args.name, args.resolv_conf, args.timeout, not args.no_public)
    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))
    return 0 if report.ok else 1
