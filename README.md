# resolv-check

[![CI](https://github.com/saizul/resolv-check/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/resolv-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Find out **why Linux says `Temporary failure in name resolution`**: which layer is broken, and where to repair it.

It is read-only: it reads the settings, asks each DNS server one question over UDP and TCP, and changes nothing.

| Cause | How it is recognised |
| --- | --- |
| `/etc/resolv.conf` missing, a dead link, empty or unreadable | the file itself |
| `systemd-resolved` not running | `127.0.0.53` is configured, but nothing answers there |
| The servers behind `systemd-resolved` are silent | the stub answers, its upstream servers do not |
| Wrong or dead DNS server | it is silent, a public server answers |
| A firewall drops port 53 | no DNS server answers, HTTPS by address works |
| UDP blocked, TCP open | the same server answers over TCP only |
| No network at all | no default route, or nothing answers by address |
| First server dead, second fine | every lookup waits for the first one |
| `nsswitch.conf` without `dns` | the `hosts:` line |
| Docker's DNS cannot reach its servers | `127.0.0.11` is configured and gives no answer |

## Install

```bash
pipx install git+https://github.com/saizul/resolv-check
# or
pip install git+https://github.com/saizul/resolv-check
```

Python 3.10+, standard library only, Linux only.

A machine without DNS cannot install anything by name. Copy the folder `src/resolv_check` to it (with `scp`, by address)
and run `python3 -m resolv_check` in the folder above it.

## Usage

```bash
resolv-check
resolv-check api.example.org
resolv-check --resolv-conf ./new-resolv.conf   # test other servers before you use them
```

| Option | Meaning |
| --- | --- |
| `--resolv-conf FILE` | test the servers in this file; the system lookup is skipped |
| `--timeout SEC` | wait per question (default: 3) |
| `--no-public` | do not contact 1.1.1.1 and 8.8.8.8 to compare |
| `--json` | machine-readable output |

Exit codes: `0` no problem found, `1` problem found, `2` bad arguments or not Linux.

## Example

A container started with a DNS server that does not exist:

```text
resolv-check 0.1.0: example.com

  system lookup   Temporary failure in name resolution (20024 ms)
  resolv.conf     /etc/resolv.conf
  nsswitch hosts  files dns
  default route   yes
  running in      docker

  DNS servers, port 53:
    192.0.2.1  UDP timeout     TCP timeout
    1.1.1.1    UDP answer      TCP answer       10 ms  (public, to compare)
    8.8.8.8    UDP answer      TCP answer       4 ms  (public, to compare)

PROBLEM  The configured DNS server does not answer.

What is going on, and what to do:
  1. The configured DNS server does not answer
     No reply from 192.0.2.1. A public server does answer from here, so the network is fine and the
     address is wrong, down or only reachable from another network (a VPN, for example).
       docker run --dns 1.1.1.1 ...   # or dns: in compose.yaml
```

## Limits

- If your own servers do not answer over UDP, the tool asks 1.1.1.1 and 8.8.8.8 for the same name, and may open one
  connection to them on port 443. Use `--no-public` for internal names or closed networks.
- It checks port 53. DNS over TLS or HTTPS, as systemd-resolved can use, is seen only through the local stub.
- It asks for an IPv4 address (A record) only.
- Alpine Linux uses musl, which reads `resolv.conf` a little differently and ignores `nsswitch.conf`.
- Docker's own DNS server is recognised at `127.0.0.11`, Podman's is treated like any other server.

## Related

- [nxdomain-check](https://github.com/saizul/nxdomain-check): find out why a domain does not exist
- [dns-propagation](https://github.com/saizul/dns-propagation): compare public DNS servers after a change
- [port-in-use](https://github.com/saizul/port-in-use): find out who holds a port

## License

MIT, by [Saizul Amin](https://saizul.com/).
