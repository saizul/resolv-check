# Changelog

## 0.1.0 - 2026-12-24

First public release.

- Reads resolv.conf, nsswitch.conf and the default route, and asks each server over UDP and TCP
- Names the broken layer: settings, systemd-resolved, DNS server, firewall, network or Docker DNS
- Tests the servers in another file with `--resolv-conf`
- JSON output and exit codes for scripts
