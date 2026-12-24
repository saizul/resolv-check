# Contributing to resolv-check

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.10 to 3.13.
`bash tests/containers.sh` breaks DNS in throw-away containers and needs Docker.

## Good first issues

- Recognise DNS over TLS in systemd-resolved
- Ask for AAAA records too
- Recognise the DNS server of Podman
- A check for search domains and ndots that slow lookups down

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the tool dependency-free (standard library only).
