#!/usr/bin/env bash
# Breaks name resolution in throw-away containers and compares the cause that resolv-check names.
# usage: bash tests/containers.sh        (needs Docker and internet access)
set -euo pipefail
cd "$(dirname "$0")/.."
image=python:3.13-slim
failed=0

try() { # expected kinds, setup command, docker options...
  local expected=$1 setup=$2
  shift 2
  local got
  got=$(docker run --rm -v "$PWD/src:/src:ro" -e PYTHONPATH=/src -e PYTHONDONTWRITEBYTECODE=1 "$@" "$image" \
    sh -c "$setup; python -m resolv_check --timeout 2 --json || true" |
    python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["lookup"], *[c["kind"] for c in r["causes"]])')
  if [ "$got" = "$expected" ]; then echo "ok    $expected"; else echo "FAIL  expected '$expected', got '$got'"; failed=1; fi
}

docker pull -q "$image"
docker network create resolv-check-test >/dev/null
trap 'docker network rm resolv-check-test >/dev/null' EXIT

try "ok" true
try "ok" true --network resolv-check-test
try "temporary wrong-server" true --dns 192.0.2.1
try "temporary docker-upstream" true --network resolv-check-test --dns 192.0.2.1
try "temporary no-network" true --network none
try "temporary no-nameserver" "echo '# empty' > /etc/resolv.conf"
try "temporary closed" "echo 'nameserver 127.0.0.1' > /etc/resolv.conf"
try "unknown-name nsswitch" "echo 'hosts: files' > /etc/nsswitch.conf"
try "ok first-server" "(echo 'nameserver 192.0.2.1'; cat /etc/resolv.conf) > /tmp/r; cat /tmp/r > /etc/resolv.conf"
exit $failed
