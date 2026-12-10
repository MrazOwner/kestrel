#!/usr/bin/env bash
# Pass-through test: the daemon installs its rules, both queues observe real
# packets, and a clean shutdown removes the table.
#
# Runs in an isolated user+network namespace (no root, no host changes).

set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/netns/lib.sh
source "$here/lib.sh"

binary="$(realpath "${1:-build/debug/kestrel}")"
kestrel_netns_require
kestrel_netns_require_binary "$binary"

body='
set -euo pipefail
binary="$1"
work="$2"
ip link set lo up

"$binary" -v run >"$work/daemon.log" 2>&1 &
pid=$!
cleanup() { kill -9 "$pid" 2>/dev/null || true; }
trap cleanup EXIT

for _ in $(seq 1 200); do
  if grep -q "kestrel is ready" "$work/daemon.log" 2>/dev/null; then break; fi
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  sleep 0.05
done
if ! grep -q "kestrel is ready" "$work/daemon.log" 2>/dev/null; then
  echo "FAIL: daemon did not become ready"
  cat "$work/daemon.log"
  exit 1
fi

if ! nft list table inet kestrel 2>/dev/null | grep -q "queue flags bypass to 0"; then
  echo "FAIL: egress queue rule was not installed"
  cat "$work/daemon.log"
  exit 1
fi
if ! nft list table inet kestrel 2>/dev/null | grep -q "queue flags bypass to 1"; then
  echo "FAIL: ingress queue rule was not installed"
  cat "$work/daemon.log"
  exit 1
fi

python3 - <<PY
import socket
for port in (443, 8443, 80):
    sock = socket.socket()
    sock.settimeout(0.3)
    try:
        sock.connect(("127.0.0.1", port))
    except OSError:
        pass
    finally:
        sock.close()
PY

sleep 0.2
kill -USR1 "$pid"
sleep 0.2

if ! grep -q "packets_out=[1-9]" "$work/daemon.log"; then
  echo "FAIL: no packets reached the egress queue"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "packets_in=[1-9]" "$work/daemon.log"; then
  echo "FAIL: no packets reached the ingress queue"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "packets_parsed=[1-9]" "$work/daemon.log"; then
  echo "FAIL: packets were not parsed by the packets layer"
  cat "$work/daemon.log"
  exit 1
fi
if grep -q "malformed=[1-9]" "$work/daemon.log"; then
  echo "FAIL: real traffic was reported as malformed"
  cat "$work/daemon.log"
  exit 1
fi

kill -TERM "$pid"
wait "$pid" || true

if nft list table inet kestrel >/dev/null 2>&1; then
  echo "FAIL: nftables table left behind after shutdown"
  exit 1
fi

echo "PASS: pass-through, both queues observed packets, table removed on stop"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$work"
