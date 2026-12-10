#!/usr/bin/env bash
# Crash-safety test:
#   1. kill -9 leaves stale nftables rules (expected);
#   2. because the queue has `bypass`, traffic keeps flowing without a listener
#      (a crashed daemon must never blackhole the network);
#   3. the next start removes the stale table and works again.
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

"$binary" run >"$work/first.log" 2>&1 &
pid=$!
# Wait for readiness via the log, not via the table: a stale table from an
# earlier run would satisfy a table-based wait immediately.
for _ in $(seq 1 200); do
  if grep -q "kestrel is ready" "$work/first.log" 2>/dev/null; then break; fi
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  sleep 0.05
done

kill -9 "$pid"
wait "$pid" 2>/dev/null || true

if ! nft list table inet kestrel >/dev/null 2>&1; then
  echo "FAIL: table disappeared after kill -9 (expected stale rules)"
  exit 1
fi

# With the queue marked `bypass`, the kernel accepts packets when no listener
# is bound, so a crash must not blackhole traffic.
python3 - <<PY
import socket
import time

start = time.time()
sock = socket.socket()
sock.settimeout(2.0)
try:
    sock.connect(("127.0.0.1", 443))
except ConnectionRefusedError:
    pass
except TimeoutError:
    raise SystemExit("FAIL: traffic was blackholed after a crash")
finally:
    sock.close()

if time.time() - start > 1.5:
    raise SystemExit("FAIL: connection did not fail fast after a crash")
PY

"$binary" run >"$work/second.log" 2>&1 &
pid2=$!
cleanup() { kill -9 "$pid2" 2>/dev/null || true; }
trap cleanup EXIT

for _ in $(seq 1 200); do
  if grep -q "kestrel is ready" "$work/second.log" 2>/dev/null; then break; fi
  if ! kill -0 "$pid2" 2>/dev/null; then break; fi
  sleep 0.05
done
if ! grep -q "kestrel is ready" "$work/second.log" 2>/dev/null; then
  echo "FAIL: restarted daemon did not become ready"
  cat "$work/second.log"
  exit 1
fi
table_ok=0
for _ in $(seq 1 40); do
  if nft list table inet kestrel 2>/dev/null | grep -q "queue flags bypass to 0"; then
    table_ok=1
    break
  fi
  sleep 0.05
done
if [[ "$table_ok" != 1 ]]; then
  echo "FAIL: restart did not install a fresh table"
  cat "$work/second.log"
  exit 1
fi

kill -TERM "$pid2"
wait "$pid2" || true

if nft list table inet kestrel >/dev/null 2>&1; then
  echo "FAIL: stale table left after restart + shutdown"
  exit 1
fi

echo "PASS: crash does not blackhole traffic (bypass); restart cleans stale rules"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$work"
