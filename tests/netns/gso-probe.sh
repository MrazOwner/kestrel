#!/usr/bin/env bash
# Empirical GSO probe: on a bulk TCP send the kernel hands NFQUEUE aggregated
# super-packets (way above the MTU), not one packet per segment. This test
# proves the packets layer handles them without truncation-related failures.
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

"$binary" -vv run >"$work/daemon.log" 2>&1 &
pid=$!
cleanup() { kill -9 "$pid" 2>/dev/null || true; }
trap cleanup EXIT

for _ in $(seq 1 200); do
  if grep -q "kestrel is ready" "$work/daemon.log" 2>/dev/null; then break; fi
  sleep 0.05
done

python3 - <<PY
import socket
import threading
import time

def server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 8443))
    listener.listen(1)
    conn, _ = listener.accept()
    while True:
        if not conn.recv(262144):
            break
    conn.close()
    listener.close()

thread = threading.Thread(target=server, daemon=True)
thread.start()
time.sleep(0.1)

client = socket.socket()
client.connect(("127.0.0.1", 8443))
client.sendall(b"x" * 400000)
client.close()
thread.join(timeout=3)
PY

sleep 0.3
kill -USR1 "$pid"
sleep 0.2

if ! grep -q "packets_parsed=[1-9]" "$work/daemon.log"; then
  echo "FAIL: no packets were parsed"
  cat "$work/daemon.log"
  exit 1
fi
if grep -q "malformed=[1-9]" "$work/daemon.log"; then
  echo "FAIL: parser reported malformed packets on a healthy TCP transfer"
  cat "$work/daemon.log"
  exit 1
fi

# At least one observed packet must be much larger than the loopback MTU: that
# is the aggregated GSO super-packet this test exists for.
largest="$(grep -oE "len=[0-9]+" "$work/daemon.log" | cut -d= -f2 | sort -n | tail -1)"
if [[ -z "${largest}" || "${largest}" -le 1500 ]]; then
  echo "FAIL: expected a GSO aggregate larger than the MTU, saw len=${largest:-none}"
  cat "$work/daemon.log"
  exit 1
fi

kill -TERM "$pid"
wait "$pid" || true
echo "PASS: GSO aggregates parsed (largest observed len=${largest}), no malformed packets"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$work"
