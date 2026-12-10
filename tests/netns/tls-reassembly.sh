#!/usr/bin/env bash
# HOLD/replay test: a TLS ClientHello split across three TCP segments must be
# reassembled by the daemon, classified by SNI, matched to a strategy, and all
# held packets must be released so the server receives the full hello.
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
  sleep 0.05
done

python3 - "$work" <<PY
import struct
import sys
import threading
import time
import socket

work = sys.argv[1]

def client_hello(server_name: str, padding: int) -> bytes:
    extensions = b""
    name = server_name.encode()
    sni_list = b"\x00" + struct.pack("!H", len(name)) + name
    extensions += struct.pack("!HH", 0, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
    if padding:
        extensions += struct.pack("!HH", 21, padding) + b"\x00" * padding
    body = b"\x03\x03" + b"\x5a" * 32 + b"\x00"
    body += struct.pack("!H", 4) + b"\x13\x01\x13\x02"
    body += b"\x01\x00"
    body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

hello = client_hello("custom.example", 900)
received = bytearray()

def server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Advertise a small MSS so the ClientHello is delivered in several
    # back-to-back segments, like on a real path with a 400-byte MSS.
    listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 400)
    listener.bind(("127.0.0.1", 8443))
    listener.listen(1)
    conn, _ = listener.accept()
    while True:
        data = conn.recv(65536)
        if not data:
            break
        received.extend(data)
    conn.close()
    listener.close()

thread = threading.Thread(target=server, daemon=True)
thread.start()
time.sleep(0.1)

client = socket.socket()
client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
client.connect(("127.0.0.1", 8443))
# Send back-to-back; the peer MSS splits it into several segments that reach
# the queue within microseconds, exactly like a split ClientHello in the wild.
client.sendall(hello)
client.close()
thread.join(timeout=5)

if len(received) != len(hello):
    raise SystemExit(f"FAIL: server received {len(received)} of {len(hello)} bytes")

with open(work + "/client-result.txt", "w") as handle:
    handle.write("client: ok\n")
PY

sleep 0.3
kill -USR1 "$pid"
sleep 0.2

if ! grep -q "strategy selected" "$work/daemon.log"; then
  echo "FAIL: no strategy was selected after ClientHello reassembly"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "host=custom.example" "$work/daemon.log"; then
  echo "FAIL: SNI was not extracted from the reassembled ClientHello"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "hello_ok=1" "$work/daemon.log"; then
  echo "FAIL: hello_ok counter is not 1"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "held_total=[1-9]" "$work/daemon.log"; then
  echo "FAIL: the ClientHello was not held across segments"
  cat "$work/daemon.log"
  exit 1
fi
if grep -q "hold_timeouts=[1-9]" "$work/daemon.log"; then
  echo "FAIL: HOLD timed out on a fast handshake"
  cat "$work/daemon.log"
  exit 1
fi
if grep -q "gap_aborts=[1-9]" "$work/daemon.log"; then
  echo "FAIL: reassembly reported a sequence gap"
  cat "$work/daemon.log"
  exit 1
fi

kill -TERM "$pid"
wait "$pid" || true
if nft list table inet kestrel >/dev/null 2>&1; then
  echo "FAIL: nftables table left behind after shutdown"
  exit 1
fi
echo "PASS: split ClientHello reassembled, SNI matched, held packets released"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$work"
