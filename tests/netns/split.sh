#!/usr/bin/env bash
# Split test: the daemon must replace the first TLS data packet with several
# smaller segments (DROP + RAW). The test captures packets on loopback and
# checks that the server receives the full ClientHello and that the wire shows
# at least two data segments whose bytes concatenate to the original hello.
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
import socket
import struct
import sys
import threading
import time

work = sys.argv[1]

def client_hello(server_name: str) -> bytes:
    name = server_name.encode()
    sni_list = b"\x00" + struct.pack("!H", len(name)) + name
    extensions = struct.pack("!HH", 0, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x5a" * 32 + b"\x00"
    body += struct.pack("!H", 4) + b"\x13\x01\x13\x02"
    body += b"\x01\x00"
    body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

hello = client_hello("split.example")
received = bytearray()
captured = {}

def capture():
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sock.bind(("lo", 0))
    sock.settimeout(2.0)
    try:
        while True:
            frame = sock.recv(65535)
            offset = 14 if len(frame) >= 14 and frame[12:14] == b"\x08\x00" else 0
            if len(frame) < offset + 20:
                continue
            if (frame[offset] >> 4) != 4:
                continue
            ihl = (frame[offset] & 0x0F) * 4
            if frame[offset + 9] != 6:
                continue
            total = (frame[offset + 2] << 8) | frame[offset + 3]
            tcp = offset + ihl
            if len(frame) < tcp + 20:
                continue
            sport = (frame[tcp] << 8) | frame[tcp + 1]
            dport = (frame[tcp + 2] << 8) | frame[tcp + 3]
            seq = struct.unpack("!I", frame[tcp + 4:tcp + 8])[0]
            tcphl = (frame[tcp + 12] >> 4) * 4
            payload = frame[tcp + tcphl:offset + total]
            if dport == 8443 and payload:
                captured[seq] = payload
    except socket.timeout:
        pass
    finally:
        sock.close()

def server():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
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

capture_thread = threading.Thread(target=capture, daemon=True)
capture_thread.start()
server_thread = threading.Thread(target=server, daemon=True)
server_thread.start()
time.sleep(0.1)

client = socket.socket()
client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
client.connect(("127.0.0.1", 8443))
client.sendall(hello)
client.close()
server_thread.join(timeout=5)
time.sleep(0.2)
capture_thread.join(timeout=2)

if bytes(received) != hello:
    raise SystemExit(f"FAIL: server received {len(received)} of {len(hello)} bytes")

segments = [captured[seq] for seq in sorted(captured)]
stream = b"".join(segments)
if stream != hello:
    detail = ", ".join(f"{seq}:{len(payload)}" for seq, payload in sorted(captured.items()))
    raise SystemExit(f"FAIL: wire stream is {len(stream)} bytes, hello is {len(hello)} segments=[{detail}]")
if len(segments) < 2:
    raise SystemExit(f"FAIL: expected a split into 2+ segments, saw {len(segments)}")
if max(len(segment) for segment in segments) >= len(hello):
    raise SystemExit("FAIL: one segment still carries the whole hello (original was not dropped)")

with open(work + "/client-result.txt", "w") as handle:
    handle.write(f"client: ok segments={len(segments)}\n")
PY

sleep 0.3
kill -USR1 "$pid"
sleep 0.2

if ! grep -q "split plan ready" "$work/daemon.log"; then
  echo "FAIL: no split plan was built"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "split plan executed" "$work/daemon.log"; then
  echo "FAIL: split plan was not executed"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "emissions_sent=2" "$work/daemon.log"; then
  echo "FAIL: expected 2 emitted segments"
  cat "$work/daemon.log"
  exit 1
fi
if ! grep -q "split_plans=1" "$work/daemon.log"; then
  echo "FAIL: split_plans counter is not 1"
  cat "$work/daemon.log"
  exit 1
fi

kill -TERM "$pid"
wait "$pid" || true
if nft list table inet kestrel >/dev/null 2>&1; then
  echo "FAIL: nftables table left behind after shutdown"
  exit 1
fi
echo "PASS: ClientHello split into 2 segments via DROP+RAW, server received it intact"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$work"
