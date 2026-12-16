#!/usr/bin/env bash
# Host-side tlsrec test (run as root on the real init-user-namespace host).
# Uses alternate queues 2/3 and table ktlsrec, so the running kestrel.service
# on queues 0/1 can stay up. Run: sudo bash scripts/tlsrec-host-test.sh build/release/kestrel
set -euo pipefail
binary="$(realpath "${1:-build/release/kestrel}")"
work="$(mktemp -d)"
cleanup() { [ -n "${pid:-}" ] && kill -9 "$pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
ip link set lo up
cat >"$work/tlsrec.toml" <<'CFG'
schema_version = 2
table = "ktlsrec"
queue_out = 2
queue_in = 3
fail_open = true
log_level = "info"

[strategy.tlsrec]
l7 = "tls"
dports = [8443]
do = "tlsrec(at=sni)"
CFG
"$binary" run --config "$work/tlsrec.toml" >"$work/daemon.log" 2>&1 &
pid=$!
for _ in $(seq 1 200); do grep -q "kestrel is ready" "$work/daemon.log" 2>/dev/null && break; sleep 0.05; done
if ! grep -q "kestrel is ready" "$work/daemon.log"; then echo "daemon failed"; cat "$work/daemon.log"; exit 1; fi
python3 - "$work" <<'PY'
import socket, struct, sys, threading, time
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

hello = client_hello("www.youtube.com", 1400)
response = bytes((i * 37) & 0xff for i in range(200000))
server_result = {}

def server():
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 8443))
    ls.listen(1)
    conn, _ = ls.accept()
    conn.settimeout(5)
    data = bytearray()
    try:
        while len(data) < len(hello) + 5:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data.extend(chunk)
            # Wait for the split hello: first record + second record.
            if len(data) >= 5:
                r1 = struct.unpack("!H", data[3:5])[0] + 5
                if len(data) >= r1 + 5:
                    r2 = struct.unpack("!H", data[r1+3:r1+5])[0] + 5
                    if len(data) >= r1 + r2:
                        break
    except Exception as exc:
        server_result["error"] = repr(exc)
    server_result["hello"] = bytes(data)
    try:
        conn.sendall(response)
    except Exception as exc:
        server_result["send_error"] = repr(exc)
    time.sleep(0.2)
    conn.close(); ls.close()

th = threading.Thread(target=server, daemon=True); th.start(); time.sleep(0.1)
c = socket.socket(); c.settimeout(8); c.connect(("127.0.0.1", 8443))
c.sendall(hello)
got = bytearray()
try:
    while len(got) < len(response):
        chunk = c.recv(65536)
        if not chunk: break
        got.extend(chunk)
except Exception as exc:
    print("client recv error:", repr(exc))
c.close(); th.join(timeout=8)

rec = server_result.get("hello", b"")
ok_records = False
if len(rec) >= 10:
    l1 = struct.unpack("!H", rec[3:5])[0]
    r1 = l1 + 5
    if len(rec) >= r1 + 5:
        l2 = struct.unpack("!H", rec[r1+3:r1+5])[0]
        ok_records = (rec[0] == 22 and rec[1] == 3 and rec[r1] == 22 and rec[r1+1] == 3 and r1 + 5 + l2 == len(rec))
print(f"server_hello_bytes={len(rec)} expected={len(hello)+5} two_records={ok_records}")
print(f"client_got={len(got)} expected={len(response)} match={got == response}")
if "error" in server_result: print("server_error", server_result["error"])
if "send_error" in server_result: print("server_send_error", server_result["send_error"])
if not ok_records or got != response:
    print("FAIL")
else:
    print("PASS tlsrec seq/ack translation e2e")
PY
sleep 0.2
echo "=== daemon log ==="; cat "$work/daemon.log" | tail -40; echo "=== nft ==="; nft list table inet ktlsrec 2>&1 | head -30
