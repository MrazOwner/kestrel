#!/usr/bin/env bash
# Stage 2 invariant: a fake built from the real ClientHello (source=real-ch)
# must carry the substituted SNI, be visible to DPI, and still never reach the
# server.
#
# Same three-namespace topology as fake-not-delivered; the daemon runs from a
# config file (v2 schema) so the fake uses the real captured ClientHello with
# sni=fake.example and TTL=1.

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
helpers="$2"
work="$3"
ip link set lo up

daemon_pid=""
router_pid=""
server_pid=""
server_app_pid=""
capture_client_pid=""
capture_server_pid=""
cleanup() {
  for pid in "$daemon_pid" "$server_app_pid" "$capture_client_pid" "$capture_server_pid" "$router_pid" "$server_pid"; do
    if [[ -n "$pid" ]]; then kill -9 "$pid" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT

unshare -n -- sleep 60 & router_pid=$!
unshare -n -- sleep 60 & server_pid=$!
sleep 0.3

ip link add vc0 type veth peer name vr0
ip link set vr0 netns "$router_pid"
ip link add rs0 type veth peer name vs0
ip link set rs0 netns "$router_pid"
ip link set vs0 netns "$server_pid"

ip addr add 10.0.0.1/24 dev vc0
ip link set vc0 up
ip route add 10.0.1.0/24 via 10.0.0.2

nsenter -t "$router_pid" -n ip link set vr0 up
nsenter -t "$router_pid" -n ip link set rs0 up
nsenter -t "$router_pid" -n ip addr add 10.0.0.2/24 dev vr0
nsenter -t "$router_pid" -n ip addr add 10.0.1.1/24 dev rs0
nsenter -t "$router_pid" -n sysctl -q -w net.ipv4.ip_forward=1

nsenter -t "$server_pid" -n ip link set lo up
nsenter -t "$server_pid" -n ip link set vs0 up
nsenter -t "$server_pid" -n ip addr add 10.0.1.2/24 dev vs0
nsenter -t "$server_pid" -n ip route add default via 10.0.1.1

ping -c 1 -W 2 10.0.1.2 >/dev/null

nsenter -t "$server_pid" -n python3 "$helpers/capture.py" vs0 8443 "$work/server-capture.json" 6 &
capture_server_pid=$!
python3 "$helpers/capture.py" vc0 8443 "$work/client-capture.json" 6 &
capture_client_pid=$!

nsenter -t "$server_pid" -n python3 "$helpers/server.py" 10.0.1.2 8443 "$work/server-received.hex" &
server_app_pid=$!

{
  echo "schema_version = 2"
  echo "fake_ttl = 1"
  echo ""
  echo "[strategy.real]"
  echo "l7 = \"tls\""
  echo "dports = [8443]"
  echo "do = \"split(at=sni) -> fake(source=real-ch, sni=fake.example, fool=ttl+badsum+badseq)\""
} >"$work/kestrel.toml"
"$binary" -v run --config "$work/kestrel.toml" >"$work/daemon.log" 2>&1 &
daemon_pid=$!
for _ in $(seq 1 200); do
  if grep -q "kestrel is ready" "$work/daemon.log" 2>/dev/null; then break; fi
  sleep 0.05
done
if ! grep -q "kestrel is ready" "$work/daemon.log"; then
  echo "FAIL: daemon did not become ready"
  cat "$work/daemon.log"
  exit 1
fi

python3 "$helpers/client.py" 10.0.1.2 8443 split.example "$work/client-sent.hex"

wait "$server_app_pid" || true
wait "$capture_client_pid" || true
wait "$capture_server_pid" || true
sleep 0.2

kill -USR1 "$daemon_pid"
sleep 0.2
kill -TERM "$daemon_pid"
wait "$daemon_pid" || true

python3 "$helpers/verify_fake.py" "$work" fake.example
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$here/helpers" "$work"
