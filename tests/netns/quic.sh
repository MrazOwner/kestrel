#!/usr/bin/env bash
# QUIC-MVP on a loopback topology (no root):
#   * quic-block drops UDP datagrams to the matched ports;
#   * UDP ipfrag keeps the datagram intact at the server (IP reassembly);
#   * tamper mutates a byte and the server drops the broken datagram.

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
export KESTREL_SOCKET="$work/ctl.sock"
ip link set lo up
payload="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

daemon_pid=""
server_pid=""
cleanup() {
  for pid in "$daemon_pid" "$server_pid"; do
    if [[ -n "$pid" ]]; then kill -9 "$pid" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT

run_mode() {
  local mode="$1"
  local pipeline="$2"
  local dir="$work/$mode"
  mkdir -p "$dir"
  {
    echo "schema_version = 2"
    echo ""
    echo "[strategy.quic]"
    echo "l7 = \"quic\""
    echo "dports = [8443]"
    echo "do = \"$pipeline\""
  } >"$dir/kestrel.toml"

  python3 "$helpers/udp_server.py" 127.0.0.1 8443 "$dir/received.hex" &
  server_pid=$!
  "$binary" -v run --config "$dir/kestrel.toml" >"$dir/daemon.log" 2>&1 &
  daemon_pid=$!
  for _ in $(seq 1 200); do
    if grep -q "kestrel is ready" "$dir/daemon.log" 2>/dev/null; then break; fi
    sleep 0.05
  done
  if ! grep -q "kestrel is ready" "$dir/daemon.log"; then
    echo "FAIL: daemon did not become ready for $mode"
    cat "$dir/daemon.log"
    exit 1
  fi
  python3 "$helpers/udp_client.py" 127.0.0.1 8443 "$payload"
  wait "$server_pid" || true
  server_pid=""
  sleep 0.2
  kill -TERM "$daemon_pid"
  wait "$daemon_pid" || true
  daemon_pid=""

  received="$(cat "$dir/received.hex")"
  case "$mode" in
    block)
      if [[ -n "$received" ]]; then
        echo "FAIL: quic-block delivered the datagram to the server"
        exit 1
      fi
      ;;
    ipfrag)
      if [[ "$received" != "$payload" ]]; then
        echo "FAIL: UDP ipfrag corrupted the datagram: $received"
        exit 1
      fi
      grep -q "udp plan ready" "$dir/daemon.log" || { echo "FAIL: no ipfrag plan"; exit 1; }
      grep -q "ipfrag@" "$dir/daemon.log" || { echo "FAIL: ipfrag plan reason missing"; exit 1; }
      ;;
    tamper)
      if [[ -n "$received" ]]; then
        echo "FAIL: tampered datagram was accepted by the server"
        exit 1
      fi
      grep -q "tamper@" "$dir/daemon.log" || { echo "FAIL: tamper plan reason missing"; exit 1; }
      ;;
  esac
  echo "PASS: $mode"
}

run_mode "block" "quic-block"
run_mode "ipfrag" "ipfrag(abs:16)"
run_mode "tamper" "tamper(abs:16)"
echo "PASS: quic-mvp"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$here/helpers" "$work"
