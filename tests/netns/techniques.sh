#!/usr/bin/env bash
# Stage-3 techniques on a loopback topology (no root, no router):
#   * tlsrec: on-path record split; the server receives two valid TLS records
#     (+5 bytes), while client-side ACK translation is only exercised by unit
#     tests here (NFQUEUE mangle is refused in user namespaces);
#   * oob: the out-of-window URG byte does not enter the server stream;
#   * fake: the client-side fake has the requested mutations (no ACK flag and a
#     TCP timestamp option) while the server still gets the real ClientHello.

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

daemon_pid=""
server_pid=""
capture_pid=""
cleanup() {
  for pid in "$daemon_pid" "$server_pid" "$capture_pid"; do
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
    echo "fake_ttl = 1"
    echo ""
    echo "[strategy.test]"
    echo "l7 = \"tls\""
    echo "dports = [8443]"
    echo "do = \"$pipeline\""
  } >"$dir/kestrel.toml"

  python3 "$helpers/server.py" 127.0.0.1 8443 "$dir/server-received.hex" &
  server_pid=$!
  python3 "$helpers/capture.py" lo 8443 "$dir/client-capture.json" 6 &
  capture_pid=$!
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

  python3 "$helpers/client.py" 127.0.0.1 8443 split.example "$dir/client-sent.hex"
  wait "$server_pid" || true
  server_pid=""
  wait "$capture_pid" || true
  capture_pid=""
  sleep 0.2
  kill -TERM "$daemon_pid"
  wait "$daemon_pid" || true
  daemon_pid=""

  cp "$dir/client-sent.hex" "$work/client-sent.hex"
  cp "$dir/server-received.hex" "$work/server-received.hex"
  cp "$dir/client-capture.json" "$work/client-capture.json"
  python3 "$helpers/verify_techniques.py" "$work" "$mode"
}

run_mode "tlsrec" "tlsrec(at=sni) -> fake(fool=ttl+badsum+badseq)"
run_mode "oob" "oob(pattern=41) -> fake(fool=ttl+badsum+badseq)"
run_mode "fake" "split(at=sni) -> fake(fool=ttl+badsum+badseq+ts+datanoack+badack)"
echo "PASS: stage-3 techniques"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$here/helpers" "$work"
