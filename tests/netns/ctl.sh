#!/usr/bin/env bash
# Verifies the diagnostics path end-to-end without root: the daemon serves the
# control socket and writes an annotated pcapng plus a blackbox JSONL dump.
#
#   * kestrel status --json reports state=ready and counters
#   * kestrel dump --last shows the recorded strategy decision
#   * SIGUSR2 writes <capture>.blackbox.jsonl
#   * the pcapng file starts with the Section Header Block magic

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
cleanup() {
  for pid in "$daemon_pid" "$server_pid"; do
    if [[ -n "$pid" ]]; then kill -9 "$pid" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT

python3 "$helpers/server.py" 127.0.0.1 8443 "$work/server-received.hex" &
server_pid=$!

"$binary" -v run --capture "$work/capture.pcapng" --capture-ring 32 >"$work/daemon.log" 2>&1 &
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
if ! grep -q "capture enabled" "$work/daemon.log"; then
  echo "FAIL: capture was not enabled"
  grep -i capture "$work/daemon.log" || true
  exit 1
fi

python3 "$helpers/client.py" 127.0.0.1 8443 split.example "$work/client-sent.hex"
wait "$server_pid" || true
server_pid=""
sleep 0.3

status_json="$("$binary" status --json)"
if ! grep -q "\"state\":\"ready\"" <<<"$status_json"; then
  echo "FAIL: status did not report ready: $status_json"
  exit 1
fi
if ! grep -q "\"counters\"" <<<"$status_json"; then
  echo "FAIL: status has no counters: $status_json"
  exit 1
fi

dump_text="$("$binary" dump --last 10)"
if ! grep -q "strategy_applied" <<<"$dump_text"; then
  echo "FAIL: dump has no strategy decision: $dump_text"
  exit 1
fi

kill -USR2 "$daemon_pid"
sleep 0.3
if [[ ! -s "$work/capture.pcapng.blackbox.jsonl" ]]; then
  echo "FAIL: SIGUSR2 did not write the blackbox JSONL"
  exit 1
fi
if ! grep -q "strategy_applied" "$work/capture.pcapng.blackbox.jsonl"; then
  echo "FAIL: blackbox has no strategy decision"
  cat "$work/capture.pcapng.blackbox.jsonl"
  exit 1
fi

kill -TERM "$daemon_pid"
wait "$daemon_pid" || true
daemon_pid=""

if [[ ! -s "$work/capture.pcapng" ]]; then
  echo "FAIL: pcapng capture is empty"
  exit 1
fi
magic="$(head -c 4 "$work/capture.pcapng" | od -An -tx1 | tr -d " \n")"
if [[ "$magic" != "0a0d0d0a" ]]; then
  echo "FAIL: pcapng magic is $magic, expected 0a0d0d0a"
  exit 1
fi

echo "PASS: status/dump/capture/blackbox ok ($(stat -c %s "$work/capture.pcapng") bytes captured)"
'

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
kestrel_netns_run "$body" "$binary" "$here/helpers" "$work"
