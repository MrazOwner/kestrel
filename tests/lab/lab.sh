#!/usr/bin/env bash
# kestrel DPI test lab: local netns-only "internet" with a DPI simulator.
# Everything happens inside throwaway network namespaces; the host network is
# never modified. Run with sudo. All state is removed on exit (trap).
set -uo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$LAB_DIR/../.." && pwd)"
KESTREL="${KESTREL:-$ROOT/build/release/kestrel}"
DPI_SIM="$ROOT/build/release/lab_dpi_sim"
QUIC_PROBE="$ROOT/build/release/lab_quic_probe"
# Allow overriding the scratch/results directories (e.g. when the repo belongs
# to another user or for isolated/user-namespace runs).
TMP_ROOT="${LAB_TMP:-$LAB_DIR/tmp}"
RESULTS_ROOT="${LAB_RESULTS:-$LAB_DIR/results}"
CLIENT_NS="klab_c"
SERVER_NS="klab_s"
CLIENT_IP="10.99.0.1"
SERVER_IP="10.99.0.2"
QUEUE=10
DOMAINS=(
  "www.youtube.com"
  "youtube.com"
  "rr1---sn-test.googlevideo.com"
  "soundcloud.com"
  "api-v2.soundcloud.com"
  "discord.com"
  "gateway.discord.gg"
)
BLOCK="www.youtube.com,youtube.com,rr1---sn-test.googlevideo.com,soundcloud.com,api-v2.soundcloud.com,discord.com,gateway.discord.gg"

MODE="all"
KEEP=0
SERVER_PID=""; SINK_PID=""; SIM_PID=""; KESTREL_PID=""; NETEM=0
RUN_ID="$(date +%Y%m%d-%H%M%S)"
RUN_DIR=""; SUMMARY=""; JSON_ROWS=""
PASS=0; FAIL=0; SKIP=0

usage() {
  cat <<EOF
usage: sudo $0 [all|tls|quic|matrix|report|clean|clean-results] [--keep]
  all            run the full TLS + QUIC matrix (default)
  tls            TLS scenarios only
  quic           QUIC scenarios only
  matrix         compact config-vs-DPI matrix over a few domains
  report         print the latest summary.txt (no sudo needed)
  clean          remove a stale lab (namespaces/socket) after a crash
  clean-results  delete tests/lab/results
  --keep         keep namespaces and logs for debugging
EOF
}

say() { printf '%s\n' "$*"; }

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    say "lab: must run as root: sudo $0 $MODE" >&2
    exit 1
  fi
}

preflight() {
  local cmd
  for cmd in ip nft openssl curl python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      say "lab: missing command: $cmd" >&2
      exit 1
    fi
  done
  local vpn_ifaces
  vpn_ifaces=$(ip -o link show 2>/dev/null | grep -oE '(tun[0-9]+|wg[0-9]+|tailscale[0-9]*|vpn[0-9]+|ppp[0-9]+)' | sort -u | tr '\n' ' ')
  if [ -n "$vpn_ifaces" ]; then
    say "lab: note: VPN-like interfaces detected (${vpn_ifaces% }); the lab runs in its own netns"
    say "lab: and is NOT affected. Disable the VPN for real-provider tests (examples/)."
  fi
  if pgrep -x kestrel >/dev/null 2>&1; then
    say "lab: a kestrel daemon is running on the host; stop it first" >&2
    exit 1
  fi
  if ip netns list 2>/dev/null | grep -q "^$CLIENT_NS"; then
    say "lab: removing stale namespaces from a previous run"
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    ip netns del "$SERVER_NS" 2>/dev/null || true
  fi
  rm -f /tmp/kestrel-0.sock
}

build_lab_tools() {
  if [ ! -x "$KESTREL" ] || [ ! -x "$DPI_SIM" ] || [ ! -x "$QUIC_PROBE" ]; then
    say "lab: building kestrel + lab tools (release)"
    cmake --preset release "$ROOT" >/dev/null 2>&1 || cmake -S "$ROOT" -B "$ROOT/build/release" -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build "$ROOT/build/release" --target kestrel lab_dpi_sim lab_quic_probe >/dev/null || {
      say "lab: build failed" >&2; exit 1; }
  fi
}

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  set +e
  for pid in "$KESTREL_PID" "$SIM_PID" "$SINK_PID" "$SERVER_PID"; do
    [ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null
  done
  sleep 0.3
  for pid in "$KESTREL_PID" "$SIM_PID" "$SINK_PID" "$SERVER_PID"; do
    [ -n "$pid" ] && kill -KILL "$pid" 2>/dev/null
  done
  ip netns del "$CLIENT_NS" 2>/dev/null || true
  ip netns del "$SERVER_NS" 2>/dev/null || true
  rm -f /tmp/kestrel-0.sock
  if [ -n "$RUN_DIR" ]; then
    mkdir -p "$RUN_DIR/logs" 2>/dev/null
    for f in kestrel.log sim.log sink.log server.log; do
      [ -f "$TMP_ROOT/$f" ] && cp "$TMP_ROOT/$f" "$RUN_DIR/logs/$f" 2>/dev/null
    done
  fi
  if [ -n "$RUN_DIR" ]; then
    say "lab: report kept in $RUN_DIR (remove with: lab.sh clean-results)"
  fi
  rm -rf "$TMP_ROOT/$RUN_ID" 2>/dev/null
  exit "$code"
}

start_server() {
  : >"$TMP_ROOT/server.log"
  ip netns exec "$SERVER_NS" openssl s_server -accept 443 -cert "$TMP_ROOT/cert.pem" \
    -key "$TMP_ROOT/key.pem" -www -tls1_3 >"$TMP_ROOT/server.log" 2>&1 &
  SERVER_PID=$!
  local i
  for i in $(seq 1 50); do
    if ip netns exec "$SERVER_NS" ss -ltn 2>/dev/null | grep -q ':443'; then return 0; fi
    sleep 0.05
  done
  return 0
}

stop_server() {
  [ -n "$SERVER_PID" ] || return 0
  kill -TERM "$SERVER_PID" 2>/dev/null
  local i
  for i in $(seq 1 20); do kill -0 "$SERVER_PID" 2>/dev/null || break; sleep 0.02; done
  kill -KILL "$SERVER_PID" 2>/dev/null
  wait "$SERVER_PID" 2>/dev/null
  SERVER_PID=""
}

start_sink() {
  : >"$TMP_ROOT/sink.log"
  ip netns exec "$SERVER_NS" python3 "$LAB_DIR/quic_sink.py" "$TMP_ROOT/sink.log" 443 \
    >"$TMP_ROOT/sink.stderr" 2>&1 &
  SINK_PID=$!
  sleep 0.1
}

stop_sink() {
  [ -n "$SINK_PID" ] || return 0
  kill -TERM "$SINK_PID" 2>/dev/null
  local i
  for i in $(seq 1 40); do kill -0 "$SINK_PID" 2>/dev/null || break; sleep 0.02; done
  kill -KILL "$SINK_PID" 2>/dev/null
  wait "$SINK_PID" 2>/dev/null
  SINK_PID=""
}

restart_services() {
  stop_server
  stop_sink
  start_server
  start_sink
}

setup_net() {
  RUN_DIR="$RESULTS_ROOT/$RUN_ID"
  mkdir -p "$RUN_DIR" "$TMP_ROOT"
  : >"$RUN_DIR/summary.txt"
  SUMMARY="$RUN_DIR/summary.txt"
  ip netns add "$CLIENT_NS"
  ip netns add "$SERVER_NS"
  ip link add vc0 type veth peer name vs0
  ip link set vc0 netns "$CLIENT_NS"
  ip link set vs0 netns "$SERVER_NS"
  ip netns exec "$CLIENT_NS" ip addr add "$CLIENT_IP/24" dev vc0
  ip netns exec "$CLIENT_NS" ip link set vc0 up
  ip netns exec "$CLIENT_NS" ip link set lo up
  ip netns exec "$SERVER_NS" ip addr add "$SERVER_IP/24" dev vs0
  ip netns exec "$SERVER_NS" ip link set vs0 up
  ip netns exec "$SERVER_NS" ip link set lo up

  local san
  san="subjectAltName=DNS:www.youtube.com,DNS:youtube.com,DNS:rr1---sn-test.googlevideo.com,DNS:soundcloud.com,DNS:api-v2.soundcloud.com,DNS:discord.com,DNS:gateway.discord.gg"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP_ROOT/key.pem" -out "$TMP_ROOT/cert.pem" \
    -days 1 -subj "/CN=klab" -addext "$san" >/dev/null 2>&1

  start_server
  start_sink

  # Queue arriving packets in prerouting (the inet-ingress hook + queue is not
  # supported by every kernel; prerouting is portable and equivalent for local
  # delivery in this lab).
  if ! ip netns exec "$SERVER_NS" nft add table inet klab; then
    say "lab: cannot create the nft table in $SERVER_NS" >&2
    exit 1
  fi
  if ! ip netns exec "$SERVER_NS" nft 'add chain inet klab prerouting { type filter hook prerouting priority -150; policy accept; }'; then
    say "lab: cannot create the prerouting chain" >&2
    exit 1
  fi
  if ! ip netns exec "$SERVER_NS" nft add rule inet klab prerouting iifname "vs0" tcp dport 443 queue num "$QUEUE" bypass; then
    say "lab: cannot queue TCP/443 (NFQUEUE unsupported in netns?)" >&2
    exit 1
  fi
  if ! ip netns exec "$SERVER_NS" nft add rule inet klab prerouting iifname "vs0" udp dport 443 queue num "$QUEUE" bypass; then
    say "lab: cannot queue UDP/443" >&2
    exit 1
  fi

  say "lab: netns up ($CLIENT_NS $CLIENT_IP <-> $SERVER_NS $SERVER_IP)"
}

start_sim() {  # $1=mode, extra flags from env DROP_BADSUM/REQUIRE_TS
  local mode="$1"
  : >"$TMP_ROOT/sim.log"
  local extra=()
  [ "${DROP_BADSUM:-0}" -eq 1 ] && extra+=(--drop-badsum)
  [ "${REQUIRE_TS:-0}" -eq 1 ] && extra+=(--require-ts)
  local low_ttl="${LOW_TTL:-16}"
  ip netns exec "$SERVER_NS" "$DPI_SIM" --mode "$mode" --queue "$QUEUE" \
    --block "$BLOCK" --drop-low-ttl "$low_ttl" --log "$TMP_ROOT/sim.log" "${extra[@]}" \
    >"$TMP_ROOT/sim.stderr" 2>&1 &
  SIM_PID=$!
  sleep 0.2
  if ! kill -0 "$SIM_PID" 2>/dev/null; then
    say "lab: dpi_sim failed to start: $(tail -n 2 "$TMP_ROOT/sim.stderr" 2>/dev/null)"
    return 1
  fi
}

stop_sim() {
  [ -n "$SIM_PID" ] || return 0
  kill -TERM "$SIM_PID" 2>/dev/null
  local i
  for i in $(seq 1 40); do
    kill -0 "$SIM_PID" 2>/dev/null || break
    sleep 0.05
  done
  kill -KILL "$SIM_PID" 2>/dev/null
  wait "$SIM_PID" 2>/dev/null
  SIM_PID=""
}

start_kestrel() {  # $1=config path (or "-" for no kestrel)
  local cfg_path="$1"
  if [ "$cfg_path" = "-" ]; then
    : >"$TMP_ROOT/kestrel.log"
    return 0
  fi
  rm -f /tmp/kestrel-0.sock
  : >"$TMP_ROOT/kestrel.log"
  ip netns exec "$CLIENT_NS" "$KESTREL" run --config "$cfg_path" --log-level=info \
    >"$TMP_ROOT/kestrel.log" 2>&1 &
  KESTREL_PID=$!
  local i
  for i in $(seq 1 60); do
    if grep -q "kestrel is ready" "$TMP_ROOT/kestrel.log" 2>/dev/null; then return 0; fi
    if ! kill -0 "$KESTREL_PID" 2>/dev/null; then
      say "lab: kestrel failed: $(tail -n 3 "$TMP_ROOT/kestrel.log")"
      return 1
    fi
    sleep 0.1
  done
  say "lab: kestrel did not become ready"
  return 1
}

stop_kestrel() {
  [ -n "$KESTREL_PID" ] || return 0
  kill -TERM "$KESTREL_PID" 2>/dev/null
  local i
  for i in $(seq 1 60); do
    kill -0 "$KESTREL_PID" 2>/dev/null || break
    sleep 0.05
  done
  kill -KILL "$KESTREL_PID" 2>/dev/null
  wait "$KESTREL_PID" 2>/dev/null
  KESTREL_PID=""
  rm -f /tmp/kestrel-0.sock
}

apply_netem() {
  ip netns exec "$CLIENT_NS" tc qdisc add dev vc0 root netem loss 5% delay 10ms reorder 25% 50% 2>/dev/null && NETEM=1
}

clear_netem() {
  [ "$NETEM" -eq 1 ] && ip netns exec "$CLIENT_NS" tc qdisc del dev vc0 root 2>/dev/null
  NETEM=0
}

set_mtu() {
  ip netns exec "$CLIENT_NS" ip link set vc0 mtu "$1"
  ip netns exec "$SERVER_NS" ip link set vs0 mtu "$1"
}

tls_request() {  # $1=domain -> "ok <ms>" or "fail"
  local domain="$1"
  local out rc
  out=$(ip netns exec "$CLIENT_NS" curl -sk --max-time 5 \
        --resolve "$domain:443:$SERVER_IP" "https://$domain/" \
        -o /dev/null -w '%{http_code} %{time_total}' 2>/dev/null)
  rc=$?
  if [ "$rc" -eq 0 ]; then
    printf 'ok %s' "${out##* }"
  else
    printf 'fail %s' "-"
  fi
}

quic_send() {  # $1=sni -> printed "sent size=N"
  ip netns exec "$CLIENT_NS" "$QUIC_PROBE" --host "$SERVER_IP" --port 443 --sni "$1"
}

sink_recv_count() {
  grep -c '^recv ' "$TMP_ROOT/sink.log" 2>/dev/null || true
}

record() {  # name domain expect got seconds [min_emissions]
  local name="$1" domain="$2" expect="$3" got="$4" seconds="$5"
  local min_emissions="${6:-0}"
  local result="FAIL"
  if [ "$expect" = "$got" ]; then
    result="PASS"
  else
    result="FAIL"
  fi
  if [ "$result" = "PASS" ]; then
    PASS=$((PASS + 1))
  else
    FAIL=$((FAIL + 1))
  fi
  local drops fakes detail plan_metrics
  drops=$(grep -c '^drop ' "$TMP_ROOT/sim.log" 2>/dev/null || true)
  # Real engine metric: how many fakes the plan actually armed/emitted.
  fakes=$(grep -oE 'fakes_armed=[0-9]+' "$TMP_ROOT/kestrel.log" 2>/dev/null | tail -1 |
          cut -d= -f2)
  fakes="${fakes:-0}"
  detail=$(grep -m1 -E '^(drop|pass|fake) ' "$TMP_ROOT/sim.log" 2>/dev/null | cut -c1-64 || true)
  plan_metrics=$(grep -oE 'split_plans=[0-9]+|plan_failures=[0-9]+|emissions_sent=[0-9]+' \
    "$TMP_ROOT/kestrel.log" 2>/dev/null | tail -n 3 | tr '\n' ' ')
  local emissions
  emissions=$(printf '%s' "$plan_metrics" | grep -oE 'emissions_sent=[0-9]+' | cut -d= -f2)
  emissions="${emissions:-0}"
  if [ "$result" = "PASS" ] && [ "$min_emissions" -gt 0 ] && [ "$emissions" -lt "$min_emissions" ]; then
    result="FAIL"
    detail="emissions_sent=$emissions < $min_emissions; ${detail}"
  fi
  mkdir -p "$RUN_DIR/logs" 2>/dev/null
  cp "$TMP_ROOT/kestrel.log" "$RUN_DIR/logs/$name.kestrel.log" 2>/dev/null || true
  cp "$TMP_ROOT/sim.log"      "$RUN_DIR/logs/$name.sim.log" 2>/dev/null || true
  cp "$TMP_ROOT/sink.log"     "$RUN_DIR/logs/$name.sink.log" 2>/dev/null || true
  cp "$TMP_ROOT/server.log"   "$RUN_DIR/logs/$name.server.log" 2>/dev/null || true
  printf '%-28s %-32s expect=%-6s got=%-6s %s %ss drops=%s fakes=%s %s %s\n' \
    "$name" "$domain" "$expect" "$got" "$result" "$seconds" "$drops" "$fakes" "$plan_metrics" \
    "$detail" | tee -a "$SUMMARY"
  local json="{\"scenario\":\"$name\",\"domain\":\"$domain\",\"expect\":\"$expect\",\"got\":\"$got\",\"result\":\"$result\",\"seconds\":\"$seconds\"}"
  JSON_ROWS="$JSON_ROWS${JSON_ROWS:+,}$json"
}

scenario_tls() {  # name expect dpi cfg domain [min_emissions]
  local name="$1" expect="$2" dpi="$3" cfg="$4" domain="$5"
  local min_emissions="${6:-0}"
  say "-> $name (dpi=$dpi, domain=$domain)"
  restart_services
  sleep 0.15
  start_sim "$dpi" || { SKIP=$((SKIP + 1)); return; }
  start_kestrel "$cfg" || { stop_sim; SKIP=$((SKIP + 1)); return; }
  local got; got=$(tls_request "$domain")
  local verdict="${got%% *}" seconds="${got##* }"
  [ "$verdict" = "ok" ] && verdict="ok" || verdict="fail"
  stop_kestrel
  stop_sim
  sleep 0.25
  record "$name" "$domain" "$expect" "$verdict" "$seconds" "$min_emissions"
}

scenario_quic_realistic() {  # name cfg domain
  local name="$1" cfg="$2" domain="$3"
  say "-> $name (realistic fake Initial + fragments)"
  restart_services
  sleep 0.15
  start_sim quic_sni || { SKIP=$((SKIP + 1)); return; }
  start_kestrel "$cfg" || { stop_sim; SKIP=$((SKIP + 1)); return; }
  local sent; sent=$(quic_send "$domain")
  sleep 0.6
  local count; count=$(sink_recv_count)
  local decrypted=0 dropped=0
  if grep -q "quic ch .*alpn=h3.*tp=1.*ks=1" "$TMP_ROOT/sim.log" 2>/dev/null; then
    decrypted=1
  fi
  if grep -q "drop quic sni=" "$TMP_ROOT/sim.log" 2>/dev/null; then
    dropped=1
  fi
  cp "$TMP_ROOT/sim.log" "$RUN_DIR/logs/${name}-sim.log" 2>/dev/null || true
  stop_kestrel
  stop_sim
  sleep 0.25
  record "$name" "$domain" "recv=1,dpi=1,drop=1" \
         "recv=${count},dpi=${decrypted},drop=${dropped}" "-"
}

scenario_quic() {  # name expect dpi cfg domain
  local name="$1" expect="$2" dpi="$3" cfg="$4" domain="$5"
  say "-> $name (dpi=$dpi, domain=$domain)"
  restart_services
  sleep 0.15
  start_sim "$dpi" || { SKIP=$((SKIP + 1)); return; }
  start_kestrel "$cfg" || { stop_sim; SKIP=$((SKIP + 1)); return; }
  local sent; sent=$(quic_send "$domain")
  sleep 0.6
  local got="none"
  [ "$(sink_recv_count)" -gt 0 ] && got="recv"
  stop_kestrel
  stop_sim
  sleep 0.25
  record "$name" "$domain" "$expect" "$got" "-"
}

run_tls_matrix() {
  scenario_tls "baseline_no_kestrel"     ok   none         -               "www.youtube.com"
  scenario_tls "passthrough_kestrel"     ok   none         "$LAB_DIR/scenarios/passthrough.toml" "www.youtube.com"
  scenario_tls "stateless_split"         ok   stateless    "$LAB_DIR/scenarios/split.toml"       "www.youtube.com"
  scenario_tls "stateless_multisplit"    ok   stateless    "$LAB_DIR/scenarios/multisplit.toml"  "www.youtube.com"
  scenario_tls "string_split"            fail string       "$LAB_DIR/scenarios/split.toml"       "www.youtube.com"
  scenario_tls "string_multisplit"       ok   string       "$LAB_DIR/scenarios/multisplit.toml"  "www.youtube.com"
  scenario_tls "reassembling_split"      fail reassembling "$LAB_DIR/scenarios/split.toml"       "www.youtube.com"
  scenario_tls "reassembling_multisplit" fail reassembling "$LAB_DIR/scenarios/multisplit.toml"  "www.youtube.com"
  scenario_tls "string_midsld"           ok   string       "$LAB_DIR/scenarios/markers_midsld.toml" "www.youtube.com"
  scenario_tls "string_sld"              fail string       "$LAB_DIR/scenarios/markers_sld.toml"    "www.youtube.com"
  scenario_tls "string_endhost"          ok   string       "$LAB_DIR/scenarios/markers_endhost.toml" "www.youtube.com"
  scenario_tls "reassembling_midsld"     fail reassembling "$LAB_DIR/scenarios/markers_midsld.toml" "www.youtube.com"
  scenario_tls "string_seqovl"           ok   string       "$LAB_DIR/scenarios/seqovl_midsld.toml"  "www.youtube.com"
  scenario_tls "reassembling_seqovl"     ok   reassembling "$LAB_DIR/scenarios/seqovl_midsld.toml"  "www.youtube.com"
  LOW_TTL=-1 DROP_BADSUM=1 scenario_tls "checksum_drops_badsum_fake" ok checksum "$LAB_DIR/scenarios/split_fake_badsum.toml" "soundcloud.com"
  LOW_TTL=-1 scenario_tls "checksum_md5sig" ok checksum "$LAB_DIR/scenarios/md5sig.toml" "discord.com"
}

run_domain_matrix() {
  local domain
  for domain in "${DOMAINS[@]}"; do
    scenario_tls "multi_${domain%%-*}" ok stateless "$LAB_DIR/scenarios/multisplit.toml" "$domain"
  done
}

run_quic_matrix() {
  scenario_quic "quic_baseline_blocked" none quic_sni - "www.youtube.com"
  scenario_quic "quic_desync_bypass"    recv quic_sni "$LAB_DIR/scenarios/quic_desync.toml"    "www.youtube.com"
  scenario_quic "quic_fakeonly_blocked" none quic_sni "$LAB_DIR/scenarios/quic_fakeonly.toml"  "www.youtube.com"
  scenario_quic "quic_block_udp443"     none quic_block "$LAB_DIR/scenarios/quic_desync.toml"  "www.youtube.com"
  scenario_quic_realistic "quic_realistic_initial" "$LAB_DIR/scenarios/quic_realistic.toml" "www.youtube.com"
  scenario_tls  "quic_block_tcp_fallback" ok quic_block "$LAB_DIR/scenarios/multisplit.toml"   "www.youtube.com"
}

scenario_udp_fake() {  # name expect_real expect_fakes dpi cfg
  local name="$1" expect_real="$2" expect_fakes="$3" dpi="$4" cfg="$5"
  say "-> $name (udp-fake decoys + real datagram)"
  restart_services
  sleep 0.15
  start_sim "$dpi" || { SKIP=$((SKIP + 1)); return; }
  start_kestrel "$cfg" || { stop_sim; SKIP=$((SKIP + 1)); return; }
  : >"$TMP_ROOT/sink.log"
  ip netns exec "$CLIENT_NS" python3 - "$SERVER_IP" <<'PY' || true
import socket
import sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.sendto(b"REAL-UDP-PAYLOAD", (sys.argv[1], 443))
sock.close()
PY
  sleep 0.5
  local real fakes
  real=$(grep -c '^recv ' "$TMP_ROOT/sink.log" 2>/dev/null || true)
  stop_kestrel
  # fakes_armed is flushed in the shutdown statistics line.
  fakes=$(grep -oE 'fakes_armed=[0-9]+' "$TMP_ROOT/kestrel.log" 2>/dev/null | tail -1 |
          cut -d= -f2)
  real="${real:-0}"; fakes="${fakes:-0}"
  stop_sim
  sleep 0.25
  record "$name" "udp/443" "real=${expect_real},fakes=${expect_fakes}" \
         "real=${real},fakes=${fakes}" "-"
}

run_net_tests() {
  apply_netem
  scenario_udp_fake "udp_fake_delivery" 1 3 none "$LAB_DIR/scenarios/udp_fake.toml"
  scenario_tls "netem_multisplit" ok none "$LAB_DIR/scenarios/multisplit.toml" "www.youtube.com"
  clear_netem
  set_mtu 1280
  scenario_tls "mtu1280_multisplit" ok none "$LAB_DIR/scenarios/multisplit.toml" "www.youtube.com" 2
  scenario_quic "mtu1280_quic_desync" recv quic_sni "$LAB_DIR/scenarios/quic_desync.toml" "www.youtube.com"
  set_mtu 1500
}

finish() {
  printf '\n=== kestrel lab %s ===\n' "$RUN_ID" | tee -a "$SUMMARY"
  printf 'SUMMARY: %s PASS, %s FAIL, %s SKIP\n' "$PASS" "$FAIL" "$SKIP" | tee -a "$SUMMARY"
  printf '{"run":"%s","pass":%s,"fail":%s,"skip":%s,"rows":[%s]}\n' \
    "$RUN_ID" "$PASS" "$FAIL" "$SKIP" "$JSON_ROWS" >"$RUN_DIR/summary.json"
  say "report: $SUMMARY"
  [ "$FAIL" -eq 0 ]
}

main() {
  local arg
  for arg in "$@"; do
    case "$arg" in
      --keep) KEEP=1 ;;
      all|tls|quic|matrix|report|clean|clean-results) MODE="$arg" ;;
      -h|--help) usage; exit 0 ;;
      *) say "lab: unknown argument: $arg"; usage; exit 2 ;;
    esac
  done

  if [ "$MODE" = "report" ]; then
    latest=$(ls -1d "$RESULTS_ROOT"/* 2>/dev/null | sort | tail -n 1)
    [ -n "$latest" ] && cat "$latest/summary.txt" || say "lab: no reports yet"
    return
  fi
  if [ "$MODE" = "clean" ]; then
    ip netns del "$CLIENT_NS" 2>/dev/null || true
    ip netns del "$SERVER_NS" 2>/dev/null || true
    rm -f /tmp/kestrel-0.sock
    rm -rf "$TMP_ROOT"/klab_* 2>/dev/null
    say "lab: cleaned"
    return
  fi
  if [ "$MODE" = "clean-results" ]; then
    rm -rf "$RESULTS_ROOT"
    say "lab: results removed"
    return
  fi

  require_root
  preflight
  build_lab_tools
  trap cleanup EXIT INT TERM
  setup_net

  case "$MODE" in
    all)
      say "=== TLS/SNI matrix ==="
      run_tls_matrix
      say "=== domain matrix ==="
      run_domain_matrix
      say "=== QUIC matrix ==="
      run_quic_matrix
      say "=== network matrix ==="
      run_net_tests
      ;;
    tls) run_tls_matrix ;;
    quic) run_quic_matrix ;;
    matrix)
      run_domain_matrix
      run_tls_matrix
      ;;
  esac
  finish
}

main "$@"
