#!/usr/bin/env bash
# Run `kestrel auto` in a dedicated network namespace so the host Kestrel keeps
# running. A veth pair connects the namespace to the host; forwarded traffic is
# marked with Kestrel's fake mark so the host daemon ignores it, then NATed.
# Only the temporary namespace rules are removed on exit.
set -euo pipefail

usage() {
  cat <<'USAGE'
usage: sudo scripts/auto-isolated.sh --config FILE --target strategy.NAME [auto options]

Runs kestrel auto inside a temporary network namespace, without stopping the
host kestrel.service. All auto options (--provider, --db, --top, --attempts,
--no-apply, --dry-run, ...) are passed through. --no-service is added
automatically.

Example:
  sudo scripts/auto-isolated.sh --config examples/proven/all-best.toml \
    --target strategy.soundcloud_tls --provider intersvyaz \
    --attempts 5 --top 8 --no-apply
USAGE
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi
if [[ $# -eq 0 ]]; then
  usage >&2
  exit 1
fi
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "auto-isolated: needs root (network namespace, nftables, NFQUEUE); run with sudo" >&2
  exit 2
fi
for tool in ip nft; do
  command -v "$tool" >/dev/null 2>&1 || { echo "auto-isolated: missing $tool" >&2; exit 1; }
done

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd -- "$SCRIPT_DIR/.." && pwd)
KESTREL=${KESTREL_BIN:-}
if [[ -z "$KESTREL" || ! -x "$KESTREL" ]]; then
  if [[ -x "$REPO_DIR/build/release/kestrel" ]]; then
    KESTREL="$REPO_DIR/build/release/kestrel"
  elif command -v kestrel >/dev/null 2>&1; then
    KESTREL=$(command -v kestrel)
  fi
fi
if [[ -z "$KESTREL" || ! -x "$KESTREL" ]]; then
  echo "auto-isolated: missing kestrel binary (build it, set KESTREL_BIN or install kestrel)" >&2
  exit 1
fi

WAN=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
if [[ -z "$WAN" ]]; then
  echo "auto-isolated: cannot detect the host default IPv4 interface" >&2
  exit 1
fi

PID=$$
NETNS="kauto-$PID"
VETH_H="ka${PID}h"
VETH_N="ka${PID}n"
SUBNET=$(( PID % 200 + 1 ))
HOST_IP="10.213.${SUBNET}.1"
NS_IP="10.213.${SUBNET}.2"
NET="10.213.${SUBNET}.0/24"
NFT_TABLE="kauto_${PID}"
SOCK="/tmp/kestrel-auto-${PID}.sock"
RESOLV_DIR="/etc/netns/${NETNS}"
OLD_FWD=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)
OLD_RP_ALL=$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null || echo 0)
CREATED=0
AUTO_PID=""

cleanup() {
  set +e
  if [[ -n "$AUTO_PID" ]] && kill -0 "$AUTO_PID" 2>/dev/null; then
    kill -TERM "$AUTO_PID" 2>/dev/null
    wait "$AUTO_PID" 2>/dev/null
  fi
  if [[ "$CREATED" -eq 1 ]]; then
    nft delete table inet "$NFT_TABLE" 2>/dev/null
    ip link del "$VETH_H" 2>/dev/null
    ip netns del "$NETNS" 2>/dev/null
    rm -rf "$RESOLV_DIR" 2>/dev/null
    rm -f "$SOCK" 2>/dev/null
  fi
  echo "$OLD_FWD" > /proc/sys/net/ipv4/ip_forward 2>/dev/null
  echo "$OLD_RP_ALL" > /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null
}
trap cleanup EXIT INT TERM

echo "auto-isolated: namespace=$NETNS uplink=$WAN subnet=$NET" >&2
ip netns add "$NETNS"
CREATED=1
ip link add "$VETH_H" type veth peer name "$VETH_N"
ip link set "$VETH_N" netns "$NETNS"
ip addr add "$HOST_IP/24" dev "$VETH_H"
ip link set "$VETH_H" up
ip netns exec "$NETNS" ip link set lo up
ip netns exec "$NETNS" ip link set "$VETH_N" up
ip netns exec "$NETNS" ip addr add "$NS_IP/24" dev "$VETH_N"
ip netns exec "$NETNS" ip route add default via "$HOST_IP"
ip netns exec "$NETNS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true
ip netns exec "$NETNS" sysctl -qw net.ipv6.conf.default.disable_ipv6=1 2>/dev/null || true

# DNS inside the namespace: avoid loopback stub resolvers that are not reachable there.
mkdir -p "$RESOLV_DIR"
DNS_SRC=/etc/resolv.conf
if grep -q '^nameserver 127\.' "$DNS_SRC" 2>/dev/null && [[ -f /run/systemd/resolve/resolv.conf ]]; then
  DNS_SRC=/run/systemd/resolve/resolv.conf
fi
grep '^nameserver ' "$DNS_SRC" 2>/dev/null | grep -v '127\.' > "$RESOLV_DIR/resolv.conf" || true
if [[ ! -s "$RESOLV_DIR/resolv.conf" ]]; then
  printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$RESOLV_DIR/resolv.conf"
fi

echo 1 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > "/proc/sys/net/ipv4/conf/$VETH_H/rp_filter" 2>/dev/null || true

# Mark forwarded namespace packets with Kestrel's fake mark (0x40000000) before
# the host daemon's postrouting chain at priority 101, so the host Kestrel
# accepts them untouched; the namespace daemon handles the actual bypass.
nft -f - <<NFT
table inet $NFT_TABLE {
  chain pre {
    type filter hook prerouting priority -450; policy accept;
    iifname "$VETH_H" meta mark set 0x40000000
  }
  chain fwdchain {
    type filter hook forward priority -450; policy accept;
    iifname "$VETH_H" accept
    oifname "$VETH_H" accept
  }
  chain postnat {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$WAN" ip saddr $NET masquerade
  }
}
NFT

set +e
ip netns exec "$NETNS" env KESTREL_SOCKET="$SOCK" KESTREL_AUTO_ISOLATED=1 \
  KESTREL_BIN="$KESTREL" "$KESTREL" auto --no-service "$@" &
AUTO_PID=$!
wait "$AUTO_PID"
STATUS=$?
AUTO_PID=""
set -e
exit "$STATUS"
