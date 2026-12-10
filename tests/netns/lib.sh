#!/usr/bin/env bash
# Shared helpers for unprivileged network-namespace tests.
#
# Tests run inside `unshare -rn`: a fresh user namespace (root inside) plus a
# fresh network namespace. They never touch the host network, rules or queues.

set -euo pipefail

kestrel_netns_require() {
  local tool
  for tool in unshare nft ip python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "SKIP: required tool not found: $tool"
      exit 77
    fi
  done
  if ! unshare -rn true 2>/dev/null; then
    echo "SKIP: unprivileged user+network namespaces are not available"
    exit 77
  fi
}

kestrel_netns_require_binary() {
  local binary="$1"
  if [[ ! -x "$binary" ]]; then
    echo "FAIL: kestrel binary not found: $binary"
    exit 1
  fi
}

# Runs a bash body inside the isolated namespace. Inside the body $1 is the
# first extra argument, $2 the second, and so on.
kestrel_netns_run() {
  local body="$1"
  shift
  unshare -rn bash -c "$body" kestrel-netns "$@"
}
