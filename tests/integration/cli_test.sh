#!/usr/bin/env bash
# End-to-end checks for the Kestrel CLI contract.
#
# usage: tests/integration/cli_test.sh [path-to-kestrel]
set -uo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "$root_dir"

bin="${1:-build/debug/kestrel}"

if [[ ! -x "$bin" ]]; then
  echo "cli: binary not found or not executable: $bin" >&2
  echo "cli: 0 passed, 0 failed" >&2
  exit 1
fi

passed=0
failed=0

# run_case <description> <expected-rc> [required-substring...] [-- command-args...]
run_case() {
  local description="$1"
  local expected_rc="$2"
  shift 2

  local expected=()
  while (($# > 0)) && [[ "$1" != "--" ]]; do
    expected+=("$1")
    shift
  done
  if (($# > 0)) && [[ "$1" == "--" ]]; then
    shift
  fi

  local output rc

  output="$("$bin" "$@" </dev/null 2>&1)"
  rc=$?

  local reason=""
  if [[ "$rc" -ne "$expected_rc" ]]; then
    reason="expected exit code $expected_rc, got $rc"
  fi

  local needle
  for needle in "${expected[@]}"; do
    if ! printf '%s\n' "$output" | grep -Fq -- "$needle"; then
      [[ -n "$reason" ]] && reason+="; "
      reason+="missing output substring '$needle'"
    fi
  done

  if [[ -z "$reason" ]]; then
    printf 'ok %s\n' "$description"
    passed=$((passed + 1))
  else
    printf 'FAIL %s: %s\n' "$description" "$reason"
    printf '%s\n' "$output" | sed 's/^/  | /'
    failed=$((failed + 1))
  fi
}

hello_hex="$(sed -n 's/^packet: //p' tests/golden/cases/ipv4_tcp_tls_clienthello.txt | head -1)"
# Deterministic control-socket path so status/dump never reach a real daemon.
export KESTREL_SOCKET="$PWD/build/no-daemon.sock"

run_case "status without daemon" 1 "kestrel is not running" -- status
run_case "dump without daemon" 1 "kestrel is not running" -- dump

run_case "explain tls packet" 0 "reason=strategy_applied" "strategy=default" -- explain --hex "$hello_hex"
run_case "explain json" 0 '"reason":"strategy_applied"' -- explain --json --hex "$hello_hex"
run_case "explain without packet" 1 "needs a packet" -- explain

run_case "--version" 0 "kestrel " "schema_version: 2" -- --version
run_case "version" 0 -- version
run_case "--help" 0 "usage: kestrel" -- --help
run_case "no arguments" 1
run_case "help run" 0 -- help run
run_case "unknown command" 1 -- frobnicate
run_case "config check" 0 ok -- config check
run_case "config print --json" 0 '"schema_version": 2' -- config print --json
run_case "config default --json" 0 '"schema_version": 2' -- config default --json
run_case "config schema --json" 0 '"table"' -- config schema --json
run_case "config check --fake-ttl 99" 1 fake_ttl -- config check --fake-ttl 99
run_case "run --dry-run" 0 "[strategy.default]" -- run --dry-run
run_case "run --dry-run prints ruleset" 0 "--- nftables ruleset ---" -- run --dry-run
# `run` outside a namespace must refuse safely: capabilities are missing for an
# unprivileged user, and the test itself never touches the host rules.
if [[ "$(id -u)" -ne 0 ]]; then
  run_case "run without capabilities" 2 "CAP_NET_ADMIN" -- run
else
  echo "skip run without capabilities: running as root, refusing to touch host rules"
fi
run_case "run with missing config" 1 "cannot open config" -- run --config /tmp/does-not-exist.toml
run_case "config check --do" 0 "ok" -- config check --do "split(sni) -> fake(fool=ttl+badsum)"
run_case "config print --do" 0 'split(at=sni)' -- config print --do "split(sni)"
run_case "config check bad --do" 1 "unknown fooling" -- config check --do "fake(fool=badsm)"
run_case "probe default host" 0 "strategy=default" -- probe --host youtube.com
run_case "probe lists strategy" 0 "strategy=youtube" -- probe --config tests/fixtures/config/basic.toml --host youtube.com
run_case "probe json" 0 '"reason":"strategy_applied"' -- probe --json --host youtube.com
run_case "probe needs host" 1 "needs --host" -- probe

run_case "config check fixture" 0 "ok" -- config check --config tests/fixtures/config/basic.toml
run_case "config print fixture" 0 "[strategy.youtube]" -- config print --config tests/fixtures/config/basic.toml
run_case "--format json version" 0 -- --format json version
run_case "unknown global flag" 1 -- --bogus
run_case "-q version" 0 -- -q version

printf 'cli: %d passed, %d failed\n' "$passed" "$failed"

if ((failed > 0)); then
  exit 1
fi
exit 0
