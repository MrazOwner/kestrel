#!/usr/bin/env bash
# Uninstall Kestrel: stop the service, remove installed files and the nftables
# table. User data (/var/lib/kestrel, /var/log/kestrel) is never deleted here.
#
# Usage: sudo packaging/uninstall.sh [--prefix DIR] [--dry-run]
set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

prefix=/usr
dry_run=0

usage() {
  cat <<'EOF'
usage: packaging/uninstall.sh [--prefix DIR] [--dry-run]

Removes Kestrel installed into DIR (default: /usr):
  - disables and stops the kestrel unit (if present);
  - deletes the unit, sysusers, tmpfiles and documentation files;
  - reloads systemd and deletes DIR/bin/kestrel;
  - destroys the nftables table `inet kestrel` (errors ignored);
  - keeps and reports /var/lib/kestrel and /var/log/kestrel.

Options:
  --prefix DIR   installation prefix, absolute path (default: /usr)
  --dry-run      print every step without changing the system
  -h, --help     show this help
EOF
}

die() { printf 'kestrel uninstall: error: %s\n' "$*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

run() {
  printf '+'
  printf ' %q' "$@"
  printf '\n'
  (( dry_run == 1 )) || "$@"
}

while (( $# > 0 )); do
  case "$1" in
    --prefix)
      (( $# >= 2 )) || die "--prefix requires a directory argument"
      prefix=$2
      shift 2
      ;;
    --prefix=*)
      prefix=${1#*=}
      shift
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

[[ ${prefix} == /* ]] || die "--prefix must be an absolute path, got: ${prefix}"
prefix=${prefix%/}
[[ -n ${prefix} ]] || die "refusing to uninstall with prefix /"

if (( dry_run == 0 )) && (( EUID != 0 )); then
  die "must be run as root (use --dry-run to preview the steps)"
fi

readonly UNIT_FILE="${prefix}/lib/systemd/system/kestrel.service"
readonly SYSUSERS_FILE="${prefix}/lib/sysusers.d/kestrel.conf"
readonly TMPFILES_FILE="${prefix}/lib/tmpfiles.d/kestrel.conf"
readonly DOC_DIR="${prefix}/share/doc/kestrel"
readonly BINARY="${prefix}/bin/kestrel"

# The unit may be loaded from another prefix or from /etc; ask systemd too.
unit_present=0
if [[ -f ${UNIT_FILE} ]]; then
  unit_present=1
elif command -v systemctl > /dev/null 2>&1 &&
  systemctl list-unit-files kestrel.service 2> /dev/null | grep -q '^kestrel\.service'; then
  unit_present=1
fi

if command -v systemctl > /dev/null 2>&1; then
  if (( unit_present == 1 )); then
    step "Disabling and stopping the kestrel service"
    run systemctl disable --now kestrel || true
    run systemctl stop kestrel || true
  else
    step "kestrel.service is not installed; skipping service shutdown"
  fi
else
  step "systemctl not found; skipping service shutdown"
fi

step "Removing installed files"
run rm -f "${UNIT_FILE}" "${SYSUSERS_FILE}" "${TMPFILES_FILE}" \
  "${DOC_DIR}/README.md" "${DOC_DIR}/systemd.md"
run rmdir --ignore-fail-on-non-empty "${DOC_DIR}"
run rm -f "${BINARY}"

if command -v systemctl > /dev/null 2>&1; then
  step "Reloading the systemd manager configuration"
  if ! run systemctl daemon-reload; then
    printf 'warning: systemctl daemon-reload failed; systemd may not be running\n' >&2
  fi
fi

step "Removing the nftables table inet kestrel"
printf '+ nft %q\n' 'destroy table inet kestrel'
if (( dry_run == 0 )); then
  # Best effort: nft may be missing or the table may already be gone.
  nft 'destroy table inet kestrel' > /dev/null 2>&1 || true
fi

step "Uninstall complete"
printf 'Kept (not removed automatically):\n'
printf '  /var/lib/kestrel  persistent state\n'
printf '  /var/log/kestrel  logs\n'
printf 'Remove them manually if no longer needed:\n'
printf '  rm -rf /var/lib/kestrel /var/log/kestrel\n'
printf 'The kestrel system user was also kept; remove it with:\n'
printf '  userdel kestrel\n'
