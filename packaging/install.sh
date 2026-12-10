#!/usr/bin/env bash
# Install Kestrel: release binary, systemd unit, sysusers and tmpfiles entries.
#
# Usage: sudo packaging/install.sh [--prefix DIR] [--dry-run]
set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
readonly BUILD_DIR="${REPO_ROOT}/build/release"
readonly BINARY="${BUILD_DIR}/kestrel"
readonly SERVICE_SRC="${SCRIPT_DIR}/systemd/kestrel.service"
readonly SYSUSERS_SRC="${SCRIPT_DIR}/sysusers/kestrel.conf"
readonly TMPFILES_SRC="${SCRIPT_DIR}/tmpfiles/kestrel.conf"
readonly README_SRC="${REPO_ROOT}/README.md"
readonly DOC_SRC="${REPO_ROOT}/docs/systemd.md"

prefix=/usr
dry_run=0

usage() {
  cat <<'EOF'
usage: packaging/install.sh [--prefix DIR] [--dry-run]

Installs Kestrel into DIR (default: /usr):
  - builds build/release/kestrel first if the binary is missing;
  - runs `cmake --install build/release --prefix DIR`;
  - installs the systemd unit, sysusers and tmpfiles entries;
  - creates the system user/dirs and reloads systemd.

Options:
  --prefix DIR   installation prefix, absolute path (default: /usr)
  --dry-run      print every step without changing the system
  -h, --help     show this help

The prefix must be /usr or /usr/local: those are the paths systemd scans for
units in DIR/lib/systemd/system.
EOF
}

die() { printf 'kestrel install: error: %s\n' "$*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }

run() {
  printf '+'
  printf ' %q' "$@"
  printf '\n'
  (( dry_run == 1 )) || "$@"
}

run_in_repo() {
  printf '+ (cd'
  printf ' %q' "${REPO_ROOT}"
  printf ' &&'
  printf ' %q' "$@"
  printf ')\n'
  (( dry_run == 1 )) || ( cd -- "${REPO_ROOT}" && "$@" )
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
[[ -n ${prefix} ]] || die "refusing to install with prefix /"
[[ ${prefix} =~ ^[A-Za-z0-9._/+-]+$ ]] || die "unsupported characters in --prefix: ${prefix}"
if [[ ${prefix} != /usr && ${prefix} != /usr/local ]]; then
  printf 'kestrel install: warning: systemd only scans /usr and /usr/local for units;\n' >&2
  printf '  %s/lib/systemd/system/kestrel.service will not be loaded\n' "${prefix}" >&2
fi

if (( dry_run == 0 )) && (( EUID != 0 )); then
  die "must be run as root (use --dry-run to preview the steps)"
fi

for src in "${SERVICE_SRC}" "${SYSUSERS_SRC}" "${TMPFILES_SRC}" "${README_SRC}" "${DOC_SRC}"; do
  [[ -f ${src} ]] || die "missing source file: ${src}"
done

readonly SYSTEMD_DIR="${prefix}/lib/systemd/system"
readonly SYSUSERS_DIR="${prefix}/lib/sysusers.d"
readonly TMPFILES_DIR="${prefix}/lib/tmpfiles.d"
readonly DOC_DIR="${prefix}/share/doc/kestrel"

# 1. Build the release binary only when it is not there yet.
if [[ -x ${BINARY} ]]; then
  step "Using existing release binary: ${BINARY}"
else
  step "Configuring release build"
  run_in_repo cmake --preset release

  step "Building release"
  run_in_repo cmake --build --preset release
fi

# 2. Install the binary through CMake.
step "Installing binary into ${prefix}"
run cmake --install "${BUILD_DIR}" --prefix "${prefix}"

# 3. Install the systemd integration files.
step "Installing systemd unit"
if (( dry_run == 1 )); then
  printf '+ sed -e %q -e %q %q > %q\n' \
    "s|/usr/bin/kestrel|${prefix}/bin/kestrel|g" \
    "s|/usr/share/doc/kestrel|${DOC_DIR}|g" \
    "${SERVICE_SRC}" "${SYSTEMD_DIR}/kestrel.service"
else
  run install -d -m 0755 "${SYSTEMD_DIR}"
  sed -e "s|/usr/bin/kestrel|${prefix}/bin/kestrel|g" \
    -e "s|/usr/share/doc/kestrel|${DOC_DIR}|g" \
    "${SERVICE_SRC}" > "${SYSTEMD_DIR}/kestrel.service"
  chmod 0644 "${SYSTEMD_DIR}/kestrel.service"
fi

step "Installing sysusers, tmpfiles and documentation"
run install -d -m 0755 "${SYSUSERS_DIR}" "${TMPFILES_DIR}" "${DOC_DIR}"
run install -m 0644 "${SYSUSERS_SRC}" "${SYSUSERS_DIR}/kestrel.conf"
run install -m 0644 "${TMPFILES_SRC}" "${TMPFILES_DIR}/kestrel.conf"
run install -m 0644 "${README_SRC}" "${DOC_DIR}/README.md"
run install -m 0644 "${DOC_SRC}" "${DOC_DIR}/systemd.md"

# 4. Apply the integration files.
if (( dry_run == 1 )); then
  step "Dry run: skipping systemd-sysusers, systemd-tmpfiles and daemon-reload"
else
  step "Creating the kestrel system user and directories"
  run systemd-sysusers "${SYSUSERS_DIR}/kestrel.conf"
  run systemd-tmpfiles --create "${TMPFILES_DIR}/kestrel.conf"

  step "Reloading the systemd manager configuration"
  run systemctl daemon-reload
fi

step "Installation complete"
printf 'Enable and start the daemon:\n  systemctl enable --now kestrel\n\n'
printf 'Follow the logs:\n  journalctl -u kestrel -f\n'
