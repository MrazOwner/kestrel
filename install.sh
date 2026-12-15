#!/usr/bin/env bash
# Kestrel installer.
#
# One command from GitHub:
#   curl -fsSL https://raw.githubusercontent.com/MrazOwner/kestrel/main/install.sh | sudo bash
#
# From a cloned repository:
#   sudo ./install.sh
#
# What it does:
#   1. downloads the repository (or uses the local checkout);
#   2. installs build dependencies with pacman when available;
#   3. builds the release binary;
#   4. installs the binary, systemd unit, user and documentation;
#   5. installs a config, copies the lists and blobs it references into
#      /etc/kestrel/files and points the daemon at it;
#   6. installs kestrel-menu and the uninstall helper;
#   7. enables and starts kestrel and waits until the daemon answers.
set -euo pipefail

REPO_URL="${KESTREL_REPO_URL:-https://github.com/MrazOwner/kestrel}"
BRANCH="${KESTREL_BRANCH:-main}"
INSTALL_PREFIX="/usr"
CONFIG_PATH=""
DRY_RUN=0
SKIP_DEPS=0

usage() {
  cat <<'EOF'
usage: install.sh [options]

Options:
  --config PATH   config file to install (default: examples/proven/all-best.toml)
  --prefix DIR    installation prefix, /usr or /usr/local (default: /usr)
  --skip-deps     do not install build dependencies with pacman
  --dry-run       print the steps without changing the system
  -h, --help      show this help

Environment:
  KESTREL_REPO_URL  repository URL used when the script is piped from curl
  KESTREL_BRANCH    git branch or tarball branch (default: main)

After installation:
  systemctl status kestrel
  journalctl -u kestrel -f
  kestrel-menu
EOF
}

die() { printf 'kestrel install: error: %s\n' "$*" >&2; exit 1; }
step() { printf '\n==> %s\n' "$*"; }
run() {
  printf '+'
  printf ' %q' "$@"
  printf '\n'
  (( DRY_RUN == 1 )) || "$@"
}

while (( $# > 0 )); do
  case "$1" in
    --config)
      (( $# >= 2 )) || die "--config requires a path"
      CONFIG_PATH=$2
      shift 2
      ;;
    --config=*)
      CONFIG_PATH=${1#*=}
      shift
      ;;
    --prefix)
      (( $# >= 2 )) || die "--prefix requires a directory"
      INSTALL_PREFIX=$2
      shift 2
      ;;
    --prefix=*)
      INSTALL_PREFIX=${1#*=}
      shift
      ;;
    --skip-deps)
      SKIP_DEPS=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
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

[[ ${INSTALL_PREFIX} == /* ]] || die "--prefix must be an absolute path"
INSTALL_PREFIX=${INSTALL_PREFIX%/}
[[ -n ${INSTALL_PREFIX} ]] || die "refusing to install with prefix /"

if (( DRY_RUN == 0 )) && (( EUID != 0 )); then
  die "must be run as root: sudo ./install.sh (or pipe it to sudo bash)"
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd 2>/dev/null || true)"
if [[ -n ${script_dir} && -f ${script_dir}/CMakeLists.txt && -d ${script_dir}/src ]]; then
  src_root=${script_dir}
  work_dir=""
else
  # Piped through curl: there is no local checkout, fetch one into a temp dir.
  work_dir="$(mktemp -d -t kestrel-install.XXXXXX)"
  trap '[[ -n ${work_dir:-} ]] && rm -rf -- "${work_dir}"' EXIT
  step "Downloading ${REPO_URL} (${BRANCH})"
  archive_url="${REPO_URL%.git}/archive/refs/heads/${BRANCH}.tar.gz"
  if command -v curl >/dev/null 2>&1; then
    run curl -fsSL "${archive_url}" -o "${work_dir}/kestrel.tar.gz"
    run tar -xzf "${work_dir}/kestrel.tar.gz" -C "${work_dir}"
    src_root=""
    for candidate in "${work_dir}"/*/; do
      src_root="${candidate%/}"
      break
    done
  elif command -v git >/dev/null 2>&1; then
    run git clone --depth 1 --branch "${BRANCH}" "${REPO_URL}" "${work_dir}/kestrel"
    src_root="${work_dir}/kestrel"
  else
    die "need curl or git to download the repository"
  fi
fi
[[ -f ${src_root}/CMakeLists.txt ]] || die "downloaded sources look wrong: ${src_root}"

if [[ -z ${CONFIG_PATH} ]]; then
  CONFIG_PATH="${src_root}/examples/proven/all-best.toml"
elif [[ ! -f ${CONFIG_PATH} ]]; then
  die "config file not found: ${CONFIG_PATH}"
fi

if (( SKIP_DEPS == 0 )) && command -v pacman >/dev/null 2>&1; then
  step "Installing build dependencies (pacman)"
  run pacman -S --needed --noconfirm cmake ninja gcc pkgconf \
    nftables libnetfilter_queue libmnl python3 curl
fi

for tool in cmake ninja gcc g++ pkg-config python3; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    die "missing build tool: ${tool} (install it or rerun without --skip-deps)"
  fi
done

step "Building kestrel (release)"
run bash -c "cd '${src_root}' && cmake --preset release"
run bash -c "cd '${src_root}' && cmake --build --preset release"

step "Installing binary, systemd unit and user"
run "${src_root}/packaging/install.sh" --prefix "${INSTALL_PREFIX}"

step "Installing kestrel-menu"
menu_dir="${INSTALL_PREFIX}/lib/kestrel-menu"
run install -d -m 0755 "${menu_dir}"
run install -m 0755 "${src_root}/tools/kestrel-menu.py" "${menu_dir}/kestrel-menu.py"
run install -m 0755 "${src_root}/tools/kestrel_update.py" "${menu_dir}/kestrel_update.py"
run install -m 0644 "${src_root}/tools/kestrel_art.py" "${menu_dir}/kestrel_art.py"
run cp -r "${src_root}/tools/art" "${menu_dir}/art"
if (( DRY_RUN == 0 )); then
  printf '%s\n' '#!/bin/sh' \
    "exec python3 '${menu_dir}/kestrel-menu.py' \"\$@\"" \
    >"${INSTALL_PREFIX}/bin/kestrel-menu"
  chmod 0755 "${INSTALL_PREFIX}/bin/kestrel-menu"
fi
run ln -sf kestrel-menu "${INSTALL_PREFIX}/bin/km"

step "Installing the uninstall helper"
run install -d -m 0755 "${INSTALL_PREFIX}/lib/kestrel"
run install -m 0755 "${src_root}/packaging/uninstall.sh" "${INSTALL_PREFIX}/lib/kestrel/uninstall.sh"

step "Installing config ${CONFIG_PATH}"
if (( DRY_RUN == 0 )); then
  install -d -m 0755 /etc/kestrel /etc/kestrel/files
  python3 - "${CONFIG_PATH}" /etc/kestrel <<'PY'
import os
import shutil
import sys

source = os.path.abspath(sys.argv[1])
dest_dir = sys.argv[2]
base = os.path.dirname(source)
files_dir = os.path.join(dest_dir, "files")
with open(source, "r", encoding="utf-8") as handle:
    text = handle.read()


def target(value):
    origin = value if os.path.isabs(value) else os.path.normpath(os.path.join(base, value))
    name = os.path.basename(origin)
    shutil.copyfile(origin, os.path.join(files_dir, name))
    return os.path.join(files_dir, name)


import re

text = re.sub(r'file\s*=\s*"([^"]+)"', lambda m: 'file = "' + target(m.group(1)) + '"', text)
text = re.sub(r'(blob\s*=\s*")([^"]+)(")',
              lambda m: m.group(1) + target(m.group(2)) + m.group(3), text)
text = re.sub(r'(blob\s*=\s*)([^",)\s]+)',
              lambda m: m.group(1) + target(m.group(2)), text)
with open(os.path.join(dest_dir, "kestrel.toml"), "w", encoding="utf-8") as handle:
    handle.write(text)
PY
  chmod 0644 /etc/kestrel/kestrel.toml
  chmod -R a+rX /etc/kestrel/files
  run "${INSTALL_PREFIX}/bin/kestrel" config check --config /etc/kestrel/kestrel.toml
  install -d -m 0755 /etc/systemd/system/kestrel.service.d
  cat >/etc/systemd/system/kestrel.service.d/config.conf <<'EOF'
[Service]
Environment=KESTREL_CONFIG=/etc/kestrel/kestrel.toml
EOF
  chmod 0644 /etc/systemd/system/kestrel.service.d/config.conf
fi

step "Enabling and starting kestrel"
run systemctl daemon-reload
run systemctl enable --now kestrel.service

if (( DRY_RUN == 0 )); then
  step "Waiting for the daemon"
  ready=0
  for _ in $(seq 1 20); do
    if "${INSTALL_PREFIX}/bin/kestrel" status >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.5
  done
  if (( ready == 1 )); then
    "${INSTALL_PREFIX}/bin/kestrel" status | head -n 6
  else
    printf 'warning: installed, but the daemon is not answering yet\n' >&2
    journalctl -u kestrel -n 20 --no-pager || true
  fi
fi

step "Done"
cat <<EOF

Next steps:
  systemctl status kestrel
  journalctl -u kestrel -f
  kestrel-menu            # interactive menu: status, configs, logs, colours

Change the profile later:
  kestrel-menu            # Configs -> choose a profile -> Enter
  or edit /etc/kestrel/kestrel.toml and run: systemctl restart kestrel

Uninstall:
  sudo ${INSTALL_PREFIX}/lib/kestrel/uninstall.sh
  sudo rm -rf /etc/kestrel
EOF
