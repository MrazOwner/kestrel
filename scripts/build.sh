#!/usr/bin/env bash
# Configure and build Kestrel with a CMake preset.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

preset="debug"

usage() {
  cat <<'EOF'
usage: scripts/build.sh [--asan]

  --asan   use the "asan" CMake preset instead of "debug"
EOF
}

while (($# > 0)); do
  case "$1" in
    --asan)
      preset="asan"
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "build.sh: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if ! command -v cmake >/dev/null 2>&1; then
  echo "build.sh: cmake not found; install cmake (and ninja)" >&2
  exit 1
fi

if [[ ! -f CMakePresets.json ]]; then
  echo "build.sh: CMakePresets.json not found in $root_dir" >&2
  exit 1
fi

echo "==> configure (preset: $preset)"
cmake --preset "$preset"

echo "==> build (preset: $preset)"
cmake --build --preset "$preset"

echo "==> build: ok (preset: $preset)"
