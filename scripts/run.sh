#!/usr/bin/env bash
# Build Kestrel and run it, forwarding all arguments to the binary.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

"$root_dir/scripts/build.sh"
exec build/debug/kestrel "$@"
