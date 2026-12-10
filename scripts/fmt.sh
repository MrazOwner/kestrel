#!/usr/bin/env bash
# Format all C++ sources in place with clang-format.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

if ! command -v clang-format >/dev/null 2>&1; then
  echo "fmt.sh: clang-format not found; install clang-format first" >&2
  exit 1
fi

# Prefer tracked sources; fall back to a filesystem scan when git has no files.
gather_sources() {
  find src tests -type f \( -name '*.cc' -o -name '*.h' \) 2>/dev/null | sort
}

files=()
while IFS= read -r file; do
  files+=("$file")
done < <(gather_sources)

if ((${#files[@]} == 0)); then
  echo "fmt: no C++ sources found, nothing to do"
  exit 0
fi

echo "fmt: formatting ${#files[@]} file(s)"
printf '%s\0' "${files[@]}" | xargs -0 clang-format -i
echo "fmt: ok"
