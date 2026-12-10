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
  local -a tracked=()
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    while IFS= read -r file; do
      tracked+=("$file")
    done < <(git ls-files -- '*.cc' '*.h')
  fi

  if ((${#tracked[@]} > 0)); then
    printf '%s\n' "${tracked[@]}"
    return 0
  fi

  local dir
  for dir in src tests; do
    [[ -d "$dir" ]] || continue
    find "$dir" -type f \( -name '*.cc' -o -name '*.h' \)
  done
  return 0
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
