#!/usr/bin/env bash
# Fast local gate (target: <= 60 s): build, size/layering checks, tests, format.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

step() {
  printf '\n==> %s\n' "$*"
}

# List the C++ sources to check: tracked files first, then an untracked fallback.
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

step "build (preset: debug)"
"$root_dir/scripts/build.sh"

step "size check"
python3 tools/sizecheck.py .

step "layer check"
python3 tools/layering.py .

step "tests (ctest, preset: debug)"
ctest --test-dir build/debug --output-on-failure --no-tests=error

step "format check (clang-format)"
if ! command -v clang-format >/dev/null 2>&1; then
  echo "format: clang-format not found, skipping"
elif [[ ! -f .clang-format ]]; then
  echo "format: .clang-format not found, skipping"
else
  files=()
  while IFS= read -r file; do
    files+=("$file")
  done < <(gather_sources)

  if ((${#files[@]} == 0)); then
    echo "format: no C++ sources found, skipping"
  else
    echo "format: checking ${#files[@]} file(s)"
    if ! printf '%s\0' "${files[@]}" | xargs -0 clang-format --dry-run --Werror; then
      echo "format: differences found; run scripts/fmt.sh" >&2
      exit 1
    fi
  fi
fi

printf '\ncheck: ok\n'
