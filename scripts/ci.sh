#!/usr/bin/env bash
# Full CI: fast check, ASan build + tests, clang-tidy when configured.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

step() {
  printf '\n==> %s\n' "$*"
}

# Same source discovery as check.sh: tracked files first, fallback to find.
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

step "fast check"
"$root_dir/scripts/check.sh"

step "build (preset: asan)"
"$root_dir/scripts/build.sh" --asan

step "tests (ctest, preset: asan)"
ctest --test-dir build/asan --output-on-failure --no-tests=error

step "static analysis (clang-tidy)"
if ! command -v clang-tidy >/dev/null 2>&1; then
  echo "clang-tidy: not found, skipping"
elif [[ ! -f .clang-tidy ]]; then
  echo "clang-tidy: .clang-tidy not found, skipping"
else
  compile_db=""
  for candidate in build/debug build/asan; do
    if [[ -f "$candidate/compile_commands.json" ]]; then
      compile_db="$candidate"
      break
    fi
  done

  if [[ -z "$compile_db" ]]; then
    echo "clang-tidy: no compile_commands.json in build/debug or build/asan, skipping"
  else
    files=()
    while IFS= read -r file; do
      files+=("$file")
    done < <(gather_sources)

    if ((${#files[@]} == 0)); then
      echo "clang-tidy: no C++ sources found, skipping"
    else
      echo "clang-tidy: checking ${#files[@]} file(s) with database $compile_db"
      # NOTE: no trailing '--': clang-tidy >= 19 treats everything after it as
      # options and reports "no input files".
      printf '%s\0' "${files[@]}" |
        xargs -0 clang-tidy -p "$compile_db" --quiet
    fi
  fi
fi

printf '\nci: ok\n'
