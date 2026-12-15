#!/usr/bin/env bash
# Fast local gate (target: <= 60 s): build, size/layering checks, tests, format.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

step() {
  printf '\n==> %s\n' "$*"
}

# Lists C++ sources by walking the tree. Using the filesystem rather than
# `git ls-files` is important: brand-new files are untracked and would otherwise
# escape formatting and the pre-commit gate.
gather_sources() {
  find src tests -path '*/third_party' -prune -o -type f \( -name '*.cc' -o -name '*.h' \) -print 2>/dev/null | sort
}

step "build (preset: debug)"
"$root_dir/scripts/build.sh"

step "size check"
python3 tools/sizecheck.py .

step "layer check"
python3 tools/layering.py .

step "tree check (docs/tree.txt vs src/)"
python3 tools/treecheck.py .

step "flags check (docs/flags.txt vs cfg enums)"
python3 tools/flagscheck.py .

step "changelog check (CHANGELOG.md vs project version)"
python3 tools/changelogcheck.py

step "menu check (kestrel-menu screens, state, interactive run)"
python3 tools/menucheck.py

step "updater check (version parsing, payloads, update check)"
python3 tools/updatercheck.py

step "plain text check (no bold markers in markdown)"
if grep -rq --include='*.md' --exclude-dir=build --exclude-dir=.git '\*\*' .; then
  echo "plain text: bold markers (**) are not allowed in markdown" >&2
  grep -rn --include='*.md' --exclude-dir=build --exclude-dir=.git '\*\*' . >&2
  exit 1
fi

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
