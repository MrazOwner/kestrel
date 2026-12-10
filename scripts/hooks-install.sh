#!/usr/bin/env bash
# Install a pre-commit hook that runs scripts/check.sh.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

if [[ ! -e .git ]]; then
  echo "hooks-install.sh: no .git in $root_dir" >&2
  echo "hint: run 'git init' in the repository root first" >&2
  exit 1
fi

if [[ ! -d .git ]]; then
  echo "hooks-install.sh: $root_dir/.git is not a directory" >&2
  echo "hint: separate git dirs/worktrees are not supported; install .git/hooks/pre-commit manually" >&2
  exit 1
fi

mkdir -p .git/hooks
hook=".git/hooks/pre-commit"

cat >"$hook" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "$(git rev-parse --show-toplevel)/scripts/check.sh"
EOF
chmod +x "$hook"

echo "hooks-install: installed $root_dir/$hook"
