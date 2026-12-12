#!/usr/bin/env bash
# Publish this repository to GitHub for the first time.
#
# Usage:
#   ./scripts/publish.sh git@github.com:OWNER/kestrel.git
#   GITHUB_REPO=git@github.com:OWNER/kestrel.git ./scripts/publish.sh
#
# The remote repository must already exist and be empty: create it on
# github.com without README, gitignore or license, then run this script.
# It pushes the main branch and all tags, and refuses to run on a dirty tree.
set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$root_dir"

remote_url="${1:-${GITHUB_REPO:-}}"
if [[ -z ${remote_url} ]]; then
  cat >&2 <<'USAGE'
usage: scripts/publish.sh <git-remote-url>

  example: ./scripts/publish.sh git@github.com:OWNER/kestrel.git

Create an empty repository on GitHub first (no README, no .gitignore,
no license), otherwise the first push will be rejected.
USAGE
  exit 2
fi

if ! git rev-parse --git-dir >/dev/null 2>&1; then
  echo "publish: not a git repository" >&2
  exit 1
fi

if [[ -n $(git status --porcelain) ]]; then
  echo "publish: working tree is dirty, commit or stash changes first" >&2
  git status --short >&2
  exit 1
fi

branch="$(git rev-parse --abbrev-ref HEAD)"
if [[ ${branch} != "main" ]]; then
  echo "publish: current branch is '${branch}', expected 'main'" >&2
  exit 1
fi

if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "${remote_url}"
else
  git remote add origin "${remote_url}"
fi

echo "==> pushing main to ${remote_url}"
git push -u origin main

if [[ -n $(git tag) ]]; then
  echo "==> pushing tags"
  git push origin --tags
fi

echo "==> published: ${remote_url}"
echo "next: add the repository description, topics and a license on GitHub"
