#!/usr/bin/env python3
"""Compares the actual src/ tree with docs/tree.txt.

Rules:
  * every src/*.cc and src/*.h must be listed;
  * `done` files must exist;
  * `planned` files must not exist yet (otherwise the status is stale);
  * `merged` files must not exist (they were folded into another file).

Exit code 1 on violations, 0 otherwise.
"""

from __future__ import annotations

import pathlib
import sys


def main() -> int:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    tree_file = root / "docs" / "tree.txt"
    if not tree_file.is_file():
        print(f"treecheck: missing {tree_file}", file=sys.stderr)
        return 1

    declared: dict[str, tuple[str, str]] = {}
    errors: list[str] = []

    for lineno, raw in enumerate(tree_file.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 2:
            errors.append(f"docs/tree.txt:{lineno}: malformed entry: {line}")
            continue
        path, status = parts[0], parts[1]
        if status not in {"done", "planned", "merged"}:
            errors.append(f"docs/tree.txt:{lineno}: unknown status '{status}'")
            continue
        declared[path] = (status, parts[3] if len(parts) > 3 else "")

    actual = {
        str(path.relative_to(root))
        for path in (root / "src").rglob("*")
        if path.suffix in {".cc", ".h"} and "third_party" not in path.parts
    }

    for path in sorted(actual):
        if path not in declared:
            errors.append(f"{path}: exists but is not listed in docs/tree.txt")
            continue
        status = declared[path][0]
        if status != "done":
            errors.append(f"{path}: exists but its status is '{status}' (update docs/tree.txt)")

    for path, (status, _) in sorted(declared.items()):
        exists = (root / path).is_file()
        if status == "done" and not exists:
            errors.append(f"{path}: status 'done' but the file is missing")
        elif status in {"planned", "merged"} and exists:
            errors.append(f"{path}: status '{status}' but the file exists")

    if errors:
        for error in errors:
            print(f"treecheck: {error}", file=sys.stderr)
        print(f"treecheck: {len(errors)} violation(s)", file=sys.stderr)
        return 1

    planned = sum(1 for status, _ in declared.values() if status == "planned")
    merged = sum(1 for status, _ in declared.values() if status == "merged")
    print(
        f"treecheck: ok ({len(actual)} files done, {planned} planned, {merged} merged)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
