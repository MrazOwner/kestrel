#!/usr/bin/env python3
"""Check that C++ source files stay within the project line-count limits.

Walks the given directory (default: current directory), collects *.cc / *.h /
*.cpp / *.hpp files while skipping build, .git and cmake-build-* trees, reports
the five largest files and flags files above the soft (900) and hard (1200)
limits.  Exit code is 1 when at least one hard violation exists.
"""

from __future__ import annotations

import argparse
import os
import sys

SOURCE_SUFFIXES = (".cc", ".h", ".cpp", ".hpp")
SKIP_DIR_NAMES = {"build", ".git", "third_party"}
SKIP_DIR_PREFIXES = ("cmake-build-",)
SOFT_LIMIT = 900
HARD_LIMIT = 1200


def is_skipped_path(rel_path: str) -> bool:
    """True if any path component belongs to a tree we must ignore."""
    for part in rel_path.replace(os.sep, "/").split("/"):
        if part in SKIP_DIR_NAMES or part.startswith(SKIP_DIR_PREFIXES):
            return True
    return False


def count_lines(path: str) -> int:
    """Count logical lines without decoding the file as text."""
    with open(path, "rb") as handle:
        data = handle.read()
    if not data:
        return 0
    newlines = data.count(b"\n")
    if not data.endswith(b"\n"):
        newlines += 1
    return newlines


def iter_sources(root: str):
    """Yield source file paths below root, descending in a stable order."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in SKIP_DIR_NAMES and not name.startswith(SKIP_DIR_PREFIXES)
        )
        for name in sorted(filenames):
            if not name.endswith(SOURCE_SUFFIXES):
                continue
            full_path = os.path.join(dirpath, name)
            if is_skipped_path(os.path.relpath(full_path, root)):
                continue
            yield full_path


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Report C++ source files over the soft/hard line limits."
    )
    parser.add_argument(
        "root",
        nargs="?",
        default=".",
        help="directory to scan (default: current directory)",
    )
    args = parser.parse_args(argv)

    if not os.path.isdir(args.root):
        print(f"sizecheck: not a directory: {args.root}", file=sys.stderr)
        return 2

    entries: list[tuple[str, int]] = []
    for path in iter_sources(args.root):
        rel_path = os.path.relpath(path, args.root)
        try:
            entries.append((rel_path, count_lines(path)))
        except OSError as exc:
            print(f"sizecheck: cannot read {rel_path}: {exc}", file=sys.stderr)

    if not entries:
        print(f"sizecheck: no C++ sources under {args.root}")
        return 0

    entries.sort(key=lambda item: (-item[1], item[0]))

    print("Top 5 largest source files:")
    for rel_path, lines in entries[:5]:
        print(f"  {lines:5d}  {rel_path}")

    violations = 0
    for rel_path, lines in entries:
        if lines > HARD_LIMIT:
            print(f"{rel_path}: {lines} lines > HARD")
            violations += 1
        elif lines > SOFT_LIMIT:
            print(f"{rel_path}: {lines} lines > SOFT")

    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
