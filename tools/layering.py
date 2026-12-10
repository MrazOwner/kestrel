#!/usr/bin/env python3
"""Verify the Kestrel source-layer include rules.

Core directories (util, packets, l7, split, desync, quic, crypto) must not pull
in Linux/NFQUEUE internals, the app layer, configs or capture.  The engine layer
may use neither Linux/NFQUEUE internals nor the app layer.

The scan root defaults to "src"; pass "." from the repository root if desired.
Exit code is 1 when forbidden includes are found.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

SOURCE_SUFFIXES = (".cc", ".h", ".cpp", ".hpp")
SKIP_DIR_NAMES = {"build", ".git"}
SKIP_DIR_PREFIXES = ("cmake-build-",)

CORE_DIRS = {"util", "packets", "l7", "split", "desync", "quic", "crypto"}
CORE_FORBIDDEN = (
    "linux/",
    "sys/",
    "netinet/",
    "netpacket/",
    "arpa/",
    "app/",
    "nfqueue/",
    "configs/",
    "capture/",
)
ENGINE_FORBIDDEN = (
    "linux/",
    "sys/",
    "netinet/",
    "app/",
    "nfqueue/",
)

INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')


def layer_of(rel_path: str) -> str | None:
    """Return "core", "engine" or None for a path relative to the scan root."""
    parts = [
        part
        for part in rel_path.replace(os.sep, "/").split("/")
        if part not in ("", ".")
    ]
    dirs = parts[:-1]
    # When scanning the repository root, ignore everything above src/.
    if "src" in dirs:
        src_index = len(dirs) - 1 - dirs[::-1].index("src")
        dirs = dirs[src_index + 1 :]
    for part in dirs:
        if part == "engine":
            return "engine"
        if part in CORE_DIRS:
            return "core"
    return None


def iter_sources(root: str):
    """Yield source file paths below root, descending in a stable order."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in SKIP_DIR_NAMES and not name.startswith(SKIP_DIR_PREFIXES)
        )
        for name in sorted(filenames):
            if name.endswith(SOURCE_SUFFIXES):
                yield os.path.join(dirpath, name)


def check_file(path: str, rel_path: str, layer: str) -> int:
    """Print forbidden includes in one file and return the violation count."""
    forbidden = CORE_FORBIDDEN if layer == "core" else ENGINE_FORBIDDEN
    violations = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError as exc:
        print(f"layering: cannot read {rel_path}: {exc}", file=sys.stderr)
        return 0

    for line_number, line in enumerate(lines, start=1):
        for match in INCLUDE_RE.finditer(line):
            include = match.group(1).strip()
            if any(include.startswith(prefix) for prefix in forbidden):
                print(
                    f"{rel_path}:{line_number}: "
                    f"forbidden include '{include}' (layer {layer})"
                )
                violations += 1
    return violations


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Check #include rules between the Kestrel source layers."
    )
    parser.add_argument(
        "root",
        nargs="?",
        default="src",
        help='source tree to scan (default: "src")',
    )
    args = parser.parse_args(argv)

    if not os.path.isdir(args.root):
        print(f"layering: not a directory: {args.root}", file=sys.stderr)
        return 2

    violations = 0
    for path in iter_sources(args.root):
        rel_path = os.path.relpath(path, args.root)
        layer = layer_of(rel_path)
        if layer is None:
            continue
        violations += check_file(path, rel_path, layer)

    if violations:
        return 1
    print("layering: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
