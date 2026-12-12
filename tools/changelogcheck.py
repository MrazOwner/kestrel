#!/usr/bin/env python3
"""Gate: CHANGELOG.md stays well-formed and in sync with the project version.

Checks:
  * the file starts with "# Changelog";
  * there is a "## [Unreleased]" section;
  * released headings are "## [X.Y.Z] - YYYY-MM-DD", strictly descending;
  * every released section has at least one "### " subsection and one bullet;
  * the newest released version equals project(kestrel VERSION ...) in CMakeLists.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"
CMAKE = ROOT / "CMakeLists.txt"

HEADING = re.compile(r"^## \[(?P<ver>\d+\.\d+\.\d+)\] - (?P<date>\d{4}-\d{2}-\d{2})$")
VERSION = re.compile(r"project\(\s*kestrel\s+VERSION\s+(\d+\.\d+\.\d+)", re.S)


def version_key(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def main() -> int:
    errors: list[str] = []
    text = CHANGELOG.read_text(encoding="utf-8")
    lines = text.splitlines()

    if not lines or lines[0].strip() != "# Changelog":
        errors.append("CHANGELOG.md must start with '# Changelog'")
    if "## [Unreleased]" not in text:
        errors.append("missing '## [Unreleased]' section (small fixes accumulate there)")
    # Plain readable text: no markdown decoration around words.
    if "**" in text:
        errors.append("CHANGELOG.md must not contain bold markers (**)")
    if "`" in text:
        errors.append("CHANGELOG.md must not contain inline-code backticks")

    released: list[tuple[tuple[int, ...], str, int]] = []
    for idx, line in enumerate(lines):
        m = HEADING.match(line)
        if m:
            released.append((version_key(m.group("ver")), m.group("ver"), idx))
        elif line.startswith("## [") and line.strip() != "## [Unreleased]":
            errors.append(f"line {idx + 1}: malformed version heading {line!r}")

    if not released:
        errors.append("no released version headings found")
    for prev, cur in zip(released, released[1:]):
        if version_key(prev[1]) <= version_key(cur[1]):
            errors.append(f"versions not descending: {prev[1]} before {cur[1]}")

    for pos, (_, ver, start) in enumerate(released):
        end = released[pos + 1][2] if pos + 1 < len(released) else len(lines)
        body = lines[start + 1 : end]
        if not any(line.startswith("### ") for line in body):
            errors.append(f"{ver}: no '### ' subsection")
        if not any(line.startswith("- ") for line in body):
            errors.append(f"{ver}: no bullet entries")

    cmake_text = CMAKE.read_text(encoding="utf-8")
    m = VERSION.search(cmake_text)
    if not m:
        errors.append("cannot read project version from CMakeLists.txt")
    elif released and m.group(1) != released[0][1]:
        errors.append(
            f"CMake version {m.group(1)} != newest CHANGELOG version {released[0][1]}"
        )

    if errors:
        for err in errors:
            print(f"changelogcheck: {err}", file=sys.stderr)
        return 1
    print(f"changelogcheck: ok ({len(released)} versions, latest {released[0][1]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
