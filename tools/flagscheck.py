#!/usr/bin/env python3
"""Checks docs/flags.txt against the config enums and the source tree.

Rules:
  * every enum value of StepKind / Fooling must be documented as step:/fool:;
  * every `done` step/fool entry must exist in the matching enum;
  * the implementation file of every `done` entry must exist;
  * status/phase fields must be valid.

Exit code 1 on violations, 0 otherwise.
"""

from __future__ import annotations

import pathlib
import re
import sys

VALID_STATUS = {"done", "planned"}
VALID_PHASE = {"4", "5", "6", "7", "v1.1"}
CATEGORIES = {"step": "StepKind", "fool": "Fooling"}


def enum_values(header: pathlib.Path, name: str) -> set[str]:
    text = header.read_text(encoding="utf-8")
    match = re.search(
        rf"enum class {name}\s*:\s*[A-Za-z0-9_:]+\s*\{{(.*?)\}};", text, re.S
    )
    if not match:
        raise SystemExit(f"flagscheck: enum {name} not found in {header}")
    body = match.group(1)
    values: set[str] = set()
    for raw in body.split(","):
        entry = raw.strip()
        if not entry or entry.startswith("//"):
            continue
        values.add(entry.split("=")[0].strip())
    return values


def main() -> int:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    flags_file = root / "docs" / "flags.txt"
    header = root / "src" / "configs" / "cfg_model.h"
    if not flags_file.is_file():
        print(f"flagscheck: missing {flags_file}", file=sys.stderr)
        return 1

    errors: list[str] = []
    entries: dict[str, tuple[str, str, str]] = {}  # key -> (status, phase, impl)
    counts = {"done": 0, "planned": 0}

    for lineno, raw in enumerate(flags_file.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) != 6:
            errors.append(f"docs/flags.txt:{lineno}: expected 6 fields, got {len(parts)}")
            continue
        key, status, phase, _params, _what, impl = parts
        if ":" not in key:
            errors.append(f"docs/flags.txt:{lineno}: missing category prefix: {key}")
            continue
        category, name = key.split(":", 1)
        if category not in {"step", "fool", "fakeopt", "dpi", "quic", "split", "disorder", "l7",
                            "guard"}:
            errors.append(f"docs/flags.txt:{lineno}: unknown category '{category}'")
            continue
        if status not in VALID_STATUS:
            errors.append(f"docs/flags.txt:{lineno}: bad status '{status}'")
            continue
        if phase not in VALID_PHASE:
            errors.append(f"docs/flags.txt:{lineno}: bad phase '{phase}'")
            continue
        if key in entries:
            errors.append(f"docs/flags.txt:{lineno}: duplicate entry '{key}'")
            continue
        entries[key] = (status, phase, impl)
        counts[status] += 1
        if status == "done" and not (root / impl).is_file():
            errors.append(f"docs/flags.txt:{lineno}: '{key}' implementation not found: {impl}")

    normalize = lambda name: name.replace("_", "-")  # noqa: E731
    for category, enum_name in CATEGORIES.items():
        values = enum_values(header, enum_name)
        documented = {
            key.split(":", 1)[1] for key, (_, _, _) in entries.items() if key.startswith(f"{category}:")
        }
        documented_normalized = {normalize(value): value for value in documented}
        values_normalized = {normalize(value): value for value in values}
        for value in sorted(values):
            if normalize(value) not in documented_normalized:
                errors.append(f"enum {enum_name}::{value} is not documented in docs/flags.txt")
        for value in sorted(documented):
            if normalize(value) not in values_normalized:
                status = entries[f"{category}:{value}"][0]
                if status == "done":
                    errors.append(
                        f"docs/flags.txt: '{category}:{value}' is done but not in {enum_name}"
                    )

    if errors:
        for error in errors:
            print(f"flagscheck: {error}", file=sys.stderr)
        print(f"flagscheck: {len(errors)} violation(s)", file=sys.stderr)
        return 1

    print(
        f"flagscheck: ok ({counts['done']} done, {counts['planned']} planned)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
