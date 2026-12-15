#!/usr/bin/env python3
"""Offline checks for tools/kestrel_update.py (no network, no root)."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kestrel_update as upd  # noqa: E402


def check(condition, message, errors):
    if not condition:
        errors.append(message)


def main():
    errors = []
    check(upd.parse_tag("v0.26.0") == (0, 26, 0), "parse v0.26.0", errors)
    check(upd.parse_tag("youtube-working-2026-12-12") is None, "reject non-semver tag", errors)
    tags = upd.sort_tags(["v0.25.0", "v0.26.0", "bad", "v0.9.0", "v0.26.0"])
    check(tags == ["v0.26.0", "v0.25.0", "v0.9.0"], "sort/dedupe tags", errors)
    check(upd.archive_url("v0.26.0") ==
          "https://github.com/MrazOwner/kestrel/archive/refs/tags/v0.26.0.tar.gz",
          "archive url", errors)
    check("CHANGELOG.md" in upd.changelog_url("v0.26.0"), "changelog url", errors)

    with tempfile.TemporaryDirectory(prefix="updatercheck-") as temp:
        root = Path(temp)
        prefix = root / "prefix"
        paths = upd._paths(str(prefix))
        paths.bin_dir.mkdir(parents=True)
        fake_bin = paths.binary
        fake_bin.write_text("#!/bin/sh\necho 'kestrel 0.26.0 (test)'\n", encoding="utf-8")
        fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
        check(upd.installed_version(fake_bin) == "v0.26.0", "installed_version parse", errors)
        check(upd.installed_version(root / "missing") is None, "installed_version missing", errors)

        # Binary-only payload for an old tag without a menu.
        source = root / "oldsrc"
        built = source / "build" / "release"
        built.mkdir(parents=True)
        old_bin = built / "kestrel"
        old_bin.write_text("#!/bin/sh\necho 'kestrel 0.25.0 (old)'\n", encoding="utf-8")
        old_bin.chmod(old_bin.stat().st_mode | stat.S_IXUSR)
        (source / "tools").mkdir()
        (source / "scripts").mkdir()
        staged = upd._stage_payload(source, "v0.25.0", paths)
        check((staged / "kestrel").is_file(), "old tag stages binary", errors)
        check(not (staged / "menu").is_dir(), "old tag has no menu payload", errors)

        # Activation of a binary-only payload must preserve an installed menu.
        menu = paths.menu_dir
        menu.mkdir(parents=True)
        (menu / "kestrel-menu.py").write_text("# installed menu\n", encoding="utf-8")
        paths.versions_dir.mkdir(parents=True, exist_ok=True)
        payload = paths.versions_dir / "v0.25.0"
        if payload.exists():
            import shutil
            shutil.rmtree(payload)
        import shutil
        shutil.move(str(staged), str(payload))
        upd._activate_payload(paths, payload)
        check(upd.installed_version(fake_bin) == "v0.25.0", "binary-only activate", errors)
        check((menu / "kestrel-menu.py").is_file(), "binary-only activate preserves menu", errors)
        check(upd.stored_versions(str(prefix)) == ["v0.25.0"], "stored_versions", errors)

        # check_update with mocked network/state.
        old_available = upd.available_versions
        old_installed = upd.installed_version
        try:
            upd.available_versions = lambda timeout=10: ["v0.26.0", "v0.25.0"]
            upd.installed_version = lambda binary=None: "v0.25.0"
            data = upd.check_update(str(prefix))
            check(data["latest"] == "v0.26.0", "check_update latest", errors)
            check(data["installed"] == "v0.25.0", "check_update installed", errors)
            check(data["update_available"] is True, "check_update flag", errors)
            upd.installed_version = lambda binary=None: "v0.26.0"
            check(upd.check_update(str(prefix))["update_available"] is False,
                  "check_update up-to-date flag", errors)
        finally:
            upd.available_versions = old_available
            upd.installed_version = old_installed

    if errors:
        for error in errors:
            print("updatercheck: FAIL: " + error, file=sys.stderr)
        return 1
    print("updatercheck: ok (parsing, tags, payloads, activation, check_update)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
