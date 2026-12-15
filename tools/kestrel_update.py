#!/usr/bin/env python3
"""Standalone update and rollback engine for Kestrel.

Kestrel publishes git tags (``vMAJOR.MINOR.PATCH``) and source tarballs, not
prebuilt Linux binaries.  Updating therefore means building the requested tag
locally from its GitHub source tarball and activating the result.  The previous
installation is snapshotted under ``<prefix>/lib/kestrel/versions/<tag>/`` first,
so rolling back to it is instant.

Installed layout (``<prefix>`` defaults to the prefix of ``kestrel`` on PATH,
usually ``/usr``; ``/usr/local`` is also supported)::

    <prefix>/bin/kestrel                         active binary
    <prefix>/bin/kestrel-menu                    wrapper for the TUI menu
    <prefix>/bin/km -> kestrel-menu              short alias
    <prefix>/lib/kestrel-menu/                   kestrel-menu.py, kestrel_art.py,
                                                 kestrel_update.py, art/
    <prefix>/lib/kestrel/auto-isolated.sh        auto isolation helper
    <prefix>/lib/kestrel/current-version         last version activated by this tool
    <prefix>/lib/kestrel/versions/<tag>/         stored payload: kestrel, menu/,
                                                 auto-isolated.sh

Every stored payload has the shape ``kestrel`` (executable), ``menu/`` (the
menu files) and optionally ``auto-isolated.sh`` (present for snapshots of
installations that predate the helper and for old releases without it).

CLI::

    python3 tools/kestrel_update.py [--prefix DIR] [--json] available
    python3 tools/kestrel_update.py [--prefix DIR] [--json] check
    python3 tools/kestrel_update.py [--prefix DIR] install TAG
    python3 tools/kestrel_update.py [--prefix DIR] rollback TAG
    python3 tools/kestrel_update.py [--prefix DIR] [--json] status

``install`` and ``rollback`` must run as root.  They build in a temporary
directory, keep the active installation untouched until the build is verified,
then swap the payload in (binary replaced atomically with ``os.replace``),
validate it against ``/etc/kestrel/kestrel.toml`` when present, and restart
``kestrel.service`` when systemd manages the unit.  Any failure after the swap
restores the exact previous active files and restarts the old service.

Importable API for menu integration::

    available_versions(timeout=10) -> list[str]
    fetch_changelog(tag, timeout=10) -> str
    installed_version(binary) -> str | None
    detect_prefix() -> str
    stored_versions(prefix) -> list[str]
    current_version(prefix) -> str | None
    status_info(prefix) -> dict
    check_update(prefix, timeout=10) -> dict
    install_version(prefix, tag) -> dict
    rollback_version(prefix, tag) -> dict

All network and system failures raise :class:`UpdateError` (a ``RuntimeError``);
nothing is invented or silently skipped.  Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, TextIO

__all__ = [
    "ARCHIVE_URL_TEMPLATE",
    "BuildError",
    "CHANGELOG_URL_TEMPLATE",
    "CONFIG_PATH",
    "DEFAULT_HTTP_TIMEOUT",
    "GIT_REMOTE_URL",
    "HEALTH_TIMEOUT",
    "MIN_ROLLBACK_VERSION",
    "MIN_VERSION",
    "SERVICE_NAME",
    "TAGS_API_URL",
    "UpdateError",
    "archive_url",
    "available_versions",
    "build_parser",
    "changelog_url",
    "check_update",
    "current_version",
    "detect_prefix",
    "fetch_changelog",
    "install_version",
    "installed_version",
    "is_valid_tag",
    "latest_version",
    "main",
    "parse_tag",
    "rollback_version",
    "sort_tags",
    "status_info",
    "stored_versions",
    "validate_tag",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

REPOSITORY = "MrazOwner/kestrel"
TAGS_API_URL = "https://api.github.com/repos/MrazOwner/kestrel/tags?per_page=100"
ARCHIVE_URL_TEMPLATE = "https://github.com/MrazOwner/kestrel/archive/refs/tags/{tag}.tar.gz"
CHANGELOG_URL_TEMPLATE = "https://raw.githubusercontent.com/MrazOwner/kestrel/{tag}/CHANGELOG.md"
GIT_REMOTE_URL = "https://github.com/MrazOwner/kestrel.git"
USER_AGENT = "kestrel-updater/1.0 (+https://github.com/MrazOwner/kestrel)"

SERVICE_NAME = "kestrel.service"
CONFIG_PATH = Path("/etc/kestrel/kestrel.toml")
MIN_VERSION = "v0.15.0"
MIN_ROLLBACK_VERSION = MIN_VERSION

DEFAULT_HTTP_TIMEOUT = 10.0
VERSION_TIMEOUT = 10.0
DOWNLOAD_TIMEOUT = 120.0
BUILD_TIMEOUT = 1800.0
CONFIG_CHECK_TIMEOUT = 30.0
SERVICE_RESTART_TIMEOUT = 60.0
HEALTH_TIMEOUT = 10.0
HEALTH_POLL_INTERVAL = 0.5
HEALTH_PROBE_TIMEOUT = 3.0
BUILD_LOG_TAIL_LINES = 30

_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_VERSION_LINE_RE = re.compile(r"^kestrel\s+v?(\d+\.\d+\.\d+)(?:\s|$)", re.MULTILINE)


class UpdateError(RuntimeError):
    """A user-facing update/rollback failure (network, build, activation, ...)."""


class BuildError(UpdateError):
    """The release could not be configured, built or verified."""


# Progress callback or stream; ``None`` means stdout.
Progress = Callable[[str], None] | TextIO | None


def _emit(progress: Progress, message: str) -> None:
    """Emit one concise progress line to the requested stream/callback."""
    if progress is None:
        print(message, flush=True)
    elif callable(progress):
        progress(message)
    else:
        print(message, file=progress, flush=True)


# ---------------------------------------------------------------------------
# Tags, semver and URLs
# ---------------------------------------------------------------------------


def parse_tag(tag: object) -> tuple[int, int, int] | None:
    """Parse ``vMAJOR.MINOR.PATCH``; return the numeric tuple or ``None``."""
    if not isinstance(tag, str):
        return None
    match = _TAG_RE.match(tag)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def is_valid_tag(tag: object) -> bool:
    """Return True when *tag* is a release tag matching ``vMAJOR.MINOR.PATCH``."""
    return parse_tag(tag) is not None


def validate_tag(tag: object) -> str:
    """Return *tag* unchanged, or raise :class:`UpdateError` if it is not semver."""
    if parse_tag(tag) is None:
        raise UpdateError(
            f"invalid release tag {tag!r}: expected vMAJOR.MINOR.PATCH, e.g. v0.26.0"
        )
    return str(tag)


def _tag_key(tag: str) -> tuple[int, int, int]:
    parsed = parse_tag(tag)
    if parsed is None:
        raise UpdateError(f"invalid release tag {tag!r}")
    return parsed


def sort_tags(tags: Iterable[object]) -> list[str]:
    """Filter to valid release tags, de-duplicate and sort newest first."""
    unique = {tag for tag in tags if isinstance(tag, str) and is_valid_tag(tag)}
    return sorted(unique, key=_tag_key, reverse=True)


def archive_url(tag: str) -> str:
    """Return the GitHub source tarball URL for *tag*."""
    validate_tag(tag)
    return ARCHIVE_URL_TEMPLATE.format(tag=tag)


def changelog_url(tag: str) -> str:
    """Return the raw CHANGELOG.md URL for *tag*."""
    validate_tag(tag)
    return CHANGELOG_URL_TEMPLATE.format(tag=tag)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _describe_error(exc: BaseException) -> str:
    """Return a compact, human-readable reason for a network exception."""
    if isinstance(exc, urllib.error.URLError) and exc.reason:
        return str(exc.reason)
    return str(exc) or exc.__class__.__name__


def _http_get(
    url: str,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    *,
    accept: str | None = None,
) -> bytes:
    """GET *url* and return the response body."""
    headers = {"User-Agent": USER_AGENT}
    if accept:
        headers["Accept"] = accept
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _http_get_json(url: str, timeout: float = DEFAULT_HTTP_TIMEOUT) -> Any:
    """GET *url* and decode the response as JSON."""
    raw = _http_get(url, timeout, accept="application/vnd.github+json")
    return json.loads(raw.decode("utf-8"))


def _available_via_git(timeout: float = DEFAULT_HTTP_TIMEOUT) -> list[str]:
    """List release tags with ``git ls-remote --tags`` (rate-limit fallback)."""
    git = shutil.which("git")
    if not git:
        raise UpdateError("git is not installed")
    try:
        proc = subprocess.run(
            [git, "ls-remote", "--tags", GIT_REMOTE_URL],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(f"git ls-remote failed: {_describe_error(exc)}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        detail = detail.splitlines()[-1] if detail else ""
        raise UpdateError(
            "git ls-remote failed"
            + (f": {detail}" if detail else f" (exit {proc.returncode})")
        )
    tags: list[str] = []
    for line in (proc.stdout or "").splitlines():
        fields = line.split("\t")
        if len(fields) != 2:
            continue
        ref = fields[1].strip()
        if ref.endswith("^{}"):
            # Peeled annotated-tag line; the plain ref is emitted as well.
            continue
        if ref.startswith("refs/tags/"):
            tags.append(ref[len("refs/tags/") :])
    return sort_tags(tags)


def available_versions(timeout: float = DEFAULT_HTTP_TIMEOUT) -> list[str]:
    """Return available Kestrel release tags (``vX.Y.Z``), newest first.

    Reads the GitHub tags API.  Non-release tags (for example old
    ``youtube-working-...`` tags) are ignored.  If the API rejects the request
    with HTTP 403/429 (rate limit or access denied) and ``git`` is available,
    ``git ls-remote --tags`` is used as a fallback.  Any network failure raises
    :class:`UpdateError`; versions are never invented or cached from stale data.
    """
    try:
        data = _http_get_json(TAGS_API_URL, timeout)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            try:
                return _available_via_git(timeout)
            except UpdateError as git_exc:
                raise UpdateError(
                    f"GitHub tags API returned HTTP {exc.code} "
                    f"(rate limited or access denied) and the git fallback failed: {git_exc}"
                ) from exc
        raise UpdateError(
            f"cannot fetch release tags from GitHub: HTTP {exc.code} {exc.reason}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateError(
            f"cannot fetch release tags from GitHub: {_describe_error(exc)}"
        ) from exc
    except ValueError as exc:
        raise UpdateError(f"GitHub returned an invalid tag list: {exc}") from exc

    if not isinstance(data, list):
        raise UpdateError(
            "GitHub returned an unexpected tags response (expected a JSON array)"
        )
    names = [
        item["name"]
        for item in data
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    ]
    return sort_tags(names)


def latest_version(timeout: float = DEFAULT_HTTP_TIMEOUT) -> str | None:
    """Return the newest available release tag, or ``None`` when there are none."""
    versions = available_versions(timeout=timeout)
    return versions[0] if versions else None


def fetch_changelog(tag: str, timeout: float = DEFAULT_HTTP_TIMEOUT) -> str:
    """Fetch the raw CHANGELOG.md text for *tag* from GitHub.

    Raises :class:`UpdateError` on an invalid tag or network/HTTP failure.
    """
    validate_tag(tag)
    url = changelog_url(tag)
    try:
        return _http_get(url, timeout).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raise UpdateError(
            f"cannot fetch changelog for {tag}: HTTP {exc.code} {exc.reason}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateError(
            f"cannot fetch changelog for {tag}: {_describe_error(exc)}"
        ) from exc


# ---------------------------------------------------------------------------
# Prefix detection, paths and local state
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PrefixedPaths:
    """All filesystem locations managed by the updater for one prefix."""

    prefix: Path
    bin_dir: Path
    binary: Path
    menu_wrapper: Path
    km: Path
    menu_dir: Path
    kestrel_lib: Path
    auto_helper: Path
    versions_dir: Path
    current_marker: Path


def _paths(prefix: str | os.PathLike[str]) -> PrefixedPaths:
    base = Path(prefix)
    bin_dir = base / "bin"
    lib_dir = base / "lib"
    kestrel_lib = lib_dir / "kestrel"
    return PrefixedPaths(
        prefix=base,
        bin_dir=bin_dir,
        binary=bin_dir / "kestrel",
        menu_wrapper=bin_dir / "kestrel-menu",
        km=bin_dir / "km",
        menu_dir=lib_dir / "kestrel-menu",
        kestrel_lib=kestrel_lib,
        auto_helper=kestrel_lib / "auto-isolated.sh",
        versions_dir=kestrel_lib / "versions",
        current_marker=kestrel_lib / "current-version",
    )


def detect_prefix() -> str:
    """Infer the installation prefix from the ``kestrel`` found on PATH.

    ``/usr/bin/kestrel`` maps to ``/usr``, ``/usr/local/bin/kestrel`` maps to
    ``/usr/local``; the fallback is ``/usr``.
    """
    found = shutil.which("kestrel")
    if found:
        candidate = os.path.abspath(found)
        parent = os.path.dirname(candidate)
        if os.path.basename(parent) == "bin":
            prefix = os.path.dirname(parent)
            if prefix and prefix != "/":
                return prefix
    return "/usr"


def _normalize_prefix(prefix: object, *, for_write: bool = False) -> str:
    """Validate that *prefix* is absolute and return it in normalized form."""
    try:
        raw = os.fspath(prefix)  # type: ignore[arg-type]
    except TypeError as exc:
        raise UpdateError(f"invalid prefix: {prefix!r}") from exc
    if not isinstance(raw, str) or not raw:
        raise UpdateError("prefix must not be empty")
    if not os.path.isabs(raw):
        raise UpdateError(f"--prefix must be an absolute path, got: {raw!r}")
    normalized = os.path.normpath("/" + raw.lstrip("/"))
    if normalized == "/":
        if for_write:
            raise UpdateError("refusing to install or roll back with prefix /")
        return "/"
    return normalized


def _resolve_prefix(
    prefix: str | os.PathLike[str] | None = None, *, for_write: bool = False
) -> str:
    if prefix is None:
        return _normalize_prefix(detect_prefix(), for_write=for_write)
    return _normalize_prefix(prefix, for_write=for_write)


def installed_version(binary: str | os.PathLike[str] | None) -> str | None:
    """Return the version reported by ``<binary> --version``, or ``None``.

    Kestrel prints ``kestrel X.Y.Z``; the returned value is normalised to the
    tag form ``vX.Y.Z``.  A missing, non-executable or misbehaving binary yields
    ``None`` instead of raising.
    """
    if not binary:
        return None
    try:
        proc = subprocess.run(
            [os.fspath(binary), "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    match = _VERSION_LINE_RE.search(text)
    if match is None:
        return None
    return "v" + match.group(1)


def stored_versions(prefix: str | os.PathLike[str] | None = None) -> list[str]:
    """Return locally stored version payloads under ``<prefix>/lib/kestrel/versions``.

    Only directories named like a release tag are listed; newest first.
    """
    resolved = _resolve_prefix(prefix)
    versions_dir = _paths(resolved).versions_dir
    try:
        entries = list(versions_dir.iterdir())
    except OSError:
        return []
    return sort_tags(entry.name for entry in entries if entry.is_dir())


def _read_current_marker(prefix: str | os.PathLike[str]) -> str | None:
    marker = _paths(prefix).current_marker
    try:
        text = marker.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text if is_valid_tag(text) else None


def _write_current_marker(prefix: str | os.PathLike[str], tag: str) -> None:
    marker = _paths(prefix).current_marker
    _atomic_write_text(marker, tag + "\n", 0o644)


def current_version(prefix: str | os.PathLike[str] | None = None) -> str | None:
    """Return the active Kestrel version for *prefix*, or ``None`` if unknown.

    The installed binary is authoritative; the marker written by the last
    successful install/rollback is used when the binary is missing or cannot
    report its version.
    """
    resolved = _resolve_prefix(prefix)
    paths = _paths(resolved)
    installed = installed_version(paths.binary)
    if installed is not None:
        return installed
    return _read_current_marker(resolved)


def status_info(prefix: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Return a JSON-serialisable snapshot of the installation (no network).

    Keys: ``prefix``, ``installed`` (from the active binary, or ``None``),
    ``current`` (active version; falls back to the recorded marker when the
    binary is missing), ``versions`` (stored payload tags, newest first) and
    ``stored`` (an alias of ``versions`` kept for menu/CLI compatibility).
    """
    resolved = _resolve_prefix(prefix)
    paths = _paths(resolved)
    installed = installed_version(paths.binary)
    versions = stored_versions(resolved)
    recorded = _read_current_marker(resolved)
    current = installed if installed is not None else recorded
    return {
        "prefix": resolved,
        "installed": installed,
        "current": current,
        "versions": versions,
        "stored": versions,
    }


def check_update(
    prefix: str | os.PathLike[str] | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
) -> dict[str, Any]:
    """Compare the installed version with the latest GitHub tag.

    Returns ``{"installed": str|None, "latest": str|None,
    "update_available": bool, "versions": list[str]}``.  ``update_available``
    is True only when an installed version is older than the latest tag (a
    missing binary or an empty tag list yields False).  Raises
    :class:`UpdateError` only when the version list cannot be fetched.
    """
    resolved = _resolve_prefix(prefix)
    paths = _paths(resolved)
    installed = installed_version(paths.binary)
    versions = available_versions(timeout=timeout)
    latest = versions[0] if versions else None
    update_available = False
    if installed is not None and latest is not None:
        update_available = _tag_key(installed) < _tag_key(latest)
    return {
        "installed": installed,
        "latest": latest,
        "update_available": update_available,
        "versions": versions,
    }


# ---------------------------------------------------------------------------
# Low-level filesystem helpers
# ---------------------------------------------------------------------------


def _unlink_if_exists(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except IsADirectoryError:
        pass


def _remove_path(path: Path) -> None:
    """Remove a file, symlink or directory if present."""
    if path.is_symlink() or path.is_file():
        _unlink_if_exists(path)
    elif path.is_dir():
        shutil.rmtree(path)


def _ensure_dir(path: Path, mode: int = 0o755) -> None:
    """Create *path* (and parents) and set its mode."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _atomic_copy_file(src: Path, dest: Path, mode: int | None = None) -> None:
    """Copy *src* over *dest* via a temporary file in *dest*'s directory."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent)
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as inp:
            shutil.copyfileobj(inp, out)
            out.flush()
            os.fsync(out.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except BaseException:
        _unlink_if_exists(tmp)
        raise


def _atomic_write_text(dest: Path, text: str, mode: int = 0o644) -> None:
    """Write *text* to *dest* via a temporary file in the same directory."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent)
    )
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except BaseException:
        _unlink_if_exists(tmp)
        raise


def _atomic_symlink(target: str, link: Path) -> None:
    """Atomically create/replace symlink *link* -> *target*."""
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.is_dir() and not link.is_symlink():
        raise UpdateError(f"cannot replace {link}: it is a directory")
    tmp = link.parent / f".{link.name}.{os.getpid()}.{time.time_ns()}.tmp"
    try:
        os.symlink(target, tmp)
        os.replace(tmp, link)
    except BaseException:
        _unlink_if_exists(tmp)
        raise


def _replace_dir(staging: Path, dest: Path, *, mode: int | None = None) -> None:
    """Atomically move *staging* directory to *dest*, replacing what is there."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if mode is not None:
        os.chmod(staging, mode)
    backup: Path | None = None
    if dest.is_symlink():
        dest.unlink()
    elif dest.is_dir():
        backup = dest.with_name(f".{dest.name}.old-{os.getpid()}-{time.time_ns()}")
        os.replace(dest, backup)
    elif dest.exists():
        dest.unlink()
    try:
        os.replace(staging, dest)
    except BaseException:
        if backup is not None and backup.exists() and not dest.exists():
            os.replace(backup, dest)
        raise
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)


def _replace_dir_from_src(src: Path, dest: Path, *, dir_mode: int = 0o755) -> None:
    """Copy directory *src* to a staging sibling and atomically replace *dest*."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}-", dir=str(dest.parent)))
    try:
        shutil.copytree(
            src,
            staging,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        os.chmod(staging, dir_mode)
        _replace_dir(staging, dest)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


# ---------------------------------------------------------------------------
# Source tarball download and safe extraction
# ---------------------------------------------------------------------------


def _download_tarball(
    tag: str, dest: Path, timeout: float = DOWNLOAD_TIMEOUT
) -> None:
    """Download the GitHub source tarball for *tag* to *dest*."""
    url = archive_url(tag)
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/octet-stream"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, open(
            dest, "wb"
        ) as out:
            shutil.copyfileobj(response, out)
    except urllib.error.HTTPError as exc:
        _unlink_if_exists(dest)
        raise UpdateError(
            f"cannot download {url}: HTTP {exc.code} {exc.reason}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        _unlink_if_exists(dest)
        raise UpdateError(f"cannot download {url}: {_describe_error(exc)}") from exc


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _member_is_safe(member: tarfile.TarInfo, dest_resolved: Path) -> bool:
    """Validate one archive member against path traversal and link escapes."""
    raw = member.name
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        return False
    if any(part == ".." for part in raw.split("/")):
        return False
    normalized = posixpath.normpath(raw)
    target = dest_resolved if normalized in ("", ".") else dest_resolved / normalized
    resolved = target.resolve()
    if not _is_within(resolved, dest_resolved):
        return False
    if member.issym() or member.islnk():
        if normalized in ("", "."):
            return False
        link = member.linkname
        if not link or "\x00" in link or "\\" in link or link.startswith("/"):
            return False
        if any(part == ".." for part in link.split("/")):
            return False
        if member.issym():
            link_target = (resolved.parent / link).resolve()
        else:
            link_target = (dest_resolved / link).resolve()
        return _is_within(link_target, dest_resolved)
    return member.isreg() or member.isdir()


def _safe_extract(archive: Path, dest: Path) -> None:
    """Extract a ``.tar.gz`` into *dest*, rejecting traversal and unsafe links.

    Every member is validated manually before extraction (absolute paths,
    ``..`` components, backslashes, devices/FIFOs and links escaping *dest* are
    rejected), and Python's ``filter="data"`` is applied on top when available.
    """
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            members = tar.getmembers()
            if not members:
                raise UpdateError(f"downloaded archive is empty: {archive}")
            for member in members:
                if not _member_is_safe(member, dest_resolved):
                    raise UpdateError(
                        f"refusing to extract unsafe archive member: {member.name!r}"
                    )
            try:
                tar.extractall(path=str(dest), members=members, filter="data")
            except TypeError:
                # Python without extraction filters: manual checks above apply.
                tar.extractall(path=str(dest), members=members)
    except UpdateError:
        raise
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise UpdateError(f"cannot extract downloaded archive: {exc}") from exc


def _find_source_root(extracted: Path) -> Path:
    """Locate the directory containing ``CMakeLists.txt`` in an extracted tarball."""
    root = Path(extracted)
    if (root / "CMakeLists.txt").is_file():
        return root
    for pattern in ("*", "*/*"):
        for candidate in sorted(root.glob(pattern)):
            if candidate.is_dir() and (candidate / "CMakeLists.txt").is_file():
                return candidate
    raise UpdateError(
        "downloaded archive does not contain a Kestrel source tree "
        "(CMakeLists.txt not found)"
    )


# ---------------------------------------------------------------------------
# Build and payload staging
# ---------------------------------------------------------------------------


def _check_build_tools() -> None:
    """Fail early with a clear message when cmake/ninja/a C++ compiler are absent."""
    missing = [tool for tool in ("cmake", "ninja") if shutil.which(tool) is None]
    if not os.environ.get("CXX") and not any(
        shutil.which(compiler) for compiler in ("c++", "g++", "clang++")
    ):
        missing.append("c++ compiler")
    if missing:
        raise UpdateError(
            "missing build tools: "
            + ", ".join(missing)
            + " (install cmake, ninja and a C++ compiler)"
        )


def _run_build(source_root: Path, log_path: Path) -> None:
    """Configure and build the release preset, streaming output into *log_path*.

    Raises :class:`BuildError` when configure/build fails or a tool is missing.
    """
    commands = (
        ["cmake", "--preset", "release"],
        ["cmake", "--build", "--preset", "release"],
    )
    with open(log_path, "wb") as log:
        for argv in commands:
            log.write(
                f"\n$ {' '.join(argv)}  (cwd: {source_root})\n".encode("utf-8")
            )
            log.flush()
            try:
                proc = subprocess.run(
                    argv,
                    cwd=str(source_root),
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=BUILD_TIMEOUT,
                )
            except FileNotFoundError as exc:
                raise BuildError(f"build tool not found: {argv[0]}") from exc
            except subprocess.TimeoutExpired as exc:
                raise BuildError(
                    f"command timed out after {BUILD_TIMEOUT:.0f}s: {' '.join(argv)}"
                ) from exc
            except OSError as exc:
                raise BuildError(
                    f"cannot run {' '.join(argv)}: {_describe_error(exc)}"
                ) from exc
            if proc.returncode != 0:
                raise BuildError(
                    f"command failed (exit {proc.returncode}): {' '.join(argv)}"
                )


def _report_build_failure(log_path: Path, lines: int = BUILD_LOG_TAIL_LINES) -> None:
    """Print the tail of the build log and its full path to stderr."""
    try:
        content = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    tail = content[-lines:]
    print(f"--- build log (last {len(tail)} lines) ---", file=sys.stderr, flush=True)
    for line in tail:
        print(line, file=sys.stderr)
    print(f"--- full build log: {log_path} ---", file=sys.stderr, flush=True)


def _stage_payload(
    source_root: Path,
    tag: str,
    paths: PrefixedPaths,
    *,
    progress: Progress = None,
) -> Path:
    """Create a version payload in a staging dir under ``versions/``.

    The binary always comes from the built source tree.  Releases that ship a
    menu (``tools/kestrel-menu.py``) also get ``menu/`` with ``kestrel-menu.py``,
    ``kestrel_art.py``, ``kestrel_update.py`` and ``art/``.  Older tags such as
    v0.25.0 have no menu in their source archive, so their payload is
    binary-only (plus ``auto-isolated.sh`` when present); activating such a
    payload leaves the currently installed menu untouched.

    When a release does ship a menu but is missing an optional piece
    (``kestrel_art.py`` or ``art/``), the currently installed copy is used as a
    fallback.  The updater module always copies itself so the installed menu can
    keep updating.  Returns the staging directory; the caller moves it to
    ``versions/<tag>``.
    """
    built_binary = source_root / "build" / "release" / "kestrel"
    if not built_binary.is_file():
        raise BuildError(f"build finished but {built_binary} was not produced")

    src_tools = source_root / "tools"
    fallback_menu = paths.menu_dir
    _ensure_dir(paths.versions_dir, 0o755)
    staging = Path(
        tempfile.mkdtemp(prefix=f".stage-{tag}-", dir=str(paths.versions_dir))
    )
    try:
        os.chmod(staging, 0o755)
        _atomic_copy_file(built_binary, staging / "kestrel", 0o755)

        menu_py = src_tools / "kestrel-menu.py"
        if menu_py.is_file():
            menu = staging / "menu"
            menu.mkdir()
            _atomic_copy_file(menu_py, menu / "kestrel-menu.py", 0o755)

            art_py = src_tools / "kestrel_art.py"
            if not art_py.is_file():
                art_py = fallback_menu / "kestrel_art.py"
            if art_py.is_file():
                _atomic_copy_file(art_py, menu / "kestrel_art.py", 0o644)
            else:
                _emit(
                    progress,
                    f"warning: {tag} has no tools/kestrel_art.py; installing menu without it",
                )

            updater_py = src_tools / "kestrel_update.py"
            if not updater_py.is_file():
                updater_py = Path(__file__).resolve()
            if updater_py.is_file():
                _atomic_copy_file(updater_py, menu / "kestrel_update.py", 0o755)

            art_dir = src_tools / "art"
            if not art_dir.is_dir():
                art_dir = fallback_menu / "art"
            if art_dir.is_dir():
                shutil.copytree(
                    art_dir,
                    menu / "art",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
                )
            else:
                _emit(progress, f"warning: {tag} has no tools/art directory")
        else:
            _emit(
                progress,
                f"warning: {tag} has no tools/kestrel-menu.py; staging a binary-only "
                "payload (the installed menu is preserved)",
            )

        auto_src = source_root / "scripts" / "auto-isolated.sh"
        if auto_src.is_file():
            _atomic_copy_file(auto_src, staging / "auto-isolated.sh", 0o755)
        else:
            _emit(
                progress,
                f"note: {tag} has no scripts/auto-isolated.sh; "
                "the installed helper is preserved",
            )
        return staging
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _build_and_store(
    prefix: str,
    tag: str,
    *,
    progress: Progress = None,
) -> Path:
    """Download, extract, build, verify and store *tag*; return its payload dir.

    The active installation is not touched.  On build failure the full log is
    kept and its tail is printed to stderr; on success the log is removed.
    """
    paths = _paths(prefix)
    _check_build_tools()
    _ensure_dir(paths.versions_dir, 0o755)
    _emit(progress, f"stage: download {tag}")
    with tempfile.TemporaryDirectory(prefix="kestrel-update-") as tmp:
        work = Path(tmp)
        archive = work / f"kestrel-{tag}.tar.gz"
        _download_tarball(tag, archive)
        _emit(progress, f"stage: extract {tag}")
        source_tree = work / "source"
        _safe_extract(archive, source_tree)
        source_root = _find_source_root(source_tree)

        fd, log_name = tempfile.mkstemp(
            prefix=f"kestrel-build-{tag}-", suffix=".log"
        )
        os.close(fd)
        log_path = Path(log_name)
        keep_log = False
        try:
            _emit(progress, "stage: build")
            try:
                _run_build(source_root, log_path)
                built_binary = source_root / "build" / "release" / "kestrel"
                if not built_binary.is_file():
                    raise BuildError(f"build did not produce {built_binary.name}")
                found = installed_version(built_binary)
                if found != tag:
                    raise BuildError(
                        f"built binary reports {found or 'no version'}, expected {tag}"
                    )
            except BuildError as exc:
                has_log = log_path.is_file() and log_path.stat().st_size > 0
                if not has_log:
                    raise
                keep_log = True
                _report_build_failure(log_path)
                raise BuildError(
                    f"{exc} (full build log: {log_path})"
                ) from exc

            _emit(progress, f"stage: store {tag}")
            staging = _stage_payload(
                source_root, tag, paths, progress=progress
            )
            try:
                _replace_dir(staging, paths.versions_dir / tag, mode=0o755)
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise
        finally:
            if not keep_log:
                _unlink_if_exists(log_path)
    return paths.versions_dir / tag


# ---------------------------------------------------------------------------
# Snapshots, activation and rollback of the active installation
# ---------------------------------------------------------------------------


def _snapshot_current(prefix: str, *, progress: Progress = None) -> str | None:
    """Save the current binary, menu and auto helper as a rollback payload.

    Returns the snapshotted version tag, or ``None`` when there is nothing to
    snapshot (no binary or no readable version).  Existing complete snapshots
    are left untouched.
    """
    paths = _paths(prefix)
    if not paths.binary.is_file():
        _emit(progress, "stage: snapshot skipped (no current installation)")
        return None
    installed = installed_version(paths.binary)
    if installed is None:
        _emit(
            progress,
            "warning: cannot determine current Kestrel version; skipping rollback snapshot",
        )
        return None
    dest = paths.versions_dir / installed
    if dest.is_dir() and (dest / "kestrel").is_file():
        _emit(progress, f"stage: snapshot {installed} (already stored)")
        return installed

    staging: Path | None = None
    try:
        _ensure_dir(paths.versions_dir, 0o755)
        staging = Path(
            tempfile.mkdtemp(
                prefix=f".snapshot-{installed}-", dir=str(paths.versions_dir)
            )
        )
        os.chmod(staging, 0o755)
        _atomic_copy_file(paths.binary, staging / "kestrel", 0o755)
        if paths.menu_dir.is_dir():
            shutil.copytree(
                paths.menu_dir,
                staging / "menu",
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        if paths.auto_helper.is_file():
            _atomic_copy_file(
                paths.auto_helper, staging / "auto-isolated.sh", 0o755
            )
        _replace_dir(staging, dest, mode=0o755)
        staging = None
    except UpdateError:
        raise
    except OSError as exc:
        raise UpdateError(
            f"cannot save rollback snapshot of {installed}: {exc}"
        ) from exc
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    _emit(progress, f"stage: snapshot {installed}")
    return installed


def _backup_active(paths: PrefixedPaths, backup_dir: Path) -> None:
    """Copy the current active files into *backup_dir* (exact restore source)."""
    backup_dir.mkdir(parents=True, exist_ok=True)
    if paths.binary.is_file():
        shutil.copy2(paths.binary, backup_dir / "kestrel")
    if paths.menu_dir.is_dir():
        shutil.copytree(
            paths.menu_dir,
            backup_dir / "menu",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
    if paths.menu_wrapper.is_file():
        shutil.copy2(paths.menu_wrapper, backup_dir / "kestrel-menu")
    if paths.km.is_symlink():
        (backup_dir / "km.symlink").write_text(
            os.readlink(paths.km), encoding="utf-8"
        )
    elif paths.km.is_file():
        shutil.copy2(paths.km, backup_dir / "km")
    if paths.auto_helper.is_file():
        shutil.copy2(paths.auto_helper, backup_dir / "auto-isolated.sh")


def _restore_active(
    paths: PrefixedPaths, backup_dir: Path, *, progress: Progress = None
) -> None:
    """Restore the active files captured by :func:`_backup_active`."""
    _emit(progress, "stage: restore previous installation")
    binary_backup = backup_dir / "kestrel"
    if binary_backup.is_file():
        _atomic_copy_file(binary_backup, paths.binary, 0o755)
    else:
        _unlink_if_exists(paths.binary)

    menu_backup = backup_dir / "menu"
    if menu_backup.is_dir():
        _replace_dir_from_src(menu_backup, paths.menu_dir, dir_mode=0o755)
    else:
        _remove_path(paths.menu_dir)

    wrapper_backup = backup_dir / "kestrel-menu"
    if wrapper_backup.is_file():
        _atomic_copy_file(wrapper_backup, paths.menu_wrapper, 0o755)
    else:
        _unlink_if_exists(paths.menu_wrapper)

    km_symlink = backup_dir / "km.symlink"
    km_file = backup_dir / "km"
    if km_symlink.is_file():
        _atomic_symlink(km_symlink.read_text(encoding="utf-8"), paths.km)
    elif km_file.is_file():
        _atomic_copy_file(km_file, paths.km, 0o755)
    else:
        _unlink_if_exists(paths.km)

    auto_backup = backup_dir / "auto-isolated.sh"
    if auto_backup.is_file():
        _atomic_copy_file(auto_backup, paths.auto_helper, 0o755)
    else:
        _unlink_if_exists(paths.auto_helper)


def _activate_payload(
    paths: PrefixedPaths, payload: Path, *, progress: Progress = None
) -> None:
    """Install a stored payload into the active prefix (binary replaced last).

    A payload with ``menu/kestrel-menu.py`` replaces the menu files and rewrites
    the wrapper and ``km`` symlink.  A binary-only payload (old releases whose
    source archive has no menu) leaves the installed menu, wrapper and ``km``
    untouched.  ``auto-isolated.sh`` is replaced only when the payload ships one.
    """
    payload = Path(payload)
    payload_binary = payload / "kestrel"
    if not payload_binary.is_file():
        raise UpdateError(
            f"stored payload is incomplete: {payload_binary} is missing"
        )
    paths.bin_dir.mkdir(parents=True, exist_ok=True)
    _ensure_dir(paths.kestrel_lib, 0o755)

    payload_menu = payload / "menu"
    payload_menu_py = payload_menu / "kestrel-menu.py"
    if payload_menu.is_dir() and payload_menu_py.is_file():
        _ensure_dir(paths.menu_dir, 0o755)
        _atomic_copy_file(
            payload_menu_py, paths.menu_dir / "kestrel-menu.py", 0o755
        )
        for name, mode in (("kestrel_art.py", 0o644), ("kestrel_update.py", 0o755)):
            src = payload_menu / name
            if src.is_file():
                _atomic_copy_file(src, paths.menu_dir / name, mode)
        art_src = payload_menu / "art"
        if art_src.is_dir():
            _replace_dir_from_src(art_src, paths.menu_dir / "art", dir_mode=0o755)
        wrapper = (
            "#!/bin/sh\n"
            "exec python3 "
            + shlex.quote(str(paths.menu_dir / "kestrel-menu.py"))
            + ' "$@"\n'
        )
        _atomic_write_text(paths.menu_wrapper, wrapper, 0o755)
        _atomic_symlink("kestrel-menu", paths.km)
    elif (paths.menu_dir / "kestrel-menu.py").is_file():
        _emit(
            progress,
            f"menu: preserved (payload {payload.name} has no menu)",
        )
    else:
        _emit(
            progress,
            f"menu: skipped (payload {payload.name} has no menu and none is installed)",
        )

    auto_src = payload / "auto-isolated.sh"
    if auto_src.is_file():
        _atomic_copy_file(auto_src, paths.auto_helper, 0o755)

    _atomic_copy_file(payload_binary, paths.binary, 0o755)


# ---------------------------------------------------------------------------
# Config validation and service handling
# ---------------------------------------------------------------------------


def _validate_config(binary: Path, *, progress: Progress = None) -> bool:
    """Run ``kestrel config check`` on the new binary when a config exists.

    Returns True when a check ran, False when ``/etc/kestrel/kestrel.toml`` is
    absent.  A failing check raises :class:`UpdateError`.
    """
    config = Path(CONFIG_PATH)
    if not config.is_file():
        return False
    _emit(progress, "stage: config check")
    try:
        proc = subprocess.run(
            [str(binary), "config", "check", "--config", str(config)],
            capture_output=True,
            text=True,
            timeout=CONFIG_CHECK_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(
            f"config check failed: cannot run {binary}: {_describe_error(exc)}"
        ) from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        detail = detail.splitlines()[-1] if detail else ""
        raise UpdateError(
            f"config check failed for {config}"
            + (f": {detail}" if detail else f" (exit {proc.returncode})")
        )
    return True


def _systemctl_state(verb: str) -> str:
    """Return the first output line of ``systemctl <verb> kestrel.service``."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return ""
    try:
        proc = subprocess.run(
            [systemctl, verb, SERVICE_NAME],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    lines = (proc.stdout or "").strip().splitlines()
    return lines[0].strip() if lines else ""


def _service_needs_restart() -> bool:
    """Return True when systemd exists and ``kestrel.service`` is active/enabled.

    Local, non-systemd installs have no unit: this returns False and the
    update proceeds without touching any service.
    """
    if not shutil.which("systemctl"):
        return False
    active = _systemctl_state("is-active")
    enabled = _systemctl_state("is-enabled")
    if active in ("active", "activating", "reloading", "deactivating"):
        return True
    if enabled in (
        "enabled",
        "enabled-runtime",
        "static",
        "indirect",
        "generated",
        "alias",
    ):
        return True
    return False


def _systemctl_restart(progress: Progress = None) -> None:
    """Restart ``kestrel.service``; raise :class:`UpdateError` on failure."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        raise UpdateError(
            f"systemctl not found; cannot restart {SERVICE_NAME}"
        )
    try:
        proc = subprocess.run(
            [systemctl, "restart", SERVICE_NAME],
            capture_output=True,
            text=True,
            timeout=SERVICE_RESTART_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(
            f"systemctl restart {SERVICE_NAME} failed: {_describe_error(exc)}"
        ) from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        detail = detail.splitlines()[-1] if detail else ""
        raise UpdateError(
            f"systemctl restart {SERVICE_NAME} failed"
            + (f": {detail}" if detail else f" (exit {proc.returncode})")
        )


def _wait_for_health(
    binary: Path, timeout: float = HEALTH_TIMEOUT
) -> bool:
    """Poll ``<binary> status`` until it succeeds or *timeout* expires."""
    env = os.environ.copy()
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        # The system unit uses /run/kestrel/kestrel.sock; a root shell that
        # inherited XDG_RUNTIME_DIR must not probe a user daemon instead.
        env.pop("XDG_RUNTIME_DIR", None)
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        remaining = deadline - time.monotonic()
        probe_timeout = min(HEALTH_PROBE_TIMEOUT, max(0.5, remaining))
        try:
            proc = subprocess.run(
                [str(binary), "status"],
                capture_output=True,
                text=True,
                timeout=probe_timeout,
                env=env,
            )
        except (OSError, subprocess.SubprocessError):
            proc = None
        if proc is not None and proc.returncode == 0:
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(HEALTH_POLL_INTERVAL, remaining))


def _apply_version(
    prefix: str,
    tag: str,
    payload: Path,
    *,
    previous: str | None,
    action: str,
    progress: Progress = None,
) -> dict[str, Any]:
    """Activate *payload*, validate it, restart the service and roll back on failure.

    The exact prior active files are captured in a temporary backup before any
    change.  If config validation, service restart or the health check fails,
    those files are restored and the old service is restarted before raising.
    """
    paths = _paths(prefix)
    restart_needed = _service_needs_restart()
    backup_dir = Path(tempfile.mkdtemp(prefix="kestrel-active-backup-"))
    try:
        _backup_active(paths, backup_dir)
    except BaseException as exc:
        shutil.rmtree(backup_dir, ignore_errors=True)
        if isinstance(exc, Exception):
            raise UpdateError(
                f"cannot back up current installation before activating {tag}: "
                f"{_describe_error(exc)}"
            ) from exc
        raise

    service_touched = False
    try:
        _emit(progress, "stage: install")
        _activate_payload(paths, payload, progress=progress)
        config_checked = _validate_config(paths.binary, progress=progress)

        restarted = False
        if restart_needed:
            service_touched = True
            _emit(progress, f"stage: restart {SERVICE_NAME}")
            _systemctl_restart(progress)
            restarted = True
            _emit(progress, "stage: health check")
            if not _wait_for_health(paths.binary, timeout=HEALTH_TIMEOUT):
                raise UpdateError(
                    f"health check failed: {SERVICE_NAME} did not become ready "
                    f"within {HEALTH_TIMEOUT:.0f}s"
                )
        else:
            _emit(
                progress,
                f"service: skipped (no active or enabled {SERVICE_NAME} unit)",
            )

        _write_current_marker(prefix, tag)
        if config_checked:
            _emit(progress, "config: ok")
        else:
            _emit(progress, f"config: skipped (no {CONFIG_PATH})")
        if restarted:
            _emit(progress, f"service: restarted {SERVICE_NAME}")
        _emit(progress, f"installed: {tag}")
        return {
            "installed": tag,
            "previous": previous,
            "action": action,
            "config_checked": config_checked,
            "service_restarted": restarted,
        }
    except BaseException as exc:
        restore_error: Exception | None = None
        try:
            _restore_active(paths, backup_dir, progress=progress)
        except Exception as restore_exc:  # pragma: no cover - defensive
            restore_error = restore_exc

        restart_error: Exception | None = None
        if service_touched:
            try:
                _systemctl_restart()
            except Exception as restart_exc:  # pragma: no cover - defensive
                restart_error = restart_exc

        if not isinstance(exc, Exception):
            raise
        notes: list[str] = []
        if restore_error is None:
            notes.append("previous installation restored")
        else:
            notes.append(
                f"failed to restore previous installation: {restore_error}"
            )
        if restart_error is not None:
            notes.append(
                f"restarting {SERVICE_NAME} after restore failed: {restart_error}"
            )
        elif service_touched and restore_error is None:
            notes.append(f"{SERVICE_NAME} restarted with the previous binary")
        raise UpdateError(f"{exc}; " + "; ".join(notes)) from exc
    finally:
        shutil.rmtree(backup_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Public install / rollback operations
# ---------------------------------------------------------------------------


def install_version(
    prefix: str | os.PathLike[str] | None,
    tag: str,
    *,
    progress: Progress = None,
) -> dict[str, Any]:
    """Build and activate release *tag* under *prefix* (must run as root).

    The current installation is snapshotted first; the tag is downloaded,
    built, verified, stored under ``lib/kestrel/versions/<tag>/`` and only then
    activated.  Any build failure leaves the active installation untouched and
    raises :class:`UpdateError`.  After activation, a failing config check,
    service restart or health check restores the previous installation and
    raises :class:`UpdateError`.

    Returns a summary dict: ``installed``, ``previous``, ``action``,
    ``config_checked`` and ``service_restarted``.
    """
    _require_root()
    resolved = _resolve_prefix(prefix, for_write=True)
    tag = validate_tag(tag)
    _check_build_tools()
    previous = _snapshot_current(resolved, progress=progress)
    payload = _build_and_store(resolved, tag, progress=progress)
    return _apply_version(
        resolved,
        tag,
        payload,
        previous=previous,
        action="install",
        progress=progress,
    )


def rollback_version(
    prefix: str | os.PathLike[str] | None,
    tag: str,
    *,
    progress: Progress = None,
) -> dict[str, Any]:
    """Activate release *tag* under *prefix* (must run as root).

    Only tags at least ``v0.15.0`` are accepted.  When the tag is already
    stored under ``lib/kestrel/versions/<tag>/`` it is activated directly,
    without downloading or building.  Otherwise the tag is built and stored
    exactly as in :func:`install_version`.  The current installation is
    snapshotted first, and a failed config check, service restart or health
    check restores it and raises :class:`UpdateError`.

    Returns the same summary dict as :func:`install_version` with
    ``action="rollback"``.
    """
    _require_root()
    resolved = _resolve_prefix(prefix, for_write=True)
    tag = validate_tag(tag)
    if _tag_key(tag) < _tag_key(MIN_VERSION):
        raise UpdateError(
            f"rollback target {tag} is older than the minimum supported version "
            f"{MIN_VERSION}"
        )

    paths = _paths(resolved)
    stored = paths.versions_dir / tag
    payload_ready = stored.is_dir() and (stored / "kestrel").is_file()
    if not payload_ready:
        _check_build_tools()

    previous = _snapshot_current(resolved, progress=progress)
    if not payload_ready:
        # Snapshotting the current version can itself provide the payload when
        # rolling back to the version that is currently installed.
        payload_ready = stored.is_dir() and (stored / "kestrel").is_file()

    if payload_ready:
        _emit(progress, f"stage: activate {tag} (stored)")
        payload = stored
    else:
        payload = _build_and_store(resolved, tag, progress=progress)
    return _apply_version(
        resolved,
        tag,
        payload,
        previous=previous,
        action="rollback",
        progress=progress,
    )


def _require_root() -> None:
    """Raise :class:`UpdateError` when install/rollback is not run as root."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        raise UpdateError(
            "must be run as root to install or roll back (try: sudo python3 "
            "tools/kestrel_update.py ...)"
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser for the updater CLI."""
    parser = argparse.ArgumentParser(
        prog="kestrel-update",
        description=(
            "Build, install and roll back Kestrel releases from GitHub tags."
        ),
    )
    parser.add_argument(
        "--prefix",
        metavar="DIR",
        default=None,
        help="installation prefix (default: prefix of kestrel on PATH, else /usr)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="print machine-readable JSON",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common(sub: argparse.ArgumentParser) -> None:
        # Also accept --prefix/--json after the subcommand (argparse normally
        # only allows global options before it).
        sub.add_argument(
            "--prefix",
            metavar="DIR",
            default=argparse.SUPPRESS,
            help="installation prefix",
        )
        sub.add_argument(
            "--json",
            action="store_true",
            default=argparse.SUPPRESS,
            help="print machine-readable JSON",
        )

    available = subparsers.add_parser(
        "available", help="list release tags available on GitHub"
    )
    add_common(available)

    check = subparsers.add_parser(
        "check", help="compare the installed version with the latest tag"
    )
    add_common(check)

    status = subparsers.add_parser(
        "status", help="show installed and locally stored versions"
    )
    add_common(status)

    install = subparsers.add_parser(
        "install", help="build and activate a release tag (root)"
    )
    install.add_argument("tag", help="release tag, e.g. v0.26.0")
    add_common(install)

    rollback = subparsers.add_parser(
        "rollback", help="activate a stored or built release tag (root)"
    )
    rollback.add_argument(
        "tag", help="release tag >= v0.15.0, e.g. v0.25.0"
    )
    add_common(rollback)

    return parser


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False), flush=True)


def _stderr_progress(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _cmd_available(args: argparse.Namespace) -> int:
    versions = available_versions()
    if args.json:
        _print_json({"versions": versions})
    else:
        for tag in versions:
            print(tag)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    result = check_update(args.prefix)
    if args.json:
        _print_json(result)
    else:
        print(f"installed: {result['installed'] or 'none'}")
        print(f"latest: {result['latest'] or 'none'}")
        print(
            "update_available: "
            + ("yes" if result["update_available"] else "no")
        )
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    info = status_info(args.prefix)
    if args.json:
        _print_json(info)
    else:
        print(f"installed: {info['installed'] or 'none'}")
        print(f"current: {info['current'] or 'none'}")
        print(f"prefix: {info['prefix']}")
        stored = info["versions"]
        print("versions: " + (", ".join(stored) if stored else "none"))
    return 0


def _cmd_install(args: argparse.Namespace) -> int:
    progress: Progress = _stderr_progress if args.json else None
    result = install_version(args.prefix, args.tag, progress=progress)
    if args.json:
        _print_json(result)
    return 0


def _cmd_rollback(args: argparse.Namespace) -> int:
    progress: Progress = _stderr_progress if args.json else None
    result = rollback_version(args.prefix, args.tag, progress=progress)
    if args.json:
        _print_json(result)
    return 0


_COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "available": _cmd_available,
    "check": _cmd_check,
    "status": _cmd_status,
    "install": _cmd_install,
    "rollback": _cmd_rollback,
}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.prefix is not None:
            # Validate early so a relative --prefix always fails cleanly,
            # including for commands that do not otherwise use the prefix.
            _normalize_prefix(
                args.prefix, for_write=args.command in ("install", "rollback")
            )
        return _COMMANDS[args.command](args)
    except UpdateError as exc:
        print(f"kestrel-update: error: {exc}", file=sys.stderr, flush=True)
        return 1
    except OSError as exc:
        print(
            f"kestrel-update: error: {_describe_error(exc)}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    except KeyboardInterrupt:
        print("kestrel-update: interrupted", file=sys.stderr, flush=True)
        return 130


if __name__ == "__main__":
    sys.exit(main())
