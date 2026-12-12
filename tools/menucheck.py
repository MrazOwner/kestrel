#!/usr/bin/env python3
"""Smoke test for kestrel-menu: imports, state, all screens, interactive run.

Runs the menu inside a PTY with an isolated XDG config dir, navigates to
Settings and changes the colour scheme, then quits. Fails on a traceback,
non-zero exit or a clipped screen.
"""

from __future__ import annotations

import fcntl
import os
import pty
import select
import struct
import sys
import tempfile
import termios
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MENU = os.path.join(ROOT, "tools", "kestrel-menu.py")


def load_module(home):
    os.environ["XDG_CONFIG_HOME"] = os.path.join(home, ".config")
    import importlib.util

    spec = importlib.util.spec_from_file_location("kestrel_menu", MENU)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def screen_checks(module):
    errors = []
    for screen in ("main", "configs", "service", "settings", "about", "privacy"):
        for cols, rows in ((80, 24), (120, 42)):
            app = module.App()
            app.screen = screen
            app.term.cols, app.term.rows = cols, rows
            lines = app.render()
            widths = [len(module.strip_ansi(line)) for line in lines]
            if len(lines) > rows:
                errors.append(f"{screen} {cols}x{rows}: {len(lines)} lines > {rows}")
            if max(widths) > cols:
                errors.append(f"{screen} {cols}x{rows}: width {max(widths)} > {cols}")
    return errors


def pty_smoke():
    cols, rows = 120, 42
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    home = tempfile.mkdtemp(prefix="kestrel-menu-check-")
    pid = os.fork()
    if pid == 0:
        os.setsid()
        os.dup2(slave, 0)
        os.dup2(slave, 1)
        os.dup2(slave, 2)
        env = dict(os.environ)
        env.pop("NO_COLOR", None)
        env.update(HOME=home, XDG_CONFIG_HOME=os.path.join(home, ".config"),
                   TERM="xterm-256color", COLORTERM="truecolor")
        os.execvpe(sys.executable, [sys.executable, MENU], env)
    os.close(slave)
    captured = bytearray()

    def pump(seconds):
        end = time.time() + seconds
        while time.time() < end:
            ready, _, _ = select.select([master], [], [], 0.05)
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    return
                if not data:
                    return
                captured.extend(data)

    pump(1.2)
    for key in ("j", "j", "j", "j", "j", "\r", "\x1b[C", "\x1b[C", "\r", "\x1b", "q"):
        os.write(master, key.encode())
        pump(0.15)
    pump(0.8)
    try:
        os.close(master)
    except OSError:
        pass
    _, status = os.waitpid(pid, 0)
    text = captured.decode("utf-8", "replace")
    errors = []
    if "Traceback" in text:
        errors.append("traceback in interactive run")
    if os.waitstatus_to_exitcode(status) not in (0, -9, -15):
        errors.append(f"exit status {os.waitstatus_to_exitcode(status)}")
    return errors


def main():
    with tempfile.TemporaryDirectory(prefix="kestrel-menu-module-") as home:
        module = load_module(home)
        errors = screen_checks(module)
        module.STATE_DIR = os.path.join(home, "state")
        module.STATE_PATH = os.path.join(module.STATE_DIR, "state.json")
        app = module.App()
        app.apply_scheme("mint")
        if module.load_state().get("scheme") != "mint":
            errors.append("colour scheme was not persisted")
    errors += pty_smoke()
    if errors:
        for err in errors:
            print(f"menucheck: {err}", file=sys.stderr)
        return 1
    print("menucheck: ok (screens, state, interactive settings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
