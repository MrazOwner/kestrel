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
import signal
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
    for screen in ("main", "status", "configs", "test", "settings", "diagnostics", "about", "privacy"):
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
    app = module.App()
    app.term.cols, app.term.rows = 120, 42
    app.test_stage = "run"
    app.test_domains = ["youtube.com", "roblox.com"]
    app.test_results = [{"host": "youtube.com", "dns": "ok", "result": "ok",
                         "tcp_ms": 12, "tls_ms": 80}]
    lines = app.render()
    widths = [len(module.strip_ansi(line)) for line in lines]
    if len(lines) > app.term.rows or max(widths) > app.term.cols:
        errors.append("test run screen does not fit 120x42")
    app.anim_index = 0
    first = app.render()
    app.anim_index = 1 % len(app.anim_frames)
    second = app.render()
    if first == second:
        errors.append("animation frames render identically")
    return errors


def action_checks(module):
    """Exercise the privileged action paths with sudo/systemctl stubbed out."""
    errors = []
    calls = []

    class Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    app = module.App()

    def fake_sudo(argv, input_text=None):
        calls.append(list(argv))
        return Proc()

    app.sudo_ready = lambda: True
    app.sudo_run = fake_sudo
    app.has_unit = lambda: True
    app.kestrel_status = lambda: None

    configs = app.config_items()
    # Prefer a proven config with external list/blob references: the inline
    # variant intentionally has no ../ paths to rewrite.
    proven = None
    for _, path, badge in configs:
        if badge != "proven":
            continue
        try:
            text = open(path, encoding="utf-8").read()
        except OSError:
            continue
        if "file = \"../" in text or "blob=../" in text:
            proven = path
            break
    if not proven:
        return ["no proven config with external paths found for action test"]
    prepared, files = app.prepare_config(proven)
    text = open(prepared, encoding="utf-8").read()
    if "../" in text or "/etc/kestrel/files/" not in text:
        errors.append("prepare_config did not rewrite list/blob paths for /etc")
    if not files:
        errors.append("prepare_config did not collect referenced files")
    # the config check in apply_config uses the real binary; stub it via _run
    real_run = app._run

    def fake_run(argv, timeout=6):
        if argv and argv[0] == app.kestrel and len(argv) > 1:
            return Proc()
        return real_run(argv, timeout)

    app._run = fake_run
    app.apply_config(proven)
    if app.state.get("config") != proven:
        errors.append("apply_config did not store the active config")
    for expected in (["install", "-D"], ["mkdir", "-p"], ["tee"], ["systemctl", "daemon-reload"],
                     ["systemctl", "restart", "kestrel.service"]):
        if not any(c[: len(expected)] == expected for c in calls):
            errors.append(f"apply_config did not run {expected}")

    calls.clear()
    app.service_action("enable")
    if not any(c[:3] == ["systemctl", "enable", "kestrel.service"] for c in calls):
        errors.append("service_action enable did not run systemctl enable")

    # install action: stubbed installer, enable and restart must be issued
    app.has_unit = lambda: True
    app.sudo_ready = lambda: True
    app.run_install_script = lambda: 0
    calls.clear()
    app.service_action("install")
    if not any(c[:3] == ["systemctl", "enable", "kestrel.service"] for c in calls):
        errors.append("install action did not enable the unit")

    # start without a unit: the menu asks for sudo to install first
    app.has_unit = lambda: False
    app.sudo_ready = lambda: False
    app.sudo_prompt = None
    app.pending_privileged = None
    app.service_action("start")
    if not app.sudo_prompt or "start kestrel" not in app.sudo_prompt.get("purpose", ""):
        errors.append("start without a unit did not offer to install it")
    app.cancel_sudo()
    if app.pending_privileged is not None:
        errors.append("cancelled install left a pending action behind")

    # password prompt for enable: wrong first, then right
    app.has_unit = lambda: True
    app.sudo_ready = lambda: False
    answers = iter([False, True])
    app.verify_sudo_password = lambda password: next(answers, False)
    calls.clear()
    app.service_action("enable")
    if not app.sudo_prompt:
        errors.append("sudo prompt was not shown when the password was needed")
    app.handle_key("x")
    app.handle_key("\r")
    if app.sudo_prompt and "wrong password" not in app.sudo_prompt.get("error", ""):
        errors.append("wrong password was not reported")
    app.handle_key("\r")
    if app.sudo_prompt is not None:
        errors.append("sudo prompt did not close after the correct password")
    if not any(c[:3] == ["systemctl", "enable", "kestrel.service"] for c in calls):
        errors.append("pending action did not run after the password")

    # Test screen: selecting a profile applies it and moves to the domain table.
    app = module.App()
    app.sudo_ready = lambda: True
    app.sudo_run = lambda argv, input_text=None: Proc()
    app.has_unit = lambda: True
    app._run = lambda argv, timeout=6: Proc()
    app.kestrel = "/bin/true"
    test_cfg = os.path.join(tempfile.gettempdir(), "menu-test.toml")
    with open(test_cfg, "w", encoding="utf-8") as fh:
        fh.write("schema_version = 2\n")
    app.config_items = lambda: [("test.toml", test_cfg, "proven")]
    app.prepare_config = lambda path: (path, {})
    app.enter_test_run = lambda: setattr(app, "test_stage", "run")
    app.screen = "test"
    app.test_stage = "config"
    app.handle_key("\r")
    if app.test_stage != "run":
        errors.append("test screen did not switch to results after profile selection")

    # Test command JSON parsing.
    class TestProc:
        returncode = 1
        stdout = ('{"results":[{"host":"example.com","dns":"ok","result":"ok",'
                  '"tcp_ms":10,"tls_ms":20}]}')
        stderr = ""

    app._run = lambda argv, timeout=6: TestProc()
    app.test_domains = ["example.com"]
    app.run_test_command(None)
    if not app.test_results or app.test_results[0].get("result") != "ok":
        errors.append("test command output was not parsed")
    return errors


def pty_smoke():
    cols, rows = 120, 42
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    home = tempfile.mkdtemp(prefix="kestrel-menu-check-")
    bin_dir = os.path.join(home, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    # stub sudo/systemctl so the interactive smoke test never touches the host
    for name, body in (
        ("sudo", "#!/bin/sh\nexit 1\n"),
        ("systemctl", "#!/bin/sh\necho inactive\nexit 1\n"),
    ):
        path = os.path.join(bin_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(path, 0o755)
    pid = os.fork()
    if pid == 0:
        os.setsid()
        os.dup2(slave, 0)
        os.dup2(slave, 1)
        os.dup2(slave, 2)
        env = dict(os.environ)
        env.pop("NO_COLOR", None)
        env.update(HOME=home, XDG_CONFIG_HOME=os.path.join(home, ".config"),
                   TERM="xterm-256color", COLORTERM="truecolor",
                   PATH=bin_dir + os.pathsep + env.get("PATH", ""))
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
    for key in ("\r", "s", "x", "\r", "\x1b", "\x1b", "j", "\r", "\r", "\x1b", "\x1b", "j", "j", "\r", "\r", "\x1b", "\r", "c", "\x1b", "j", "\r", "\x1b[C", "\x1b[C", "\x1b", "j", "\r", "j", "j", "\x1b[6~", "R", "\x1b", "j", "\r", "\x1b", "j", "\r", "r", "v", "v", "\x1b", "q"):
        os.write(master, key.encode())
        pump(0.2)
    pump(0.4)
    # resize while running: the TUI must not crash on SIGWINCH
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
    if pid > 0:
        os.kill(pid, signal.SIGWINCH)
    pump(0.5)
    os.write(master, b"j")
    pump(0.3)
    os.write(master, b"q")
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
    if "action: start kestrel" not in text:
        errors.append("sudo password prompt did not appear for the status action")
    if "action: apply config" not in text:
        errors.append("sudo password prompt did not appear when applying a config")
    if os.waitstatus_to_exitcode(status) not in (0, -9, -15):
        errors.append(f"exit status {os.waitstatus_to_exitcode(status)}")
    return errors


def main():
    with tempfile.TemporaryDirectory(prefix="kestrel-menu-module-") as home:
        module = load_module(home)
        errors = screen_checks(module)
        module.STATE_DIR = os.path.join(home, "state")
        module.STATE_PATH = os.path.join(module.STATE_DIR, "state.json")
        module.TEST_DOMAINS_PATH = os.path.join(module.STATE_DIR, "domains.txt")
        app = module.App()
        if len(app.anim_frames) < 2:
            errors.append("animation has fewer than two frames")
        png = module.grid_png_bytes(app.anim_frames[0])
        if not png.startswith(b"\x89PNG\r\n\x1a\n"):
            errors.append("grid_png_bytes is not a PNG")
        app.set_animation("off")
        if module.load_state().get("animation") != "off":
            errors.append("animation setting was not persisted")
        app.set_animation("on")
        app.apply_scheme("mint")
        if module.load_state().get("scheme") != "mint":
            errors.append("colour scheme was not persisted")
        errors += action_checks(module)
    errors += pty_smoke()
    if errors:
        for err in errors:
            print(f"menucheck: {err}", file=sys.stderr)
        return 1
    print("menucheck: ok (screens, state, interactive settings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
