#!/usr/bin/env python3
"""Smoke test for kestrel-menu: imports, state, all screens, interactive run.

Runs the menu inside a PTY with an isolated XDG config dir, navigates to
Settings and changes the colour scheme, then quits. Fails on a traceback,
non-zero exit or a clipped screen.
"""

from __future__ import annotations

import fcntl
import json
import os
import pathlib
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
    for screen in ("main", "status", "configs", "test", "auto", "versions", "update",
                   "settings", "diagnostics", "about", "privacy"):
        for cols, rows in ((80, 24), (120, 42)):
            app = module.App()
            app.updater = None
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
    morph = pathlib.Path(module.__file__).resolve().parent.parent / "examples" / "ab" / "udp-morph-voice.toml"
    if morph.is_file():
        m_prepared, m_files = app.prepare_config(str(morph))
        m_text = open(m_prepared, encoding="utf-8").read()
        if "../" in m_text or "/etc/kestrel/files/active_discord.bin" not in m_text:
            errors.append("prepare_config did not rewrite blob_pool blobs paths")
        if not any(name.endswith("active_discord.bin") for name in m_files):
            errors.append("prepare_config did not collect blob_pool files")
        try:
            os.unlink(m_prepared)
        except OSError:
            pass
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

    # Auto screen: target discovery, provider list, argv and results parsing.
    auto = module.App()
    auto.sudo_ready = lambda: True
    auto.kestrel = "/bin/true"
    auto.test_binary = lambda: "/bin/true"
    auto.auto_config = proven
    auto.auto_targets = module.strategy_targets(proven)
    if "soundcloud_tls" not in auto.auto_targets or "discord_voice" not in auto.auto_targets:
        errors.append("auto strategy target discovery is incomplete")
    auto.auto_target_cursor = auto.auto_targets.index("soundcloud_tls")
    auto.auto_sync_providers()
    if "intersvyaz" not in auto.auto_providers:
        errors.append("auto provider overlay discovery failed")
    auto.auto_provider_cursor = auto.auto_providers.index("intersvyaz")
    started = {}
    auto.start_privileged = lambda action, purpose: action()
    auto.start_job = lambda title, argv, cb: started.update(title=title, argv=argv, cb=cb) or True
    auto.start_auto_job(None)
    argv = started.get("argv", [])
    if "auto" not in argv or "--no-apply" not in argv or "intersvyaz" not in argv:
        errors.append("auto run argv is missing expected options")
    auto_results = {
        "version": 1, "provider": "intersvyaz", "target": "strategy.soundcloud_tls",
        "attempts": 3,
        "baseline": {"ok": 0, "attempts": 2, "hosts_ok": 0, "median_ms": None},
        "current": {"ok": 3, "attempts": 3, "hosts_ok": 1, "median_ms": 50},
        "candidates": [
            {"id": "c1", "do": "split(at=midsld)", "valid": True, "ok": 3,
             "attempts": 3, "hosts_ok": 1, "median_ms": 48, "reason": ""},
            {"id": "c2", "do": "ipfrag(abs:64)", "valid": True, "ok": 0,
             "attempts": 1, "hosts_ok": 0, "median_ms": None, "reason": "timeout"},
        ],
    }
    path = os.path.join(tempfile.gettempdir(), "menu-auto-results.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(auto_results, fh)
    auto.auto_results_path = path
    auto.auto_job_done(0, [])
    if not auto.auto_results or len(auto.auto_results.get("candidates", [])) != 2:
        errors.append("auto results were not parsed")
    auto.start_auto_job("c1")
    argv = started.get("argv", [])
    if "--apply-id" not in argv or "c1" not in argv or "--no-apply" in argv:
        errors.append("auto apply argv is missing --apply-id")

    # Update/rollback helpers: version discovery, check and privileged job argv.
    upd = module.App()
    upd.updater = "/fake/kestrel_update.py"
    upd.update_prefix = "/usr"
    upd.sudo_ready = lambda: True

    class UpdaterProc:
        returncode = 0
        stderr = ""

        def __init__(self, payload):
            self.stdout = json.dumps(payload)

    upd.updater_run = lambda args, timeout=15: UpdaterProc(
        {"versions": ["v0.26.0", "v0.25.0", "v0.24.0"]} if args == ["available"] else
        {"installed": "v0.25.0", "latest": "v0.26.0", "update_available": True,
         "versions": ["v0.26.0", "v0.25.0", "v0.24.0"], "stored": ["v0.25.0"]})
    upd.fetch_changelog = lambda tag: ["auto in menu", "real updates"]
    upd.load_versions(force=True)
    if upd.versions_available[:2] != ["v0.26.0", "v0.25.0"]:
        errors.append("version list was not loaded from the updater")
    if not upd.check_update() or upd.latest_version != "v0.26.0":
        errors.append("update check did not parse installed/latest")
    started = {}
    upd.start_privileged = lambda action, purpose: action()
    upd.start_job = lambda title, argv, cb: started.update(title=title, argv=argv, cb=cb) or True
    upd.start_version_job("install", "v0.26.0")
    argv = started.get("argv", [])
    if not any(str(part).endswith("kestrel_update.py") for part in argv) or "install" not in argv:
        errors.append("update job argv is missing updater/install")
    upd.start_version_job("rollback", "v0.25.0")
    argv = started.get("argv", [])
    if "rollback" not in argv or "v0.25.0" not in argv:
        errors.append("rollback job argv is missing rollback/tag")
    upd.term.cols, upd.term.rows = 120, 42
    upd.screen = "update"
    upd.latest_version = "v0.26.0"
    upd.update_changelog = ["auto in menu", "real updates"]
    update_lines = [module.strip_ansi(line) for line in upd.render()]
    if not any("v0.26.0" in line or "update" in line.lower() for line in update_lines):
        errors.append("update screen does not show release information")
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
                   KESTREL_UPDATE_SCRIPT=os.path.join(home, "no-updater.py"),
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
    keys = (
        "\r", "s", "x", "\r", "\x1b",           # status actions + sudo prompt
        "\x1b", "j", "\r", "\r", "\x1b", "\x1b",  # configs apply + sudo prompt
        "j", "j", "\r", "\r", "\x1b", "\x1b",    # Auto: choose profile, target stage, back
        "j", "\r", "\x1b",                       # versions
        "j", "\r", "\x1b",                       # update
        "j", "\r", "\x1b[C", "\x1b[C", "\x1b",  # settings
        "j", "\r", "R", "\x1b",                  # diagnostics
        "j", "\r", "\x1b",                       # privacy
        "j", "\r", "r", "v", "v", "\x1b",        # about
        "q",
    )
    for key in keys:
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
